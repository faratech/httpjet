//! `--fast-early-bridge`: hand a request to `dispatch()` before the on-core prefix when that
//! prefix cannot serve it or recently declined the same static path.
//! A remembered static miss can only send a request to normal dispatch.
//! Neither a status nor a filesystem result is reused to serve a request.
//!
//! A cookieless route-shaped request runs the `.htaccess` chain, SetEnvIf, access and rewrite
//! on-core only to find a page-cache miss and bridge, and `dispatch()` then runs all of it
//! again. When the page cache cannot answer the path (no entry can be resident for it, or the
//! cache would bypass it anyway) and the static branch is certain to decline, nothing on-core
//! can serve the request, so it bridges at once. `dispatch()` is the full pipeline either way:
//! bridging earlier changes where the work runs, never what is served.
//!
//! `shadow` evaluates the decision but keeps today's path, counting each predicted request
//! that the on-core path nonetheless served (a forfeit if the mode were `on`).

use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};

use super::fast_bridge::FastBridge;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum Mode {
    Off = 0,
    Shadow = 1,
    On = 2,
    Scripts = 3,
}

impl Mode {
    pub(crate) fn default_for(arch: &str) -> Self {
        match arch {
            "x86_64" | "aarch64" => Self::Scripts,
            _ => Self::Off,
        }
    }

    pub(crate) fn parse(s: &str) -> Option<Mode> {
        match s.trim().to_ascii_lowercase().as_str() {
            "off" | "0" | "" => Some(Mode::Off),
            "shadow" => Some(Mode::Shadow),
            "on" | "1" => Some(Mode::On),
            "scripts" => Some(Mode::Scripts),
            _ => None,
        }
    }

    fn from_u8(v: u8) -> Mode {
        match v {
            1 => Mode::Shadow,
            2 => Mode::On,
            3 => Mode::Scripts,
            _ => Mode::Off,
        }
    }
}

/// The mode a new [`EarlyBridge`] starts in (set once from the command line).
pub(crate) static DEFAULT_MODE: AtomicU8 = AtomicU8::new(Mode::Off as u8);

/// Which on-core branch served a request the early bridge had predicted.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Branch {
    PageCache = 0,
    Static = 1,
}

pub(crate) struct EarlyBridge {
    mode: AtomicU8,
    /// A recent full dispatch found a static file behind a route-shaped URL.
    /// This only suppresses an early decline. The route, policy and file are
    /// always resolved again. Keep no paths or responses in this table.
    aliases: std::sync::OnceLock<Box<RecentPaths>>,
    /// A direct static GET recently fell through to full dispatch with
    /// a 404. Routing hints for repeated misses expire within one second.
    misses: std::sync::OnceLock<Box<RecentPaths>>,
    /// A single range from a large file was read without waiting for disk.
    ranges: std::sync::OnceLock<Box<RecentPaths>>,
    /// Indexed by [`Self::reason_slot`].
    predicted: [AtomicU64; 2],
    /// Indexed by [`Branch`].
    forfeits: [AtomicU64; 2],
}

const HINT_SLOTS: usize = 512;

struct RecentPaths {
    start: std::time::Instant,
    slots: [AtomicU64; HINT_SLOTS],
}

impl RecentPaths {
    fn hash(generation: u64, vhost: &str, path: &str) -> u64 {
        use std::hash::{Hash, Hasher};
        let mut hasher = rustc_hash::FxHasher::default();
        (generation, vhost, path).hash(&mut hasher);
        hasher.finish()
    }

    fn slot(&self, hash: u64) -> Option<(&AtomicU64, u64)> {
        let slot = self.slots.get(hash as usize % HINT_SLOTS)?;
        Some((slot, hash & !u64::from(u32::MAX)))
    }

    fn new() -> Box<Self> {
        Box::new(Self {
            start: std::time::Instant::now(),
            slots: [const { AtomicU64::new(0) }; HINT_SLOTS],
        })
    }

    fn remember(&self, generation: u64, vhost: &str, path: &str, seconds: u64) {
        self.remember_hash(Self::hash(generation, vhost, path), seconds);
    }

    fn remember_hash(&self, hash: u64, seconds: u64) {
        let Some((slot, tag)) = self.slot(hash) else {
            return;
        };
        // One atomic word holds a fingerprint and an expiry in seconds.
        let until = (self.start.elapsed().as_secs() + seconds).min(u64::from(u32::MAX));
        slot.store(tag | until, Ordering::Relaxed);
    }

    fn recent(&self, generation: u64, vhost: &str, path: &str) -> bool {
        let Some((slot, tag)) = self.slot(Self::hash(generation, vhost, path)) else {
            return false;
        };
        let value = slot.load(Ordering::Relaxed);
        value >> 32 == tag >> 32 && self.start.elapsed().as_secs() < u64::from(value as u32)
    }
}

/// Sent with a resolved 206. Only a successful NOWAIT read publishes the
/// hint, so cold data and unsupported filesystems stay on normal dispatch.
#[derive(Clone)]
pub(crate) struct RangeHint {
    owner: std::sync::Arc<EarlyBridge>,
    hash: u64,
}

impl RangeHint {
    pub(crate) fn remember(&self) {
        self.owner
            .ranges
            .get_or_init(RecentPaths::new)
            .remember_hash(self.hash, 2);
    }
}

impl Default for EarlyBridge {
    fn default() -> Self {
        EarlyBridge {
            mode: AtomicU8::new(DEFAULT_MODE.load(Ordering::Relaxed)),
            aliases: Default::default(),
            misses: Default::default(),
            ranges: Default::default(),
            predicted: Default::default(),
            forfeits: Default::default(),
        }
    }
}

impl EarlyBridge {
    pub(super) fn range_hint(
        self: &std::sync::Arc<Self>,
        generation: u64,
        vhost: &str,
        path: &str,
    ) -> RangeHint {
        RangeHint {
            owner: self.clone(),
            hash: RecentPaths::hash(generation, vhost, path),
        }
    }

    pub(super) fn recent_range(&self, generation: u64, vhost: &str, path: &str) -> bool {
        self.ranges
            .get()
            .is_some_and(|table| table.recent(generation, vhost, path))
    }

    pub(super) fn remember_static_alias(&self, generation: u64, vhost: &str, path: &str) {
        self.aliases
            .get_or_init(RecentPaths::new)
            .remember(generation, vhost, path, 30);
    }

    pub(super) fn may_be_static_alias(&self, generation: u64, vhost: &str, path: &str) -> bool {
        self.aliases
            .get()
            .is_some_and(|table| table.recent(generation, vhost, path))
    }

    pub(super) fn remember_static_miss(&self, generation: u64, vhost: &str, path: &str) {
        self.misses
            .get_or_init(RecentPaths::new)
            .remember(generation, vhost, path, 1);
    }

    pub(super) fn recent_static_miss(&self, generation: u64, vhost: &str, path: &str) -> bool {
        self.misses
            .get()
            .is_some_and(|table| table.recent(generation, vhost, path))
    }

    pub(crate) fn mode(&self) -> Mode {
        Mode::from_u8(self.mode.load(Ordering::Relaxed))
    }

    #[cfg(test)]
    pub(crate) fn set_mode(&self, mode: Mode) {
        self.mode.store(mode as u8, Ordering::Relaxed);
    }

    fn reason_slot(why: FastBridge) -> Option<usize> {
        match why {
            FastBridge::EarlyNoCache => Some(0),
            FastBridge::EarlyCacheAbsent => Some(1),
            _ => None,
        }
    }

    pub(crate) fn predict(&self, why: FastBridge) {
        if let Some(c) = Self::reason_slot(why).and_then(|i| self.predicted.get(i)) {
            c.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub(crate) fn forfeit(&self, branch: Branch) {
        if let Some(c) = self.forfeits.get(branch as usize) {
            c.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub(crate) fn predicted_snapshot(&self) -> [(&'static str, u64); 2] {
        let [no_cache, absent] = &self.predicted;
        [
            (
                FastBridge::EarlyNoCache.label(),
                no_cache.load(Ordering::Relaxed),
            ),
            (
                FastBridge::EarlyCacheAbsent.label(),
                absent.load(Ordering::Relaxed),
            ),
        ]
    }

    pub(crate) fn forfeit_snapshot(&self) -> [(&'static str, u64); 2] {
        let [page_cache, static_] = &self.forfeits;
        [
            ("page_cache", page_cache.load(Ordering::Relaxed)),
            ("static", static_.load(Ordering::Relaxed)),
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn static_alias_hint_expires_and_is_specific_to_the_route_and_generation() {
        let mut early = EarlyBridge::default();
        assert!(!early.may_be_static_alias(1, "a", "/view"));
        early.remember_static_alias(1, "a", "/view");
        assert!(early.may_be_static_alias(1, "a", "/view"));
        assert!(!early.may_be_static_alias(1, "a", "/other"));
        assert!(!early.may_be_static_alias(1, "b", "/view"));
        assert!(!early.may_be_static_alias(2, "a", "/view"));
        early.aliases.get_mut().unwrap().start -= std::time::Duration::from_secs(31);
        assert!(!early.may_be_static_alias(1, "a", "/view"));
    }

    #[test]
    fn recent_static_miss_is_separate_from_routes_and_expires() {
        let mut early = EarlyBridge::default();
        assert!(!early.recent_static_miss(4, "site", "/logo.jpg"));
        early.remember_static_miss(4, "site", "/logo.jpg");
        assert!(early.recent_static_miss(4, "site", "/logo.jpg"));
        assert!(!early.may_be_static_alias(4, "site", "/logo.jpg"));
        assert!(!early.recent_static_miss(4, "other", "/logo.jpg"));
        assert!(!early.recent_static_miss(4, "site", "/logo.css"));
        assert!(!early.recent_static_miss(5, "site", "/logo.jpg"));
        early.misses.get_mut().unwrap().start -= std::time::Duration::from_secs(1);
        assert!(!early.recent_static_miss(4, "site", "/logo.jpg"));
    }

    #[test]
    fn range_hints_are_confirmed_by_the_reader_and_expire() {
        let mut early = std::sync::Arc::new(EarlyBridge::default());
        let hint = early.range_hint(7, "site", "/movie");
        assert!(!early.recent_range(7, "site", "/movie"));
        hint.remember();
        drop(hint);
        assert!(early.recent_range(7, "site", "/movie"));
        assert!(!early.recent_range(8, "site", "/movie"));
        assert!(!early.recent_range(7, "other", "/movie"));
        assert!(!early.recent_range(7, "site", "/other"));
        assert!(!early.recent_static_miss(7, "site", "/movie"));
        let table = std::sync::Arc::get_mut(&mut early).unwrap();
        table.ranges.get_mut().unwrap().start -= std::time::Duration::from_secs(2);
        assert!(!table.recent_range(7, "site", "/movie"));
    }

    #[test]
    fn supported_origins_check_script_suffixes_by_default() {
        assert_eq!(Mode::default_for("aarch64"), Mode::Scripts);
        assert_eq!(Mode::default_for("x86_64"), Mode::Scripts);
        assert_eq!(Mode::default_for("riscv64"), Mode::Off);
    }

    #[test]
    fn modes_parse_and_round_trip() {
        assert_eq!(Mode::parse("off"), Some(Mode::Off));
        assert_eq!(Mode::parse(" Shadow "), Some(Mode::Shadow));
        assert_eq!(Mode::parse("on"), Some(Mode::On));
        assert_eq!(Mode::parse("scripts"), Some(Mode::Scripts));
        assert_eq!(Mode::parse("sometimes"), None);
        let eb = EarlyBridge::default();
        assert_eq!(eb.mode(), Mode::Off, "off unless configured");
        eb.set_mode(Mode::Shadow);
        assert_eq!(eb.mode(), Mode::Shadow);
        eb.set_mode(Mode::Scripts);
        assert_eq!(eb.mode(), Mode::Scripts);
    }

    #[test]
    fn only_early_reasons_are_counted_as_predictions() {
        let eb = EarlyBridge::default();
        eb.predict(FastBridge::EarlyCacheAbsent);
        eb.predict(FastBridge::EarlyCacheAbsent);
        eb.predict(FastBridge::Rewritten);
        eb.forfeit(Branch::Static);
        assert_eq!(eb.predicted_snapshot()[1], ("early_cache_absent", 2));
        assert_eq!(eb.predicted_snapshot()[0].1, 0);
        assert_eq!(eb.forfeit_snapshot(), [("page_cache", 0), ("static", 1)]);
    }
}
