//! Script paths learned as "never opts into the page cache".
//!
//! A GET to a script behind a cache policy belongs to `dispatch()` (lookup, single flight,
//! store). That costs a bridge hop and a second pass over the whole request prefix for a
//! response that is then neither stored nor served from the cache. Once dispatch has seen a
//! path answer a plain 200/204 with no cache opt-in, no purge, no control header and no
//! cookie, the next GETs to it may run on the serving core instead. The memo is only the
//! learned half of that decision: the caller also requires the page-cache presence filter to
//! prove that no entry for the path is resident, so a cache entry is never skipped.
//!
//! The key is the vhost, the path AND the query string: a script whose opt-in depends on the query
//! is judged per URL, and a flood of distinct queries only churns slots. The hash is seeded per
//! process so slots cannot be aimed at.
//!
//! The memo is a fixed table of atomics. A hash collision can only make an unlearned path look
//! learned, which sends one extra GET to the on-core path; its response is handed back to
//! dispatch untouched whenever it carries anything the store step would act on. A response
//! that does so for a learned path (it started to opt in, set a cookie, purged) clears the
//! slot and pins the path off for [`PIN_SECS`], so a path whose behaviour depends on the
//! query string cannot flip back and forth.
//!
//! Kill switch: env `HJ_ONCORE_SCRIPT_MEMO=0` (read once) makes [`allows`] false and
//! [`learn`] a no-op.

use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::Instant;

const SLOTS: usize = 8192;
/// How long a learned path stays on the serving core before dispatch looks at it again.
const TTL_SECS: u32 = 30;
/// How long a path that flipped after being learned is kept off.
const PIN_SECS: u32 = 300;

/// Slot layout: high 32 bits the key hash, low 32 bits the expiry in seconds since start.
static MEMO: [AtomicU64; SLOTS] = [const { AtomicU64::new(0) }; SLOTS];
static PIN: [AtomicU64; SLOTS] = [const { AtomicU64::new(0) }; SLOTS];

pub(crate) static LEARNED: AtomicU64 = AtomicU64::new(0);
pub(crate) static SERVED: AtomicU64 = AtomicU64::new(0);
pub(crate) static FLIP_STATUS: AtomicU64 = AtomicU64::new(0);
pub(crate) static FLIP_PURGE: AtomicU64 = AtomicU64::new(0);
pub(crate) static FLIP_CONTROL: AtomicU64 = AtomicU64::new(0);
pub(crate) static FLIP_COOKIE: AtomicU64 = AtomicU64::new(0);
pub(crate) static RESUMED_GET: AtomicU64 = AtomicU64::new(0);

/// Why a learned path's response went back to dispatch.
#[derive(Clone, Copy)]
pub(crate) enum Flip {
    Status,
    Purge,
    Control,
    Cookie,
}

fn enabled() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| !std::env::var("HJ_ONCORE_SCRIPT_MEMO").is_ok_and(|v| v == "0"))
}

/// Seconds since the first call, never 0 (0 marks an empty slot).
fn now() -> u32 {
    static START: OnceLock<Instant> = OnceLock::new();
    let start = *START.get_or_init(Instant::now);
    (start.elapsed().as_secs() as u32).saturating_add(1)
}

fn seed() -> u64 {
    use std::hash::{BuildHasher, Hasher};
    static SEED: OnceLock<u64> = OnceLock::new();
    *SEED.get_or_init(|| {
        std::collections::hash_map::RandomState::new()
            .build_hasher()
            .finish()
    })
}

/// FNV-1a over a per-process seed, the state generation, the lowercased vhost, the path and the query.
fn key(generation: u64, vhost: &str, path: &str, query: &str) -> (usize, u32) {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325 ^ seed();
    let mut eat = |b: u8| {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    };
    for b in generation.to_le_bytes() {
        eat(b);
    }
    for b in vhost.bytes() {
        eat(b.to_ascii_lowercase());
    }
    eat(0);
    for b in path.bytes() {
        eat(b);
    }
    eat(b'?');
    for b in query.bytes() {
        eat(b);
    }
    ((h as usize) % SLOTS, (h >> 32) as u32 | 1)
}

fn live(slot: &AtomicU64, k: u32, t: u32) -> bool {
    let v = slot.load(Relaxed);
    (v >> 32) as u32 == k && (v as u32) > t
}

/// True when `path` was learned as never opting in, is not pinned off, and the feature is on.
pub(crate) fn allows(generation: u64, vhost: &str, path: &str, query: &str) -> bool {
    if !enabled() {
        return false;
    }
    let (i, k) = key(generation, vhost, path, query);
    let t = now();
    live(&MEMO[i], k, t) && !live(&PIN[i], k, t)
}

/// Remember `path` for [`TTL_SECS`] unless it is pinned off.
pub(crate) fn learn(generation: u64, vhost: &str, path: &str, query: &str) {
    if !enabled() {
        return;
    }
    let (i, k) = key(generation, vhost, path, query);
    let t = now();
    if live(&PIN[i], k, t) {
        return;
    }
    let was = live(&MEMO[i], k, t);
    MEMO[i].store((u64::from(k) << 32) | u64::from(t + TTL_SECS), Relaxed);
    if !was {
        LEARNED.fetch_add(1, Relaxed);
    }
}

/// A learned path answered with something dispatch must act on: forget it and keep it off.
pub(crate) fn flip(generation: u64, vhost: &str, path: &str, query: &str, why: Flip) {
    let (i, k) = key(generation, vhost, path, query);
    if !live(&MEMO[i], k, now()) {
        return;
    }
    MEMO[i].store(0, Relaxed);
    PIN[i].store((u64::from(k) << 32) | u64::from(now() + PIN_SECS), Relaxed);
    match why {
        Flip::Status => &FLIP_STATUS,
        Flip::Purge => &FLIP_PURGE,
        Flip::Control => &FLIP_CONTROL,
        Flip::Cookie => &FLIP_COOKIE,
    }
    .fetch_add(1, Relaxed);
}

/// Counter lines for `/metrics`.
pub(crate) fn render(out: &mut String) {
    let rows: [(&str, &str, &AtomicU64); 4] = [
        (
            "learned_total",
            "Paths learned as never opting into the page cache.",
            &LEARNED,
        ),
        (
            "served_total",
            "Script GETs behind a cache policy answered on the serving core.",
            &SERVED,
        ),
        (
            "resumed_get_total",
            "Handed-over script GETs finished by dispatch without a cache lookup.",
            &RESUMED_GET,
        ),
        (
            "flip_status_total",
            "Learned paths whose response was a non-200/204 (handed back).",
            &FLIP_STATUS,
        ),
    ];
    for (name, help, c) in rows {
        out.push_str(&format!(
            "# HELP httpjet_oncore_script_memo_{name} {help}\n# TYPE httpjet_oncore_script_memo_{name} counter\nhttpjet_oncore_script_memo_{name} {}\n",
            c.load(Relaxed)
        ));
    }
    out.push_str("# HELP httpjet_oncore_script_memo_flip_total Learned paths that answered with something dispatch must act on, by reason.\n# TYPE httpjet_oncore_script_memo_flip_total counter\n");
    for (reason, c) in [
        ("purge", &FLIP_PURGE),
        ("control", &FLIP_CONTROL),
        ("cookie", &FLIP_COOKIE),
    ] {
        out.push_str(&format!(
            "httpjet_oncore_script_memo_flip_total{{reason=\"{reason}\"}} {}\n",
            c.load(Relaxed)
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn learned_path_is_allowed_until_it_flips_then_stays_off() {
        let (g, v, p) = (7_000_001, "memo-test.example", "/a-script.php");
        assert!(!allows(g, v, p, ""));
        learn(g, v, p, "");
        assert!(allows(g, v, p, ""));
        assert!(!allows(g, v, "/other.php", ""));
        assert!(
            !allows(g + 1, v, p, ""),
            "another state generation starts empty"
        );
        flip(g, v, p, "", Flip::Control);
        assert!(!allows(g, v, p, ""));
        learn(g, v, p, "");
        assert!(!allows(g, v, p, ""), "a pinned path is not learned again");
    }

    #[test]
    fn each_query_is_judged_on_its_own() {
        let (g, v, p) = (7_000_004, "memo-test.example", "/q.php");
        learn(g, v, p, "n=50");
        assert!(allows(g, v, p, "n=50"));
        assert!(!allows(g, v, p, "n=51"));
        assert!(!allows(g, v, p, ""));
        flip(g, v, p, "n=50", Flip::Control);
        assert!(!allows(g, v, p, "n=50"));
    }

    #[test]
    fn flip_of_an_unlearned_path_changes_nothing() {
        let (g, v, p) = (7_000_002, "memo-test.example", "/never-seen.php");
        flip(g, v, p, "", Flip::Cookie);
        learn(g, v, p, "");
        assert!(allows(g, v, p, ""));
    }

    #[test]
    fn vhost_case_does_not_matter() {
        let (g, p) = (7_000_003, "/x.php");
        learn(g, "Memo-Test.Example", p, "");
        assert!(allows(g, "memo-test.example", p, ""));
    }
}
