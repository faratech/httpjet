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
const PATH_SIGHTING_SLOTS: usize = 4096;
/// Number of distinct query strings for the same non-front-controller path
/// required before promoting it to the path-level wildcard tier.
const PATH_PROMOTE_THRESHOLD: u8 = 4;
/// How long a learned path stays on the serving core before dispatch looks at it again.
const TTL_SECS: u32 = 30;
/// How long the entry still stands after that for everyone but the one request that lets dispatch
/// look. Without it a busy path sent every request in flight through the pipeline at the same
/// moment, once every [`TTL_SECS`].
const LOOK_SECS: u32 = 10;
/// Set in a slot's expiry once that request is on its way.
const LOOKING: u32 = 1 << 31;
/// How long a path that flipped after being learned is kept off.
const PIN_SECS: u32 = 300;

/// Slot layout: high 32 bits the key hash, low 32 bits the expiry in seconds since start, with
/// [`LOOKING`] in `MEMO` only.
static MEMO: [AtomicU64; SLOTS] = [const { AtomicU64::new(0) }; SLOTS];
static PIN: [AtomicU64; SLOTS] = [const { AtomicU64::new(0) }; SLOTS];
/// Per-path distinct-query sighting counter:
/// high 32 bits = wildcard key tag (`wk`), bits 24..31 = sighting count, low 24 bits = last query hash.
static PATH_SIGHTINGS: [AtomicU64; PATH_SIGHTING_SLOTS] =
    [const { AtomicU64::new(0) }; PATH_SIGHTING_SLOTS];

pub(crate) static LEARNED: AtomicU64 = AtomicU64::new(0);
pub(crate) static PATH_PROMOTED: AtomicU64 = AtomicU64::new(0);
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

/// FNV-1a over a per-process seed, the state generation, the lowercased vhost,
/// the path, the query, and the guest/member cohort flag.
fn key(generation: u64, vhost: &str, path: &str, query: &str, member: bool) -> (usize, u32) {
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
    eat(0);
    eat(u8::from(member));
    ((h as usize) % SLOTS, (h >> 32) as u32 | 1)
}

/// Front-controller paths (`/`, `/index.php`) dispatch heterogeneous routes via
/// query strings (e.g. `/?threads/123/`) and must stay strictly exact-keyed.
#[inline]
fn path_wildcard_eligible(path: &str) -> bool {
    !path.is_empty() && path != "/" && path != "/index.php"
}

/// FNV-1a over a per-process seed, state generation, lowercased vhost, path,
/// domain separator `0xff`, and guest/member cohort flag (query-agnostic).
fn wildcard_key(generation: u64, vhost: &str, path: &str, member: bool) -> (usize, u32) {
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
    eat(0xff);
    eat(u8::from(member));
    ((h as usize) % SLOTS, (h >> 32) as u32 | 1)
}

#[inline]
fn query_hash24(query: &str) -> u32 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in query.bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    ((h ^ (h >> 24)) as u32 & 0x00ff_ffff) | 1
}

fn live(slot: &AtomicU64, k: u32, t: u32) -> bool {
    let v = slot.load(Relaxed);
    (v >> 32) as u32 == k && (v as u32) > t
}

enum Entry {
    Off,
    On,
    /// Expired, and this caller is the one that goes to dispatch.
    Look,
}

/// A memo slot's state for one request; `Look` is returned once per expiry.
fn entry(slot: &AtomicU64, k: u32, t: u32) -> Entry {
    let v = slot.load(Relaxed);
    let until = v as u32 & !LOOKING;
    if (v >> 32) as u32 != k || until + LOOK_SECS <= t {
        Entry::Off
    } else if until > t || v as u32 & LOOKING != 0 {
        Entry::On
    } else if slot
        .compare_exchange(v, v | u64::from(LOOKING), Relaxed, Relaxed)
        .is_ok()
    {
        Entry::Look
    } else {
        Entry::On
    }
}

/// Whether a memo slot still stands for `k`, looked at or not.
fn stands(slot: &AtomicU64, k: u32, t: u32) -> bool {
    let v = slot.load(Relaxed);
    (v >> 32) as u32 == k && (v as u32 & !LOOKING) + LOOK_SECS > t
}

/// True when `(path, query, member)` was learned as never opting in (exact or
/// promoted path-wildcard tier), is not pinned off, and the feature is on.
pub(crate) fn allows_for(
    generation: u64,
    vhost: &str,
    path: &str,
    query: &str,
    member: bool,
) -> bool {
    if !enabled() {
        return false;
    }
    let (i, k) = key(generation, vhost, path, query, member);
    let t = now();
    if live(&PIN[i], k, t) {
        return false;
    }
    match entry(&MEMO[i], k, t) {
        Entry::On => return true,
        Entry::Look => return false,
        Entry::Off => {}
    }
    if !query.is_empty() && path_wildcard_eligible(path) {
        let (wi, wk) = wildcard_key(generation, vhost, path, member);
        return !live(&PIN[wi], wk, t) && matches!(entry(&MEMO[wi], wk, t), Entry::On);
    }
    false
}

/// True when `path` was learned as never opting in (guest cohort), is not pinned off,
/// and the feature is on.
#[cfg(test)]
pub(crate) fn allows(generation: u64, vhost: &str, path: &str, query: &str) -> bool {
    allows_for(generation, vhost, path, query, false)
}

/// Remember `(path, query, member)` for [`TTL_SECS`] unless it is pinned off.
/// After [`PATH_PROMOTE_THRESHOLD`] distinct queries for an eligible path,
/// promotes `(generation, vhost, path, member)` to the path-wildcard tier.
pub(crate) fn learn_for(generation: u64, vhost: &str, path: &str, query: &str, member: bool) {
    if !enabled() {
        return;
    }
    let (i, k) = key(generation, vhost, path, query, member);
    let t = now();
    if live(&PIN[i], k, t) {
        return;
    }
    let was = stands(&MEMO[i], k, t);
    MEMO[i].store((u64::from(k) << 32) | u64::from(t + TTL_SECS), Relaxed);
    if !was {
        LEARNED.fetch_add(1, Relaxed);
    }
    if !query.is_empty() && path_wildcard_eligible(path) {
        let (wi, wk) = wildcard_key(generation, vhost, path, member);
        if live(&PIN[wi], wk, t) {
            return;
        }
        if stands(&MEMO[wi], wk, t) {
            MEMO[wi].store((u64::from(wk) << 32) | u64::from(t + TTL_SECS), Relaxed);
            return;
        }
        let s_idx = wi % PATH_SIGHTING_SLOTS;
        let q24 = query_hash24(query);
        let cur = PATH_SIGHTINGS[s_idx].load(Relaxed);
        let cur_wk = (cur >> 32) as u32;
        let new_cnt = if cur_wk == wk {
            let prev_cnt = ((cur >> 24) & 0xff) as u8;
            let prev_q = (cur & 0x00ff_ffff) as u32;
            if prev_q == q24 {
                prev_cnt
            } else {
                prev_cnt.saturating_add(1)
            }
        } else {
            1
        };
        PATH_SIGHTINGS[s_idx].store(
            (u64::from(wk) << 32) | (u64::from(new_cnt) << 24) | u64::from(q24),
            Relaxed,
        );
        if new_cnt >= PATH_PROMOTE_THRESHOLD {
            MEMO[wi].store((u64::from(wk) << 32) | u64::from(t + TTL_SECS), Relaxed);
            PATH_PROMOTED.fetch_add(1, Relaxed);
        }
    }
}

/// Remember `path` (guest cohort) for [`TTL_SECS`] unless it is pinned off.
#[cfg(test)]
pub(crate) fn learn(generation: u64, vhost: &str, path: &str, query: &str) {
    learn_for(generation, vhost, path, query, false);
}

/// A learned `(path, query, member)` answered with something dispatch must act on:
/// forget it and keep both exact and path-wildcard tiers off for [`PIN_SECS`].
pub(crate) fn flip_for(
    generation: u64,
    vhost: &str,
    path: &str,
    query: &str,
    member: bool,
    why: Flip,
) {
    let t = now();
    let (i, k) = key(generation, vhost, path, query, member);
    let exact_live = stands(&MEMO[i], k, t);
    let wildcard = (!query.is_empty() && path_wildcard_eligible(path))
        .then(|| wildcard_key(generation, vhost, path, member));
    let wildcard_live = wildcard.is_some_and(|(wi, wk)| stands(&MEMO[wi], wk, t));
    if !exact_live && !wildcard_live {
        return;
    }
    MEMO[i].store(0, Relaxed);
    PIN[i].store((u64::from(k) << 32) | u64::from(t + PIN_SECS), Relaxed);
    if let Some((wi, wk)) = wildcard {
        MEMO[wi].store(0, Relaxed);
        PIN[wi].store((u64::from(wk) << 32) | u64::from(t + PIN_SECS), Relaxed);
        let s_idx = wi % PATH_SIGHTING_SLOTS;
        if (PATH_SIGHTINGS[s_idx].load(Relaxed) >> 32) as u32 == wk {
            PATH_SIGHTINGS[s_idx].store(0, Relaxed);
        }
    }
    match why {
        Flip::Status => &FLIP_STATUS,
        Flip::Purge => &FLIP_PURGE,
        Flip::Control => &FLIP_CONTROL,
        Flip::Cookie => &FLIP_COOKIE,
    }
    .fetch_add(1, Relaxed);
}

/// A learned guest path answered with something dispatch must act on: forget it and keep it off.
#[cfg(test)]
pub(crate) fn flip(generation: u64, vhost: &str, path: &str, query: &str, why: Flip) {
    flip_for(generation, vhost, path, query, false, why);
}

/// Counter lines for `/metrics`.
pub(crate) fn render(out: &mut String) {
    let rows: [(&str, &str, &AtomicU64); 5] = [
        (
            "learned_total",
            "Paths learned as never opting into the page cache.",
            &LEARNED,
        ),
        (
            "path_promoted_total",
            "Non-front-controller paths promoted to query-agnostic wildcard memo after repeated uncached queries.",
            &PATH_PROMOTED,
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

    fn expire((i, k): (usize, u32)) {
        MEMO[i].store((u64::from(k) << 32) | u64::from(now()), Relaxed);
    }

    #[test]
    fn one_request_looks_again_when_an_entry_expires() {
        let (g, v, p) = (7_000_020, "memo-test.example", "/busy.php");
        learn(g, v, p, "a=1");
        let slot = key(g, v, p, "a=1", false);
        expire(slot);
        assert!(!allows(g, v, p, "a=1"), "one request goes to dispatch");
        for _ in 0..3 {
            assert!(allows(g, v, p, "a=1"), "the others stay on their core");
        }
        learn(g, v, p, "a=1");
        assert!(allows(g, v, p, "a=1"));
        assert_eq!(MEMO[slot.0].load(Relaxed) as u32 & LOOKING, 0);

        expire(slot);
        assert!(!allows(g, v, p, "a=1"));
        flip(g, v, p, "a=1", Flip::Control);
        assert!(!allows(g, v, p, "a=1"), "a flip ends the entry at once");
        learn(g, v, p, "a=1");
        assert!(!allows(g, v, p, "a=1"), "and it stays pinned off");
    }

    #[test]
    fn an_entry_nobody_confirms_ends() {
        let slot = AtomicU64::new((7 << 32) | 100);
        assert!(matches!(entry(&slot, 7, 99), Entry::On));
        assert!(matches!(entry(&slot, 8, 99), Entry::Off));
        assert!(matches!(entry(&slot, 7, 100), Entry::Look));
        assert!(matches!(entry(&slot, 7, 109), Entry::On));
        assert!(matches!(entry(&slot, 7, 110), Entry::Off));
        assert!(!stands(&slot, 7, 110));
        let idle = AtomicU64::new((7 << 32) | 100);
        assert!(matches!(entry(&idle, 7, 110), Entry::Off));
    }

    #[test]
    fn one_request_looks_again_when_a_promoted_path_expires() {
        let (g, v, p) = (7_000_021, "memo-test.example", "/busy-queries.php");
        for q in ["n=1", "n=2", "n=3", "n=4"] {
            learn(g, v, p, q);
        }
        expire(wildcard_key(g, v, p, false));
        assert!(!allows(g, v, p, "n=5"));
        assert!(allows(g, v, p, "n=6"));
        learn(g, v, p, "n=5");
        assert!(allows(g, v, p, "n=7"));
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
    fn path_wildcard_promotes_after_four_distinct_queries_and_flip_pins_both() {
        let (g, v, p) = (7_000_010, "memo-test.example", "/sx.php");
        for q in ["sid=1", "sid=2", "sid=3"] {
            learn(g, v, p, q);
        }
        assert!(
            !allows(g, v, p, "sid=999"),
            "3 distinct queries should not promote yet"
        );
        learn(g, v, p, "sid=4");
        assert!(
            allows(g, v, p, "sid=999"),
            "4th distinct query promotes path to wildcard tier"
        );
        assert!(
            !allows(g, v, p, ""),
            "empty query stays exact-keyed even after wildcard promotion"
        );
        assert!(
            !allows_for(g, v, p, "sid=999", true),
            "guest wildcard promotion does not leak into member cohort"
        );
        flip(g, v, p, "sid=999", Flip::Control);
        assert!(
            !allows(g, v, p, "sid=999"),
            "flip clears and pins exact key"
        );
        assert!(
            !allows(g, v, p, "sid=1000"),
            "flip clears and pins wildcard tier"
        );
        // Re-learning after flip must stay pinned off.
        for q in ["sid=2001", "sid=2002", "sid=2003", "sid=2004"] {
            learn(g, v, p, q);
        }
        assert!(!allows(g, v, p, "sid=2005"));
    }

    #[test]
    fn root_and_index_php_never_promote_to_wildcard() {
        let (g, v) = (7_000_011, "memo-test.example");
        for p in ["/", "/index.php"] {
            for q in ["a=1", "a=2", "a=3", "a=4", "a=5"] {
                learn(g, v, p, q);
            }
            assert!(
                !allows(g, v, p, "a=999"),
                "{p} must never promote to wildcard"
            );
        }
    }

    #[test]
    fn repeated_same_query_does_not_promote_wildcard() {
        let (g, v, p) = (7_000_012, "memo-test.example", "/wf-delta.php");
        for _ in 0..8 {
            learn(g, v, p, "t=1");
        }
        assert!(allows(g, v, p, "t=1"));
        assert!(!allows(g, v, p, "t=2"));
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

    #[test]
    fn member_and_guest_cohorts_never_collide() {
        let (g, v, p) = (7_000_005, "cohort.example", "/conversations/popup");
        learn_for(g, v, p, "", true);
        assert!(allows_for(g, v, p, "", true));
        assert!(!allows_for(g, v, p, "", false));

        learn_for(g, v, p, "", false);
        flip_for(g, v, p, "", true, Flip::Control);
        assert!(!allows_for(g, v, p, "", true));
        assert!(
            allows_for(g, v, p, "", false),
            "flipping member cohort must not disturb guest cohort"
        );
    }
}
