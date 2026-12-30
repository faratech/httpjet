//! (#349) Finished-response memo for the on-core static fast path.
//!
//! DEFAULT-ON; disable with `--no-fast-memo` (or env `HJ_FAST_MEMO=0`). Under
//! saturating multiplexed small-file load the fast path is instruction-bound
//! re-deriving an identical response per request (chain probe + SetEnvIf +
//! rewrite + ACL + static handler + transforms ≈ 25-30% of serving CPU); this
//! memo replays the finished response for a repeat key instead (measured
//! 2-3x on h2 small-file throughput with a dedicated load generator).
//! Per-thread (no locks), 1 s TTL — stricter than nginx's
//! `open_file_cache_valid` 60 s default — so any filesystem/`.htaccess`/purge
//! change is visible within a second, and every DISTINCT key passes the full
//! pipeline once before it is ever memoized.
//!
//! Correctness model: a response may be replayed only when it is provably a
//! pure function of the memo key PLUS the entry's own vary-set. The key is
//! (listener, scheme, trusted-proxy bit, vhost, Host + where it came from, raw
//! path?query, Accept-Encoding); the trust bit matters because compression
//! hands a trusted (Cloudflare) peer zstd regardless of `Accept-Encoding` under
//! `CF_SEND_ZSTD`. The vary-set is the HTTP `Vary` of the entry: the raw value
//! of every request header the chain reads (`SetEnvIf Origin …`,
//! `RewriteCond %{HTTP:Origin}` …) and, for a User-Agent-reading ruleset, the
//! UA-cond match bitmap it keys on ([`hj_rewrite::RuleSet::ua_cond_signature`],
//! pinned to the exact parsed ruleset). The store site enforces the model with:
//! * request gates — GET, no `Cookie`/`Range`/`If-*`/`Authorization`;
//! * chain gates — every `.htaccess` in the loaded chain is
//!   [`hj_rewrite::MemoClass`]-eligible (parse-time, fail-closed: SetEnvIf on
//!   client/server address or protocol, IP/env access rules, and any rewrite
//!   input outside the key + keyable vars all withdraw eligibility) and the
//!   vhost inline ruleset is `path_cacheable`; `Header` directives conditional on
//!   env/`<If>` are covered because this engine models those conditions on
//!   URI/env only, and env is itself a function of key + vary-set;
//! * response gates — status 200, in-memory `Body::Full`, no `Set-Cookie`.
//! The probe runs BEFORE the chain is loaded — a hit does no chain work at all —
//! which is why each entry carries its vary-set rather than the pipeline
//! recomputing one. `Date` is appended at protocol serialization (not stored),
//! `X-Request-Id` is re-applied per hit by `record_fast_serve`, and per-hit
//! logging/metrics stay live (hits go through the same observability funnel as
//! every serve).

use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::VecDeque;
use std::hash::{Hash, Hasher};
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use hj_core::{Body, Proto, Request, Response};
use hj_rewrite::{Htaccess, RuleSet};
use rustc_hash::{FxHashMap, FxHasher};

use super::UaClassifyCache;

const TTL: Duration = Duration::from_secs(1);
const MAX_ENTRIES: usize = 2048;
const MAX_KEY_BYTES: usize = 8192;
const MAX_HEADER_BYTES: usize = 8192;
const MISS_SLOTS: usize = 8192;

pub(crate) static PRESSURE_ADMISSION: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(true);
pub(crate) static BYPASSED: std::sync::LazyLock<crate::state::PaddedAtomic> =
    std::sync::LazyLock::new(crate::state::PaddedAtomic::default);

/// Pack the last pressure turn with each miss fingerprint, only after
/// saturation. Collisions and a wrapped timestamp can influence an insert,
/// never a hit. Lookups still compare the full identity and policy.
struct MissHistory {
    marks: Box<[u32]>,
    turns: u64,
    protect_for: u16,
}

impl Default for MissHistory {
    fn default() -> Self {
        Self {
            marks: vec![0; MISS_SLOTS].into_boxed_slice(),
            turns: 0,
            protect_for: 0,
        }
    }
}

impl MissHistory {
    const PROTECT_TURNS: u16 = 64;

    #[inline]
    fn note_hit(&mut self) {
        self.protect_for = Self::PROTECT_TURNS;
    }

    fn admit(&mut self, hash: u64) -> bool {
        const INSERTED: u16 = 1 << 15;
        let mixed = (hash ^ (hash >> 32)).wrapping_mul(0x9e3779b97f4a7c15);
        let slot = (mixed as usize >> 12) & (MISS_SLOTS - 1);
        let tag = ((mixed >> 49) as u16).max(1);
        let Some(entry) = self.marks.get_mut(slot) else {
            return true;
        };
        let previous = *entry as u16;
        let turn = self.turns;
        let age = (turn as u16).wrapping_sub((*entry >> 16) as u16);
        self.turns = self.turns.wrapping_add(1);
        let toss = turn.wrapping_mul(0xd1342543de82ef95);
        if previous & !INSERTED == tag {
            self.protect_for = Self::PROTECT_TURNS;
        }
        let pass = if self.protect_for > 0 {
            self.protect_for -= 1;
            // A second miss from far outside capacity should not displace
            // reusable entries on each sweep. Give recent bypasses a full
            // chance and sample the rest even when they have a matching tag.
            (previous == tag && usize::from(age) <= MAX_ENTRIES) || toss >> 59 == 0
        } else {
            // Let a new hot set replace an entirely cold one quickly. Leave
            // occasional gaps to break lockstep eviction at capacity + 1.
            turn == 0 || toss >> 58 != 0
        };
        *entry = ((turn as u32) << 16) | u32::from(if pass { tag | INSERTED } else { tag });
        pass
    }
}

/// Bodies above this never memoize: large files stream/bridge anyway and one
/// giant `Bytes` per thread per key would pin RAM for no throughput win.
pub(crate) const MAX_BODY: usize = 1024 * 1024;
/// Per-thread cap on the SUM of memoized body bytes. Without it the worst case
/// is MAX_ENTRIES x MAX_BODY = 2 GiB per worker. Metadata has separate caps.
const MAX_BYTES: usize = 64 * 1024 * 1024;
/// Distinct vary-sets kept per base key (a crawler and a browser class, a
/// couple of CORS origins). Overflow drops the bucket rather than growing it.
const MAX_VARIANTS: usize = 4;
/// A vary header value longer than this never memoizes (the outcome cache's
/// oversized-key discipline): the entry would be single-use and pin its bytes.
const MAX_VARY_VALUE: usize = 1024;
/// Expired store records reclaimed per probe/store at most, so a burst of
/// distinct keys is freed a few buckets at a time on the serving core instead
/// of waiting for a cap to clear the whole map.
const RECLAIM_BATCH: usize = 8;
/// The reclaim queue only outgrows the entry cap when stores replace live
/// entries in place; past this it clears like the other caps.
const MAX_QUEUED: usize = 2 * MAX_ENTRIES;

/// Kill switch, default ON. `main` clears it for `--no-fast-memo` or env
/// `HJ_FAST_MEMO=0` BEFORE any listener accepts, so a relaxed load is fine.
pub(crate) static ENABLED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(true);

pub(super) fn enabled() -> bool {
    ENABLED.load(std::sync::atomic::Ordering::Relaxed)
}

/// Where the routing host came from. A `Host` header and a URI authority
/// spelling the same bytes still resolve `%{HTTP_HOST}` / `SetEnvIf Host`
/// differently (header value vs. the vhost-name fallback), so they never share
/// an entry.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum HostSource {
    Header,
    Authority,
}

pub(super) struct MemoKey<'a> {
    pub generation: u64,
    pub allow_page_responses: bool,
    /// Replay permission for a promoted file, independent of its cache identity.
    pub allow_file_replay: bool,
    pub response_epoch: Option<&'a str>,
    pub purge_epoch: u64,
    pub listener: &'a str,
    pub https: bool,
    /// H1 and H2 can share headers, but a promoted file can require different
    /// body scheduling on the two transports.
    pub proto: Proto,
    pub trusted_proxy: bool,
    pub vhost: &'a str,
    pub host_src: HostSource,
    pub host: &'a [u8],
    pub path: &'a str,
    pub query: &'a str,
    pub ae: &'a [u8],
    pub has_cookie: bool,
    pub cookie_vary: &'a str,
}

/// A leading NUL marks each field, including empty fields. NUL cannot
/// occur in a valid HTTP field value, so a list cannot alias a single
/// field or a different split of the same comma-joined negotiation text.
#[cold]
pub(super) fn split_encoding_key(headers: &http::HeaderMap) -> Option<Vec<u8>> {
    let fields = headers.get_all(http::header::ACCEPT_ENCODING);
    let len = fields.iter().try_fold(0usize, |n, field| {
        let n = n.checked_add(1)?.checked_add(field.as_bytes().len())?;
        (n <= MAX_KEY_BYTES).then_some(n)
    })?;
    let mut encoded = Vec::with_capacity(len);
    for field in fields {
        encoded.push(0);
        encoded.extend_from_slice(field.to_str().ok()?.as_bytes());
    }
    Some(encoded)
}

/// The ruleset a [`VaryItem::UaClass`] bitmap was computed against, pinned so a
/// reparse can never be judged with stale bits (the entry dies with its TTL).
#[derive(Clone)]
pub(super) enum UaRules {
    Chain(Arc<Htaccess>),
    Inline(Arc<RuleSet>),
}

impl UaRules {
    fn rules(&self) -> &RuleSet {
        match self {
            UaRules::Chain(h) => &h.rules,
            UaRules::Inline(r) => r,
        }
    }

    fn same(&self, other: &UaRules) -> bool {
        match (self, other) {
            (UaRules::Chain(a), UaRules::Chain(b)) => Arc::ptr_eq(a, b),
            (UaRules::Inline(a), UaRules::Inline(b)) => Arc::ptr_eq(a, b),
            _ => false,
        }
    }
}

/// One dimension of an entry's vary-set.
pub(super) enum VaryItem {
    /// The raw FIRST value of a request header (absent ≠ present-but-empty).
    Header {
        name: http::HeaderName,
        value: Option<Bytes>,
    },
    /// The UA-cond match bitmap of a User-Agent-reading ruleset, paired with
    /// the raw User-Agent bytes that produced it so identical UAs hit via a
    /// single slice compare without UTF-8 lossy decode or `ua_cache` lookup.
    UaClass {
        rules: UaRules,
        bits: u64,
        raw_ua: Option<Bytes>,
    },
}

impl VaryItem {
    #[cfg(test)]
    fn matches(&self, req: &Request, ua_cache: &UaClassifyCache) -> bool {
        match self {
            VaryItem::Header { name, value } => {
                if name == &http::header::COOKIE
                    && req
                        .headers()
                        .get_all(http::header::COOKIE)
                        .iter()
                        .nth(1)
                        .is_some()
                {
                    return false;
                }
                req.headers().get(name).map(|v| v.as_bytes()) == value.as_deref()
            }
            VaryItem::UaClass {
                rules,
                bits,
                raw_ua,
            } => {
                if req
                    .headers()
                    .get(http::header::USER_AGENT)
                    .map(|v| v.as_bytes())
                    == raw_ua.as_deref()
                {
                    return true;
                }
                ua_cache.get_or_compute(rules.rules(), &ua_for_headers(req.headers())) == *bits
            }
        }
    }

    pub(super) fn matches_headers_cookieless(
        &self,
        headers: &http::HeaderMap,
        ua_cache: &UaClassifyCache,
    ) -> bool {
        match self {
            VaryItem::Header { name, value } => {
                let first = headers.get(name);
                if first.is_some()
                    && name == &http::header::COOKIE
                    && headers
                        .get_all(http::header::COOKIE)
                        .iter()
                        .nth(1)
                        .is_some()
                {
                    return false;
                }
                first.map(|v| v.as_bytes()) == value.as_deref()
            }
            VaryItem::UaClass {
                rules,
                bits,
                raw_ua,
            } => {
                if headers.get(http::header::USER_AGENT).map(|v| v.as_bytes()) == raw_ua.as_deref()
                {
                    return true;
                }
                ua_cache.get_or_compute(rules.rules(), &ua_for_headers(headers)) == *bits
            }
        }
    }

    fn same(&self, other: &VaryItem) -> bool {
        match (self, other) {
            (VaryItem::Header { name: a, value: va }, VaryItem::Header { name: b, value: vb }) => {
                a == b && va == vb
            }
            (
                VaryItem::UaClass {
                    rules: a, bits: ba, ..
                },
                VaryItem::UaClass {
                    rules: b, bits: bb, ..
                },
            ) => ba == bb && a.same(b),
            _ => false,
        }
    }
}

/// The raw first value of `name`, as a vary item (the header's absence is a
/// value too).
pub(super) fn vary_header(req: &Request, name: http::HeaderName) -> VaryItem {
    let value = req
        .headers()
        .get(&name)
        .map(|v| Bytes::copy_from_slice(v.as_bytes()));
    VaryItem::Header { name, value }
}

/// The User-Agent exactly as the rewrite engine and its outcome cache see it:
/// first value, decoded lossily, absent ⇒ `""` (see `keyed_header` in
/// `rewrite_glue`). Probe and store MUST classify the same string.
pub(super) fn ua_for_classify(req: &Request) -> Cow<'_, str> {
    ua_for_headers(req.headers())
}

fn ua_for_headers(headers: &http::HeaderMap) -> Cow<'_, str> {
    headers
        .get(http::header::USER_AGENT)
        .map(hj_core::header_value_lossy)
        .unwrap_or(Cow::Borrowed(""))
}

fn vary_same(a: &[VaryItem], b: &[VaryItem]) -> bool {
    a.len() == b.len() && a.iter().zip(b).all(|(x, y)| x.same(y))
}

#[derive(Default, Clone, Copy)]
pub(super) struct ReplayOptions {
    pub inm_synthesizable: bool,
    pub precompressed_sibling: bool,
    pub promoted_file: bool,
    pub compact_body: bool,
}

/// Pack the seven variable fields into one allocation. Separate lengths
/// distinguish adjacent fields even if the concatenation is identical.
struct StoredKey {
    lengths: [u16; 7],
    bytes: Box<[u8]>,
}
impl StoredKey {
    fn fields<'a>(k: &MemoKey<'a>) -> [&'a [u8]; 7] {
        [
            k.listener.as_bytes(),
            k.vhost.as_bytes(),
            k.host,
            k.path.as_bytes(),
            k.query.as_bytes(),
            k.ae,
            k.cookie_vary.as_bytes(),
        ]
    }
    fn new(k: &MemoKey) -> Option<Self> {
        let fields = Self::fields(k);
        let total: usize = fields.iter().map(|s| s.len()).sum();
        if total > MAX_KEY_BYTES {
            return None;
        }
        let mut bytes = Vec::with_capacity(total);
        for f in fields {
            bytes.extend_from_slice(f);
        }
        Some(Self {
            lengths: fields.map(|s| s.len() as u16),
            bytes: bytes.into_boxed_slice(),
        })
    }
    #[inline]
    fn matches(&self, k: &MemoKey) -> bool {
        let mut start = 0;
        for (field, len) in Self::fields(k).into_iter().zip(self.lengths) {
            if field.len() != len as usize {
                return false;
            }
            let end = start + field.len();
            if !field.is_empty() && self.bytes.get(start..end) != Some(field) {
                return false;
            }
            start = end;
        }
        true
    }

    /// Compare only the listener, virtual host, Host field and path. Used
    /// after a full serve, never as a lookup or authorization decision.
    fn same_resource(&self, other: &Self) -> bool {
        let mut bytes = 0;
        for (&a, &b) in self.lengths.iter().zip(&other.lengths).take(4) {
            if a != b {
                return false;
            }
            bytes += usize::from(a);
        }
        self.bytes.get(..bytes) == other.bytes.get(..bytes)
    }
}

struct MemoEntry {
    generation: u64,
    page: Option<crate::lscache::PublicResponseMemo>,
    variant_codec: Option<u8>,
    response_epoch: Option<Arc<str>>,
    purge_epoch: u64,
    identity: StoredKey,
    https: bool,
    h3: bool,
    trusted_proxy: bool,
    host_src: HostSource,
    vary: Vec<VaryItem>,
    bandwidth: Option<super::PerConnBandwidth>,
    status: http::StatusCode,
    headers: Arc<http::HeaderMap>,
    /// `headers` ends with a placeholder `Date` that each replay overwrites in place.
    stamp_date: bool,
    suppress_h2_hints: bool,
    /// Last observed epoch second, shared by access logging and generated Date headers.
    stamped_date_sec: u64,
    /// Page-cache entry whose `Age` header was not overridden by header transforms:
    /// refresh `Age` in place on each second tick instead of expiring the memo every 1 s.
    stamp_age: bool,
    stamped_age_sec: u64,
    replay: ReplayOptions,
    not_modified_headers: Option<Arc<http::HeaderMap>>,
    body: Rc<Bytes>,
    expires: Instant,
}

// A query variation can recur after several other static assets. Store
// only bucket numbers. An overwritten or missing source merely costs a
// header comparison. No map, payload, key string or expiry is pinned.
const HEADER_SOURCES: usize = 512;

struct RepeatedHeaders {
    fields: Arc<http::HeaderMap>,
    date: Option<u64>,
    indexed: bool,
}

#[derive(Default)]
struct HeaderSources {
    last: Option<u64>,
    by_path: Option<Box<[u64; HEADER_SOURCES]>>,
}

impl HeaderSources {
    fn slot(path: &str) -> usize {
        let mut h = FxHasher::default();
        h.write(path.as_bytes());
        h.finish() as usize & (HEADER_SOURCES - 1)
    }

    fn observe(&mut self, hash: u64, path: &str, indexed: bool) -> Option<u64> {
        let last = self.last.replace(hash);
        if !indexed {
            return last;
        }
        let slots = self
            .by_path
            .get_or_insert_with(|| Box::new([0; HEADER_SOURCES]));
        let Some(slot) = slots.get_mut(Self::slot(path)) else {
            return last;
        };
        let old = std::mem::replace(slot, hash);
        if old == 0 { last } else { Some(old) }
    }
}

#[derive(Default)]
struct Memo {
    /// Base-key hash → the variants (distinct vary-sets) stored under it.
    map: FxHashMap<u64, Vec<MemoEntry>>,
    static_sources: HeaderSources,
    /// Sum of `body.len()` across every variant (the [`MAX_BYTES`] budget).
    bytes: usize,
    /// Number of variants across `map` (the [`MAX_ENTRIES`] cap).
    count: usize,
    misses: Option<MissHistory>,
    /// A conservative lower bound. Removing a key before its deadline can
    /// cause one early sweep, but cannot delay another key's reclamation.
    wake_at: Option<Instant>,
    /// `(expires, base-key hash)` per store, split by TTL class so long-lived
    /// (<= 30 s) page entries never head-of-line block reclamation of 1 s static
    /// entries behind them.
    expiry_short: VecDeque<(Instant, u64)>,
    expiry_long: VecDeque<(Instant, u64)>,
}

const SHORT_EXPIRY_CUTOFF: Duration = Duration::from_secs(2);

impl Memo {
    fn clear(&mut self) {
        self.map.clear();
        self.static_sources = HeaderSources::default();
        self.misses = None;
        self.wake_at = None;
        self.expiry_short.clear();
        self.expiry_long.clear();
        self.bytes = 0;
        self.count = 0;
    }

    /// Request variants of one static asset often produce identical wire
    /// headers. Share just the finished header map so HPACK can reuse its
    /// encoded block. Body owners stay distinct for weak replay invalidation.
    fn previous_static_headers(
        &mut self,
        hash: u64,
        k: &MemoKey<'_>,
        identity: &StoredKey,
        body: &Bytes,
        headers: &http::HeaderMap,
    ) -> Option<RepeatedHeaders> {
        static INDEX: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        let by_path = !k.query.is_empty()
            && *INDEX
                .get_or_init(|| std::env::var_os("HJ_H2_ASSET_HEADERS").is_none_or(|v| v != "0"));
        let previous = self.static_sources.observe(hash, k.path, by_path)?;
        let [old] = self.map.get(&previous)?.as_slice() else {
            return None;
        };
        if old.page.is_some()
            || old.status != http::StatusCode::OK
            || old.generation != k.generation
            || old.h3
            || old.https != k.https
            || old.host_src != k.host_src
            || old.trusted_proxy != k.trusted_proxy
            || old.purge_epoch != k.purge_epoch
            || old.response_epoch.as_deref() != k.response_epoch
            || old.body.len() != body.len()
            || old.body.as_ptr() != body.as_ptr()
            || old.headers.len() != headers.len() + usize::from(old.stamp_date)
            || !identity.same_resource(&old.identity)
        {
            return None;
        }
        // The stored list is already normalized for a complete 200.
        // Comparing the entire original list against it makes any field
        // that still needs stripping or folding take the ordinary path.
        let mut saved = old.headers.iter();
        for (name, value) in headers {
            let (other, field) = saved.next()?;
            if name != other || value != field || value.is_sensitive() != field.is_sensitive() {
                return None;
            }
        }
        // An implicit Date is always appended last. It must still be the
        // exact value we would insert now. Explicit dates remain explicit.
        let date = if old.stamp_date {
            let (name, value) = saved.next()?;
            let (sec, current) = hj_core::http_date_now_with_sec();
            if name != http::header::DATE || value != current || value.is_sensitive() {
                return None;
            }
            Some(sec)
        } else {
            None
        };
        Some(RepeatedHeaders {
            fields: old.headers.clone(),
            date,
            indexed: by_path,
        })
    }

    fn queued_len(&self) -> usize {
        self.expiry_short.len() + self.expiry_long.len()
    }

    fn push_expiry(&mut self, now: Instant, expires: Instant, h: u64) {
        if self.wake_at.is_none_or(|at| expires < at) {
            self.wake_at = Some(expires);
            super::access_chunk_started();
        }
        if expires.saturating_duration_since(now) <= SHORT_EXPIRY_CUTOFF {
            self.expiry_short.push_back((expires, h));
        } else {
            self.expiry_long.push_back((expires, h));
        }
    }

    /// Drop bucket `h`'s expired variants; `true` while any variant is left.
    fn drop_expired(&mut self, h: u64, now: Instant) -> bool {
        let Memo {
            map, bytes, count, ..
        } = self;
        let Some(bucket) = map.get_mut(&h) else {
            return false;
        };
        bucket.retain(|e| {
            let live = now < e.expires;
            if !live {
                *bytes -= e.body.len();
                *count -= 1;
            }
            live
        });
        if bucket.is_empty() {
            map.remove(&h);
            return false;
        }
        true
    }

    fn reclaim_expired(&mut self, now: Instant) {
        for _ in 0..RECLAIM_BATCH {
            let short_due = self
                .expiry_short
                .front()
                .is_some_and(|&(expires, _)| expires <= now);
            if short_due && let Some((_, h)) = self.expiry_short.pop_front() {
                self.drop_expired(h, now);
                continue;
            }
            let long_due = self
                .expiry_long
                .front()
                .is_some_and(|&(expires, _)| expires <= now);
            if long_due && let Some((_, h)) = self.expiry_long.pop_front() {
                self.drop_expired(h, now);
                continue;
            }
            return;
        }
    }

    fn pop_oldest_expiry(&mut self) -> Option<(Instant, u64)> {
        match (self.expiry_short.front(), self.expiry_long.front()) {
            (Some(&(se, _)), Some(&(le, _))) => {
                if se <= le {
                    self.expiry_short.pop_front()
                } else {
                    self.expiry_long.pop_front()
                }
            }
            (Some(_), None) => self.expiry_short.pop_front(),
            (None, Some(_)) => self.expiry_long.pop_front(),
            (None, None) => None,
        }
    }

    fn admit(&mut self, hash: u64, len: usize, now: Instant) -> bool {
        if self.count < MAX_ENTRIES && self.bytes + len <= MAX_BYTES {
            return true;
        }
        self.reclaim_expired(now);
        if (self.count < MAX_ENTRIES && self.bytes + len <= MAX_BYTES)
            || self.map.contains_key(&hash)
            || !PRESSURE_ADMISSION.load(std::sync::atomic::Ordering::Relaxed)
            || self
                .misses
                .get_or_insert_with(MissHistory::default)
                .admit(hash)
        {
            return true;
        }
        BYPASSED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        false
    }

    fn evict_for_capacity(&mut self, incoming_bytes: usize, now: Instant) {
        // First drain all expired entries from the fronts of both TTL queues.
        while let Some(&(expires, h)) = self.expiry_short.front() {
            if expires > now {
                break;
            }
            self.expiry_short.pop_front();
            self.drop_expired(h, now);
        }
        while let Some(&(expires, h)) = self.expiry_long.front() {
            if expires > now {
                break;
            }
            self.expiry_long.pop_front();
            self.drop_expired(h, now);
        }
        if self.queued_len() >= MAX_QUEUED {
            self.clear();
            return;
        }
        // If still over budget, evict oldest entries incrementally instead of
        // wiping the entire 2,048-entry hot working set via `self.clear()`.
        while (self.count >= MAX_ENTRIES || self.bytes + incoming_bytes > MAX_BYTES)
            && let Some((record_expires, h)) = self.pop_oldest_expiry()
        {
            self.drop_expired(h, now);
            if self.count < MAX_ENTRIES && self.bytes + incoming_bytes <= MAX_BYTES {
                break;
            }
            let Memo {
                map, bytes, count, ..
            } = self;
            if let Some(bucket) = map.get_mut(&h) {
                // Only evict variants at or older than this queue record so a stale
                // earlier record does not discard an in-place refreshed entry.
                bucket.retain(|e| {
                    let keep = e.expires > record_expires;
                    if !keep {
                        *bytes -= e.body.len();
                        *count -= 1;
                    }
                    keep
                });
                if bucket.is_empty() {
                    map.remove(&h);
                }
            }
        }
        if self.count >= MAX_ENTRIES
            || self.bytes + incoming_bytes > MAX_BYTES
            || self.queued_len() >= MAX_QUEUED
        {
            self.clear();
        }
    }
}

thread_local! {
    static MEMO: RefCell<Memo> = RefCell::new(Memo::default());
}

pub(crate) fn next_expiry() -> Option<Instant> {
    MEMO.with(|m| m.borrow().wake_at)
}

/// A policy deadline can expire before an older item in the same TTL
/// class. Check behind the head on the timer path only. Preserve FIFO order
/// and cap the number of retirements per turn. No allocation or sorting.
pub(super) fn reclaim_idle(now: Instant) -> bool {
    MEMO.with(|m| {
        let mut memo = m.borrow_mut();
        if memo.wake_at.is_none_or(|at| now < at) {
            return false;
        }
        let mut due = [0u64; 64];
        let mut used = 0;
        let mut next = None;
        let mut keep = |&(expires, h): &(Instant, u64)| {
            if expires <= now
                && let Some(slot) = due.get_mut(used)
            {
                *slot = h;
                used += 1;
                return false;
            }
            if next.is_none_or(|at| expires < at) {
                next = Some(expires);
            }
            true
        };
        memo.expiry_short.retain(&mut keep);
        memo.expiry_long.retain(keep);
        memo.wake_at = next;
        for h in due.into_iter().take(used) {
            memo.drop_expired(h, now);
        }
        next.is_some_and(|at| at <= now)
    })
}

const MAX_FILE_PAGE: u64 = 64 * 1024;

/// A public plain file hit names the payload inside an immutable HJPC
/// container. Never put the container header or a client range in the memo.
fn file_page_range(resp: &Response) -> Option<(&std::fs::File, u64, usize)> {
    use http::header::{CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_RANGE, TRANSFER_ENCODING};
    let Body::File(file) = resp.body() else {
        return None;
    };
    let (start, end) = file.range?;
    let len = end.checked_sub(start)?.checked_add(1)?;
    let mut lengths = resp.headers().get_all(CONTENT_LENGTH).iter();
    if start == 0
        || end >= file.len
        || len > MAX_FILE_PAGE
        || file.cached.is_some()
        || resp.status() != http::StatusCode::OK
        || resp.headers().contains_key(CONTENT_ENCODING)
        || resp.headers().contains_key(CONTENT_RANGE)
        || resp.headers().contains_key(TRANSFER_ENCODING)
        || lengths.next()?.to_str().ok()?.parse::<u64>().ok()? != len
        || lengths.next().is_some()
    {
        return None;
    }
    Some((file.file.as_ref()?, start, len as usize))
}

// Only the normal H2 service call has the stream count. A borrowed
// header probe cannot assume a serial connection, even if H1 primed it.
pub(super) fn allow_file_replay(proto: Proto, stream_peak: usize) -> bool {
    !cfg!(target_arch = "aarch64") || proto != Proto::Http2 || stream_peak == 1
}

// Only inline-sized replies may use this exception. H2 accounts both
// the initial stream and every repeated frame against the same DATA
// budget and the peer's windows. Keep the smaller ceiling when the
// per-turn limiter is explicitly disabled.
fn small_file_limit(setting: Option<&str>, bounded: bool) -> usize {
    match setting {
        Some("0") => 0,
        None | Some("4") if bounded => hj_h2::server::SMALL_BODY_INLINE_MAX.min(4096),
        _ => 1024,
    }
}

#[inline]
fn small_file_replay(len: usize) -> bool {
    static LIMIT: std::sync::LazyLock<usize> = std::sync::LazyLock::new(|| {
        small_file_limit(
            std::env::var("HJ_H2_SMALL_FILE_REPLAY").ok().as_deref(),
            std::env::var_os("HJ_H2_DATA_BATCH_64K").is_none_or(|v| v != "0"),
        )
    });
    cfg!(target_arch = "aarch64") && len != 0 && len <= *LIMIT
}

pub(super) fn replay_small_plain_page(resp: &Response) -> bool {
    cfg!(target_arch = "aarch64")
        && file_page_range(resp).is_some_and(|(_, _, len)| small_file_replay(len))
}

pub(super) fn file_page_limit(proto: Proto, stream_peak: usize) -> u64 {
    if allow_file_replay(proto, stream_peak) {
        return MAX_FILE_PAGE;
    }
    // Multi-frame bursts above 256 KiB slowed small-window ARM receivers.
    // Use the connection peak so the limit stays put while a burst drains.
    // Busy connections and callers without a measurement keep one frame.
    match stream_peak {
        1..=4 => MAX_FILE_PAGE,
        5..=8 => 32 * 1024,
        _ => 16 * 1024,
    }
}

pub(crate) fn page_body_eligible(
    entry: &hj_pagecache::CachedResponse,
    resp: &Response,
    hot_bytes: u64,
) -> bool {
    match resp.body() {
        Body::Full(bytes) => bytes.len() <= MAX_BODY,
        Body::File(file) if entry.dict_gen == 0 => {
            let hj_pagecache::PageBody::File { ref path, len, .. } = entry.body else {
                return false;
            };
            u64::from(len) <= hot_bytes
                && file.path == path.as_ref()
                && file_page_range(resp).is_some_and(|(_, _, n)| n == len as usize)
        }
        _ => false,
    }
}

/// Reuse the ordinary file-tier reader's hot slots. This runs only
/// on an io_uring worker, after response transformations. A ranged
/// File and a Full body can negotiate different encodings.
pub(super) async fn serve_plain_page(
    state: &crate::state::ServerState,
    allow_file_replay: bool,
    resp: &mut Response,
) {
    let Some(store) = state.page_cache.as_ref() else {
        return;
    };
    let Some(page) = crate::lscache::public_response_memo(resp) else {
        return;
    };
    let Some(entry) =
        crate::lscache::page_hit_shared_key(resp).and_then(|key| key.entry.as_ref()?.upgrade())
    else {
        return;
    };
    if !page_body_eligible(&entry, resp, store.config().hot_mem_bytes)
        || !page.lease.is_current()
        || Instant::now() >= page.fresh_until
    {
        return;
    }
    if let Some(bytes) = store.hot_plain_body(&entry) {
        *resp.body_mut() = if !allow_file_replay {
            // Share the resident bytes through the HTTP/2 stream scheduler
            // with an exact length, without another copy.
            use http_body_util::BodyExt;
            Body::Stream(
                http_body_util::Full::new(bytes)
                    .map_err(|never| match never {})
                    .boxed(),
            )
        } else {
            Body::Full(bytes)
        };
        return;
    }
    // A complete read can serve this request and warm the shared tier.
    // Keep the selected file and transfer path on any decline.
    if let Some(read) = prepare_file_page(resp, &state.body_budget).await
        && Instant::now() < page.fresh_until
        && let Some(bytes) = store.retain_plain_body(page.key_hash, &entry, read.bytes)
    {
        // This read has already yielded to the ring. Scheduling the same
        // bytes again as a stream delays the first hit on each new page.
        *resp.body_mut() = Body::Full(bytes);
    }
}

struct PreparedFilePage {
    bytes: Bytes,
    _lease: hj_core::budget::BodyBufferLease,
    _permit: tokio::sync::SemaphorePermit<'static>,
}

/// Called only on an io_uring worker. Use the one positional read for
/// both the current response and the hot tier. The fallback still owns its
/// original descriptor, including on short reads and submission errors.
async fn prepare_file_page(
    resp: &Response,
    budget: &Arc<hj_core::budget::BodyBufferBudget>,
) -> Option<PreparedFilePage> {
    use monoio::buf::IoBufMut;
    // Bound pending copies to 1 MiB and defer to existing budget waiters.
    static READS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(16);
    let (file, offset, len) = file_page_range(resp)?;
    let permit = READS.try_acquire().ok()?;
    let mut lease = hj_core::budget::BodyBufferLease::new(budget.clone());
    if !lease.reserve_spare(len as u64) {
        return None;
    }
    let mut raw = Vec::<u8>::with_capacity(len);
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        let iov = libc::iovec {
            iov_base: raw.spare_capacity_mut().as_mut_ptr().cast(),
            iov_len: len,
        };
        // Fast path for tmpfs and warm kernel page-cache files: complete in one
        // non-blocking `preadv2(RWF_NOWAIT)` without `dup()`, `close()`, or a
        // detached `monoio::spawn` task, keeping exact `capacity == len` for HotTier.
        // SAFETY: `file` is a valid open fd and `raw` has at least `len` bytes of
        // writable spare capacity; `set_len(len)` runs only after an exact read.
        let n = unsafe {
            libc::preadv2(
                file.as_raw_fd(),
                &iov,
                1,
                offset as libc::off_t,
                libc::RWF_NOWAIT,
            )
        };
        if n == len as isize {
            unsafe { raw.set_len(len) };
            return Some(PreparedFilePage {
                bytes: Bytes::from(raw),
                _lease: lease,
                _permit: permit,
            });
        }
    }
    // Cold non-resident fallback: the read owns the permit and reservation
    // through completion, including when the original stream is cancelled.
    let file = file.try_clone().ok()?;
    monoio::spawn(async move {
        let pinned = monoio::fs::File::from_std(file).ok()?;
        let buf = raw.slice_mut(0..len);
        let (result, buf) = pinned.read_at(buf, offset).await;
        if result.ok()? != len {
            return None;
        }
        Some(PreparedFilePage {
            bytes: Bytes::from(buf.into_inner()),
            _lease: lease,
            _permit: permit,
        })
    })
    .await
}

/// Slots of the per-thread record of recent page-hit keys (direct-mapped).
const SIGHTING_SLOTS: usize = 512;
/// A page hit is worth a memo entry only when the same key was hit on this thread
/// within this window: an entry lives at most 30 s, so an older sighting says nothing
/// about a replay arriving in time.
const SIGHTING_WINDOW: Duration = Duration::from_secs(30);

thread_local! {
    static SIGHTINGS: RefCell<Vec<(u64, Option<Instant>)>> =
        RefCell::new(vec![(0, None); SIGHTING_SLOTS]);
}

/// Record a page-cache hit for `parts` and report whether the same key was seen on this
/// thread within [`SIGHTING_WINDOW`]. Most cached pages are hit once per worker between
/// purges; building a memo entry for those copies the whole body for nothing.
pub(super) fn page_hit_seen_recently(parts: &[&[u8]], now: Instant) -> bool {
    let mut h = FxHasher::default();
    for part in parts {
        part.hash(&mut h);
    }
    // Never 0, the value of an empty slot.
    let hash = h.finish() | 1;
    SIGHTINGS.with(|table| {
        let mut table = table.borrow_mut();
        let Some(slot) = table.get_mut((hash >> 1) as usize % SIGHTING_SLOTS) else {
            return true;
        };
        let seen = slot.0 == hash
            && slot
                .1
                .is_some_and(|at| now.saturating_duration_since(at) <= SIGHTING_WINDOW);
        *slot = (hash, Some(now));
        seen
    })
}

fn key_hash(k: &MemoKey) -> u64 {
    let mut h = FxHasher::default();
    k.generation.hash(&mut h);
    {
        k.response_epoch.hash(&mut h);
        k.purge_epoch.hash(&mut h);
    }
    k.listener.hash(&mut h);
    k.https.hash(&mut h);
    // Alt-Svc depends on HTTP/3. Keep the shared TCP bucket for H1 and H2.
    (k.proto == Proto::Http3).hash(&mut h);
    k.trusted_proxy.hash(&mut h);
    k.vhost.hash(&mut h);
    k.host_src.hash(&mut h);
    k.host.hash(&mut h);
    k.path.hash(&mut h);
    k.query.hash(&mut h);
    k.ae.hash(&mut h);
    k.cookie_vary.hash(&mut h);
    h.finish()
}

/// Identity guard (page-cache rule 2): a hash collision degrades to a miss,
/// never a wrong response.
fn matches(e: &MemoEntry, k: &MemoKey) -> bool {
    if e.response_epoch.as_deref() != k.response_epoch || e.purge_epoch != k.purge_epoch {
        return false;
    }
    e.generation == k.generation
        && e.https == k.https
        && e.h3 == (k.proto == Proto::Http3)
        // An H1 or serial H2 request might have primed a larger file.
        && (k.allow_file_replay || !e.replay.promoted_file || small_file_replay(e.body.len()))
        && e.trusted_proxy == k.trusted_proxy
        && e.host_src == k.host_src
        && e.identity.matches(k)
}

#[derive(Clone)]
pub(super) struct PageMemoServe {
    pub key_hash: u64,
    pub variant_codec: Option<u8>,
    pub deadline: Instant,
    pub stored_at: Instant,
    pub stamp_age: bool,
    pub stamped_age_sec: u64,
    pub lease: hj_pagecache::SnapshotLease,
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(super) fn probe_serve<E>(
    k: &MemoKey,
    req: &Request,
    ua_cache: &UaClassifyCache,
    now: Instant,
    use_shared_headers: bool,
    check_acl: impl FnOnce() -> Result<std::net::IpAddr, E>,
    purge_epoch_current: impl Fn(u64) -> bool,
    memo_changed_err: E,
) -> Option<Result<(Response, std::net::IpAddr, Option<PageMemoServe>, u64), E>> {
    probe_serve_with_inm(
        k,
        req,
        None,
        ua_cache,
        now,
        use_shared_headers,
        check_acl,
        purge_epoch_current,
        memo_changed_err,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn probe_serve_with_inm<E>(
    k: &MemoKey,
    req: &Request,
    inm: Option<&str>,
    ua_cache: &UaClassifyCache,
    now: Instant,
    use_shared_headers: bool,
    check_acl: impl FnOnce() -> Result<std::net::IpAddr, E>,
    purge_epoch_current: impl Fn(u64) -> bool,
    memo_changed_err: E,
) -> Option<Result<(Response, std::net::IpAddr, Option<PageMemoServe>, u64), E>> {
    probe_shared_serve_with_inm(
        k,
        req.headers(),
        inm,
        ua_cache,
        now,
        check_acl,
        purge_epoch_current,
        memo_changed_err,
    )
    .map(|result| {
        result.map(|(hit, client_ip, page_serve, date_sec)| {
            let body = if hit.status == http::StatusCode::NOT_MODIFIED {
                Body::Empty
            } else {
                Body::Full((*hit.body).clone())
            };
            let mut response = http::Response::new(body);
            *response.status_mut() = hit.status;
            if hit.suppress_h2_hints {
                response
                    .extensions_mut()
                    .insert(hj_core::SuppressH2EarlyHints);
            }
            if let Some(rate) = hit.bandwidth {
                response.extensions_mut().insert(rate);
            }
            if use_shared_headers {
                response
                    .extensions_mut()
                    .insert(hj_core::SharedHeaders(hit.headers));
            } else {
                *response.headers_mut() = (*hit.headers).clone();
            }
            (response, client_ip, page_serve, date_sec)
        })
    })
}

/// An authorized immutable memo serve before protocol response allocation.
/// Never retained as a permission token; all live checks below run per probe.
pub(super) struct SharedMemoServe {
    pub stamp_date: bool,
    pub suppress_h2_hints: bool,
    pub status: http::StatusCode,
    pub headers: Arc<http::HeaderMap>,
    pub body: Rc<Bytes>,
    pub bandwidth: Option<super::PerConnBandwidth>,
    pub expires: Instant,
}

#[allow(clippy::too_many_arguments)]
pub(super) fn probe_shared_serve<E>(
    k: &MemoKey,
    headers: &http::HeaderMap,
    ua_cache: &UaClassifyCache,
    now: Instant,
    check_acl: impl FnOnce() -> Result<std::net::IpAddr, E>,
    purge_epoch_current: impl Fn(u64) -> bool,
    memo_changed_err: E,
) -> Option<
    Result<
        (
            SharedMemoServe,
            std::net::IpAddr,
            Option<PageMemoServe>,
            u64,
        ),
        E,
    >,
> {
    probe_shared_serve_with_inm(
        k,
        headers,
        None,
        ua_cache,
        now,
        check_acl,
        purge_epoch_current,
        memo_changed_err,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn probe_shared_serve_with_inm<E>(
    k: &MemoKey,
    headers: &http::HeaderMap,
    inm: Option<&str>,
    ua_cache: &UaClassifyCache,
    now: Instant,
    check_acl: impl FnOnce() -> Result<std::net::IpAddr, E>,
    purge_epoch_current: impl Fn(u64) -> bool,
    memo_changed_err: E,
) -> Option<
    Result<
        (
            SharedMemoServe,
            std::net::IpAddr,
            Option<PageMemoServe>,
            u64,
        ),
        E,
    >,
> {
    let h = key_hash(k);
    MEMO.with(|m| {
        let mut m = m.borrow_mut();
        m.reclaim_expired(now);
        // Single map lookup: expire stale entries in `h`'s bucket and find our match
        // in one `map.entry(h)` probe instead of `drop_expired` + `get_mut`.
        let mut removed_bytes = 0usize;
        let mut removed_count = 0usize;
        let result = {
            let std::collections::hash_map::Entry::Occupied(mut occ) = m.map.entry(h) else {
                return None;
            };
            let bucket = occ.get_mut();
            // Fast path: 99%+ of buckets hold a single live entry — skip `retain`
            // closure overhead when that entry is still live.
            let single_live = bucket.len() == 1
                && bucket.first().is_some_and(|e| {
                    e.expires > now && e.page.as_ref().is_none_or(|p| p.lease.is_current())
                });
            if !single_live {
                bucket.retain(|e| {
                    if e.expires > now && e.page.as_ref().is_none_or(|p| p.lease.is_current()) {
                        true
                    } else {
                        removed_bytes += e.body.len();
                        removed_count += 1;
                        false
                    }
                });
            }
            if bucket.is_empty() {
                occ.remove();
                None
            } else {
                bucket
                    .iter_mut()
                    .find(|e| {
                        (k.allow_page_responses || e.page.is_none())
                            && (!k.has_cookie || e.page.is_some())
                            && matches(e, k)
                            && e.vary
                                .iter()
                                .all(|v| v.matches_headers_cookieless(headers, ua_cache))
                    })
                    .and_then(|e| {
                        if inm.is_some() {
                            if e.status != http::StatusCode::OK || !e.replay.inm_synthesizable {
                                return None;
                            }
                            // Memo entries carry the final headers of the selected coding.
                            if !e.headers.contains_key(http::header::ETAG) {
                                return None;
                            }
                        }
                        if !purge_epoch_current(k.purge_epoch) {
                            return None;
                        }
                        let client_ip = match check_acl() {
                            Ok(ip) => ip,
                            Err(err) => return Some(Err(err)),
                        };
                        let page_serve = if let Some(page) = &e.page {
                            let effective_deadline = if e.stamp_age {
                                page.fresh_until
                            } else {
                                page.deadline
                            };
                            if now >= effective_deadline || !purge_epoch_current(page.purge_epoch) {
                                return Some(Err(memo_changed_err));
                            }
                            if e.stamp_age {
                                let age_sec =
                                    now.saturating_duration_since(page.stored_at).as_secs();
                                if age_sec != e.stamped_age_sec {
                                    let age_val = http::HeaderValue::from(age_sec);
                                    Arc::make_mut(&mut e.headers)
                                        .insert(http::header::AGE, age_val.clone());
                                    if let Some(nm) = e.not_modified_headers.as_mut() {
                                        Arc::make_mut(nm).insert(http::header::AGE, age_val);
                                    }
                                    e.stamped_age_sec = age_sec;
                                }
                            }
                            Some(PageMemoServe {
                                key_hash: page.key_hash,
                                variant_codec: e.variant_codec,
                                deadline: effective_deadline.min(e.expires),
                                stored_at: page.stored_at,
                                stamp_age: e.stamp_age,
                                stamped_age_sec: e.stamped_age_sec,
                                lease: page.lease.clone(),
                            })
                        } else {
                            None
                        };
                        let (date_sec, changed_date) =
                            hj_core::http_date_sec_if_changed(now, e.stamped_date_sec);
                        if let Some(date_val) = changed_date {
                            if e.stamp_date {
                                if let Some(nm) = e.not_modified_headers.as_mut() {
                                    Arc::make_mut(nm).insert(http::header::DATE, date_val.clone());
                                }
                                Arc::make_mut(&mut e.headers).insert(http::header::DATE, date_val);
                            }
                            e.stamped_date_sec = date_sec;
                        }
                        if let Some(inm_val) = inm
                            && let Some(etag_str) = e
                                .headers
                                .get(http::header::ETAG)
                                .and_then(|v| v.to_str().ok())
                            && hj_core::if_none_match_matches(inm_val, etag_str)
                        {
                            let nm_headers = match e.not_modified_headers.as_ref() {
                                Some(arc) => Arc::clone(arc),
                                None => {
                                    let mut nm = (*e.headers).clone();
                                    nm.remove(http::header::CONTENT_LENGTH);
                                    if e.page.is_some() {
                                        nm.remove(http::header::CONTENT_TYPE);
                                        nm.remove(http::header::CONTENT_ENCODING);
                                        nm.remove(http::header::ACCEPT_RANGES);
                                        nm.remove(http::header::LINK);
                                    } else if !e.replay.precompressed_sibling {
                                        nm.remove(http::header::CONTENT_ENCODING);
                                    }
                                    let arc = Arc::new(nm);
                                    e.not_modified_headers = Some(Arc::clone(&arc));
                                    arc
                                }
                            };
                            let response = SharedMemoServe {
                                stamp_date: e.stamp_date,
                                suppress_h2_hints: false,
                                status: http::StatusCode::NOT_MODIFIED,
                                headers: nm_headers,
                                body: Rc::new(Bytes::new()),
                                bandwidth: None,
                                expires: e.expires,
                            };
                            return Some(Ok((response, client_ip, page_serve, date_sec)));
                        }
                        let response = SharedMemoServe {
                            stamp_date: e.stamp_date,
                            suppress_h2_hints: e.suppress_h2_hints,
                            status: e.status,
                            headers: Arc::clone(&e.headers),
                            body: e.body.clone(),
                            bandwidth: e.bandwidth,
                            expires: e.expires,
                        };
                        Some(Ok((response, client_ip, page_serve, date_sec)))
                    })
            }
        };
        m.bytes -= removed_bytes;
        m.count -= removed_count;
        if let Some(misses) = &mut m.misses
            && matches!(result, Some(Ok(_)))
        {
            misses.note_hit();
        }
        result
    })
}

#[cfg(test)]
pub(super) fn probe(
    k: &MemoKey,
    req: &Request,
    ua_cache: &UaClassifyCache,
    now: Instant,
) -> Option<(Response, Option<crate::lscache::PublicResponseMemo>)> {
    let h = key_hash(k);
    MEMO.with(|m| {
        let mut m = m.borrow_mut();
        m.reclaim_expired(now);
        if !m.drop_expired(h, now) {
            return None;
        }
        let e = m.map.get_mut(&h)?.iter_mut().find(|e| {
            (k.allow_page_responses || e.page.is_none())
                && (!k.has_cookie || e.page.is_some())
                && e.page.as_ref().is_none_or(|page| page.lease.is_current())
                && matches(e, k)
                && e.vary.iter().all(|v| v.matches(req, ua_cache))
        })?;
        if let Some(page) = &e.page {
            let effective_deadline = if e.stamp_age {
                page.fresh_until
            } else {
                page.deadline
            };
            if Instant::now() >= e.expires || now >= effective_deadline {
                return None;
            }
            if e.stamp_age {
                let age_sec = now.saturating_duration_since(page.stored_at).as_secs();
                if age_sec != e.stamped_age_sec {
                    Arc::make_mut(&mut e.headers)
                        .insert(http::header::AGE, http::HeaderValue::from(age_sec));
                    e.stamped_age_sec = age_sec;
                }
            }
        }
        if e.stamp_date {
            let (sec, date_val) = hj_core::http_date_now_with_sec();
            if e.stamped_date_sec != sec {
                Arc::make_mut(&mut e.headers).insert(http::header::DATE, date_val);
                e.stamped_date_sec = sec;
            }
        }
        let mut resp = http::Response::new(Body::Full((*e.body).clone()));
        *resp.status_mut() = e.status;
        if let Some(rate) = e.bandwidth {
            resp.extensions_mut().insert(rate);
        }
        *resp.headers_mut() = (*e.headers).clone();
        let page = e.page.clone();
        if let Some(misses) = &mut m.misses {
            misses.note_hit();
        }
        Some((resp, page))
    })
}

#[cfg(test)]
pub(super) fn store(k: &MemoKey, vary: Vec<VaryItem>, resp: &Response, now: Instant) {
    store_until(k, vary, resp, now, now + TTL);
}

pub(super) fn store_until(
    k: &MemoKey,
    vary: Vec<VaryItem>,
    resp: &Response,
    now: Instant,
    policy_deadline: Instant,
) -> bool {
    store_until_opts(
        k,
        vary,
        resp,
        now,
        policy_deadline,
        ReplayOptions::default(),
    )
}

pub(super) fn store_until_opts(
    k: &MemoKey,
    vary: Vec<VaryItem>,
    resp: &Response,
    now: Instant,
    policy_deadline: Instant,
    replay: ReplayOptions,
) -> bool {
    install(k, vary, resp, now, policy_deadline, replay).is_some()
}

/// Installation always owns a new key, expiry and body. Only the header
/// list can already have an exact HPACK representation on the connection.
pub(super) struct Installed {
    pub(super) repeated: Option<hj_core::SharedHeaders>,
}

pub(super) fn install(
    k: &MemoKey,
    vary: Vec<VaryItem>,
    resp: &Response,
    now: Instant,
    policy_deadline: Instant,
    replay: ReplayOptions,
) -> Option<Installed> {
    let page = crate::lscache::public_response_memo(resp).cloned();
    if page.as_ref().is_some_and(|page| {
        !k.allow_page_responses || page.purge_epoch != k.purge_epoch || !page.lease.is_current()
    }) || (page.is_some()
        && (!matches!(
            resp.status(),
            http::StatusCode::OK
                | http::StatusCode::MOVED_PERMANENTLY
                | http::StatusCode::FOUND
                | http::StatusCode::SEE_OTHER
                | http::StatusCode::TEMPORARY_REDIRECT
                | http::StatusCode::PERMANENT_REDIRECT
                | http::StatusCode::NOT_FOUND
                | http::StatusCode::GONE
        ) || resp.headers().contains_key(http::header::SET_COOKIE)))
    {
        return None;
    }
    let (stamp_age, stamped_age_sec, page_deadline) = match page.as_ref() {
        Some(p) => {
            let expected = http::HeaderValue::from(p.initial_age_secs);
            let mut age_iter = resp.headers().get_all(http::header::AGE).iter();
            let untouched_age = age_iter.next() == Some(&expected) && age_iter.next().is_none();
            if untouched_age {
                (true, p.initial_age_secs, p.fresh_until)
            } else {
                (false, 0, p.deadline)
            }
        }
        None => (false, 0, policy_deadline),
    };
    let page_ttl = if stamp_age {
        Duration::from_secs(30)
    } else {
        TTL
    };
    let expires = (now + page_ttl).min(policy_deadline).min(page_deadline);
    if expires <= Instant::now() {
        return None;
    }

    let Body::Full(body) = resp.body() else {
        return None;
    };
    if body.len() > MAX_BODY {
        return None;
    }
    if vary
        .iter()
        .any(|v| matches!(v, VaryItem::Header { value: Some(b), .. } if b.len() > MAX_VARY_VALUE))
    {
        return None;
    }
    let h = key_hash(k);
    if !MEMO.with(|m| m.borrow_mut().admit(h, body.len(), now)) {
        return None;
    }
    if resp.headers().len() > 64 || vary.len() > 32 {
        return None;
    }
    let identity = StoredKey::new(k)?;
    let header_bytes: usize = resp
        .headers()
        .iter()
        .map(|(n, v)| n.as_str().len() + v.len() + 64)
        .sum();
    let vary_bytes: usize = vary
        .iter()
        .map(|v| match v {
            VaryItem::Header { value, .. } => value.as_ref().map_or(0, Bytes::len),
            VaryItem::UaClass { raw_ua, .. } => raw_ua.as_ref().map_or(0, Bytes::len),
        })
        .sum();
    if header_bytes + vary_bytes > MAX_HEADER_BYTES {
        return None;
    }
    let is_page = page.is_some();
    let previous = if !is_page
        && !k.has_cookie
        && k.proto == Proto::Http2
        && resp.status() == http::StatusCode::OK
        && !resp.headers().contains_key(http::header::LINK)
        && !resp.headers().contains_key(http::header::SET_COOKIE)
    {
        MEMO.with(|m| {
            m.borrow_mut()
                .previous_static_headers(h, k, &identity, body, resp.headers())
        })
    } else {
        None
    };
    let (headers, date, repeated) = if let Some(shared) = previous {
        let repeated = shared
            .indexed
            .then(|| hj_core::SharedHeaders(shared.fields.clone()));
        (shared.fields, shared.date, repeated)
    } else {
        let (headers, date) = prepare_headers(resp, is_page)?;
        (headers, date, None)
    };
    let variant_codec = if is_page {
        crate::lscache::response_variant_codec(resp)
    } else {
        None
    };
    let entry = MemoEntry {
        generation: k.generation,
        page,
        variant_codec,
        response_epoch: k.response_epoch.map(Arc::from),
        purge_epoch: k.purge_epoch,
        identity,
        https: k.https,
        h3: k.proto == Proto::Http3,
        trusted_proxy: k.trusted_proxy,
        host_src: k.host_src,
        vary,
        bandwidth: resp.extensions().get::<super::PerConnBandwidth>().copied(),
        status: resp.status(),
        headers,
        stamp_date: date.is_some(),
        suppress_h2_hints: resp
            .extensions()
            .get::<hj_core::SuppressH2EarlyHints>()
            .is_some()
            && resp.headers().contains_key(http::header::LINK),
        stamped_date_sec: date.unwrap_or(0),
        stamp_age,
        stamped_age_sec,
        replay,
        not_modified_headers: None,
        // Held for the memo's TTL. A pooled egress buffer (marked `FreshBody` by its producer)
        // or a page-cache body (which may slice a larger backing allocation) is copied out so
        // the memo entry cannot pin a multi-MiB parent buffer beyond its accounted length.
        body: Rc::new(
            if (is_page && !replay.compact_body)
                || resp
                    .extensions()
                    .get::<hj_core::FreshBody>()
                    .is_some_and(|fresh| fresh.names(body))
            {
                Bytes::copy_from_slice(body)
            } else {
                body.clone()
            },
        ),
        expires,
    };
    MEMO.with(|m| {
        let mut m = m.borrow_mut();
        m.reclaim_expired(now);
        if m.count >= MAX_ENTRIES
            || m.bytes + entry.body.len() > MAX_BYTES
            || m.queued_len() >= MAX_QUEUED
        {
            m.evict_for_capacity(entry.body.len(), now);
        }
        m.push_expiry(now, expires, h);
        let Memo {
            map, bytes, count, ..
        } = &mut *m;
        // Most exact keys have one variant. Grow only if a second arrives.
        let bucket = map.entry(h).or_insert_with(|| Vec::with_capacity(1));
        if let Some(i) = bucket
            .iter()
            .position(|e| matches(e, k) && vary_same(&e.vary, &entry.vary))
        {
            *bytes -= bucket[i].body.len();
            *bytes += entry.body.len();
            bucket[i] = entry;
            return;
        }
        if bucket.len() >= MAX_VARIANTS {
            for e in bucket.drain(..) {
                *bytes -= e.body.len();
                *count -= 1;
            }
        }
        *bytes += entry.body.len();
        *count += 1;
        bucket.push(entry);
    });
    Some(Installed { repeated })
}

fn prepare_headers(resp: &Response, is_page: bool) -> Option<(Arc<http::HeaderMap>, Option<u64>)> {
    // A cloned HeaderMap has no spare entry capacity, so stamping Date on each replay
    // regrew the whole header array (a ~6 KiB realloc + copy on the forum, re-faulting
    // fresh pages under MIMALLOC_PURGE_DELAY=0). Store the slot; a replay overwrites it.
    let mut headers = if is_page {
        // A hit can expose HeaderValue slices of a larger metadata buffer.
        // Own compact values instead of pinning that buffer in this extra memo.
        let mut compact = http::HeaderMap::with_capacity(resp.headers().len() + 1);
        for (name, value) in resp.headers() {
            let value = http::HeaderValue::from_bytes(value.as_bytes()).ok()?;
            compact.append(name.clone(), value);
        }
        compact
    } else {
        resp.headers().clone()
    };
    // Pre-strip hop-by-hop headers and duplicate Content-Length once at store
    // time so H2/H3 writers can serialize directly from `SharedHeaders` (#1296).
    hj_core::strip_hop_by_hop_response(&mut headers);
    hj_core::sanitize_h2_h3_body_headers(&mut headers, false, resp.status(), false);
    let stamp_date = !headers.contains_key(http::header::DATE);
    let stamped_date_sec = if stamp_date {
        let (sec, date_val) = hj_core::http_date_now_with_sec();
        headers.insert(http::header::DATE, date_val);
        Some(sec)
    } else {
        None
    };
    Some((Arc::new(headers), stamped_date_sec))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tiny_file_replay_requires_the_http2_turn_budget_for_larger_replies() {
        assert_eq!(small_file_limit(None, true), 4096);
        assert_eq!(small_file_limit(Some("4"), true), 4096);
        assert_eq!(small_file_limit(None, false), 1024);
        assert_eq!(small_file_limit(Some("4"), false), 1024);
        assert_eq!(small_file_limit(Some("1"), true), 1024);
        assert_eq!(small_file_limit(Some("0"), true), 0);
    }

    fn file_page_response() -> Response {
        use std::os::unix::fs::FileExt;
        let path = std::env::temp_dir().join(format!(
            "hj-file-memo-{}-{}",
            std::process::id(),
            hj_core::reqid::next().as_u64()
        ));
        let file = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .read(true)
            .open(&path)
            .unwrap();
        std::fs::remove_file(&path).unwrap();
        file.write_all_at(b"hdrpagesuffix", 0).unwrap();
        http::Response::builder()
            .status(200)
            .header("content-length", "4")
            .body(Body::File(hj_core::FileBody {
                path,
                file: Some(file),
                len: 13,
                range: Some((3, 6)),
                cached: None,
            }))
            .unwrap()
    }

    #[test]
    fn file_memo_rejects_a_non_payload_range() {
        let mut response = file_page_response();
        for range in [None, Some((0, 3)), Some((4, 1)), Some((10, 13))] {
            let Body::File(file) = response.body_mut() else {
                unreachable!()
            };
            file.range = range;
            assert!(file_page_range(&response).is_none());
        }
    }

    #[test]
    fn file_memo_reads_only_a_complete_pinned_payload_with_spare_budget() {
        crate::uring::build_core_runtime().unwrap().block_on(async {
            use hj_core::budget::{BodyBufferBudget, BodyBufferLease};
            let mut response = file_page_response();
            let budget = Arc::new(BodyBufferBudget::new(4));
            let mut held = BodyBufferLease::new(budget.clone());
            assert!(held.reserve(4));
            assert!(prepare_file_page(&response, &budget).await.is_none());
            assert_eq!(budget.rejected(), 0);
            drop(held);
            let prepared = prepare_file_page(&response, &budget).await.unwrap();
            assert_eq!(prepared.bytes, b"page"[..]);
            assert_eq!(budget.in_flight(), 4);
            drop(prepared);
            assert_eq!(budget.in_flight(), 0);
            for (header, value) in [
                ("content-length", "99"),
                ("content-encoding", "gzip"),
                ("content-range", "bytes 3-6/13"),
            ] {
                response
                    .headers_mut()
                    .append(header, http::HeaderValue::from_static(value));
                assert!(prepare_file_page(&response, &budget).await.is_none());
                response.headers_mut().remove(header);
                response
                    .headers_mut()
                    .insert("content-length", http::HeaderValue::from_static("4"));
            }
            let Body::File(file) = response.body_mut() else {
                panic!("a rejected promotion replaced the original file")
            };
            file.file.as_ref().unwrap().set_len(5).unwrap();
            assert!(prepare_file_page(&response, &budget).await.is_none());
            assert_eq!(budget.in_flight(), 0);
            assert_eq!(budget.rejected(), 0);
        });
    }

    fn key<'a>(path: &'a str, ae: &'a [u8]) -> MemoKey<'a> {
        MemoKey {
            generation: 1,
            allow_page_responses: false,
            allow_file_replay: true,
            response_epoch: None,
            purge_epoch: 0,
            listener: "l1",
            https: true,
            proto: Proto::Http1,
            trusted_proxy: false,
            vhost: "v",
            host_src: HostSource::Header,
            host: b"v",
            path,
            query: "",
            ae,
            has_cookie: false,
            cookie_vary: "",
        }
    }

    fn req(headers: &[(&str, &str)]) -> Request {
        let mut b = http::Request::builder().method("GET").uri("/x");
        for (k, v) in headers {
            b = b.header(*k, *v);
        }
        b.body(hj_core::empty_incoming()).unwrap()
    }

    fn resp(body: &'static [u8]) -> Response {
        let mut r = http::Response::new(Body::Full(Bytes::from_static(body)));
        r.headers_mut().insert(
            http::header::CONTENT_TYPE,
            http::HeaderValue::from_static("text/plain"),
        );
        r
    }

    fn ua_cache() -> UaClassifyCache {
        UaClassifyCache::new()
    }

    fn page_lease() -> (
        hj_pagecache::PageStore,
        hj_pagecache::PageCacheKey,
        hj_pagecache::SnapshotLease,
    ) {
        let store = hj_pagecache::PageStore::new(hj_pagecache::StoreConfig::default());
        let key = hj_pagecache::PageCacheKey::public(1, true, "test", "/lease", "");
        store.store(
            key.clone(),
            hj_pagecache::CachedResponse {
                status: 200,
                identity: "memo-test".into(),
                headers: Vec::new(),
                prebuilt_headers: None,
                body: hj_pagecache::PageBody::InMem(Bytes::from_static(b"lease")),
                variants: Vec::new(),
                variants_filled: false,
                dict_gen: 0,
                tags: Vec::new(),
                vary_cookie_name: String::new(),
                vary_value: String::new(),
                scope: hj_pagecache::PageScope::Public,
                stored_at: Instant::now(),
                ttl: Duration::from_secs(60),
                swr: Duration::ZERO,
                sie: Duration::ZERO,
            },
        );
        let hj_pagecache::EntryState::Fresh(snapshot) =
            store.get_entry_uncounted(&key, "memo-test", Instant::now())
        else {
            panic!("fixture must have a fresh native entry");
        };
        let lease = store.lease_snapshot(&key, &snapshot).unwrap();
        (store, key, lease)
    }

    #[test]
    fn borrowed_h2_payload_keeps_vary_acl_expiry_and_page_revocation() {
        let now = Instant::now();
        let request = req(&[("origin", "https://a.test")]);
        let k = key("/borrowed-payload-guards", b"");
        let deadline = now + Duration::from_millis(20);
        assert!(store_until(
            &k,
            vec![vary_header(&request, http::header::ORIGIN)],
            &resp(b"fresh"),
            now,
            deadline
        ));
        let cache = ua_cache();
        let probe = |headers: &http::HeaderMap, at| {
            probe_shared_serve(
                &k,
                headers,
                &cache,
                at,
                || Ok::<_, ()>(std::net::Ipv4Addr::LOCALHOST.into()),
                |_| true,
                (),
            )
        };
        let (hit, _, _, _) = probe(request.headers(), now).unwrap().unwrap();
        assert_eq!(&hit.body[..], b"fresh");
        assert!(probe(req(&[("origin", "https://b.test")]).headers(), now).is_none());
        assert!(matches!(
            probe_shared_serve(
                &k,
                request.headers(),
                &cache,
                now,
                || Err::<std::net::IpAddr, _>("denied"),
                |_| true,
                "changed",
            ),
            Some(Err("denied"))
        ));
        assert!(probe(request.headers(), deadline).is_none());

        let (store, page_key, lease) = page_lease();
        let mut page_key_fields = key("/borrowed-payload-page", b"");
        page_key_fields.allow_page_responses = true;
        let mut response = resp(b"page");
        response
            .extensions_mut()
            .insert(crate::lscache::PublicResponseMemo {
                key_hash: 123,
                purge_epoch: 0,
                stored_at: now,
                fresh_until: now + TTL,
                initial_age_secs: 0,
                deadline: now + TTL,
                lease,
            });
        assert!(store_until(
            &page_key_fields,
            Vec::new(),
            &response,
            now,
            now + TTL
        ));
        let current = std::cell::Cell::new(true);
        assert!(
            matches!(
                probe_shared_serve(
                    &page_key_fields,
                    request.headers(),
                    &cache,
                    now,
                    || {
                        current.set(false);
                        Ok(std::net::Ipv4Addr::LOCALHOST.into())
                    },
                    |_| current.get(),
                    (),
                ),
                Some(Err(()))
            ),
            "purge changing during ACL evaluation must stop the serve"
        );
        store.invalidate_key(&page_key);
        assert!(
            probe_shared_serve(
                &page_key_fields,
                request.headers(),
                &cache,
                now,
                || Ok::<_, ()>(std::net::Ipv4Addr::LOCALHOST.into()),
                |_| true,
                (),
            )
            .is_none(),
            "a revoked native lease must not replay"
        );
    }

    #[test]
    fn public_page_memo_stops_at_age_tick_and_respects_its_disable_switch() {
        let (_store, _key, lease) = page_lease();
        let now = Instant::now();
        let mut k = key("/page-age-boundary", b"");
        k.allow_page_responses = true;
        let mut response = resp(b"page");
        response
            .headers_mut()
            .insert(http::header::AGE, http::HeaderValue::from_static("9"));
        response
            .extensions_mut()
            .insert(crate::lscache::PublicResponseMemo {
                key_hash: 123,
                purge_epoch: 0,
                stored_at: now,
                fresh_until: now + Duration::from_millis(250),
                initial_age_secs: 0,
                deadline: now + Duration::from_millis(250),
                lease,
            });
        assert!(store_until(
            &k,
            Vec::new(),
            &response,
            now,
            now + Duration::from_secs(5)
        ));
        let ua = ua_cache();
        let request = req(&[]);
        let (hit, page) = probe(&k, &request, &ua, now + Duration::from_millis(249)).unwrap();
        assert_eq!(hit.headers()[http::header::AGE], "9");
        assert_eq!(page.unwrap().key_hash, 123);
        assert!(hit.extensions().is_empty());
        k.allow_page_responses = false;
        assert!(probe(&k, &request, &ua, now).is_none());
        k.allow_page_responses = true;
        assert!(probe(&k, &request, &ua, now + Duration::from_millis(250)).is_none());
    }

    #[test]
    fn public_page_memo_rejects_a_revoked_fill_and_preserves_response_vary() {
        let (_store, _key, lease) = page_lease();
        let now = Instant::now();
        let mut k = key("/page-language", b"");
        k.allow_page_responses = true;
        let mut response = resp(b"english");
        response.headers_mut().insert(
            http::header::VARY,
            http::HeaderValue::from_static("Accept-Language, Accept-Encoding"),
        );
        response
            .extensions_mut()
            .insert(crate::lscache::PublicResponseMemo {
                key_hash: 456,
                purge_epoch: 0,
                stored_at: now,
                fresh_until: now + TTL,
                initial_age_secs: 0,
                deadline: now + TTL,
                lease,
            });
        let english = req(&[("accept-language", "en")]);
        let german = req(&[("accept-language", "de")]);
        let vary = super::super::page_memo_vary(&english, response.headers(), Vec::new()).unwrap();
        k.purge_epoch = 1;
        assert!(!store_until(
            &k,
            super::super::page_memo_vary(&english, response.headers(), Vec::new()).unwrap(),
            &response,
            now,
            now + TTL,
        ));
        k.purge_epoch = 0;
        assert!(store_until(&k, vary, &response, now, now + TTL));
        let ua = ua_cache();
        assert!(probe(&k, &english, &ua, now).is_some());
        assert!(probe(&k, &german, &ua, now).is_none());
        assert!(probe(&k, &req(&[]), &ua, now).is_none());
        response
            .headers_mut()
            .insert(http::header::VARY, http::HeaderValue::from_static("*"));
        assert!(super::super::page_memo_vary(&english, response.headers(), Vec::new()).is_none());
    }

    #[test]
    fn public_page_memo_compacts_header_and_body_backing_allocations() {
        let (_store, _key, lease) = page_lease();
        use std::sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        };
        struct Owner {
            bytes: Vec<u8>,
            dropped: Arc<AtomicBool>,
        }
        impl AsRef<[u8]> for Owner {
            fn as_ref(&self) -> &[u8] {
                &self.bytes
            }
        }
        impl Drop for Owner {
            fn drop(&mut self) {
                self.dropped.store(true, Ordering::Relaxed);
            }
        }
        let dropped = Arc::new(AtomicBool::new(false));
        let mut backing = vec![b'x'; 4 * 1024 * 1024];
        backing[..4].copy_from_slice(b"body");
        let owner = Bytes::from_owner(Owner {
            bytes: backing,
            dropped: dropped.clone(),
        });
        let mut response = http::Response::new(Body::Full(owner.slice(..4)));
        response.headers_mut().insert(
            "x-test",
            http::HeaderValue::from_maybe_shared(owner.slice(4..8)).unwrap(),
        );
        let now = Instant::now();
        response
            .extensions_mut()
            .insert(crate::lscache::PublicResponseMemo {
                key_hash: 789,
                purge_epoch: 0,
                stored_at: now,
                fresh_until: now + TTL,
                initial_age_secs: 0,
                deadline: now + TTL,
                lease,
            });
        let mut k = key("/page-compact", b"");
        k.allow_page_responses = true;
        assert!(store_until(&k, Vec::new(), &response, now, now + TTL));
        drop(response);
        drop(owner);
        assert!(dropped.load(Ordering::Relaxed));
        let (hit, _) = probe(&k, &req(&[]), &ua_cache(), now).unwrap();
        assert_eq!(hit.headers()["x-test"], "xxxx");
        assert!(matches!(hit.body(), Body::Full(bytes) if bytes.as_ref() == b"body"));
    }

    #[test]
    fn public_page_memo_stops_after_key_invalidation_without_a_tag_purge() {
        let (store, key, lease) = page_lease();
        let now = Instant::now();
        let mut k = self::key("/page-key-revoked", b"");
        k.allow_page_responses = true;
        let mut response = resp(b"page");
        response
            .extensions_mut()
            .insert(crate::lscache::PublicResponseMemo {
                key_hash: 999,
                purge_epoch: 0,
                stored_at: now,
                fresh_until: now + TTL,
                initial_age_secs: 0,
                deadline: now + TTL,
                lease: lease.clone(),
            });
        assert!(store_until(&k, Vec::new(), &response, now, now + TTL));
        assert!(probe(&k, &req(&[]), &ua_cache(), now).is_some());
        let epoch = store.purge_epoch();
        store.invalidate_key(&key);
        assert_eq!(
            store.purge_epoch(),
            epoch,
            "key invalidation has its own revocation"
        );
        assert!(!lease.is_current());
        assert!(probe(&k, &req(&[]), &ua_cache(), now).is_none());
    }

    #[test]
    fn public_page_snapshot_lease_stops_after_mutation_and_store_drop() {
        let (store, key, lease) = page_lease();
        let hj_pagecache::EntryState::Fresh(before) =
            store.get_entry_uncounted(&key, "memo-test", Instant::now())
        else {
            panic!("fresh fixture");
        };
        store.fill_variants(&key, "memo-test", before.stored_at, Vec::new(), None);
        assert!(!lease.is_current());
        assert!(store.lease_snapshot(&key, &before).is_none());
        let hj_pagecache::EntryState::Fresh(after) =
            store.get_entry_uncounted(&key, "memo-test", Instant::now())
        else {
            panic!("fresh successor");
        };
        let successor = store.lease_snapshot(&key, &after).unwrap();
        assert!(successor.is_current());
        drop(store);
        assert!(!successor.is_current());
    }

    #[test]
    fn public_page_snapshot_leases_do_not_survive_concurrent_mutation_acknowledgement() {
        use std::sync::Barrier;

        let (store, page_key, original) = page_lease();
        let store = Arc::new(store);
        let hj_pagecache::EntryState::Fresh(template) =
            store.get_entry_uncounted(&page_key, "memo-test", Instant::now())
        else {
            panic!("fresh fixture");
        };
        // Retain old payload snapshots while repeatedly replacing their nodes.
        // Payload ownership must not keep an old permission to serve alive.
        let start = Barrier::new(5);
        let mut held = vec![original];
        std::thread::scope(|scope| {
            let writer = scope.spawn(|| {
                start.wait();
                for round in 0..128 {
                    assert!(store.store(page_key.clone(), template.as_ref().clone()));
                    match round % 4 {
                        0 => store.fill_variants(
                            &page_key,
                            "memo-test",
                            template.stored_at,
                            Vec::new(),
                            None,
                        ),
                        1 => store.invalidate_key(&page_key),
                        2 => {
                            store.purge_all();
                        }
                        _ => {}
                    }
                    std::thread::yield_now();
                }
                store.invalidate_key(&page_key);
            });
            let readers: Vec<_> = (0..4)
                .map(|_| {
                    scope.spawn(|| {
                        start.wait();
                        let mut leases = Vec::new();
                        for _ in 0..512 {
                            if let hj_pagecache::EntryState::Fresh(snapshot) =
                                store.get_entry_uncounted(&page_key, "memo-test", Instant::now())
                                && let Some(lease) = store.lease_snapshot(&page_key, &snapshot)
                            {
                                leases.push(lease);
                            }
                            std::thread::yield_now();
                        }
                        leases
                    })
                })
                .collect();
            writer.join().unwrap();
            for reader in readers {
                held.extend(reader.join().unwrap());
            }
        });
        assert!(held.iter().all(|lease| !lease.is_current()));
        assert!(store.lease_snapshot(&page_key, &template).is_none());
    }

    #[test]
    fn replays_stamp_a_fresh_date_in_place_and_keep_a_backend_date() {
        let now = Instant::now();
        let request = req(&[]);
        let cache = ua_cache();
        let serve = |key: &MemoKey<'_>| {
            probe_serve(
                key,
                &request,
                &cache,
                now,
                false,
                || Ok(std::net::Ipv4Addr::LOCALHOST.into()),
                |_| true,
                (),
            )
            .unwrap()
            .unwrap()
        };
        let undated = key("/undated", b"");
        store(&undated, Vec::new(), &resp(b"x"), now);
        let (hit, _, _, logged_sec) = serve(&undated);
        let names: Vec<_> = hit.headers().keys().map(|n| n.as_str()).collect();
        assert_eq!(
            names,
            ["content-type", "date"],
            "Date stays last, as stamp_date appends it"
        );
        let logged_at = std::time::UNIX_EPOCH + std::time::Duration::from_secs(logged_sec);
        assert_eq!(
            hit.headers()[http::header::DATE].to_str().unwrap(),
            httpdate::fmt_http_date(logged_at)
        );

        let dated = key("/dated", b"");
        let mut backend = resp(b"y");
        backend.headers_mut().insert(
            http::header::DATE,
            http::HeaderValue::from_static("Mon, 01 Jan 2024 00:00:00 GMT"),
        );
        store(&dated, Vec::new(), &backend, now);
        let (expected_sec, _) = hj_core::http_date_sec_if_changed(now, 0);
        for (key, generated) in [(&dated, false), (&undated, true)] {
            let (borrowed, _, _, second) = probe_shared_serve(
                key,
                request.headers(),
                &cache,
                now,
                || Ok(std::net::Ipv4Addr::LOCALHOST.into()),
                |_| true,
                (),
            )
            .unwrap()
            .unwrap();
            assert_eq!(borrowed.stamp_date, generated);
            assert_eq!(
                borrowed.headers[http::header::DATE],
                serve(key).0.headers()[http::header::DATE]
            );
            assert_eq!(second, expected_sec);
        }
        for _ in 0..2 {
            let (hit, _, _, logged_sec) = serve(&dated);
            assert_eq!(logged_sec, expected_sec);
            assert_eq!(
                hit.headers()[http::header::DATE],
                "Mon, 01 Jan 2024 00:00:00 GMT"
            );
        }
    }

    #[test]
    fn memo_cannot_outlive_consulted_policy_deadline() {
        let now = Instant::now();
        let deadline = now + std::time::Duration::from_millis(20);
        let key = key("/policy-deadline", b"");
        let request = req(&[]);
        let cache = ua_cache();
        store_until(&key, Vec::new(), &resp(b"public"), now, deadline);
        assert!(probe(&key, &request, &cache, now).is_some());
        assert!(probe(&key, &request, &cache, deadline).is_none());
        store_until(&key, Vec::new(), &resp(b"expired"), now, now);
        assert!(probe(&key, &request, &cache, now).is_none());
    }

    #[test]
    fn configuration_generation_never_replays_an_old_response() {
        let now = Instant::now();
        let request = req(&[]);
        let cache = ua_cache();
        let old = key("/generation", b"");
        store(&old, Vec::new(), &resp(b"old"), now);
        let mut next = key("/generation", b"");
        next.generation = 2;
        assert!(probe(&next, &request, &cache, now).is_none());
        store(&next, Vec::new(), &resp(b"new"), now);
        store(&old, Vec::new(), &resp(b"late old"), now);
        assert!(
            matches!(probe(&next, &request, &cache, now).unwrap().0.into_body(), Body::Full(bytes) if bytes.as_ref() == b"new")
        );
    }

    /// (#1211) `Alt-Svc` is part of the finished response for every TLS protocol but
    /// HTTP/3, so an entry stored from one class is never replayed to the other.
    #[test]
    fn http3_and_earlier_protocols_keep_separate_entries() {
        let now = Instant::now();
        let request = req(&[]);
        let cache = ua_cache();
        let h2 = key("/alt-svc", b"");
        let mut h3 = key("/alt-svc", b"");
        h3.proto = Proto::Http3;

        let mut advertised = resp(b"page");
        advertised.headers_mut().insert(
            http::header::ALT_SVC,
            http::HeaderValue::from_static("h3=\":443\""),
        );
        store(&h2, Vec::new(), &advertised, now);
        assert!(probe(&h3, &request, &cache, now).is_none());

        store(&h3, Vec::new(), &resp(b"page"), now);
        let (over_h3, _) = probe(&h3, &request, &cache, now).unwrap();
        assert!(!over_h3.headers().contains_key(http::header::ALT_SVC));
        let (over_h2, _) = probe(&h2, &request, &cache, now).unwrap();
        assert!(over_h2.headers().contains_key(http::header::ALT_SVC));
    }

    #[test]
    fn roundtrip_and_ttl() {
        let t0 = Instant::now();
        let r = req(&[]);
        let c = ua_cache();
        store(&key("/a", b""), Vec::new(), &resp(b"hello"), t0);
        let (hit, _) = probe(&key("/a", b""), &r, &c, t0).expect("fresh hit");
        assert_eq!(hit.status(), http::StatusCode::OK);
        assert_eq!(
            hit.headers().get(http::header::CONTENT_TYPE).unwrap(),
            "text/plain"
        );
        match hit.body() {
            Body::Full(b) => assert_eq!(&b[..], b"hello"),
            _ => panic!("expected Full body"),
        }
        assert!(
            probe(&key("/a", b""), &r, &c, t0 + Duration::from_millis(1500)).is_none(),
            "expired entry must miss"
        );
    }

    #[test]
    fn optional_fields_must_match_even_in_the_same_hash_bucket() {
        let now = Instant::now();
        let queries = ["", "a=1", "a=2"];
        let encodings: &[&[u8]] = &[b"", b"gzip", b"br", b"zstd"];
        for stored_query in queries {
            for &stored_encoding in encodings {
                let mut stored = key("/optional-fields", stored_encoding);
                stored.query = stored_query;
                store(&stored, Vec::new(), &resp(b"page"), now);
                MEMO.with(|cache| {
                    let cache = cache.borrow();
                    let entry = cache.map[&key_hash(&stored)]
                        .iter()
                        .find(|entry| matches(entry, &stored))
                        .expect("freshly stored entry");
                    // Exercise the identity guard directly so the hash cannot
                    // turn a mismatched field into a miss before this check.
                    for query in queries {
                        for &encoding in encodings {
                            let mut candidate = key("/optional-fields", encoding);
                            candidate.query = query;
                            assert_eq!(
                                matches(entry, &candidate),
                                query == stored_query && encoding == stored_encoding
                            );
                        }
                    }
                });
            }
        }
    }

    #[test]
    fn native_memo_does_not_reuse_revoked_purge_or_response_epoch() {
        let now = Instant::now();
        let request = req(&[]);
        let ua = ua_cache();
        let before = key("/revoked", b"");
        store(&before, Vec::new(), &resp(b"old"), now);
        assert!(probe(&before, &request, &ua, now).is_some());
        let mut after = key("/revoked", b"");
        after.purge_epoch = 1;
        assert!(probe(&after, &request, &ua, now).is_none());
        after.purge_epoch = 0;
        after.response_epoch = Some("new-epoch");
        assert!(probe(&after, &request, &ua, now).is_none());
    }

    #[test]
    fn key_fields_isolate_entries() {
        let t0 = Instant::now();
        let r = req(&[]);
        let c = ua_cache();
        store(&key("/b", b""), Vec::new(), &resp(b"plain"), t0);
        assert!(
            probe(&key("/b", b"gzip"), &r, &c, t0).is_none(),
            "AE must key"
        );
        assert!(
            probe(&key("/c", b""), &r, &c, t0).is_none(),
            "path must key"
        );
        let mut k2 = key("/b", b"");
        k2.https = false;
        assert!(probe(&k2, &r, &c, t0).is_none(), "scheme must key");
        let mut k3 = key("/b", b"");
        k3.trusted_proxy = true;
        assert!(
            probe(&k3, &r, &c, t0).is_none(),
            "trusted-proxy bit must key (CF_SEND_ZSTD picks the codec by trust)"
        );
        let mut k4 = key("/b", b"");
        k4.host_src = HostSource::Authority;
        assert!(probe(&k4, &r, &c, t0).is_none(), "host source must key");
    }

    #[test]
    fn vary_header_absent_present_and_value_all_distinct() {
        let t0 = Instant::now();
        let c = ua_cache();
        let origin = http::HeaderName::from_static("origin");
        let none = req(&[]);
        let a = req(&[("origin", "https://a.test")]);
        let b = req(&[("origin", "https://b.test")]);
        store(
            &key("/v", b""),
            vec![vary_header(&none, origin.clone())],
            &resp(b"none"),
            t0,
        );
        store(
            &key("/v", b""),
            vec![vary_header(&a, origin.clone())],
            &resp(b"a"),
            t0,
        );
        let body = |r: Option<(Response, Option<crate::lscache::PublicResponseMemo>)>| match r
            .map(|(hit, _)| hit.into_body())
        {
            Some(Body::Full(b)) => b,
            _ => panic!("expected hit"),
        };
        assert_eq!(&body(probe(&key("/v", b""), &none, &c, t0))[..], b"none");
        assert_eq!(&body(probe(&key("/v", b""), &a, &c, t0))[..], b"a");
        assert!(
            probe(&key("/v", b""), &b, &c, t0).is_none(),
            "an unseen vary value must miss, never borrow a sibling variant"
        );
    }

    #[test]
    fn ua_class_keys_on_the_match_bitmap_not_the_string() {
        let t0 = Instant::now();
        let c = ua_cache();
        let rs = Arc::new(
            RuleSet::parse(
                "RewriteEngine On\n\
                 RewriteCond %{HTTP_USER_AGENT} (Googlebot|Bingbot)\n\
                 RewriteRule .* - [E=KNOWN_CRAWLER:1]",
            )
            .unwrap(),
        );
        assert!(rs.ua_classify_eligible());
        let bot = req(&[("user-agent", "Mozilla/5.0 (compatible; Googlebot/2.1)")]);
        let bits = c.get_or_compute(&rs, &ua_for_classify(&bot));
        store(
            &key("/u", b""),
            vec![VaryItem::UaClass {
                rules: UaRules::Inline(rs.clone()),
                bits,
                raw_ua: bot
                    .headers()
                    .get(http::header::USER_AGENT)
                    .map(|v| Bytes::copy_from_slice(v.as_bytes())),
            }],
            &resp(b"bot"),
            t0,
        );
        let other_bot = req(&[(
            "user-agent",
            "Bingbot/2.0 (+http://www.bing.com/bingbot.htm)",
        )]);
        assert!(
            probe(&key("/u", b""), &other_bot, &c, t0).is_some(),
            "a different UA string in the same class hits"
        );
        let browser = req(&[("user-agent", "Mozilla/5.0 Chrome/120")]);
        assert!(
            probe(&key("/u", b""), &browser, &c, t0).is_none(),
            "a UA outside the class misses"
        );
        assert!(
            probe(&key("/u", b""), &req(&[]), &c, t0).is_none(),
            "an absent UA classifies as \"\" — outside the class"
        );
    }

    #[test]
    fn variant_bucket_is_bounded_and_same_vary_replaces() {
        let t0 = Instant::now();
        let c = ua_cache();
        let name = http::HeaderName::from_static("origin");
        for i in 0..MAX_VARIANTS {
            let r = req(&[("origin", &format!("https://o{i}.test"))]);
            store(
                &key("/w", b""),
                vec![vary_header(&r, name.clone())],
                &resp(b"x"),
                t0,
            );
        }
        let first = req(&[("origin", "https://o0.test")]);
        assert!(probe(&key("/w", b""), &first, &c, t0).is_some());
        // Same vary-set again: replaced in place, still MAX_VARIANTS entries.
        store(
            &key("/w", b""),
            vec![vary_header(&first, name.clone())],
            &resp(b"y"),
            t0,
        );
        MEMO.with(|m| assert_eq!(m.borrow().count, MAX_VARIANTS));
        // One more distinct variant overflows the bucket: it is dropped wholesale.
        let extra = req(&[("origin", "https://extra.test")]);
        store(
            &key("/w", b""),
            vec![vary_header(&extra, name.clone())],
            &resp(b"z"),
            t0,
        );
        assert!(probe(&key("/w", b""), &first, &c, t0).is_none());
        assert!(probe(&key("/w", b""), &extra, &c, t0).is_some());
        MEMO.with(|m| assert_eq!(m.borrow().count, 1));
    }

    #[test]
    fn oversized_vary_value_never_stores() {
        let t0 = Instant::now();
        let c = ua_cache();
        let big = "x".repeat(MAX_VARY_VALUE + 1);
        let r = req(&[("origin", &big)]);
        store(
            &key("/big", b""),
            vec![vary_header(&r, http::HeaderName::from_static("origin"))],
            &resp(b"x"),
            t0,
        );
        assert!(probe(&key("/big", b""), &r, &c, t0).is_none());
    }

    #[test]
    fn byte_budget_clears_rather_than_grows() {
        let t0 = Instant::now();
        let r = req(&[]);
        let c = ua_cache();
        let big: &'static [u8] = Box::leak(vec![7u8; MAX_BODY].into_boxed_slice());
        let big_resp = || http::Response::new(Body::Full(Bytes::from_static(big)));
        let n = MAX_BYTES / MAX_BODY;
        let paths: Vec<String> = (0..=n).map(|i| format!("/budget/{i}")).collect();
        for p in &paths[..n] {
            store(&key(p, b""), Vec::new(), &big_resp(), t0);
        }
        assert!(
            probe(&key(&paths[0], b""), &r, &c, t0).is_some(),
            "budget full, all kept"
        );
        // One more store exceeds MAX_BYTES: oldest entry is evicted incrementally
        // instead of wiping the entire hot working set.
        store(&key(&paths[n], b""), Vec::new(), &big_resp(), t0);
        assert!(
            probe(&key(&paths[0], b""), &r, &c, t0).is_none(),
            "oldest entry evicted on overflow"
        );
        assert!(
            probe(&key(&paths[1], b""), &r, &c, t0).is_some(),
            "remaining hot entries survive incremental eviction"
        );
        assert!(
            probe(&key(&paths[n], b""), &r, &c, t0).is_some(),
            "new entry kept"
        );
        MEMO.with(|m| {
            let m = m.borrow();
            assert_eq!(m.bytes, MAX_BYTES, "accounting stays within byte budget");
            assert_eq!(m.count, n);
        });
    }

    /// (count, bytes, buckets, queued reclaim records) of this thread's memo.
    fn accounting() -> (usize, usize, usize, usize) {
        MEMO.with(|m| {
            let m = m.borrow();
            (m.count, m.bytes, m.map.len(), m.queued_len())
        })
    }

    #[test]
    fn admission_breaks_fifo_cycle_without_dropping_key_fields() {
        let t = Instant::now();
        let request = req(&[]);
        let ua = ua_cache();
        let mut hits = 0usize;
        MEMO.with(|m| m.borrow_mut().clear());
        for n in 0..32768 {
            let query = format!("id={}", n % (MAX_ENTRIES + 1));
            let mut k = key("/item", b"");
            k.query = &query;
            if let Some((r, _)) = probe(&k, &request, &ua, t) {
                assert!(matches!(r.body(),Body::Full(b) if b.as_ref()==query.as_bytes()));
                hits += 1;
            } else {
                let r = Response::new(Body::Full(Bytes::copy_from_slice(query.as_bytes())));
                store(&k, vec![], &r, t);
            }
        }
        assert!(hits > 26000, "{hits}");
        assert_eq!(accounting().0, MAX_ENTRIES);
        let mut k = key("/a", b"b");
        k.query = "x";
        let mut other = key("/ax", b"b");
        other.query = "";
        assert!(!StoredKey::new(&k).unwrap().matches(&other));
        let huge = "z".repeat(MAX_KEY_BYTES);
        other.query = &huge;
        assert!(StoredKey::new(&other).is_none());
    }

    #[test]
    fn rotating_static_sources_are_only_hints_to_existing_buckets() {
        let mut sources = HeaderSources::default();
        assert_eq!(sources.observe(1, "/a", false), None);
        assert_eq!(sources.observe(2, "/b", false), Some(1));
        assert!(sources.by_path.is_none());
        let other = ["/b", "/c", "/d", "/e"]
            .into_iter()
            .find(|p| HeaderSources::slot(p) != HeaderSources::slot("/a"))
            .unwrap();
        assert_eq!(sources.observe(3, "/a", true), Some(2));
        assert_eq!(sources.observe(4, other, true), Some(3));
        assert_eq!(sources.observe(5, "/a", true), Some(3));
        assert_eq!(sources.observe(6, other, true), Some(4));

        MEMO.with(|m| m.borrow_mut().clear());
        let now = Instant::now();
        let mut a = key("/a", b"");
        a.proto = Proto::Http2;
        a.query = "v=1";
        let b = MemoKey { path: other, ..a };
        let c = MemoKey { query: "v=2", ..a };
        let mut response = resp(b"same bytes");
        response.headers_mut().insert(
            http::header::DATE,
            http::HeaderValue::from_static("Thu, 01 Jan 1970 00:00:00 GMT"),
        );
        for key in [&a, &b, &c] {
            assert!(store_until_opts(
                key,
                vec![],
                &response,
                now,
                now + TTL,
                ReplayOptions::default()
            ));
        }
        MEMO.with(|m| {
            let mut m = m.borrow_mut();
            let first = &m.map[&key_hash(&a)][0];
            let separate = &m.map[&key_hash(&b)][0];
            let same = &m.map[&key_hash(&c)][0];
            assert!(!Arc::ptr_eq(&first.headers, &separate.headers));
            assert!(!Rc::ptr_eq(&first.body, &same.body));
            assert_eq!(
                Arc::ptr_eq(&first.headers, &same.headers),
                m.static_sources.by_path.is_some()
            );
            assert_eq!(m.count, 3);
            m.clear();
            assert!(m.static_sources.by_path.is_none());
        });
    }

    #[test]
    fn identical_static_headers_preserve_distinct_keys_owners_and_expiries() {
        MEMO.with(|m| m.borrow_mut().clear());
        let now = Instant::now();
        let mut a = key("/asset", b"");
        a.proto = Proto::Http2;
        a.query = "v=1";
        let b = MemoKey { query: "v=2", ..a };
        let other = MemoKey { query: "v=3", ..a };
        let mut response = resp(b"same asset");
        response.headers_mut().insert(
            http::header::DATE,
            http::HeaderValue::from_static("Thu, 01 Jan 1970 00:00:00 GMT"),
        );
        for (key, ms) in [(&a, 50), (&b, 900)] {
            assert!(store_until_opts(
                key,
                vec![],
                &response,
                now,
                now + Duration::from_millis(ms),
                ReplayOptions::default()
            ));
        }
        let body = MEMO.with(|m| {
            let m = m.borrow();
            let first = &m.map[&key_hash(&a)];
            let second = &m.map[&key_hash(&b)];
            assert_eq!(first.capacity(), 1);
            assert_eq!(second.capacity(), 1);
            assert!(Arc::ptr_eq(&first[0].headers, &second[0].headers));
            assert!(!Rc::ptr_eq(&first[0].body, &second[0].body));
            assert_eq!(m.bytes, 2 * b"same asset".len());
            Rc::downgrade(&first[0].body)
        });
        let req = req(&[]);
        let cache = ua_cache();
        assert!(probe(&other, &req, &cache, now).is_none());
        let later = now + Duration::from_millis(120);
        MEMO.with(|m| m.borrow_mut().reclaim_expired(later));
        assert!(body.upgrade().is_none());
        assert!(probe(&a, &req, &cache, later).is_none());
        assert!(probe(&b, &req, &cache, later).is_some());
        MEMO.with(|m| m.borrow_mut().clear());
    }

    #[test]
    fn query_reuse_falls_back_for_uncanonical_headers_and_stale_dates() {
        use http::HeaderValue;
        use http::header::{CONNECTION, CONTENT_LENGTH, DATE};
        let fixed = HeaderValue::from_static("Thu, 01 Jan 1970 00:00:00 GMT");
        for kind in ["fold", "hop", "stale", "sensitive", "date"] {
            MEMO.with(|m| m.borrow_mut().clear());
            let mut first = key("/resource", b"");
            first.proto = Proto::Http2;
            first.query = "a";
            let next = MemoKey {
                query: "b",
                ..first
            };
            let now = Instant::now();
            let mut response = resp(b"same");
            response
                .headers_mut()
                .insert(CONTENT_LENGTH, HeaderValue::from_static("4"));
            if kind != "stale" {
                response.headers_mut().insert(DATE, fixed.clone());
            }
            store(&first, Vec::new(), &response, now);
            match kind {
                "fold" => {
                    response
                        .headers_mut()
                        .append(CONTENT_LENGTH, HeaderValue::from_static("4"));
                }
                "hop" => {
                    response
                        .headers_mut()
                        .insert(CONNECTION, HeaderValue::from_static("x-extra"));
                    response
                        .headers_mut()
                        .insert("x-extra", HeaderValue::from_static("local"));
                }
                "stale" => MEMO.with(|m| {
                    let mut m = m.borrow_mut();
                    let entry = &mut m.map.get_mut(&key_hash(&first)).unwrap()[0];
                    Arc::make_mut(&mut entry.headers).insert(DATE, fixed.clone());
                }),
                "sensitive" => response
                    .headers_mut()
                    .get_mut(CONTENT_LENGTH)
                    .unwrap()
                    .set_sensitive(true),
                _ => {
                    assert_eq!(kind, "date");
                    response.headers_mut().remove(DATE);
                }
            }
            let stored = install(
                &next,
                Vec::new(),
                &response,
                now,
                now + TTL,
                ReplayOptions::default(),
            )
            .unwrap();
            assert!(stored.repeated.is_none(), "{kind}");
            MEMO.with(|m| {
                let m = m.borrow();
                let got = &m.map[&key_hash(&next)][0].headers;
                assert!(!got.contains_key(CONNECTION) && !got.contains_key("x-extra"));
                assert_eq!(got.get_all(CONTENT_LENGTH).iter().count(), 1);
                assert_eq!(got[CONTENT_LENGTH].is_sensitive(), kind == "sensitive");
                assert_eq!(got[DATE] != fixed, matches!(kind, "date" | "stale"));
            });
        }
        MEMO.with(|m| m.borrow_mut().clear());
    }

    #[test]
    fn distinct_headers_bodies_and_scopes_do_not_share_static_headers() {
        use http::HeaderValue;
        for reason in [
            "value",
            "repeat",
            "sensitivity",
            "order",
            "body",
            "path",
            "host",
            "generation",
            "link",
            "cookie",
        ] {
            MEMO.with(|m| m.borrow_mut().clear());
            let now = Instant::now();
            let mut a = key("/asset", b"");
            a.proto = Proto::Http2;
            a.query = "one";
            let mut b = MemoKey { query: "two", ..a };
            let mut first = resp(b"original");
            let mut next = resp(b"original");
            for r in [&mut first, &mut next] {
                r.headers_mut()
                    .insert("x-one", HeaderValue::from_static("one"));
                r.headers_mut()
                    .append("x-many", HeaderValue::from_static("a"));
                r.headers_mut()
                    .append("x-many", HeaderValue::from_static("b"));
                if reason == "link" {
                    r.headers_mut().insert(
                        http::header::LINK,
                        HeaderValue::from_static("</asset>; rel=preload"),
                    );
                }
            }
            match reason {
                "value" => {
                    next.headers_mut()
                        .insert("x-one", HeaderValue::from_static("two"));
                }
                "repeat" => {
                    next.headers_mut()
                        .append("x-many", HeaderValue::from_static("c"));
                }
                "sensitivity" => next
                    .headers_mut()
                    .get_mut("x-one")
                    .unwrap()
                    .set_sensitive(true),
                "order" => {
                    next.headers_mut()
                        .insert("x-many", HeaderValue::from_static("b"));
                    next.headers_mut()
                        .append("x-many", HeaderValue::from_static("a"));
                }
                "body" => *next.body_mut() = Body::Full(Bytes::from_static(b"modified")),
                "path" => b.path = "/other",
                "host" => b.host = b"another.example",
                "generation" => b.generation += 1,
                "cookie" => b.has_cookie = true,
                _ => {}
            }
            store(&a, vec![], &first, now);
            store(&b, vec![], &next, now);
            MEMO.with(|m| {
                let m = m.borrow();
                let x = &m.map[&key_hash(&a)][0];
                let y = &m.map[&key_hash(&b)][0];
                assert!(!Arc::ptr_eq(&x.headers, &y.headers), "{reason}");
                if reason == "sensitivity" {
                    assert!(y.headers["x-one"].is_sensitive());
                }
            });
        }
        MEMO.with(|m| m.borrow_mut().clear());
    }

    #[test]
    fn first_sightings_at_capacity_are_sampled_and_repeat_misses_admitted() {
        let mut seen = MissHistory::default();
        assert!(seen.admit(100));
        seen.note_hit();
        assert!(!seen.admit(101));
        assert!(seen.admit(101));
        let n = (0..32768)
            .filter(|&i| {
                seen.note_hit();
                seen.admit(i + 512)
            })
            .count();
        assert!((990..=1060).contains(&n), "{n}");
        let cold = (0..32768).filter(|&i| seen.admit(i + 65536)).count();
        assert!(cold > 31000, "{cold}");
    }

    #[test]
    fn admission_prefers_near_repeats_after_pressure_and_wrap() {
        let mut history = MissHistory::default();
        history.turns = 65534;
        history.note_hit();
        assert!(!history.admit(11));
        history.turns += 3;
        assert!(history.admit(11));
        assert!(!history.admit(22));
        history.turns += MAX_ENTRIES as u64;
        assert!(!history.admit(22));
        assert!(history.admit(22));
    }

    #[test]
    fn a_cycle_twice_the_item_limit_keeps_reusable_exact_responses() {
        MEMO.with(|m| m.borrow_mut().clear());
        let now = Instant::now();
        let r = req(&[]);
        let c = ua_cache();
        let mut hits = 0;
        for n in 0..32768 {
            let query = format!("n={}", n % (MAX_ENTRIES * 2));
            let mut k = key("/item", b"");
            k.query = &query;
            if let Some((response, _)) = probe(&k, &r, &c, now) {
                assert!(
                    matches!(response.body(), Body::Full(body) if body.as_ref() == query.as_bytes())
                );
                hits += 1;
            } else {
                let value = Response::new(Body::Full(Bytes::copy_from_slice(query.as_bytes())));
                store(&k, Vec::new(), &value, now);
            }
        }
        assert!(hits >= 11_000, "{hits}");
        assert_eq!(accounting().0, MAX_ENTRIES);
    }

    #[test]
    fn new_popular_set_recovers_after_a_scan() {
        MEMO.with(|m| m.borrow_mut().clear());
        let now = Instant::now();
        let r = req(&[]);
        let c = ua_cache();
        let mut hits = 0;
        for n in 0..16384 {
            let id = if n < 8192 { n } else { 16384 + n % MAX_ENTRIES };
            let path = format!("/scan/{id}");
            let k = key(&path, b"");
            if probe(&k, &r, &c, now).is_some() {
                hits += 1;
            } else {
                store(&k, vec![], &resp(b"ok"), now);
            }
        }
        assert!(hits >= 6000, "{hits}");
        assert_eq!(accounting().0, MAX_ENTRIES);
    }

    #[test]
    fn idle_expiry_releases_hint_payloads_without_interrupting_writes() {
        MEMO.with(|m| m.borrow_mut().clear());
        let now = Instant::now();
        let k = key("/file", b"");
        store(&k, vec![], &resp(b"body"), now);
        let (hint, in_flight) = MEMO.with(|m| {
            let memo = m.borrow();
            let body = &memo.map[&key_hash(&k)][0].body;
            (Rc::downgrade(body), (**body).clone())
        });
        for n in 0..80 {
            let path = format!("/asset/{n}");
            store(&key(&path, b""), vec![], &resp(b"other"), now);
        }
        assert!(!reclaim_idle(now));
        assert!(hint.upgrade().is_some());
        assert!(reclaim_idle(now + TTL));
        assert!(hint.upgrade().is_none());
        assert_eq!(in_flight.as_ref(), b"body");
        assert!(!reclaim_idle(now + TTL));
        assert_eq!(accounting(), (0, 0, 0, 0));
    }

    #[test]
    fn idle_reaping_honors_an_earlier_deadline_behind_the_head() {
        MEMO.with(|m| m.borrow_mut().clear());
        let now = Instant::now();
        assert_eq!(next_expiry(), None);
        let earlier = now + Duration::from_millis(25);
        store(&key("/longer", b""), vec![], &resp(b"live"), now);
        assert_eq!(next_expiry(), Some(now + TTL));
        let mut waiting = std::pin::pin!(super::super::access_chunk_pending());
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(std::future::Future::poll(waiting.as_mut(), &mut cx).is_pending());
        store_until(&key("/sooner", b""), vec![], &resp(b"stale"), now, earlier);
        assert!(std::future::Future::poll(waiting.as_mut(), &mut cx).is_ready());
        assert_eq!(next_expiry(), Some(earlier));
        assert!(!reclaim_idle(earlier));
        assert_eq!(accounting(), (1, 4, 1, 1));
        assert_eq!(next_expiry(), Some(now + TTL));
        assert!(!reclaim_idle(now + TTL));
        assert_eq!(accounting(), (0, 0, 0, 0));
        assert_eq!(next_expiry(), None);
    }

    #[test]
    fn a_store_past_the_ttl_reclaims_expired_entries() {
        let t0 = Instant::now();
        let dead = b"dead body";
        for i in 0..RECLAIM_BATCH {
            store(
                &key(&format!("/burst/{i}"), b""),
                Vec::new(),
                &resp(dead),
                t0,
            );
        }
        let n = RECLAIM_BATCH;
        assert_eq!(accounting(), (n, n * dead.len(), n, n));
        let later = t0 + TTL + Duration::from_millis(1);
        store(&key("/live", b""), Vec::new(), &resp(b"live"), later);
        assert_eq!(
            accounting(),
            (1, 4, 1, 1),
            "only the live entry stays accounted"
        );
        assert!(probe(&key("/live", b""), &req(&[]), &ua_cache(), later).is_some());
    }

    #[test]
    fn reclaim_is_bounded_per_call_and_runs_on_probes() {
        let t0 = Instant::now();
        let n = 3 * RECLAIM_BATCH + 1;
        for i in 0..n {
            store(&key(&format!("/b/{i}"), b""), Vec::new(), &resp(b"x"), t0);
        }
        let r = req(&[]);
        let c = ua_cache();
        let later = t0 + TTL;
        assert!(probe(&key("/absent", b""), &r, &c, later).is_none());
        let left = n - RECLAIM_BATCH;
        assert_eq!(accounting(), (left, left, left, left));
        for _ in 0..3 {
            assert!(probe(&key("/absent", b""), &r, &c, later).is_none());
        }
        assert_eq!(accounting(), (0, 0, 0, 0));
    }

    #[test]
    fn reclaim_never_drops_a_live_entry() {
        let t0 = Instant::now();
        let r = req(&[]);
        let c = ua_cache();
        store(&key("/r", b""), Vec::new(), &resp(b"old"), t0);
        let t1 = t0 + Duration::from_millis(600);
        // Replaced in place: the first record now names a live successor.
        store(&key("/r", b""), Vec::new(), &resp(b"new"), t1);
        store(&key("/s", b""), Vec::new(), &resp(b"s"), t1);
        let t2 = t0 + TTL + Duration::from_millis(1);
        store(&key("/t", b""), Vec::new(), &resp(b"t"), t2);
        assert_eq!(accounting(), (3, 5, 3, 3));
        assert!(
            matches!(probe(&key("/r", b""), &r, &c, t2).map(|(hit, _)| hit.into_body()), Some(Body::Full(b)) if b.as_ref() == b"new")
        );
        assert!(probe(&key("/s", b""), &r, &c, t2).is_some());
    }

    #[test]
    fn reclaim_queue_is_bounded() {
        let t0 = Instant::now();
        for _ in 0..MAX_QUEUED {
            store(&key("/q", b""), Vec::new(), &resp(b"q"), t0);
        }
        assert_eq!(accounting(), (1, 1, 1, MAX_QUEUED));
        store(&key("/q", b""), Vec::new(), &resp(b"q"), t0);
        assert_eq!(
            accounting(),
            (1, 1, 1, 1),
            "an overfull queue clears like the caps"
        );
    }

    #[test]
    fn streaming_bodies_never_stored() {
        let t0 = Instant::now();
        let r = http::Response::new(Body::Empty);
        store(&key("/d", b""), Vec::new(), &r, t0);
        assert!(probe(&key("/d", b""), &req(&[]), &ua_cache(), t0).is_none());
    }

    #[test]
    fn multi_header_cookie_never_matches_single_cookie_vary() {
        // #1285: HTTP/2 splits cookies across multiple `cookie:` headers.
        // `VaryItem::Header { name: COOKIE }` must never match a multi-cookie request.
        let item = VaryItem::Header {
            name: http::header::COOKIE,
            value: Some(Bytes::from_static(b"theme=light")),
        };
        let mut h = http::HeaderMap::new();
        h.append(
            http::header::COOKIE,
            http::HeaderValue::from_static("theme=light"),
        );
        assert!(item.matches_headers_cookieless(&h, &ua_cache()));
        h.append(
            http::header::COOKIE,
            http::HeaderValue::from_static("xf_user=12345%2Ctoken"),
        );
        assert!(
            !item.matches_headers_cookieless(&h, &ua_cache()),
            "second Cookie header must disqualify VaryItem::Header(COOKIE)"
        );
    }

    #[test]
    fn inm_probe_synthesizes_304_on_match_and_serves_200_on_mismatch() {
        let t0 = Instant::now();
        let k = key("/inm-asset.js", b"gzip");
        let mut r200 = resp(b"console.log(1);");
        r200.headers_mut().insert(
            http::header::ETAG,
            http::HeaderValue::from_static("\"etag-v1\""),
        );
        r200.headers_mut().insert(
            http::header::CONTENT_ENCODING,
            http::HeaderValue::from_static("gzip"),
        );
        r200.headers_mut().insert(
            http::header::CACHE_CONTROL,
            http::HeaderValue::from_static("public, max-age=3600"),
        );
        assert!(store_until_opts(
            &k,
            Vec::new(),
            &r200,
            t0,
            t0 + TTL,
            ReplayOptions {
                inm_synthesizable: true,
                ..Default::default()
            }
        ));

        let client_ip: std::net::IpAddr = "127.0.0.1".parse().unwrap();
        let probe_inm = |inm_val: &str| {
            probe_serve_with_inm(
                &k,
                &req(&[("if-none-match", inm_val)]),
                Some(inm_val),
                &ua_cache(),
                t0,
                false,
                || Ok::<_, ()>(client_ip),
                |_| true,
                (),
            )
            .map(Result::unwrap)
        };

        for matching in ["\"etag-v1\"", "W/\"etag-v1\"", "*"] {
            let (hit, _, _, _) = probe_inm(matching).expect("matching ETag must hit memo");
            assert_eq!(hit.status(), http::StatusCode::NOT_MODIFIED);
            assert!(matches!(hit.body(), Body::Empty));
            assert_eq!(hit.headers()[http::header::ETAG], "\"etag-v1\"");
            assert_eq!(
                hit.headers()[http::header::CACHE_CONTROL],
                "public, max-age=3600"
            );
            assert!(
                !hit.headers().contains_key(http::header::CONTENT_ENCODING),
                "dynamic compression encoding must be stripped on synthesized 304"
            );
        }

        let (mismatch, _, _, _) =
            probe_inm("\"etag-old\"").expect("non-variant mismatch serves 200");
        assert_eq!(mismatch.status(), http::StatusCode::OK);
        assert!(matches!(mismatch.body(), Body::Full(b) if b.as_ref() == b"console.log(1);"));

        // When status-guarded headers disqualify synthesis, INM probe declines so full pipeline runs.
        let k_guarded = key("/inm-guarded.js", b"");
        assert!(store_until(&k_guarded, Vec::new(), &r200, t0, t0 + TTL));
        assert!(
            probe_serve_with_inm(
                &k_guarded,
                &req(&[("if-none-match", "\"etag-v1\"")]),
                Some("\"etag-v1\""),
                &ua_cache(),
                t0,
                false,
                || Ok::<_, ()>(client_ip),
                |_| true,
                (),
            )
            .is_none()
        );
    }

    #[test]
    fn store_until_opts_replays_deterministic_redirects() {
        let t0 = Instant::now();
        let k = key("/old-route", b"");
        let mut r301 = http::Response::new(Body::Full(Bytes::from_static(b"moved")));
        *r301.status_mut() = http::StatusCode::MOVED_PERMANENTLY;
        r301.headers_mut().insert(
            http::header::LOCATION,
            http::HeaderValue::from_static("https://canon.test/new-route"),
        );
        assert!(store_until(&k, Vec::new(), &r301, t0, t0 + TTL));
        let client_ip: std::net::IpAddr = "127.0.0.1".parse().unwrap();
        let (hit, _, _, _) = probe_serve(
            &k,
            &req(&[]),
            &ua_cache(),
            t0,
            false,
            || Ok::<_, ()>(client_ip),
            |_| true,
            (),
        )
        .unwrap()
        .unwrap();
        assert_eq!(hit.status(), http::StatusCode::MOVED_PERMANENTLY);
        assert_eq!(
            hit.headers()[http::header::LOCATION],
            "https://canon.test/new-route"
        );
    }

    #[test]
    fn long_lived_page_entry_does_not_block_short_static_reclamation() {
        MEMO.with(|m| m.borrow_mut().clear());
        let (_store, _page_key, lease) = page_lease();
        let t0 = Instant::now();
        let mut k_page = key("/long-page", b"");
        k_page.allow_page_responses = true;
        let mut r_page = http::Response::new(Body::Full(Bytes::from_static(b"<html>page</html>")));
        r_page
            .headers_mut()
            .insert(http::header::AGE, http::HeaderValue::from_static("0"));
        r_page
            .extensions_mut()
            .insert(crate::lscache::PublicResponseMemo {
                key_hash: 999,
                purge_epoch: 0,
                stored_at: t0,
                fresh_until: t0 + Duration::from_secs(30),
                initial_age_secs: 0,
                deadline: t0 + Duration::from_secs(30),
                lease,
            });
        assert!(store_until(
            &k_page,
            Vec::new(),
            &r_page,
            t0,
            t0 + Duration::from_secs(30)
        ));

        let r_static = http::Response::new(Body::Full(Bytes::from_static(b"static")));
        for step in 0..4_200u64 {
            let now = t0 + Duration::from_millis(step * 4);
            let path = format!("/asset-{}.js", step % 256);
            let k_static = key(&path, b"");
            assert!(store_until(
                &k_static,
                Vec::new(),
                &r_static,
                now,
                now + TTL
            ));
        }

        let t_check = t0 + Duration::from_millis(4_200 * 4);
        let client_ip: std::net::IpAddr = "127.0.0.1".parse().unwrap();
        let probed = probe_serve(
            &k_page,
            &req(&[]),
            &ua_cache(),
            t_check,
            false,
            || Ok::<_, ()>(client_ip),
            |_| true,
            (),
        );
        assert!(
            probed.is_some(),
            "live 30s page entry must survive >MAX_QUEUED 1s static refreshes without triggering clear()"
        );
        MEMO.with(|m| m.borrow_mut().clear());
    }
}
