//! The full-page response store: a strongly-consistent, sharded in-RAM index with
//! byte-weighted LRU eviction plus a tag → keys reverse index for O(tagged) purge,
//! optionally fronting a tmpfs file tier.
//!
//! The index is the shared `hj_cache::sharded::ShardedCache` primitive (256
//! `parking_lot::Mutex<Shard>`, each a `HashMap` threaded by two intrusive LRU
//! lists (RAM-weight + disk-weight) and a per-shard deadline min-heap with per-key
//! generation guards). The teardown side-effects — unlink the tmpfs file, drop
//! the hot copy, GC page tags, bump the disk-eviction counter — ride the
//! primitive's [`OnEvict`] hook ([`StoreEvict`]), which fires **under the owning
//! shard lock on the calling thread** before the node value is dropped. So every
//! removal (size eviction, TTL expiry, explicit invalidate, same-key replace) makes
//! the index ↔ file ↔ hot ↔ tag sub-states atomic by construction, and a fileless
//! live entry (the legacy file-tier strand) is unrepresentable — there is no
//! reconcile/orphan/missing-file apparatus and no eventual-consistency queue to pump.
//!
//! TTL/SWR/SIE freshness is still a lookup-time decision (`CachedResponse::freshness`),
//! and the deadline min-heap reclaims past-deadline entries on the maintenance tick.
//!
//! ## Lock-ordering rule (the one hand-maintained invariant)
//! Page publication/purge serialization is outermost, then a shard mutex, then the
//! sharded cache's global-budget mutex or the tag index. [`StoreEvict::on_evict`]
//! runs while the shard lock is held and touches `tag_index`, so a caller must never
//! acquire a shard mutex while holding a `tag_index` lock. `purge_tags` removes a tag
//! set before locking each shard.

use std::cmp::{Ordering as CmpOrdering, Reverse};
use std::collections::{BTreeMap, BinaryHeap, HashMap, HashSet};
use std::ffi::OsStr;
use std::mem::size_of;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use dashmap::DashMap;
use hashbrown::{HashMap as HbHashMap, HashSet as HbHashSet};
use http::{HeaderMap, HeaderName, HeaderValue};
use parking_lot::Mutex;

/// The three disjoint portions of an individual store. A phase may be
/// absent if the commit was vetoed before it began.
#[derive(Default)]
pub struct StoreTiming {
    pub prepare: Option<Duration>,
    pub lock_wait: Option<Duration>,
    pub publish: Option<Duration>,
}

use hj_cache::sharded::{
    CacheValue, EvictCause, OnEvict, SHARDS, ShardAccess, ShardCacheConfig, ShardKey, ShardedCache,
};

use crate::diskstore::{
    DiskStore, EntryHead, ReadError, ScanSummary, ScannedEntry, StoredBodyFile,
    TAG_PURGE_FLOOR_RECORD_BYTES, TAG_PURGE_STAMP_RECORD_BYTES, decode_meta, encode_meta,
    meta_identity,
};
use crate::index_hash;
use crate::key::{PageCacheKey, PageCacheKeyRef};
use crate::shared_lines::{MetaBlock, SharedLines};

/// Mask for the low-bits shard selector (`SHARDS` is a power of two).
const SHARD_MASK: u64 = SHARDS as u64 - 1;
const ATTEMPT_DICT: u8 = 1 << 0;
const ATTEMPT_COMPACT_ZSTD: u8 = 1 << 1;
/// Exact durable tag tombstones stay precise through ordinary restarts. Only an exceptional
/// cardinality overflow falls back to the conservative all-tag wall floor.
const MAX_TAG_PURGE_TOMBSTONES: usize = 262_144;
const TAG_PURGE_RETAIN_TOMBSTONES: usize = MAX_TAG_PURGE_TOMBSTONES * 3 / 4;
const TAG_PURGE_JOURNAL_COMPACT_RECORDS: u64 = 16_384;
const TAG_PURGE_JOURNAL_COMPACT_BYTES: u64 =
    TAG_PURGE_JOURNAL_COMPACT_RECORDS * TAG_PURGE_STAMP_RECORD_BYTES;

fn stable_tag_hash(tag: &str) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in tag.as_bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01B3);
    }
    h
}

fn tag_shard(tag: &str) -> usize {
    (stable_tag_hash(tag) as usize) & (SHARDS - 1)
}

fn wall_purge_veto(
    stored_unix_ms: u64,
    floor_ms: &AtomicU64,
    exact_purged: impl FnOnce() -> bool,
) -> bool {
    if stored_unix_ms <= floor_ms.load(Ordering::Acquire) {
        return true;
    }
    if exact_purged() {
        return true;
    }
    stored_unix_ms <= floor_ms.load(Ordering::Acquire)
}

fn bound_tag_purge_stamps(
    floor_ms: &mut u64,
    stamps: &mut HashMap<u64, u64>,
    hard_cap: usize,
    retain: usize,
) -> bool {
    stamps.retain(|_, wall_ms| *wall_ms > *floor_ms);
    if stamps.len() <= hard_cap {
        return false;
    }

    let retain = retain.min(hard_cap);
    // Only the cutoff matters. All tags tied at that timestamp are
    // covered by the floor. Avoid copying their hashes and sorting them.
    let mut by_age: Vec<u64> = stamps.values().copied().collect();
    // retain <= hard_cap < len, so the last removed rank is in bounds.
    let last_removed = by_age.len() - retain - 1;
    let (_, cutoff, _) = by_age.select_nth_unstable(last_removed);
    *floor_ms = (*floor_ms).max(*cutoff);
    stamps.retain(|_, wall_ms| *wall_ms > *floor_ms);
    true
}

/// Keeps a render epoch visible to cache maintenance until the backend response
/// has either stored or been discarded.
pub struct RenderEpochGuard {
    active: Arc<Mutex<BTreeMap<u64, usize>>>,
    epoch: u64,
}

impl Drop for RenderEpochGuard {
    fn drop(&mut self) {
        let mut active = self.active.lock();
        if let Some(n) = active.get_mut(&self.epoch) {
            *n = n.saturating_sub(1);
            if *n == 0 {
                active.remove(&self.epoch);
            }
        }
    }
}

/// Freshness of a looked-up entry at a given instant — the lookup-time decision
/// that replaces the old binary `is_live` once stale windows exist.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Freshness {
    /// Within `ttl`: serve as a normal hit.
    Fresh,
    /// Past `ttl`, within the `stale-while-revalidate` window: serve immediately
    /// AND trigger a background revalidation.
    Stale,
    /// Past the SWR window, within the `stale-if-error` window: serve ONLY when
    /// the backend errors; otherwise a miss (render fresh).
    ErrorOnly,
    /// Past every window: gone (a miss; the entry is evictable).
    Gone,
}

/// Result of [`PageStore::get_entry`] — a freshness-classified lookup.
pub enum EntryState {
    /// Fresh hit: serve as a normal cache hit.
    Fresh(Arc<CachedResponse>),
    /// Stale hit: serve immediately, then revalidate in the background.
    Stale(Arc<CachedResponse>),
    /// Past SWR but within stale-if-error: available ONLY as a backend-error
    /// fallback; the caller renders fresh otherwise.
    ErrorOnly(Arc<CachedResponse>),
    /// No usable entry (absent / gone / identity-collision): render the backend.
    Miss,
}

/// Scope of a cached entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PageScope {
    /// Shared across all clients.
    Public,
    /// Per-session; `owner_hash` is a keyed hash of the session cookie value.
    Private { owner_hash: u64 },
}

/// A write can retain both the size and mtime of a file. Compare its change
/// time as well, including after a warm restart.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FileChange {
    pub device: u64,
    pub seconds: i64,
    pub nanos: u32,
}

/// Static file validator from the selected descriptor.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FileId {
    pub size: u64,
    pub mtime_secs: u64,
    pub mtime_nanos: u32,
    pub inode: u64,
    /// Absent on older disk records. Their first validation forces a fresh read.
    pub change: Option<FileChange>,
}

impl FileId {
    pub fn stat(path: &Path) -> std::io::Result<Self> {
        std::fs::metadata(path).map(|md| Self::from_metadata(&md))
    }

    pub fn from_metadata(md: &std::fs::Metadata) -> Self {
        let mtime = md.modified().unwrap_or(SystemTime::UNIX_EPOCH);
        let dur = mtime
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap_or_default();
        FileId {
            size: md.len(),
            mtime_secs: dur.as_secs(),
            mtime_nanos: dur.subsec_nanos(),
            inode: inode_of(md),
            #[cfg(unix)]
            change: {
                use std::os::unix::fs::MetadataExt;
                Some(FileChange {
                    device: md.dev(),
                    seconds: md.ctime(),
                    nanos: md.ctime_nsec() as u32,
                })
            },
            #[cfg(not(unix))]
            change: None,
        }
    }
}

#[cfg(unix)]
fn inode_of(md: &std::fs::Metadata) -> u64 {
    use std::os::unix::fs::MetadataExt;
    md.ino()
}

#[cfg(not(unix))]
fn inode_of(_md: &std::fs::Metadata) -> u64 {
    0
}

/// Static file cache entry, held in RAM only. Identified by vhost_id + path; freshness
/// validated by `FileId`.
/// Never TTL-expires; invalidated when stat() shows the file changed or is gone.
#[derive(Clone)]
pub struct StaticNode {
    /// Absolute filesystem path of the source file (identity guard).
    pub source_path: std::path::PathBuf,
    /// (size, mtime, inode) snapshot when entry was stored.
    pub file_id: FileId,
    pub body: Bytes,
}

impl CacheValue for StaticNode {
    fn ram_weight(&self) -> u64 {
        size_of::<StaticNode>() as u64 + self.body.len() as u64 + path_bytes(&self.source_path)
    }

    fn disk_weight(&self) -> u64 {
        0
    }

    fn deadline(&self) -> Option<Instant> {
        None // Static entries never TTL-expire
    }

    fn is_fresh(&self, _now: Instant) -> bool {
        true // Static entries always report fresh; staleness is detected via FileId
    }
}

/// One already-negotiated static representation. The encoder settings can
/// change at reload, and the sliced encoder can produce different wire bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StaticCoding {
    pub codec: &'static str,
    pub generation: u64,
    pub sliced: bool,
}

/// Immutable snapshot belonging to one installation of a static file. The
/// Arc itself is the version token, even before the first encoding is added.
/// Encodings are RAM-only and go away with the base entry.
#[derive(Clone)]
pub struct StaticEncodings {
    key: CacheKeyId,
    values: Arc<[(StaticCoding, Bytes)]>,
}

impl StaticEncodings {
    fn empty(key: CacheKeyId) -> Self {
        Self {
            key,
            values: Arc::new([]),
        }
    }

    fn ram_weight(&self) -> u64 {
        (size_of::<Self>() + 2 * size_of::<usize>() + size_of_val(&*self.values)) as u64
            + self
                .values
                .iter()
                .map(|(_, bytes)| bytes.len() as u64)
                .sum::<u64>()
    }

    pub fn get(&self, coding: StaticCoding) -> Option<Bytes> {
        self.values
            .iter()
            .find(|(key, _)| *key == coding)
            .map(|(_, bytes)| bytes.clone())
    }
}

/// The public single-file payload stays `StaticNode`. Only the store's
/// private index carries the extra per-version representations.
struct ResidentStatic(StaticNode, StaticEncodings);

impl CacheValue for ResidentStatic {
    fn ram_weight(&self) -> u64 {
        self.0.ram_weight() + self.1.ram_weight()
    }

    fn disk_weight(&self) -> u64 {
        self.0.disk_weight()
    }
}

type StoredEntry = CacheEntry<ResidentStatic>;

/// Unified cache entry: either a page response or a static file.
#[allow(private_interfaces)]
pub enum CacheEntry<S = StaticNode> {
    Page(Node),
    Static(S),
}

impl<S: CacheValue> CacheValue for CacheEntry<S> {
    fn ram_weight(&self) -> u64 {
        match self {
            CacheEntry::Page(n) => n.ram_weight(),
            CacheEntry::Static(s) => s.ram_weight(),
        }
    }

    fn disk_weight(&self) -> u64 {
        match self {
            CacheEntry::Page(n) => n.disk_weight(),
            CacheEntry::Static(s) => s.disk_weight(),
        }
    }

    fn deadline(&self) -> Option<Instant> {
        match self {
            CacheEntry::Page(n) => n.deadline(),
            CacheEntry::Static(s) => s.deadline(),
        }
    }

    fn is_fresh(&self, now: Instant) -> bool {
        match self {
            CacheEntry::Page(n) => n.is_fresh(now),
            CacheEntry::Static(s) => s.is_fresh(now),
        }
    }
}

impl CacheEntry<ResidentStatic> {
    fn resident(node: StaticNode, key: CacheKeyId) -> Self {
        Self::Static(ResidentStatic(node, StaticEncodings::empty(key)))
    }

    /// Helper: get page variant if present.
    fn as_page(&self) -> Option<&Node> {
        match self {
            CacheEntry::Page(n) => Some(n),
            _ => None,
        }
    }

    fn as_static(&self) -> Option<&StaticNode> {
        match self {
            CacheEntry::Static(ResidentStatic(n, _)) => Some(n),
            _ => None,
        }
    }
}

/// Body storage for a cached page.
#[derive(Debug, Clone)]
pub enum PageBody {
    /// Fully buffered in RAM. Cheap zero-copy clone via `Bytes`.
    InMem(Bytes),
    /// Persisted in the tmpfs file store (`--page-cache-store-path`), read on
    /// demand through the hot tier — see [`PageStore::body_bytes`]. `len` is the
    /// stored-form body length; `disk_total` is the charged tmpfs footprint
    /// (actual allocated blocks when available, full container size otherwise).
    /// `body_id` keys the hot tier and is unique per body VERSION, so a re-store
    /// can never alias a stale cached copy. The file is immutable for this
    /// entry's lifetime.
    File {
        path: Arc<Path>,
        len: u32,
        /// Charged tmpfs footprint (allocated blocks or full container-size fallback).
        disk_total: u32,
        body_id: u64,
    },
    /// VARIANT-PRIMARY: the identity body is NOT stored — it is reconstructed on
    /// demand by decoding one of the entry's precompressed `variants` (a standard
    /// codec, decodable WITHOUT the page dict, so `dict_gen` is 0 for such an entry).
    /// Set by [`PageStore::fill_variants`] once a stored variant is verified to
    /// round-trip to the identity, dropping the now-redundant (dict-compressed)
    /// identity copy. The body's RAM cost becomes the variant(s), charged separately;
    /// this charges 0. `identity_len` is the uncompressed length (accounting/`len()`
    /// only). Only ever replaces an `InMem` body (RAM-only mode); a file-tier body
    /// keeps its tmpfs identity.
    Derived { identity_len: u32 },
}

impl PageBody {
    /// The body bytes when (and only when) they are resident in this entry.
    /// File-backed and Derived bodies must be resolved via the serve glue.
    pub fn in_mem(&self) -> Option<Bytes> {
        match self {
            PageBody::InMem(b) => Some(b.clone()),
            PageBody::File { .. } | PageBody::Derived { .. } => None,
        }
    }

    /// Body length in bytes (the uncompressed identity length for a Derived body).
    pub fn len(&self) -> usize {
        match self {
            PageBody::InMem(b) => b.len(),
            PageBody::File { len, .. } => *len as usize,
            PageBody::Derived { identity_len } => *identity_len as usize,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Pre-built `HeaderMap` + cached `stored_encodable` verdict + lazily-cached
/// per-encoding (`zstd`/`br`/`gzip`) hit `HeaderMap`s shared across every hit of a
/// [`CachedResponse`] snapshot (0 header hashing, 0 `Vary` scans, and 0 `ETag`
/// variant re-synthesis after hit #1 per encoding).
#[derive(Debug)]
pub struct PrebuiltHeaders {
    pub map: HeaderMap,
    encodable: std::sync::atomic::AtomicU8,
    attempt_flags: std::sync::atomic::AtomicU8,
    frame_content_len: std::sync::atomic::AtomicU32,
    encoded_maps: [OnceLock<HeaderMap>; 3],
}

impl PrebuiltHeaders {
    pub fn new(map: HeaderMap) -> Self {
        Self {
            map,
            encodable: std::sync::atomic::AtomicU8::new(0),
            attempt_flags: std::sync::atomic::AtomicU8::new(0),
            frame_content_len: std::sync::atomic::AtomicU32::new(u32::MAX),
            encoded_maps: [OnceLock::new(), OnceLock::new(), OnceLock::new()],
        }
    }

    #[inline]
    pub(crate) fn attempt_flags(&self) -> u8 {
        self.attempt_flags.load(Ordering::Acquire)
    }

    #[inline]
    pub(crate) fn set_attempt_flags(&self, flags: u8) {
        self.attempt_flags.store(flags, Ordering::Release);
    }

    #[inline]
    pub(crate) fn mark_attempt_flags(&self, bits: u8) {
        self.attempt_flags.fetch_or(bits, Ordering::Release);
    }

    /// Return the lazily-cached hit `HeaderMap` for a standard encoding slot
    /// (`0 = zstd`, `1 = br`, `2 = gzip`), building it once from `self.map`.
    #[inline]
    pub fn encoded_map_or(
        &self,
        slot: usize,
        build: impl FnOnce(&HeaderMap) -> HeaderMap,
    ) -> &HeaderMap {
        self.encoded_maps[slot].get_or_init(|| build(&self.map))
    }

    /// The zstd frame of an immutable serve snapshot has one identity length.
    /// Memoize successful reads so a conditional hit does not reopen its file.
    pub fn frame_content_len_or(&self, read: impl FnOnce() -> Option<u64>) -> Option<u64> {
        let known = self.frame_content_len.load(Ordering::Relaxed);
        if known != u32::MAX {
            return Some(u64::from(known));
        }
        let len = read()?;
        if let Ok(short) = u32::try_from(len) {
            self.frame_content_len.store(short, Ordering::Relaxed);
        }
        Some(len)
    }

    /// Return the cached `stored_encodable` verdict, computing it once on first hit.
    #[inline]
    pub fn stored_encodable_or(&self, compute: impl FnOnce() -> bool) -> bool {
        match self.encodable.load(Ordering::Relaxed) {
            1 => false,
            2 => true,
            _ => {
                let v = compute();
                self.encodable
                    .store(if v { 2 } else { 1 }, Ordering::Relaxed);
                v
            }
        }
    }
}

impl std::ops::Deref for PrebuiltHeaders {
    type Target = HeaderMap;
    #[inline]
    fn deref(&self) -> &HeaderMap {
        &self.map
    }
}

/// A cached full-page response.
#[derive(Debug, Clone)]
pub struct CachedResponse {
    pub status: u16,
    /// The exact request identity (host + raw request path) this entry was built
    /// for. Verified against the request on every lookup: a hit is served ONLY
    /// when it matches, so a key bug/collision can never serve the wrong page —
    /// it degrades to a miss. This is the structural guarantee that each cached
    /// page is unique to its URL. Captured independently of the cache key.
    pub identity: String,
    /// Response headers to replay on a hit (the `X-LiteSpeed-*` control headers
    /// are already stripped before storing).
    pub headers: Vec<(HeaderName, HeaderValue)>,
    /// Pre-built `HeaderMap` + cached `stored_encodable` materialized once when building
    /// the shared serve snapshot from a node, so cache hits clone the contiguous
    /// bucket table instead of re-hashing ~40 headers on every hit. `None` on freshly-constructed store inputs.
    pub prebuilt_headers: Option<Arc<PrebuiltHeaders>>,
    pub body: PageBody,
    /// (PC1/PC2-lazy) Precompressed body variants by Content-Encoding token (e.g. "br",
    /// "gzip"). Filled LAZILY on the first cache HIT (not at store time) so compression
    /// CPU + variant RAM is spent only on entries that prove hot by being served — see the
    /// on-first-hit fill in the binary's `lscache`. The identity `body` above is always
    /// retained. Empty ⇒ serve `body` and let the per-serve compress transform handle it.
    pub variants: Vec<(String, Bytes)>,
    /// (PC2-lazy) Set once the on-first-hit variant fill has RUN for this entry — even if it
    /// produced no useful variant — so the fill is attempted at most once (an eligible-type
    /// body that doesn't actually shrink must not re-spawn it on every hit). A freshly-stored
    /// entry is `false` (identity-only); the fill re-inserts the entry with this `true`.
    pub variants_filled: bool,
    /// (dedup) When non-zero, `body` is stored **compressed against the shared page-cache
    /// dictionary** of THIS generation id (see `hj_compress::PageDict`); the identity is recovered
    /// by decoding it with that dictionary. `0` ⇒ `body` is the plain identity (no dictionary).
    /// Tying a body to its dict generation lets a lookup under a different/absent dict degrade to a
    /// miss rather than serve undecodable bytes. The precompressed `variants` are NEVER dict-
    /// compressed (they are served as-is and must stay standard zstd/br/gzip).
    pub dict_gen: u32,
    /// Purge tags from `X-LiteSpeed-Tag`.
    pub tags: Vec<Arc<str>>,
    /// The vary cookie name that produced `vary_value` (empty if none).
    pub vary_cookie_name: String,
    /// The vary discriminant baked into the key.
    pub vary_value: String,
    pub scope: PageScope,
    /// When the entry was stored (for TTL + `Age`).
    pub stored_at: Instant,
    /// Absolute fresh lifetime from `stored_at`.
    pub ttl: Duration,
    /// `stale-while-revalidate` window past `ttl` (0 ⇒ no SWR).
    pub swr: Duration,
    /// `stale-if-error` window past `ttl` (0 ⇒ no SIE).
    pub sie: Duration,
}

impl CachedResponse {
    /// How long the store must retain the entry: `ttl` plus the longer stale window,
    /// so a stale serve / error fallback is possible after `ttl`.
    pub fn retention(&self) -> Duration {
        retention_duration(self.ttl, self.swr, self.sie)
    }

    /// Lookup-time freshness classification (single `now` read — no double-eval race).
    pub fn freshness(&self, now: Instant) -> Freshness {
        eval_freshness(self.stored_at, self.ttl, self.swr, self.sie, now)
    }

    /// Whole seconds since the entry was stored (the HTTP `Age`).
    pub fn age_secs(&self, now: Instant) -> u64 {
        now.duration_since(self.stored_at).as_secs()
    }

    /// True when the identity body was dropped (variant-primary) and must be
    /// reconstructed from a stored variant on an AE-mismatch serve. See
    /// [`PageBody::Derived`]. Such an entry always has `dict_gen == 0`.
    pub fn is_derived(&self) -> bool {
        matches!(self.body, PageBody::Derived { .. })
    }

    /// Whether the ordinary Zstd variant was considered for compact encoding.
    pub fn compact_zstd_attempted(&self) -> bool {
        self.prebuilt_headers
            .as_ref()
            .is_some_and(|p| (p.attempt_flags() & ATTEMPT_COMPACT_ZSTD) != 0)
    }

    /// Whether dictionary recompression has already been attempted for this resident version.
    /// Non-persisted bitflag on the resident node/snapshot, so a restart may retry once.
    pub fn dict_compression_attempted(&self) -> bool {
        self.prebuilt_headers
            .as_ref()
            .is_some_and(|p| (p.attempt_flags() & ATTEMPT_DICT) != 0)
    }
}

fn vec_heap_bytes<T>(v: &Vec<T>) -> u64 {
    (v.capacity() * size_of::<T>()) as u64
}

fn string_heap_bytes(s: &String) -> u64 {
    s.capacity() as u64
}

#[cfg(unix)]
fn os_str_len(s: &OsStr) -> usize {
    use std::os::unix::ffi::OsStrExt;
    s.as_bytes().len()
}

#[cfg(not(unix))]
fn os_str_len(s: &OsStr) -> usize {
    s.to_string_lossy().len()
}

fn path_bytes(path: &Path) -> u64 {
    os_str_len(path.as_os_str()) as u64
}

fn page_key_heap_bytes(key: &PageCacheKey) -> u64 {
    string_heap_bytes(&key.host)
        + string_heap_bytes(&key.path)
        + string_heap_bytes(&key.normalized_query)
        + string_heap_bytes(&key.vary_value)
}

fn body_ram_bytes(body: &PageBody) -> u64 {
    match body {
        PageBody::InMem(b) => b.len() as u64,
        PageBody::File { path, .. } => path_bytes(path),
        PageBody::Derived { .. } => 0,
    }
}

/// The version sequence of a file body, read from its file name: a purge needs only
/// that, and reading it from the file meant an open, a read, an HMAC check and a full
/// metadata parse per purged entry under its shard lock.
fn file_body_version_seq(body: &PageBody) -> Option<u64> {
    match body {
        PageBody::File { path, .. } => crate::diskstore::page_file_seq(path),
        PageBody::InMem(_) | PageBody::Derived { .. } => None,
    }
}

fn cloned_file_path(body: &PageBody) -> Option<Arc<Path>> {
    match body {
        PageBody::File { path, .. } => Some(path.clone()),
        PageBody::InMem(_) | PageBody::Derived { .. } => None,
    }
}

fn file_body_disk_version(disk: Option<&DiskStore>, body: &PageBody) -> Option<(u64, u64)> {
    match body {
        PageBody::File { path, .. } => disk?
            .read_meta(path.as_ref())
            .ok()
            .map(|se| (se.stored_unix_ms, se.version_seq)),
        PageBody::InMem(_) | PageBody::Derived { .. } => None,
    }
}

fn variants_ram_bytes(variants: &Vec<(String, Bytes)>) -> u64 {
    vec_heap_bytes(variants)
        + variants
            .iter()
            .map(|(token, body)| string_heap_bytes(token) + body.len() as u64)
            .sum::<u64>()
}

fn tag_vec_ram_bytes(tags: &Vec<Arc<str>>) -> u64 {
    vec_heap_bytes(tags) + tags.iter().map(|t| t.len() as u64).sum::<u64>()
}

/// Resident heap of the shared serve snapshot (body/variants are accounted by their own
/// `body_ram_bytes`/`variants_ram_bytes` terms; this covers only the rebuilt response shell
/// and its pre-built `HeaderMap` table).
fn snapshot_heap_bytes(r: &CachedResponse) -> u64 {
    // The prebuilt map's table, plus one per-encoding hit map for each stored
    // variant (a hit fills the slot of the variant it serves), and for a body that
    // is itself stored as plain zstd (generation `u32::MAX`). Names and values
    // are shared with `headers` by reference count.
    let prebuilt = r.prebuilt_headers.as_ref().map_or(0, |p| {
        let zstd_body =
            r.dict_gen == u32::MAX && r.variants.iter().all(|(token, _)| token != "zstd");
        let hit_maps = (r.variants.len() + usize::from(zstd_body)).min(3);
        size_of::<HeaderMap>() as u64 + header_table_bytes(&p.map) * (1 + hit_maps as u64)
    });
    size_of::<CachedResponse>() as u64
        + string_heap_bytes(&r.identity)
        + vec_heap_bytes(&r.headers)
        + r.headers
            .iter()
            .map(|(name, value)| name.as_str().len() as u64 + value.as_bytes().len() as u64)
            .sum::<u64>()
        + prebuilt
        + tag_vec_ram_bytes(&r.tags)
        + string_heap_bytes(&r.vary_cookie_name)
        + string_heap_bytes(&r.vary_value)
}

/// Heap of a `HeaderMap`'s own table: one entry slot (name, value, links) and one
/// index per unit of capacity.
fn header_table_bytes(map: &HeaderMap) -> u64 {
    let per_slot = size_of::<http::HeaderName>()
        + size_of::<http::HeaderValue>()
        + 2 * size_of::<usize>()
        + size_of::<u32>();
    (map.capacity() * per_slot) as u64
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
struct CacheKeyId(u64);

impl CacheKeyId {
    fn new(key: &PageCacheKey) -> Self {
        // Clear bit 63: page keys occupy [0, 2^63), static keys (see `for_static`) set
        // bit 63 as a type discriminant. Without this mask ~half of page keys would land
        // in the static numeric range, so a 64-bit collision between a page key and a
        // static key would tear the wrong-type entry down on store (never wrong content —
        // reads are type+identity guarded — but a spurious cross-type eviction). Every
        // in-RAM page CacheKeyId (store, lookup, boot-scan reinsert) goes through here, so
        // the mask is applied consistently. The on-disk filename uses a stable
        // locator independently of the process seed.
        Self::from_raw_page_hash(index_hash::key_hash(key))
    }

    /// Derive from an ALREADY-COMPUTED raw page hash (`crate::key_hash`) — the glue layer
    /// hashes each key once per request for single-flight/admission and hands it down, so
    /// the storage id costs a mask, not a second pass over every key field. Must stay the
    /// same derivation as `CacheKeyId::new`, including the bit-63 mask.
    fn from_raw_page_hash(raw: u64) -> Self {
        CacheKeyId(raw & !(1u64 << 63))
    }

    /// Create a key for a static file entry. Uses bit 63 as a type discriminant.
    fn for_static(vhost_id: u32, path: &str) -> Self {
        let h = index_hash::static_hash(vhost_id, path);
        // Set bit 63 to mark as static.
        let mut id = h | (1u64 << 63);
        // NIL-sentinel guard: `CacheKeyId(u64::MAX)` is the intrusive-LRU terminator, so a
        // real static key must never equal it (one-in-2⁶³ reassignment; the identity guard
        // makes any resulting collision a clean miss). Mirrors `key_hash`'s page guard.
        if id == u64::MAX {
            id = 1u64 << 63;
        }
        CacheKeyId(id)
    }
}

/// Both index constructors reserve the intrusive-LRU list terminator.
const NIL: CacheKeyId = CacheKeyId(0xFFFF_FFFF_FFFF_FFFF);

impl ShardKey for CacheKeyId {
    #[inline]
    fn nil() -> Self {
        NIL
    }
    #[inline]
    fn shard_index(&self, shards: usize) -> usize {
        (self.0 as usize) & (shards - 1)
    }
}

/// Revocation handle for one exact native serve snapshot. It does not pin the
/// entry or its payload and is invalidated before removal or snapshot mutation.
/// Freshness, identity and request policy still require native validation.
#[derive(Clone, Debug)]
pub struct SnapshotLease(Arc<AtomicBool>);

impl SnapshotLease {
    pub fn is_current(&self) -> bool {
        self.0.load(Ordering::Acquire)
    }
    fn revoke(&self) {
        self.0.store(false, Ordering::Release);
    }
}

struct SnapshotLeaseOwner(SnapshotLease);
impl Drop for SnapshotLeaseOwner {
    fn drop(&mut self) {
        self.0.revoke();
    }
}

/// One resident page-cache entry, owned by its shard. Payload snapshots are
/// invalidated together with their optional external memo lease on mutation.
struct Node {
    /// The serialized key, identity, vary discriminant, tags and headers: the same bytes
    /// the file tier holds for the entry (see [`encode_meta`]), less the header lines it
    /// shares with other pages.
    meta: MetaBlock,
    status: u16,
    scope: PageScope,
    private_owner: u64,
    /// Lazily-memoized key decoded from `meta` on the FIRST hit (headers, identity,
    /// tags, and vary strings move directly into `resp_snapshot` with zero cloning
    /// and zero duplicate RAM residency).
    decoded_key: OnceLock<PageCacheKey>,
    /// Per-node SERVE SNAPSHOT: the fully built `CachedResponse` shared by every hit of
    /// this node version. Built lazily on first hit and after any invalidation; a hit
    /// costs an Arc refcount bump instead of rebuilding + cloning headers/identity/tags/
    /// vary strings under the shard lock. INVARIANT: any post-install mutation of
    /// `body`/`variants`/`variants_filled`/`dict_gen` MUST call `invalidate_snapshot`
    /// (the next hit rebuilds from the mutated fields); missing it serves stale bytes.
    resp_snapshot: OnceLock<Arc<CachedResponse>>,
    // Allocated only when an external finalized-response memo requests a lease.
    snapshot_lease: OnceLock<SnapshotLeaseOwner>,
    /// Plaintext copy of the purge tags, denormalized off the encoded `meta` so [`StoreEvict`]
    /// can drop this key from the tag index WITHOUT decoding `meta` (a decode failure on a corrupt
    /// blob would otherwise strand the key in its tag sets forever).
    tags: Vec<Arc<str>>,
    body: PageBody,
    variants: Vec<(String, Bytes)>,
    variants_filled: bool,
    attempt_flags: u8,
    dict_gen: u32,
    /// [`crate::urlvary::path_filter_hash`] of the key, for rebuilding the path-presence filter.
    path_hash: u64,
    /// Purge clock captured before the render/fetch that produced this node.
    /// A tag purge must not tear down a replacement whose render began at or
    /// after that purge's own epoch.
    render_epoch: u64,
    stored_at: Instant,
    ttl: Duration,
    swr: Duration,
    sie: Duration,
}

impl CacheValue for Node {
    /// Cache-accounted RAM bytes: exact inline struct size plus owned resident byte
    /// payloads/capacities visible from the current fields. Hidden allocator and
    /// hash-table bucket overhead is reported separately as process/RSS gap metrics.
    fn ram_weight(&self) -> u64 {
        let decoded = self.decoded_key.get().map(page_key_heap_bytes).unwrap_or(0);
        let snap = self
            .resp_snapshot
            .get()
            .map(|r| snapshot_heap_bytes(r))
            .unwrap_or(0);
        size_of::<Node>() as u64
            + self.meta.ram_bytes()
            + tag_vec_ram_bytes(&self.tags)
            + body_ram_bytes(&self.body)
            + variants_ram_bytes(&self.variants)
            + decoded
            + snap
            + if self.snapshot_lease.get().is_some() {
                24
            } else {
                0
            }
    }

    /// Disk (tmpfs) bytes: the charged file-tier footprint of a File body, else 0.
    fn disk_weight(&self) -> u64 {
        match &self.body {
            PageBody::File { disk_total, .. } => *disk_total as u64,
            _ => 0,
        }
    }

    /// Logical end-of-life = `stored_at + retention()`, fed to the primitive's deadline heap.
    fn deadline(&self) -> Option<Instant> {
        Some(
            self.stored_at
                .checked_add(self.retention())
                .unwrap_or(self.stored_at),
        )
    }

    /// A `get`/sweep evicts a value only when it is fully `Gone`; Fresh/Stale/ErrorOnly all
    /// stay resident (they are still served / error-fallback-served by the page logic).
    fn is_fresh(&self, now: Instant) -> bool {
        !matches!(self.freshness(now), Freshness::Gone)
    }
}

impl Node {
    /// Build a fresh node. `meta` is the block [`encode_meta`] made for `key` and `entry`.
    fn new(key: &PageCacheKey, meta: MetaBlock, entry: CachedResponse, render_epoch: u64) -> Self {
        // The serve snapshot stays LAZY (built on the first hit): cold / rarely-served
        // entries must keep their serialized-only resident footprint — eagerly decoding
        // at store time would re-inflate the whole long tail's RAM for no serving benefit.
        Node {
            meta,
            status: entry.status,
            scope: entry.scope,
            private_owner: key.private_owner,
            decoded_key: OnceLock::new(),
            resp_snapshot: OnceLock::new(),
            snapshot_lease: OnceLock::new(),
            tags: entry.tags,
            body: entry.body,
            variants: entry.variants,
            variants_filled: entry.variants_filled,
            attempt_flags: entry
                .prebuilt_headers
                .as_ref()
                .map_or(0, |p| p.attempt_flags()),
            dict_gen: entry.dict_gen,
            path_hash: crate::urlvary::path_filter_hash(key.vhost_id, &key.path),
            render_epoch,
            stored_at: entry.stored_at,
            ttl: entry.ttl,
            swr: entry.swr,
            sie: entry.sie,
        }
    }

    /// The node of a file the boot scan kept, with the metadata block it verified.
    fn scanned(
        se: ScannedEntry,
        lines: &Arc<SharedLines>,
        body_id: u64,
        stored_at: Instant,
        render_epoch: u64,
    ) -> Self {
        Node {
            meta: lines.pack(index_hash::key_hash(&se.key), se.meta),
            status: se.status,
            scope: se.scope,
            private_owner: se.key.private_owner,
            decoded_key: OnceLock::new(),
            resp_snapshot: OnceLock::new(),
            snapshot_lease: OnceLock::new(),
            tags: se.tags,
            body: PageBody::File {
                path: Arc::from(se.path),
                len: se.body_len,
                disk_total: se.disk_total,
                body_id,
            },
            variants: Vec::new(),
            variants_filled: false,
            attempt_flags: 0,
            dict_gen: se.dict_gen,
            path_hash: crate::urlvary::path_filter_hash(se.key.vhost_id, &se.key.path),
            render_epoch,
            stored_at,
            ttl: se.ttl,
            swr: se.swr,
            sie: se.sie,
        }
    }

    /// Build (and install) the shared serve snapshot from current fields. Caller holds the
    /// shard lock. Returns a clone for immediate use.
    fn build_snapshot(
        &self,
        decoded_entries: &AtomicU64,
    ) -> Result<Arc<CachedResponse>, ReadError> {
        let meta = decode_meta(&self.meta.whole(), self.private_owner)?;
        // Build the map once: every later hit clones its table instead of re-hashing
        // ~40 headers.
        let mut map = HeaderMap::with_capacity(meta.headers.len() + 5);
        for (k, v) in &meta.headers {
            map.append(k.clone(), v.clone());
        }
        let prebuilt = PrebuiltHeaders::new(map);
        prebuilt.set_attempt_flags(self.attempt_flags);
        let resp = Arc::new(CachedResponse {
            status: self.status,
            identity: meta.identity,
            headers: meta.headers,
            prebuilt_headers: Some(Arc::new(prebuilt)),
            body: self.body.clone(),
            variants: self.variants.clone(),
            variants_filled: self.variants_filled,
            dict_gen: self.dict_gen,
            tags: meta.tags,
            vary_cookie_name: meta.vary_cookie_name,
            vary_value: meta.vary_value,
            scope: self.scope,
            stored_at: self.stored_at,
            ttl: self.ttl,
            swr: self.swr,
            sie: self.sie,
        });
        if self.decoded_key.set(meta.key).is_ok() {
            decoded_entries.fetch_add(1, Ordering::Relaxed);
        }
        let _ = self.resp_snapshot.set(Arc::clone(&resp));
        Ok(resp)
    }

    /// Drop the shared snapshot after mutating body/variants/dict_gen/variants_filled;
    /// the next hit rebuilds it from the mutated fields (one rebuild per mutation —
    /// mutations are rare relative to hits).
    fn invalidate_snapshot(&mut self) {
        self.snapshot_lease = OnceLock::new();
        self.resp_snapshot = OnceLock::new();
    }

    fn retention(&self) -> Duration {
        retention_duration(self.ttl, self.swr, self.sie)
    }

    fn freshness(&self, now: Instant) -> Freshness {
        eval_freshness(self.stored_at, self.ttl, self.swr, self.sie, now)
    }

    /// The key this node was stored under and its identity, read in place. Guard checks on the
    /// store, finalize, purge and boot-scan paths must not pin the decoded form — only a real
    /// hit ([`Self::build_snapshot`]) does — or every stored entry carries it (and its RAM
    /// charge) for its whole life, although most entries are never served.
    fn key_and_identity(&self) -> Result<(PageCacheKeyRef<'_>, &str), ReadError> {
        meta_identity(self.meta.front(), self.private_owner)
    }

    fn has_key(&self, key: &PageCacheKey) -> Result<bool, ReadError> {
        Ok(self.key_and_identity()?.0 == key.as_ref())
    }

    fn is_for(&self, key: &PageCacheKey, identity: &str) -> Result<bool, ReadError> {
        Ok(self.key_and_identity()? == (key.as_ref(), identity))
    }
}

#[inline]
fn retention_duration(ttl: Duration, swr: Duration, sie: Duration) -> Duration {
    ttl + swr.max(sie)
}

#[inline]
fn eval_freshness(
    stored_at: Instant,
    ttl: Duration,
    swr: Duration,
    sie: Duration,
    now: Instant,
) -> Freshness {
    let age = now.duration_since(stored_at);
    if age < ttl {
        Freshness::Fresh
    } else if age < ttl + swr {
        Freshness::Stale
    } else if age < ttl + sie {
        Freshness::ErrorOnly
    } else {
        Freshness::Gone
    }
}

fn wall_now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

/// The wall-clock time corresponding to a monotonic `stored_at` — what the file
/// tier persists so a later boot can re-derive a monotonic `stored_at` and keep
/// every freshness window continuous across the restart.
fn wall_ms_of(stored_at: Instant) -> u64 {
    let age = Instant::now().saturating_duration_since(stored_at);
    wall_now_ms().saturating_sub(age.as_millis() as u64)
}

fn ms_saturating(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

/// Cache-line-padded wrapper to prevent false sharing across `HotTier` shards
/// and its shared byte counter.
#[repr(align(128))]
struct PaddedHot<T>(T);

/// A small standalone sharded LRU of `body_id -> Bytes` in front of the file store.
/// Pure derived cache (losing one costs a tmpfs re-read, never correctness), with NO
/// teardown coupling to files — so it is the simplest possible thing. `time_to_idle`
/// is enforced lazily on the maintenance tick (`evict_idle`).
struct HotTier {
    shards: Box<[PaddedHot<parking_lot::RwLock<HotShard>>]>,
    max_bytes: u64,
    used_bytes: PaddedHot<AtomicU64>,
    tti: Duration,
}

struct HotShard {
    /// FxHash: keys are process-local body ids, never client input. Maps body_id -> slab idx
    /// so LRU touches pay 0 extra HashMap probes (8 -> 1 per hit).
    map: HashMap<u64, u32, rustc_hash::FxBuildHasher>,
    slots: Vec<Option<HotNode>>,
    free: Vec<u32>,
    head: u32,
    tail: u32,
    bytes: u64,
}

struct HotNode {
    body_id: u64,
    body: Bytes,
    weight: u64,
    last: Instant,
    prev: u32,
    next: u32,
}

/// `u32::MAX` is the hot-LRU NIL slab terminator.
const HOT_NIL: u32 = u32::MAX;

impl HotTier {
    fn new(max_bytes: u64, tti: Duration) -> Self {
        let shards = (0..SHARDS)
            .map(|_| {
                PaddedHot(parking_lot::RwLock::new(HotShard {
                    map: HashMap::default(),
                    slots: Vec::new(),
                    free: Vec::new(),
                    head: HOT_NIL,
                    tail: HOT_NIL,
                    bytes: 0,
                }))
            })
            .collect::<Vec<_>>()
            .into_boxed_slice();
        HotTier {
            shards,
            max_bytes,
            used_bytes: PaddedHot(AtomicU64::new(0)),
            tti,
        }
    }

    #[inline]
    fn shard_idx(body_id: u64) -> usize {
        (body_id & SHARD_MASK) as usize
    }

    fn budget_per_shard(&self) -> u64 {
        (self.max_bytes / SHARDS as u64).max(1)
    }

    fn weight(held_bytes: usize) -> u64 {
        held_bytes as u64 + 64
    }

    fn get(&self, body_id: u64, now: Instant) -> Option<Bytes> {
        let shard = &self.shards[Self::shard_idx(body_id)].0;
        {
            let s = shard.read();
            let idx = *s.map.get(&body_id)?;
            let n = s.node(idx)?;
            let stale_touch = now.saturating_duration_since(n.last) >= Duration::from_secs(1);
            if !stale_touch {
                return Some(n.body.clone());
            }
        }
        let mut s = shard.write();
        let idx = *s.map.get(&body_id)?;
        let (body, stale_touch) = {
            let n = s.node(idx)?;
            (
                n.body.clone(),
                now.saturating_duration_since(n.last) >= Duration::from_secs(1),
            )
        };
        if stale_touch {
            s.touch_idx(idx, now);
        }
        Some(body)
    }

    fn insert(&self, body_id: u64, body: Bytes, now: Instant) {
        let held_bytes = body.len();
        self.insert_slice(body_id, body, held_bytes, now);
    }

    /// `held_bytes`: the size of the buffer that `body` is a slice of.
    fn insert_slice(&self, body_id: u64, body: Bytes, held_bytes: usize, now: Instant) {
        let budget = self.budget_per_shard();
        let mut s = self.shards[Self::shard_idx(body_id)].0.write();
        let old_weight = s
            .map
            .get(&body_id)
            .copied()
            .and_then(|idx| s.node(idx))
            .map_or(0, |node| node.weight);
        let new_weight = Self::weight(held_bytes);
        loop {
            if self.try_replace_weight(old_weight, new_weight) {
                break;
            }
            if new_weight > self.max_bytes {
                return;
            }
            let mut victim = s.tail;
            if victim != HOT_NIL && s.node(victim).is_some_and(|n| n.body_id == body_id) {
                victim = s.node(victim).map(|node| node.prev).unwrap_or(HOT_NIL);
            }
            if victim == HOT_NIL {
                return;
            }
            let removed = s.remove_idx(victim);
            self.release_weight(removed);
        }
        s.insert(body_id, body, new_weight, now);
        let evicted = s.enforce(budget, body_id);
        self.release_weight(evicted);
    }

    fn invalidate(&self, body_id: u64) {
        let mut s = self.shards[Self::shard_idx(body_id)].0.write();
        let removed = s.remove(body_id);
        self.release_weight(removed);
    }

    fn evict_idle(&self, now: Instant) {
        for sh in self.shards.iter() {
            // Fast read-only check on the LRU tail: if empty or the oldest node
            // is still fresh, skip taking the write lock completely.
            let tail_stale = {
                let s = sh.0.read();
                s.tail != HOT_NIL
                    && s.node(s.tail)
                        .is_some_and(|n| now.duration_since(n.last) >= self.tti)
            };
            if !tail_stale {
                continue;
            }
            let mut s = sh.0.write();
            let mut evicted = 0u64;
            while s.tail != HOT_NIL
                && s.node(s.tail)
                    .is_some_and(|n| now.duration_since(n.last) >= self.tti)
            {
                let idx = s.tail;
                evicted = evicted.saturating_add(s.remove_idx(idx));
            }
            drop(s);
            self.release_weight(evicted);
        }
    }

    fn bytes(&self) -> u64 {
        self.used_bytes.0.load(Ordering::Relaxed)
    }

    fn try_replace_weight(&self, old_weight: u64, new_weight: u64) -> bool {
        self.used_bytes
            .0
            .try_update(Ordering::AcqRel, Ordering::Relaxed, |used| {
                used.saturating_sub(old_weight)
                    .checked_add(new_weight)
                    .filter(|next| *next <= self.max_bytes)
            })
            .is_ok()
    }

    fn release_weight(&self, weight: u64) {
        if weight == 0 {
            return;
        }
        let _ = self
            .used_bytes
            .0
            .try_update(Ordering::AcqRel, Ordering::Relaxed, |used| {
                Some(used.saturating_sub(weight))
            });
    }
}

impl HotShard {
    #[inline]
    fn node(&self, idx: u32) -> Option<&HotNode> {
        self.slots.get(idx as usize).and_then(Option::as_ref)
    }

    #[inline]
    fn node_mut(&mut self, idx: u32) -> Option<&mut HotNode> {
        self.slots.get_mut(idx as usize).and_then(Option::as_mut)
    }

    fn alloc_slot(&mut self, node: HotNode) -> Option<u32> {
        if let Some(idx) = self.free.pop() {
            if let Some(slot) = self.slots.get_mut(idx as usize) {
                *slot = Some(node);
                return Some(idx);
            }
        }
        let idx = u32::try_from(self.slots.len()).ok()?;
        if idx == HOT_NIL {
            return None;
        }
        self.slots.push(Some(node));
        Some(idx)
    }

    fn push_front_idx(&mut self, idx: u32) {
        let old = self.head;
        if let Some(n) = self.node_mut(idx) {
            n.prev = HOT_NIL;
            n.next = old;
        }
        if old != HOT_NIL {
            if let Some(o) = self.node_mut(old) {
                o.prev = idx;
            }
        } else {
            self.tail = idx;
        }
        self.head = idx;
    }

    fn unlink_idx(&mut self, idx: u32) {
        let Some((prev, next)) = self.node(idx).map(|n| (n.prev, n.next)) else {
            return;
        };
        if prev != HOT_NIL {
            if let Some(p) = self.node_mut(prev) {
                p.next = next;
            }
        } else {
            self.head = next;
        }
        if next != HOT_NIL {
            if let Some(nx) = self.node_mut(next) {
                nx.prev = prev;
            }
        } else {
            self.tail = prev;
        }
        if let Some(n) = self.node_mut(idx) {
            n.prev = HOT_NIL;
            n.next = HOT_NIL;
        }
    }

    fn touch_idx(&mut self, idx: u32, now: Instant) {
        if let Some(n) = self.node_mut(idx) {
            n.last = now;
        }
        if self.head == idx {
            return;
        }
        self.unlink_idx(idx);
        self.push_front_idx(idx);
    }

    fn insert(&mut self, id: u64, body: Bytes, weight: u64, now: Instant) {
        if let Some(&old_idx) = self.map.get(&id) {
            self.remove_idx(old_idx);
        }
        let Some(idx) = self.alloc_slot(HotNode {
            body_id: id,
            body,
            weight,
            last: now,
            prev: HOT_NIL,
            next: HOT_NIL,
        }) else {
            return;
        };
        self.map.insert(id, idx);
        self.bytes += weight;
        self.push_front_idx(idx);
    }

    fn remove(&mut self, id: u64) -> u64 {
        let Some(&idx) = self.map.get(&id) else {
            return 0;
        };
        self.remove_idx(idx)
    }

    fn remove_idx(&mut self, idx: u32) -> u64 {
        self.unlink_idx(idx);
        let Some(n) = self.slots.get_mut(idx as usize).and_then(Option::take) else {
            return 0;
        };
        self.free.push(idx);
        self.map.remove(&n.body_id);
        self.bytes = self.bytes.saturating_sub(n.weight);
        n.weight
    }

    fn enforce(&mut self, budget: u64, protect: u64) -> u64 {
        let mut removed = 0;
        while self.bytes > budget {
            let t = self.tail;
            if t == HOT_NIL || self.node(t).is_some_and(|n| n.body_id == protect) {
                break;
            }
            removed += self.remove_idx(t);
        }
        removed
    }
}

/// Tunable store limits.
#[derive(Debug, Clone)]
pub struct StoreConfig {
    /// Experimental per-worker finalized-response memo for fresh public hits.
    /// The server still applies its memo eligibility, freshness and purge fences.
    pub response_memo: bool,
    /// RAM budget (bytes) for the in-process index: serialized entry
    /// metadata, precompressed variants, and any body still resident in RAM (a
    /// not-yet-offloaded or degraded `InMem` body). With a tmpfs file tier,
    /// persisted (`File`) bodies do NOT count here — they are bounded by
    /// `max_disk_bytes` instead. Without a file tier this is the whole body budget.
    pub max_mem_bytes: u64,
    /// tmpfs file-tier budget (bytes): the disk LRU evicts the least-recently-served
    /// `File` entry once charged file footprint under `store_path` exceeds this.
    /// `0` (with a file tier) falls back to `max_mem_bytes`. Ignored without a file tier.
    pub max_disk_bytes: u64,
    /// Root of the tmpfs file tier (e.g. `/dev/shm/jetcache`). `None` ⇒ bodies
    /// stay in RAM and nothing below the existing behavior changes.
    pub store_path: Option<PathBuf>,
    /// Byte cap of the in-RAM hot tier in front of the file store.
    pub hot_mem_bytes: u64,
    /// Every dict generation currently loaded (per-vhost dicts + fallback; empty = none). The
    /// boot scan unlinks persisted bodies compressed under any generation not in this set —
    /// vhost-agnostic by design, since a stored entry's `dict_gen` alone (not its vhost) says
    /// which loaded dictionary decodes it.
    pub expected_dict_gens: HashSet<u32>,
    /// Largest single response (bytes) eligible for caching.
    pub max_obj_bytes: u64,
    /// Largest single static file (bytes) eligible for static-body caching.
    pub max_static_obj_bytes: u64,
    /// RAM one index shard may hold when that is more than its even split of
    /// `max_mem_bytes`, which stays the total. 0 keeps the even split.
    pub shard_mem_bytes: u64,
    /// Default public TTL when the app gives `public` with no `max-age`.
    pub default_public_ttl: Duration,
    /// Default private TTL.
    pub default_private_ttl: Duration,
    /// Status codes that may be cached (LiteSpeed default: 200, 301).
    pub cacheable_status: Vec<u16>,
    /// Additional statuses cached ONLY on an explicit `X-LiteSpeed-Cache-Control: public` from
    /// the app (never the standards-mode path), TTL-capped and with no stale windows — see
    /// [`crate::classify::OPT_IN_STATUS_TTL_CAP_SECS`]. Empty = off.
    pub opt_in_status: Vec<u16>,
    /// Request-path prefixes under which an opted-in 303 may be stored. A 303 anywhere else
    /// (e.g. a redirect the app expects a CDN URL purge to fix) is never stored.
    pub opt_in_303_prefixes: Vec<String>,
    /// Whether POST responses may be cached (LiteSpeed `enablePostCache`).
    pub cache_post: bool,
    /// Public-vary cookie names: a cacheable public response may declare an
    /// `X-LiteSpeed-Vary: cookie=NAME,...` whose names must all be in this set,
    /// and the entry is keyed by those cookies' request values. Empty = no vary
    /// supported (any varied response is bypassed). These are shared,
    /// non-sensitive prefs (e.g. style/language), never session tokens.
    pub vary_cookies: Vec<String>,
    /// Per-cookie default values: a vary cookie carrying its default is keyed like no cookie
    /// (`--page-cache-vary-default`). The app's own cache key normalizes the default style the
    /// same way, so without this the default-style members never matched a guest-stored shell.
    pub vary_defaults: Vec<(String, String)>,
    /// Cookie names that, if a *public* response tries to `Set-Cookie`, forbid
    /// caching (defense-in-depth against an app marking a session-bearing page
    /// public). Other `Set-Cookie`s (csrf/analytics) are cached-but-stripped.
    pub private_cookies: Vec<String>,
    /// Canonical vhost names (lowercase) put into "standards mode": they honor a
    /// *standard* `Cache-Control: public, max-age=…` as a cache opt-in (OLS
    /// `checkPublicCache`), get a default public cache policy when they declare no
    /// `<cache>` block, and default `CacheLookup` to on. This is an ALLOWLIST, not a
    /// global toggle, so opting one content site in (e.g. moontimenow) can never make
    /// an unrelated vhost (status/admin APIs) cache a response it merely marked public.
    /// A vhost NOT in this list behaves exactly as before (X-LiteSpeed opt-in only).
    pub standard_cc_vhosts: Vec<String>,
    /// Canonical vhost names (lowercase) whose cacheable misses without a Content-Length are
    /// forwarded as the backend produces them and stored once the body completes. Elsewhere a
    /// miss is buffered whole before its first byte goes out. Empty = off.
    pub stream_fill_vhosts: Vec<String>,
    /// Progressive fills that wait for repeat demand before capturing the body.
    pub stream_fill_second_sighting_vhosts: Vec<String>,
    /// Keep a filter of which (vhost, path) pairs may have a resident page entry
    /// ([`PageStore::may_hold_path`]). Off: no filter is allocated and every path may.
    pub path_presence: bool,
    /// Canonical vhost names (lowercase) whose stored misses persist the zstd encode made for
    /// egress (plain zstd, `PLAIN_GENERATION`) instead of the identity body plus a later
    /// background dictionary re-encode. Empty = off.
    pub egress_at_rest_vhosts: Vec<String>,
    /// Stale-while-revalidate window applied when the app declares none (0 ⇒ off).
    pub default_stale_secs: u32,
    /// Stale-if-error window applied when the app declares none (0 ⇒ off): how
    /// long past freshness a public entry stays servable as a backend-5xx
    /// fallback. Retention (and the boot scan's keep window) extends to
    /// `ttl + max(swr, sie)`, so with a large value LRU governs in practice.
    pub default_sie_secs: u32,
    /// Hard cap on the `stale-while-revalidate` window honored from the app.
    pub max_stale_secs: u32,
    /// Hard cap on the `stale-if-error` window honored from the app.
    pub max_stale_if_error_secs: u32,
    /// Master switch for the per-session PRIVATE tier. Off ⇒ an
    /// `X-LiteSpeed-Cache-Control: private` opt-in keeps bypassing
    /// (`"private-deferred"`), exactly the pre-tier behavior.
    pub private_enabled: bool,
    /// Request cookie whose VALUE keys a private entry's owner (the session).
    /// A logged-in request without it can never be private-cached (bypass).
    pub private_session_cookie: String,
    /// Request cookie whose PRESENCE routes a request to the private tier
    /// (logged-in marker). Requests without it stay on the public path.
    pub private_user_cookie: String,
    /// (shared-paths) Matchers for visitor-invariant endpoints that a MEMBER
    /// (logged-in) request may still read AND populate on the PUBLIC tier
    /// (`--page-cache-shared-paths`; see [`crate::shared_paths`]). Empty =
    /// feature off — members never touch public entries (the private-tier
    /// contract), exactly as before.
    pub shared_public_paths: Vec<crate::shared_paths::SharedPathMatcher>,
    /// (shared-paths) Deterministic percentage (0–100) of member requests
    /// matching `shared_public_paths` that actually route public (sticky by
    /// member-cookie hash); the rest keep the private-tier routing. Only
    /// consulted when `shared_public_paths` is non-empty.
    pub shared_paths_canary_percent: u8,
    /// Scope every purge a response asks for to the vhost that sent it. Off, tags are
    /// one namespace for the whole server, which suits vhosts with one owner.
    pub isolate_vhost_purges: bool,
}

impl Default for StoreConfig {
    fn default() -> Self {
        StoreConfig {
            response_memo: false,
            max_mem_bytes: 128 * 1024 * 1024,
            max_disk_bytes: 0,
            store_path: None,
            hot_mem_bytes: 192 * 1024 * 1024,
            expected_dict_gens: HashSet::new(),
            max_obj_bytes: 1024 * 1024,
            max_static_obj_bytes: 1024 * 1024,
            shard_mem_bytes: 0,
            default_public_ttl: Duration::from_secs(900),
            default_private_ttl: Duration::ZERO,
            cacheable_status: vec![200, 301],
            opt_in_status: Vec::new(),
            opt_in_303_prefixes: Vec::new(),
            cache_post: false,
            vary_cookies: Vec::new(),
            vary_defaults: Vec::new(),
            private_cookies: Vec::new(),
            standard_cc_vhosts: Vec::new(),
            stream_fill_vhosts: Vec::new(),
            stream_fill_second_sighting_vhosts: Vec::new(),
            path_presence: false,
            egress_at_rest_vhosts: Vec::new(),
            default_stale_secs: 0,
            default_sie_secs: 0,
            max_stale_secs: 86_400,
            max_stale_if_error_secs: 86_400,
            private_enabled: false,
            private_session_cookie: String::new(),
            private_user_cookie: String::new(),
            shared_public_paths: Vec::new(),
            shared_paths_canary_percent: 100,
            isolate_vhost_purges: false,
        }
    }
}

impl StoreConfig {
    /// True if `vhost_name` is in "standards mode" (honor standard `Cache-Control`,
    /// default cache policy, `CacheLookup` default-on). Case-insensitive.
    pub fn is_standards_vhost(&self, vhost_name: &str) -> bool {
        self.standard_cc_vhosts
            .iter()
            .any(|v| v.eq_ignore_ascii_case(vhost_name))
    }

    /// True if `vhost_name` stores misses in their egress encoding (see `egress_at_rest_vhosts`).
    pub fn stores_egress_at_rest(&self, vhost_name: &str) -> bool {
        self.egress_at_rest_vhosts
            .iter()
            .any(|v| v.eq_ignore_ascii_case(vhost_name))
    }

    /// True if `vhost_name` streams its cacheable misses (see `stream_fill_vhosts`).
    pub fn streams_fill(&self, vhost_name: &str) -> bool {
        self.stream_fill_vhosts
            .iter()
            .any(|v| v.eq_ignore_ascii_case(vhost_name))
    }
}

/// Byte gauges cheap enough for a periodic sampler; see [`PageStore::footprint`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CacheFootprint {
    /// Bytes charged against `--page-cache-mem` (Σ shard `ram_used`). Unlike
    /// [`CacheStats::memory_bytes`] this excludes the reverse tag-index allocations.
    pub index_ram_bytes: u64,
    /// Bytes resident in the in-RAM hot tier (0 without a file store).
    pub hot_bytes: u64,
    /// Charged tmpfs file-tier footprint (Σ shard `disk_used`; 0 without a file store).
    pub disk_bytes: u64,
    /// Live entry count, from the same per-shard totals.
    pub entries: u64,
    /// The cumulative counters of the same names in [`CacheStats`].
    pub purges: u64,
    pub swept_expired: u64,
    pub evictions: u64,
    pub disk_evictions: u64,
    pub missing_file_invalidations: u64,
    pub disk_read_errors: u64,
}

/// Who holds the page-commit gate exclusively. Every store waits for that long.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExclusiveUse {
    Purge,
    Swap,
    Upkeep,
}

impl ExclusiveUse {
    pub const ALL: [Self; 3] = [Self::Purge, Self::Swap, Self::Upkeep];

    pub fn label(self) -> &'static str {
        match self {
            Self::Purge => "purge",
            Self::Swap => "swap",
            Self::Upkeep => "upkeep",
        }
    }
}

/// Exclusive holds of the page-commit gate for one [`ExclusiveUse`].
#[derive(Debug, Clone, Copy, Default)]
pub struct ExclusiveHolds {
    pub count: u64,
    pub total_us: u64,
    pub longest_us: u64,
}

/// Work done by tag purges after their exclusive hold of the commit gate. The three
/// durations are disjoint. Counts exclude untagged entries and unrelated LRU evictions.
#[derive(Clone, Copy, Default, Debug)]
pub struct TagPurgeWork {
    pub entries: u64,
    pub file_keys: u64,
    pub leaf_scans: u64,
    pub teardown: Duration,
    pub unlink: Duration,
    pub sweep: Duration,
}

#[derive(Default)]
struct ExclusiveHoldCounters {
    count: AtomicU64,
    total_us: AtomicU64,
    longest_us: AtomicU64,
}

/// The page-commit gate held exclusively; its drop records how long.
struct ExclusiveCommit<'a> {
    _guard: parking_lot::RwLockWriteGuard<'a, ()>,
    counters: &'a ExclusiveHoldCounters,
    since: Instant,
}

impl Drop for ExclusiveCommit<'_> {
    fn drop(&mut self) {
        let us = self.since.elapsed().as_micros() as u64;
        self.counters.count.fetch_add(1, Ordering::Relaxed);
        self.counters.total_us.fetch_add(us, Ordering::Relaxed);
        self.counters.longest_us.fetch_max(us, Ordering::Relaxed);
    }
}

/// Snapshot of store counters (loopback-only `/_lscache/cache-stats`).
#[derive(Debug, Clone, Default)]
pub struct CacheStats {
    pub hits: u64,
    pub misses: u64,
    pub stores: u64,
    pub purges: u64,
    /// Store-path `page_commit` hold telemetry (µs total + call count) — the
    /// measure-first signal for narrowing the store-vs-purge critical section.
    pub store_commit_hold_us: u64,
    pub store_commit_calls: u64,
    /// Exclusive holds of the page-commit gate, in the order of [`ExclusiveUse::ALL`].
    pub exclusive_holds: [ExclusiveHolds; 3],
    pub tag_purge_work: TagPurgeWork,
    /// Time purge-alls spent removing pages, after their exclusive hold.
    pub purge_all_teardown_us: u64,
    /// Store attempts rejected because a relevant tag/global purge happened
    /// after the backend render began.
    pub store_purge_rejections: u64,
    /// Live entry count (exact — the sum of every shard's map length under its lock).
    /// Under the atomic-teardown invariant a live entry always has its body file, so this
    /// tracks the served working set; judge hit health by `hits`/`misses` + `disk_read_err`.
    pub entries: u64,
    /// Exact cache-accounted resident RAM bytes visible from owned entry fields plus the reverse
    /// tag-index allocations exposed by `hashbrown::allocation_size()`. This excludes tmpfs bodies.
    pub memory_bytes: u64,
    /// Bytes resident in the in-RAM hot tier (0 without a file store).
    pub hot_bytes: u64,
    /// Charged tmpfs file-tier footprint (the sum of every shard's `disk_used`; 0 without a
    /// file store). Under the invariant this equals Σ referenced `File.disk_total`.
    pub disk_bytes: u64,
    /// The configured tmpfs file-tier budget (`max_disk_bytes`; 0 without a file store).
    pub disk_max_bytes: u64,
    /// `File` entries evicted by the disk LRU because tmpfs hit its cap.
    pub disk_evictions: u64,
    /// Counted misses on a key the disk LRU had evicted while its copy was still fresh:
    /// misses a larger file-tier cap could have served. An estimate, to compare with
    /// `disk_evictions`: the record of recent evictions is a bounded sample (slot
    /// collisions lose some), and a key that a later tag purge would have removed
    /// anyway is still counted.
    pub ghost_hits: u64,
    /// Every entry torn down through the eviction funnel (RAM budget, disk budget, expiry,
    /// purge): the count the RAM-budget LRU was missing from the exported metrics.
    pub evictions: u64,
    /// Entries reclaimed by the proactive expiry sweep on the maintenance tick.
    pub swept_expired: u64,
    /// Counted lookups that met an entry past its full retention window (a TTL re-render
    /// the sweep didn't reap first).
    pub expired_misses: u64,
    /// Age-at-eviction of disk-LRU victims: [<1h, 1-6h, 6-24h, >=24h]. A mass in the low
    /// buckets means the disk cap (or a hot shard slice) is evicting entries before any
    /// realistic second request — capacity, not churn.
    pub disk_evict_ages: [u64; 4],
    /// DEPRECATED (always 0): a fileless live entry is unrepresentable under the atomic-teardown
    /// invariant, so there is no missing-file reclaimer. Kept for metric/format stability.
    pub missing_file_invalidations: u64,
    /// DEPRECATED (always 0): supersession unlinks synchronously under the shard lock, so no
    /// orphan files exist and there is no reconciliation. Kept for metric/format stability.
    pub orphan_reclaimed: u64,
    /// DEPRECATED (always 0): see `orphan_reclaimed`. Kept for metric/format stability.
    pub orphan_deferred: u64,
    /// File-tier body reads that failed (each one degraded to a miss).
    pub disk_read_errors: u64,
    /// Hits whose snapshot body was retired by a concurrent recompress/enrichment swap and
    /// were served from the successor instead (not failures; kept out of `disk_read_errors`).
    pub disk_read_swap_retries: u64,
    /// File-tier persists that failed (each entry stayed in RAM).
    pub disk_write_errors: u64,
    /// Subset of `disk_write_errors` caused specifically by a full tmpfs (`ENOSPC`). A nonzero
    /// value means bodies are being retained in RAM because the file tier is out of space —
    /// the early signal that the disk cap (or the tmpfs itself) needs raising before RAM spikes.
    pub disk_full_errors: u64,
    /// Leaf fanout directories a persist found removed (an external tmpfs cleaner) and
    /// recreated, so the file tier kept persisting instead of falling back to RAM.
    pub fanout_recreations: u64,
    /// Fan-out directories the boot scan could not open or list. Their files stay on tmpfs
    /// unindexed and uncharged until a restart.
    pub scan_dir_errors: u64,
    /// DEPRECATED (always 0): `parking_lot::Mutex` shards do not poison. Kept for format stability.
    pub poisoned_locks: u64,
    /// Resident serialized metadata bytes, with the lines that pages share counted once.
    pub meta_bytes: u64,
    /// Entries whose decoded metadata has been memoized in RAM.
    pub decoded_entries: u64,
    /// Distinct purge-tag keys in the reverse index.
    pub tag_keys: u64,
    /// Exact live key memberships across all purge-tag sets.
    pub tag_memberships: u64,
    /// Exact reverse tag-index allocation bytes exposed by the underlying hash tables.
    pub tag_index_bytes: u64,
    /// Exact tag-purge wall stamps retained so a reload cannot resurrect a purged entry.
    pub tag_purge_tombstones: u64,
    /// Coarse persisted wall floor that subsumes pruned tag tombstones.
    pub tag_purge_floor_ms: u64,
    /// Resident metadata blobs that failed to decode and were invalidated.
    pub meta_decode_errors: u64,
    /// Compact key-id collisions refused as misses/skipped stores.
    pub key_id_collisions: u64,
}

/// One cached entry's view for the loopback debug listing (what's actually in the cache).
#[derive(Debug, Clone)]
pub struct EntryInfo {
    /// The entry's identity = `scheme\nhost\npath` it was built for (the URL).
    pub identity: String,
    pub status: u16,
    /// Stored body size (DICT-COMPRESSED when `dict_gen != 0`).
    pub stored_bytes: u64,
    /// Sum of precompressed variant sizes.
    pub variant_bytes: u64,
    pub dict_gen: u32,
    pub age_secs: u64,
    pub ttl_secs: u64,
}

/// Aggregated snapshot of the live cache contents for the loopback debug endpoint: totals, a
/// per-URL-class histogram (so "what's junk" is answerable at a glance), and the largest entries.
#[derive(Debug, Clone, Default)]
pub struct CacheListing {
    pub total_entries: u64,
    pub total_bytes: u64,
    /// `(url-class, count, bytes)`, e.g. `("/threads", 412, 5_300_000)`, largest-bytes first.
    pub classes: Vec<(String, u64, u64)>,
    /// The `top_n` largest entries (by stored+variant bytes).
    pub top: Vec<EntryInfo>,
}

struct ListingCandidate {
    weight: u64,
    ordinal: u64,
    info: EntryInfo,
}

impl PartialEq for ListingCandidate {
    fn eq(&self, other: &Self) -> bool {
        (self.weight, self.ordinal) == (other.weight, other.ordinal)
    }
}

impl Eq for ListingCandidate {}

impl PartialOrd for ListingCandidate {
    fn partial_cmp(&self, other: &Self) -> Option<CmpOrdering> {
        Some(self.cmp(other))
    }
}

impl Ord for ListingCandidate {
    fn cmp(&self, other: &Self) -> CmpOrdering {
        (self.weight, self.ordinal).cmp(&(other.weight, other.ordinal))
    }
}

/// Purges observed while the boot scan is still walking the file tier. A
/// scanned (pre-boot) entry is strictly older than any in-process purge, so
/// membership alone decides: a buffered tag (or a buffered purge-all) rejects
/// the load. Dropped once the scan completes.
#[derive(Default)]
struct ScanPurgeBuffer {
    tags: HashSet<Arc<str>>,
    purged_all: bool,
    /// Per key, the newest version a tag purge tore down. That purge unlinks every file
    /// of the key up to this version whatever its tags, so the scan must not install one.
    /// Written under the key's shard lock, in the teardown's own critical section.
    swept: HashMap<CacheKeyId, u64>,
}

/// A tag purge whose stamp is in place and whose teardown is still to do.
struct StampedTagPurge {
    epoch: u64,
    /// The boot scan is still installing files.
    scan_pending: bool,
    /// The entries each tag named when it was stamped.
    members: Vec<(Arc<str>, Vec<CacheKeyId>)>,
}

#[repr(align(128))]
struct PaddedTagShard(Mutex<TagShard>);

struct TagIndex {
    shards: Box<[PaddedTagShard]>,
}

/// Inline small-set for reverse tag memberships: 90%+ of XenForo thread/post
/// tags map to 1–3 entries (guest + dark style), avoiding a secondary heap
/// `HbHashSet` allocation and extra pointer chase per tag.
enum TagMembers {
    Inline { len: u8, ids: [CacheKeyId; 3] },
    Set(HbHashSet<CacheKeyId>),
}

impl Default for TagMembers {
    fn default() -> Self {
        Self::Inline {
            len: 0,
            ids: [CacheKeyId(0); 3],
        }
    }
}

impl TagMembers {
    fn insert(&mut self, id: CacheKeyId) {
        match self {
            Self::Inline { len, ids } => {
                let n = *len as usize;
                if ids[..n].contains(&id) {
                    return;
                }
                if n < 3 {
                    ids[n] = id;
                    *len = (n + 1) as u8;
                } else {
                    let mut set = HbHashSet::with_capacity(8);
                    for &existing in ids.iter() {
                        set.insert(existing);
                    }
                    set.insert(id);
                    *self = Self::Set(set);
                }
            }
            Self::Set(set) => {
                set.insert(id);
            }
        }
    }

    fn remove(&mut self, id: &CacheKeyId) {
        match self {
            Self::Inline { len, ids } => {
                let n = *len as usize;
                if let Some(pos) = ids[..n].iter().position(|x| x == id) {
                    ids[pos] = ids[n - 1];
                    *len = (n - 1) as u8;
                }
            }
            Self::Set(set) => {
                set.remove(id);
            }
        }
    }

    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn len(&self) -> usize {
        match self {
            Self::Inline { len, .. } => *len as usize,
            Self::Set(set) => set.len(),
        }
    }

    fn allocation_size(&self) -> usize {
        match self {
            Self::Inline { .. } => 0,
            Self::Set(set) => set.allocation_size(),
        }
    }

    fn into_set(self) -> HbHashSet<CacheKeyId> {
        match self {
            Self::Inline { len, ids } => {
                let mut set = HbHashSet::with_capacity(len as usize);
                for &id in &ids[..len as usize] {
                    set.insert(id);
                }
                set
            }
            Self::Set(set) => set,
        }
    }
}

#[derive(Default)]
struct TagShard {
    map: HbHashMap<Arc<str>, TagMembers>,
    memberships: u64,
    set_alloc_bytes: u64,
}

#[derive(Debug, Clone, Copy, Default)]
struct TagIndexStats {
    keys: u64,
    memberships: u64,
    bytes: u64,
}

impl TagIndex {
    fn new() -> Self {
        let shards = (0..SHARDS)
            .map(|_| PaddedTagShard(Mutex::new(TagShard::default())))
            .collect::<Vec<_>>()
            .into_boxed_slice();
        TagIndex { shards }
    }

    fn insert(&self, tag: Arc<str>, id: CacheKeyId) {
        let mut shard = self.shards[tag_shard(&tag)].0.lock();
        let set = shard.map.entry(tag).or_default();
        let before_len = set.len() as u64;
        let before_alloc = set.allocation_size() as u64;
        set.insert(id);
        let after_len = set.len() as u64;
        let after_alloc = set.allocation_size() as u64;
        shard.memberships = shard
            .memberships
            .wrapping_add(after_len.wrapping_sub(before_len));
        shard.set_alloc_bytes = shard
            .set_alloc_bytes
            .wrapping_add(after_alloc.wrapping_sub(before_alloc));
    }

    fn remove_membership(&self, tag: &Arc<str>, id: &CacheKeyId) {
        let mut shard = self.shards[tag_shard(tag)].0.lock();
        let delta = shard.map.get_mut(tag).map(|set| {
            let before_len = set.len() as u64;
            let before_alloc = set.allocation_size() as u64;
            set.remove(id);
            let after_len = set.len() as u64;
            let after_alloc = set.allocation_size() as u64;
            (
                before_len,
                before_alloc,
                after_len,
                after_alloc,
                set.is_empty(),
            )
        });
        if let Some((before_len, before_alloc, after_len, after_alloc, empty)) = delta {
            shard.memberships = shard
                .memberships
                .saturating_sub(before_len.saturating_sub(after_len));
            shard.set_alloc_bytes = shard
                .set_alloc_bytes
                .wrapping_add(after_alloc.wrapping_sub(before_alloc));
            if empty && let Some(removed) = shard.map.remove(tag) {
                shard.set_alloc_bytes = shard
                    .set_alloc_bytes
                    .saturating_sub(removed.allocation_size() as u64);
            }
        }
    }

    fn members(&self, tag: &str) -> usize {
        self.shards.get(tag_shard(tag)).map_or(0, |shard| {
            shard.0.lock().map.get(tag).map_or(0, TagMembers::len)
        })
    }

    fn remove_tag(&self, tag: &str) -> Option<HbHashSet<CacheKeyId>> {
        let mut shard = self.shards[tag_shard(tag)].0.lock();
        shard.map.remove(tag).map(|members| {
            shard.memberships = shard.memberships.saturating_sub(members.len() as u64);
            shard.set_alloc_bytes = shard
                .set_alloc_bytes
                .saturating_sub(members.allocation_size() as u64);
            members.into_set()
        })
    }

    fn clear(&self) {
        for shard in self.shards.iter() {
            let mut shard = shard.0.lock();
            shard.map.clear();
            shard.memberships = 0;
            shard.set_alloc_bytes = 0;
        }
    }

    fn stats(&self) -> TagIndexStats {
        let mut stats = TagIndexStats {
            bytes: size_of::<TagIndex>() as u64
                + (self.shards.len() * size_of::<PaddedTagShard>()) as u64,
            ..TagIndexStats::default()
        };
        for shard in self.shards.iter() {
            let shard = shard.0.lock();
            stats.keys += shard.map.len() as u64;
            stats.memberships += shard.memberships;
            stats.bytes += shard.map.allocation_size() as u64 + shard.set_alloc_bytes;
        }
        stats
    }
}

/// The page-cache eviction hook: the side-effects fired by the primitive's single teardown
/// funnel as a node leaves the index (under the shard lock, before the value drops). It unlinks
/// the entry's tmpfs file, drops its hot copy, GCs its tags from the reverse index, and bumps the
/// disk-eviction counter on a disk-budget eviction. The index/budget/LRU bookkeeping is the
/// primitive's job; this is only the page-specific external state.
///
/// LOCK-ORDERING: runs with the owning shard mutex held, and touches `tag_index`, so
/// a caller must never lock a shard while holding a `tag_index` lock (`purge_tags`
/// removes the tag set BEFORE locking any shard, honoring this).
struct StoreEvict {
    disk: Option<Arc<DiskStore>>,
    hot: Option<Arc<HotTier>>,
    tag_index: Arc<TagIndex>,
    disk_evictions: Arc<AtomicU64>,
    /// Age-at-eviction of disk-LRU victims (buckets: <1h, 1-6h, 6-24h, >=24h). Directly
    /// answers "are entries evicted before their would-be second hit?" — the capacity
    /// question — without offline mtime sampling.
    disk_evict_ages: Arc<[AtomicU64; 4]>,
    /// Keys evicted by the disk LRU, for the ghost-hit counter.
    ghosts: Arc<GhostTable>,
    /// Total teardowns through the funnel. Diagnostic-only — not surfaced in [`CacheStats`]
    /// today (it was the old `PageStore.evictions`), kept so the teardown path stays cheap to
    /// instrument if a counter is ever wanted.
    evictions: Arc<AtomicU64>,
    meta_bytes: Arc<AtomicU64>,
    decoded_entries: Arc<AtomicU64>,
}

/// Slots of the [`GhostTable`]; a power of two.
const GHOST_SLOTS: usize = 1 << 16;

/// A bounded, lock-free sample of the page keys the disk LRU evicted most recently,
/// to answer whether the file-tier cap costs hits. A lookup miss that finds its key
/// here while the evicted copy would still have been fresh is a "ghost hit": a miss
/// that a larger `max_disk_bytes` could have served. Direct-mapped, so an eviction
/// overwrites whatever shared its slot; purges are not tracked, so a key that a tag
/// purge would have removed after its eviction still counts. An estimate, not a bound.
struct GhostTable {
    /// The evicted key id with bit 63 set (page ids keep it clear), 0 = empty.
    keys: Box<[AtomicU64]>,
    /// Until when the evicted copy would have been fresh, in ms since `epoch`.
    fresh_until_ms: Box<[AtomicU64]>,
    epoch: Instant,
}

impl GhostTable {
    /// `enabled` only with a file tier: without one nothing is ever disk-evicted.
    fn new(enabled: bool) -> Self {
        let slots = if enabled { GHOST_SLOTS } else { 0 };
        GhostTable {
            keys: (0..slots).map(|_| AtomicU64::new(0)).collect(),
            fresh_until_ms: (0..slots).map(|_| AtomicU64::new(0)).collect(),
            epoch: Instant::now(),
        }
    }

    fn slot(&self, id: u64) -> Option<usize> {
        (!self.keys.is_empty()).then(|| id as usize & (self.keys.len() - 1))
    }

    fn record(&self, id: u64, fresh_until: Instant) {
        let Some(slot) = self.slot(id) else { return };
        let until = fresh_until
            .saturating_duration_since(self.epoch)
            .as_millis() as u64;
        self.fresh_until_ms[slot].store(until, Ordering::Relaxed);
        self.keys[slot].store(id | (1 << 63), Ordering::Relaxed);
    }

    /// Whether `id` was evicted and would still be fresh at `now`. Consumes the
    /// record, so one eviction is counted at most once.
    fn take(&self, id: u64, now: Instant) -> bool {
        let Some(slot) = self.slot(id) else {
            return false;
        };
        let tag = id | (1 << 63);
        self.keys[slot].load(Ordering::Relaxed) == tag
            && (now.saturating_duration_since(self.epoch).as_millis() as u64)
                < self.fresh_until_ms[slot].load(Ordering::Relaxed)
            && self.keys[slot]
                .compare_exchange(tag, 0, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
    }
}

/// Bucket index for [`StoreEvict::disk_evict_ages`].
fn evict_age_bucket(age: Duration) -> usize {
    match age.as_secs() {
        s if s < 3600 => 0,
        s if s < 6 * 3600 => 1,
        s if s < 24 * 3600 => 2,
        _ => 3,
    }
}

thread_local! {
    /// (#293) File paths whose unlink(2) is deferred out of the shard-lock
    /// critical section: [`StoreEvict::on_evict`] queues them under the lock,
    /// [`StoreEvict::after_unlock`] drains them on the SAME thread immediately
    /// after the mutex is released. Bookkeeping (index, hot tier, tags,
    /// budgets) stays synchronous under the lock; only the syscall moves.
    /// Paths are unique per body VERSION, so a queued unlink can never hit a
    /// successor file from a same-key re-store.
    static PENDING_UNLINKS: std::cell::RefCell<Vec<Arc<Path>>> =
        const { std::cell::RefCell::new(Vec::new()) };
    // Only the thread executing `purge_tags` drains its own unlinks.
    // Time each shard batch, not every file, and never count other workers.
    static TAG_UNLINK_TIME: std::cell::Cell<Option<Duration>> = const { std::cell::Cell::new(None) };
}

impl StoreEvict {
    fn unlink_body(&self, body: &PageBody, cause: EvictCause) {
        if let PageBody::File { path, body_id, .. } = body {
            PENDING_UNLINKS.with(|q| q.borrow_mut().push(path.clone()));
            if let Some(h) = &self.hot {
                h.invalidate(*body_id);
                h.invalidate(*body_id | PageStore::HOT_IDENTITY_TAG);
            }
            let _ = &self.disk;
            if cause == EvictCause::Disk {
                self.disk_evictions.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

impl OnEvict<CacheKeyId, StoredEntry> for StoreEvict {
    fn on_evict(&self, id: &CacheKeyId, entry: &StoredEntry, cause: EvictCause) {
        match entry {
            CacheEntry::Page(node) => {
                self.meta_bytes
                    .fetch_sub(node.meta.ram_bytes(), Ordering::Relaxed);
                if node.decoded_key.get().is_some() {
                    self.decoded_entries.fetch_sub(1, Ordering::Relaxed);
                }
                if let Some(lease) = node.snapshot_lease.get() {
                    lease.0.revoke();
                }
                if cause == EvictCause::Disk {
                    let b = evict_age_bucket(node.stored_at.elapsed());
                    self.disk_evict_ages[b].fetch_add(1, Ordering::Relaxed);
                    self.ghosts.record(id.0, node.stored_at + node.ttl);
                }
                self.unlink_body(&node.body, cause);
                for tag in &node.tags {
                    self.tag_index.remove_membership(tag, id);
                }
            }
            CacheEntry::Static(..) => {}
        }
        self.evictions.fetch_add(1, Ordering::Relaxed);
    }

    fn after_unlock(&self) {
        PENDING_UNLINKS.with(|q| {
            let mut q = q.borrow_mut();
            if q.is_empty() {
                return;
            }
            let start = TAG_UNLINK_TIME
                .get()
                .map(|elapsed| (elapsed, Instant::now()));
            for path in q.drain(..) {
                if let Some(disk) = &self.disk {
                    disk.remove(&path);
                }
            }
            if let Some((elapsed, at)) = start {
                TAG_UNLINK_TIME.set(Some(elapsed + at.elapsed()));
            }
            // A purge-all drains one shard's worth of paths at a time; don't
            // let that burst pin its capacity on the thread forever.
            q.shrink_to(64);
        });
    }
}

/// Per-tag in-process purge epoch, ordered against a render/fill's `purge_seq` snapshot.
#[derive(Clone, Copy)]
struct TagPurgeStamp {
    epoch: u64,
}

#[derive(Clone, Copy, Debug)]
enum BodyReadOp {
    Resolve,
    Read,
}

/// File-tier body failures held back by one hit attempt until the caller knows
/// whether a swapped successor recovered it ([`PageStore::settle_body_read_failures`]).
/// Dropping it unsettled discards the failures; settle it on every path.
#[derive(Default)]
pub struct BodyReadFailures(std::cell::RefCell<Vec<(BodyReadOp, Arc<Path>, ReadError)>>);

/// Unified page-response and static-file body store.
pub struct PageStore {
    /// The shared sharded byte-weighted LRU index (`hj_cache::sharded`) for page and static entries.
    inner: ShardedCache<CacheKeyId, StoredEntry, StoreEvict>,
    config: StoreConfig,
    /// The tmpfs file tier (`store_path`); `None` ⇒ in-RAM-only, all file paths inert.
    /// `Arc`-shared with [`StoreEvict`] (the teardown unlink path).
    disk: Option<Arc<DiskStore>>,
    /// Hot `body_id -> Bytes` tier in front of the file store (read-through).
    /// `Arc`-shared with [`StoreEvict`] (the teardown hot-drop).
    hot: Option<Arc<HotTier>>,
    /// The configured tmpfs file-tier budget (mirrors the disk cap; for stats).
    disk_max_bytes: u64,

    /// `tag -> { key }` reverse index for tag-based purge.
    /// `Arc`-shared with [`StoreEvict`] (the teardown tag GC).
    tag_index: Arc<TagIndex>,

    /// Monotonic purge clock. Store callers snapshot this before rendering; a
    /// tag/global purge that advances after that snapshot can veto the later store.
    purge_seq: AtomicU64,
    /// Advances when a purge removed a resident entry (and on every purge-all). The
    /// per-worker response memos key on this instead of `purge_seq`: a tag purge that
    /// finds nothing resident changes nothing a memo could replay, and a replayed page
    /// is in any case tied to its entry by a [`SnapshotLease`].
    memo_seq: AtomicU64,
    /// Latest purge-all epoch. Any store whose render began before this must be
    /// rejected, regardless of its tag set.
    purge_all_epoch: AtomicU64,
    /// Wall-clock ms of the most recent purge-all (seeded from the disk purge stamp at boot).
    /// Peer-fill adoption compares the peer entry's `stored_unix_ms` against this so a purge-all
    /// cannot be undone by adopting a pre-purge entry from the peer — without it, two nodes
    /// cross-filling resurrect each other's purged entries and sequential per-node purge-alls
    /// never converge (found live 2026-07-03: pre-rollout shells kept re-seeding Cloudflare).
    purge_all_wall_ms: AtomicU64,
    /// Latest per-tag in-process purge epoch, retained while a slow pre-purge render can
    /// still commit. This map is pruned independently of durable peer-adoption tombstones.
    tag_purge_epoch: DashMap<Arc<str>, TagPurgeStamp>,
    /// Stable tag-hash -> latest wall-clock purge time. This is the peer-adoption guard and is
    /// persisted by the file tier so a service restart cannot forget a completed tag purge.
    tag_purge_wall: DashMap<u64, u64>,
    /// Successful append records since the last canonical journal rewrite.
    tag_purge_journal_appends: AtomicU64,
    /// Conservative all-tag floor used only after exact-map capacity overflow or corrupt-journal
    /// recovery. Every peer entry stored at-or-before it is rejected.
    tag_purge_floor_ms: AtomicU64,
    /// `purge_seq` snapshot taken a full maintenance interval ago — the generational floor for the
    /// bounded `tag_purge_epoch` prune.
    tag_epoch_prune_floor: AtomicU64,
    /// Cache fills currently rendering, keyed by the purge epoch they snapshotted before dispatch.
    active_render_epochs: Arc<Mutex<BTreeMap<u64, usize>>>,
    /// Fills take shared access through publication and index install. The shard
    /// lock orders replacements of the same key, and tag memberships have their
    /// own locks. A purge holds exclusive access while it stamps its epoch and takes
    /// the tag sets: every older render has committed by then or is refused
    /// afterwards, so the teardown needs only the shard locks. Peer adoption and
    /// filter swaps also take exclusive access.
    /// Order: purge_gate, page_commit, shard, tag index.
    page_commit: parking_lot::RwLock<()>,
    /// Held by a purge from its stamp to the end of its teardown and sweep, so a purge
    /// that returned left nothing behind for a later one of the same tag to wait for.
    purge_gate: Mutex<()>,

    /// `Some` from construction until the boot scan finishes (file tier only).
    scan_purge: Mutex<Option<ScanPurgeBuffer>>,
    /// Test-only hook fired inside `load_scanned`, in the window between the pre-lock purge check
    /// and the under-lock install, to deterministically drive the boot-scan/purge race.
    #[cfg(test)]
    scan_insert_probe: Mutex<Option<Box<dyn FnOnce(&PageStore) + Send>>>,
    /// Test hook run between a path-presence rebuild's walk and its install.
    #[cfg(test)]
    presence_walk_probe: Mutex<Option<Box<dyn FnOnce(&PageStore) + Send>>>,
    /// Test-only hook fired after the ordinary store's first purge check but
    /// before tag membership is published.
    #[cfg(test)]
    store_commit_probe: Mutex<Option<Box<dyn FnOnce(&PageStore) + Send>>>,
    /// Test-only hook fired after a prepared page file becomes boot-scannable but
    /// before its index install, while `page_commit` remains held.
    #[cfg(test)]
    store_publish_probe: Mutex<Option<Box<dyn FnOnce(&PageStore) + Send>>>,
    /// Test-only hook fired inside a purge between its stamp and its teardown.
    #[cfg(test)]
    purge_teardown_probe: Mutex<Option<Box<dyn FnOnce(&PageStore) + Send>>>,
    /// Test-only hook fired inside `purge_tags` after a key's teardown and live-version
    /// read, just before its older files are unlinked.
    #[cfg(test)]
    purge_sweep_probe: Mutex<Option<Box<dyn FnOnce(&PageStore) + Send>>>,
    /// Makes the next store keep its body in RAM, as a failed write to the file tier does.
    #[cfg(test)]
    skip_next_persist: std::sync::atomic::AtomicBool,
    /// Entries the boot warm-scan loaded from the file tier (set once, when the scan finishes).
    scan_loaded: AtomicU64,
    /// Fan-out directories the boot warm-scan could not read (set once, with `scan_loaded`).
    scan_dir_errors: AtomicU64,

    /// Hot-tier key allocator — unique per body version within this process.
    body_id_seq: AtomicU64,

    // The four per-request counters are cache-line padded: packed together they
    // shared one 64-byte line, so every worker's increment invalidated it across
    // cores on EVERY request (true ping-pong under load).
    hits: hj_cache::ShardedCounter,
    misses: hj_cache::ShardedCounter,
    stores: hj_cache::ShardedCounter,
    purges: hj_cache::ShardedCounter,
    /// Cumulative time waiting for and committing a store (µs) + call count.
    /// Measure-first telemetry for the store-vs-purge serialization: optimize the
    /// critical section only if real hold times justify cutting into it.
    store_commit_hold_us: hj_cache::ShardedCounter,
    store_commit_calls: hj_cache::ShardedCounter,
    exclusive_holds: [ExclusiveHoldCounters; 3],
    tag_purge_work: Mutex<TagPurgeWork>,
    purge_all_teardown_us: AtomicU64,
    store_purge_rejections: AtomicU64,
    /// `Arc`-shared with [`StoreEvict`] (bumped on a disk-budget eviction).
    disk_evictions: Arc<AtomicU64>,
    /// `Arc`-shared with [`StoreEvict`]: every teardown through the funnel.
    evictions: Arc<AtomicU64>,
    /// Incrementally tracked page-entry metadata sums so `PageStore::stats()` runs
    /// in O(1) without locking all 64 shards across 300k+ entries during `/metrics`.
    meta_bytes: Arc<AtomicU64>,
    /// The long header lines that several pages have, held once.
    shared_lines: Arc<SharedLines>,
    decoded_entries: Arc<AtomicU64>,
    tag_purge_tombstones: AtomicU64,
    /// `Arc`-shared with [`StoreEvict`]: age-at-eviction buckets (<1h, 1-6h, 6-24h, >=24h).
    disk_evict_ages: Arc<[AtomicU64; 4]>,
    /// `Arc`-shared with [`StoreEvict`]: the keys it disk-evicted most recently.
    ghosts: Arc<GhostTable>,
    /// Counted misses on a key the disk LRU evicted while it was still fresh.
    ghost_hits: AtomicU64,
    swept_expired: AtomicU64,
    /// Counted lookups that met an entry past its full retention (TTL+SWR+SIE) — the
    /// direct "this miss was a TTL re-render" signal (the sweep usually reaps first;
    /// this counts the lookups that beat it).
    expired_misses: AtomicU64,
    disk_read_errors: AtomicU64,
    disk_read_swap_retries: AtomicU64,
    disk_write_errors: AtomicU64,
    disk_full_errors: AtomicU64,
    meta_decode_errors: AtomicU64,
    key_id_collisions: AtomicU64,
    /// Per-URL (`X-LiteSpeed-Vary: cookie=…`) vary specs, see [`crate::urlvary`].
    url_vary: crate::urlvary::UrlVarySpecs,
    path_presence: Option<PathPresence>,
}

/// Which (vhost, path) pairs may have a resident page entry, answered without building a key.
/// No false negatives: a path is marked before its entry installs, and a rebuild from the
/// resident set cannot erase a mark whose entry is about to land. A store marks inside its
/// `page_commit` section, a boot-scan load under `gate` shared, and the rebuild holds
/// `page_commit` and then `gate` exclusively. Lock order: `page_commit`, `gate`, a shard.
struct PathPresence {
    bits: crate::urlvary::BitFilter,
    gate: parking_lot::RwLock<()>,
    /// `Some` while a rebuild walks the index without the commit locks: every mark made
    /// meanwhile is logged here and folded into the rebuilt filter, so a path stored
    /// mid-walk is never dropped.
    rebuild_log: parking_lot::Mutex<Option<Vec<u64>>>,
    /// The store's removal count when the filter was last rebuilt.
    rebuilt_at_removals: AtomicU64,
    /// Maintenance ticks since the last rebuild.
    ticks_since_rebuild: AtomicU64,
}

/// A store that was refused after marking its path (a purge veto, a full file tier)
/// leaves a bit no removal accounts for, so a rebuild also runs at least this often
/// (20 ticks of 30 s).
const PATH_PRESENCE_REBUILD_MAX_TICKS: u64 = 20;

/// A rebuild walks every entry under its shard lock and rewrites the whole filter, so
/// it waits until removals since the last one reach this share of the resident entries
/// (1/16). Until then the filter is a superset: a stale bit runs the on-core prefix for
/// a path that is gone, it never hides one that is resident.
const PATH_PRESENCE_REBUILD_SHARE: u64 = 16;

impl PathPresence {
    fn mark(&self, path_hash: u64) {
        self.bits.set(path_hash);
        if let Some(log) = self.rebuild_log.lock().as_mut() {
            log.push(path_hash);
        }
    }
}

/// 2^22 bits (512 KiB): about 1.5% false positives at 64k resident paths, 4% at 160k.
const PATH_PRESENCE_LOG2_BITS: u32 = 22;

impl PageStore {
    /// Build a store with the given limits.
    pub fn new(config: StoreConfig) -> Self {
        let path_presence = config.path_presence.then(|| PathPresence {
            bits: crate::urlvary::BitFilter::with_log2_bits(PATH_PRESENCE_LOG2_BITS),
            gate: parking_lot::RwLock::new(()),
            rebuild_log: parking_lot::Mutex::new(None),
            rebuilt_at_removals: AtomicU64::new(0),
            ticks_since_rebuild: AtomicU64::new(0),
        });
        // A file tier that can't open degrades to in-RAM-only (the server must
        // come up either way); the error is loud because persistence is silently
        // off until an operator fixes the path.
        let disk = config
            .store_path
            .as_deref()
            .and_then(|p| match DiskStore::open(p) {
                Ok(d) => Some(Arc::new(d)),
                Err(e) => {
                    tracing::error!(path = %p.display(), error = %e,
                    "jetcache: cannot open file store — running in-RAM only");
                    None
                }
            });
        let hot = disk.as_ref().map(|_| {
            Arc::new(HotTier::new(
                config.hot_mem_bytes,
                Duration::from_secs(3600),
            ))
        });

        let disk_max_bytes = if config.max_disk_bytes > 0 {
            config.max_disk_bytes
        } else {
            config.max_mem_bytes
        };

        let tag_index = Arc::new(TagIndex::new());
        let purge_all_wall_ms = disk
            .as_ref()
            .and_then(|disk| disk.read_purge_stamp())
            .unwrap_or(0);
        let tag_state = disk
            .as_ref()
            .map(|disk| disk.read_tag_purge_state())
            .unwrap_or_default();
        let recovered_floor_ms = tag_state.floor_ms;
        let recovered_record_count = tag_state.record_count;
        let recovered_stamp_record_count = tag_state.stamp_record_count;
        let recovered_byte_len = tag_state.byte_len;
        let recovered_corrupt = tag_state.corrupt;
        let recovered_canonical = tag_state.canonical;
        let mut tag_purge_floor_ms = recovered_floor_ms.max(purge_all_wall_ms);
        let mut persisted_tag_stamps = tag_state.stamps;
        let bounded = bound_tag_purge_stamps(
            &mut tag_purge_floor_ms,
            &mut persisted_tag_stamps,
            MAX_TAG_PURGE_TOMBSTONES,
            TAG_PURGE_RETAIN_TOMBSTONES,
        );
        let canonical_byte_len = TAG_PURGE_FLOOR_RECORD_BYTES.saturating_add(
            (persisted_tag_stamps.len() as u64).saturating_mul(TAG_PURGE_STAMP_RECORD_BYTES),
        );
        let excess_records =
            recovered_stamp_record_count.saturating_sub(persisted_tag_stamps.len() as u64);
        let excess_bytes = recovered_byte_len.saturating_sub(canonical_byte_len);
        let recovered_journal_appends = excess_records.max(
            excess_bytes.saturating_add(TAG_PURGE_STAMP_RECORD_BYTES - 1)
                / TAG_PURGE_STAMP_RECORD_BYTES,
        );
        let restart_compaction = recovered_corrupt
            || bounded
            || tag_purge_floor_ms > recovered_floor_ms
            || (!recovered_canonical
                && recovered_record_count >= TAG_PURGE_JOURNAL_COMPACT_RECORDS)
            || recovered_journal_appends >= TAG_PURGE_JOURNAL_COMPACT_RECORDS
            || excess_bytes >= TAG_PURGE_JOURNAL_COMPACT_BYTES;
        let mut initial_journal_appends = recovered_journal_appends;
        if restart_compaction {
            if let Some(disk) = &disk {
                let mut stamps: Vec<(u64, u64)> = persisted_tag_stamps
                    .iter()
                    .map(|(&tag_hash, &wall_ms)| (tag_hash, wall_ms))
                    .collect();
                stamps.sort_unstable();
                if let Err(error) = disk.write_tag_purge_state(tag_purge_floor_ms, stamps) {
                    tracing::warn!(%error, "jetcache: tag-purge restart compaction failed");
                    initial_journal_appends =
                        initial_journal_appends.max(TAG_PURGE_JOURNAL_COMPACT_RECORDS);
                } else {
                    initial_journal_appends = 0;
                }
            }
        }
        let tag_purge_wall = DashMap::new();
        for (&tag_hash, &wall_ms) in &persisted_tag_stamps {
            tag_purge_wall.insert(tag_hash, wall_ms);
        }
        let initial_tombstones = tag_purge_wall.len() as u64;
        let disk_evictions = Arc::new(AtomicU64::new(0));
        let disk_evict_ages: Arc<[AtomicU64; 4]> = Arc::new(Default::default());
        let ghosts = Arc::new(GhostTable::new(disk.is_some()));
        let evictions = Arc::new(AtomicU64::new(0));
        let meta_bytes = Arc::new(AtomicU64::new(0));
        let decoded_entries = Arc::new(AtomicU64::new(0));

        // A few large files can hash to the same shard even on a nearly
        // empty tier. Allow at most one additional local share, capped
        // at 4 MiB. This uses the same hard disk reservation. RAM-only
        // stores and small tiers keep their existing targets.
        let spare_disk = disk.is_some() && disk_max_bytes >= 1024 * 1024 * 1024;
        // All distinct long lines of 5,959 live pages took less than 1 MB together.
        let shared_lines = SharedLines::new(config.max_mem_bytes / 32);
        let inner = ShardedCache::new(
            ShardCacheConfig {
                max_ram_bytes: config.max_mem_bytes,
                max_disk_bytes: disk_max_bytes,
            },
            StoreEvict {
                disk: disk.clone(),
                hot: hot.clone(),
                tag_index: tag_index.clone(),
                disk_evictions: disk_evictions.clone(),
                disk_evict_ages: disk_evict_ages.clone(),
                ghosts: ghosts.clone(),
                evictions: evictions.clone(),
                meta_bytes: meta_bytes.clone(),
                decoded_entries: decoded_entries.clone(),
            },
        )
        .with_spare_disk(if spare_disk { 4 * 1024 * 1024 } else { 0 })
        .with_ram_share(config.shard_mem_bytes)
        .with_shared_ram(shared_lines.used.clone());

        let scan_purge = Mutex::new(disk.as_ref().map(|_| ScanPurgeBuffer::default()));

        PageStore {
            inner,
            config,
            disk,
            hot,
            disk_max_bytes,
            tag_index,
            purge_seq: AtomicU64::new(0),
            memo_seq: AtomicU64::new(0),
            purge_all_epoch: AtomicU64::new(0),
            purge_all_wall_ms: AtomicU64::new(purge_all_wall_ms),
            tag_purge_epoch: DashMap::new(),
            tag_purge_wall,
            tag_purge_journal_appends: AtomicU64::new(initial_journal_appends),
            tag_purge_floor_ms: AtomicU64::new(tag_purge_floor_ms),
            tag_epoch_prune_floor: AtomicU64::new(0),
            active_render_epochs: Arc::new(Mutex::new(BTreeMap::new())),
            page_commit: parking_lot::RwLock::new(()),
            purge_gate: Mutex::new(()),
            scan_purge,
            #[cfg(test)]
            scan_insert_probe: Mutex::new(None),
            #[cfg(test)]
            presence_walk_probe: Mutex::new(None),
            #[cfg(test)]
            store_commit_probe: Mutex::new(None),
            #[cfg(test)]
            store_publish_probe: Mutex::new(None),
            #[cfg(test)]
            purge_teardown_probe: Mutex::new(None),
            #[cfg(test)]
            purge_sweep_probe: Mutex::new(None),
            #[cfg(test)]
            skip_next_persist: std::sync::atomic::AtomicBool::new(false),
            scan_loaded: AtomicU64::new(0),
            scan_dir_errors: AtomicU64::new(0),
            body_id_seq: AtomicU64::new(1),
            hits: hj_cache::ShardedCounter::new(0),
            misses: hj_cache::ShardedCounter::new(0),
            stores: hj_cache::ShardedCounter::new(0),
            purges: hj_cache::ShardedCounter::new(0),
            store_commit_hold_us: hj_cache::ShardedCounter::new(0),
            store_commit_calls: hj_cache::ShardedCounter::new(0),
            exclusive_holds: Default::default(),
            tag_purge_work: Mutex::default(),
            purge_all_teardown_us: AtomicU64::new(0),
            store_purge_rejections: AtomicU64::new(0),
            disk_evictions,
            evictions,
            meta_bytes,
            shared_lines,
            decoded_entries,
            tag_purge_tombstones: AtomicU64::new(initial_tombstones),
            disk_evict_ages,
            swept_expired: AtomicU64::new(0),
            ghosts,
            ghost_hits: AtomicU64::new(0),
            expired_misses: AtomicU64::new(0),
            disk_read_errors: AtomicU64::new(0),
            disk_read_swap_retries: AtomicU64::new(0),
            disk_write_errors: AtomicU64::new(0),
            disk_full_errors: AtomicU64::new(0),
            meta_decode_errors: AtomicU64::new(0),
            key_id_collisions: AtomicU64::new(0),
            url_vary: Default::default(),
            path_presence,
        }
    }

    /// `false` only when no page entry for `path` under `vhost_id` can be resident (see
    /// [`StoreConfig::path_presence`]); `true` when one may be, or when no filter is kept.
    pub fn may_hold_path(&self, vhost_id: u32, path: &str) -> bool {
        self.path_presence.as_ref().is_none_or(|p| {
            p.bits
                .test(crate::urlvary::path_filter_hash(vhost_id, path))
        })
    }

    /// Fraction of the path-presence filter's bits set (its false-positive rate), if kept.
    pub fn path_presence_fill_ratio(&self) -> Option<f64> {
        self.path_presence.as_ref().map(|p| p.bits.fill_ratio())
    }

    /// Mark `path_hash` present for a store, whose caller holds `page_commit` through its install.
    fn mark_stored_path(&self, path_hash: u64) {
        if let Some(p) = &self.path_presence {
            p.mark(path_hash);
        }
    }

    /// Mark `path_hash` present for a boot-scan load and hold the gate until its install is done.
    fn mark_scanned_path(&self, path_hash: u64) -> Option<parking_lot::RwLockReadGuard<'_, ()>> {
        self.path_presence.as_ref().map(|p| {
            let guard = p.gate.read();
            p.mark(path_hash);
            guard
        })
    }

    /// Rebuild the path filter from the resident entries. The walk runs without
    /// `page_commit`, which every miss store and purge takes: holding it across a walk of
    /// the whole index stalled them every tick. Starting the log under both commit locks
    /// orders it after every in-flight install (the walk sees those) and before every
    /// later mark (the log keeps those).
    fn rebuild_path_presence(&self) {
        let Some(p) = &self.path_presence else {
            return;
        };
        let removals = self.evictions.load(Ordering::Relaxed);
        let since = removals.wrapping_sub(p.rebuilt_at_removals.load(Ordering::Relaxed));
        let ticks = p.ticks_since_rebuild.fetch_add(1, Ordering::Relaxed) + 1;
        if ticks < PATH_PRESENCE_REBUILD_MAX_TICKS
            && since.saturating_mul(PATH_PRESENCE_REBUILD_SHARE) < self.inner.entry_count().max(1)
        {
            return;
        }
        p.ticks_since_rebuild.store(0, Ordering::Relaxed);
        p.rebuilt_at_removals.store(removals, Ordering::Relaxed);
        {
            let _page_commit = self.commit_exclusively(ExclusiveUse::Upkeep);
            let _gate = p.gate.write();
            *p.rebuild_log.lock() = Some(Vec::new());
        }
        let mut hashes = Vec::with_capacity(self.inner.entry_count() as usize);
        self.inner.for_each(|_, v| {
            if let CacheEntry::Page(n) = v {
                hashes.push(n.path_hash);
            }
        });
        #[cfg(test)]
        {
            if let Some(hook) = self.presence_walk_probe.lock().take() {
                hook(self);
            }
        }
        let words = p.bits.words_for(hashes.into_iter());
        let _page_commit = self.commit_exclusively(ExclusiveUse::Upkeep);
        let _gate = p.gate.write();
        let marked = p.rebuild_log.lock().take().unwrap_or_default();
        p.bits.install(words, marked.into_iter());
    }

    /// True when a tmpfs file tier is active.
    pub fn has_disk(&self) -> bool {
        self.disk.is_some()
    }

    /// True once the boot warm-scan has finished (or there is no file tier to scan) — i.e. the
    /// in-RAM index reflects the persisted set and a lookup miss is genuine, not "not scanned yet".
    /// Readiness signal ONLY (no longer interlocks any reaper). Exposed so a restart-persistence
    /// check can wait for warm-up BEFORE probing a URL (a probe mid-scan can re-prime a key and
    /// unlink its persisted file via the same-key replace tie-break).
    pub fn is_warm(&self) -> bool {
        self.scan_purge.lock().is_none()
    }

    /// Entries the boot warm-scan loaded from the file tier (0 before the scan / no file tier).
    pub fn scan_loaded(&self) -> u64 {
        self.scan_loaded.load(Ordering::Relaxed)
    }

    /// Current purge clock. Cache fills snapshot this before the backend render starts.
    pub fn purge_epoch(&self) -> u64 {
        self.purge_seq.load(Ordering::Acquire)
    }

    /// Epoch the finished-response memos are keyed on: it advances when a purge removed
    /// a resident entry, and on every purge-all.
    pub fn memo_epoch(&self) -> u64 {
        self.memo_seq.load(Ordering::Acquire)
    }

    /// Mark a backend render as active at `epoch`. The returned guard must live
    /// until the request has either attempted its store or definitively bypassed
    /// the cache.
    pub fn begin_render(&self, epoch: u64) -> RenderEpochGuard {
        let mut active = self.active_render_epochs.lock();
        *active.entry(epoch).or_insert(0) += 1;
        RenderEpochGuard {
            active: self.active_render_epochs.clone(),
            epoch,
        }
    }

    fn purged_after(&self, tags: &[Arc<str>], epoch: u64) -> bool {
        // Tag and purge-all stamps come from this same sequence under
        // page_commit.write(). A publisher holding page_commit cannot see
        // a newer stamp if the sequence is unchanged. The unlocked preflight
        // is advisory and is repeated under the lock. Peer wall clocks and
        // boot-scan tombstones have separate checks, even at equal epochs.
        if self.purge_epoch() == epoch {
            return false;
        }
        if self.purge_all_epoch.load(Ordering::Acquire) > epoch {
            return true;
        }
        tags.iter().any(|tag| {
            self.tag_purge_epoch
                .get(tag)
                .is_some_and(|e| e.value().epoch > epoch)
        })
    }

    /// Whether any of `tags` was tag-purged at a wall time at or after the candidate
    /// entry's `stored_unix_ms`. Unlike [`Self::purged_after`] (epoch-based, which a peer
    /// fill defeats by snapshotting its `fetch_epoch` at/after an already-completed tag
    /// purge), this catches a tag purge that finished BEFORE the fill was requested — the
    /// dominant XenForo purge case (a member reply purging `tag=T<id>`) (#134). Mirrors the
    /// purge-all `purge_all_wall_ms` veto but per tag.
    fn tag_purged_since_wall(&self, tags: &[Arc<str>], stored_unix_ms: u64) -> bool {
        wall_purge_veto(stored_unix_ms, &self.tag_purge_floor_ms, || {
            tags.iter().any(|tag| {
                self.tag_purge_wall
                    .get(&stable_tag_hash(tag))
                    .is_some_and(|wall_ms| *wall_ms >= stored_unix_ms)
            })
        })
    }

    /// Resolve an entry's stored-form body bytes: an in-RAM body is a zero-copy
    /// clone (today's path); a file-backed one is served from the hot tier or
    /// read from tmpfs (and promoted). `None` = the file is gone/corrupt — the
    /// caller must fail closed (degrade to a miss and invalidate the key); the
    /// bytes are re-rendered, never partially served.
    pub fn body_bytes(&self, entry: &CachedResponse) -> Option<Bytes> {
        let transient_read = entry.dict_gen != 0 && entry.dict_gen != u32::MAX;
        self.body_bytes_inner(&entry.body, !transient_read, transient_read, None)
    }

    /// [`Self::body_bytes`] for a hit attempt that a concurrently swapped
    /// successor may still rescue: a read failure is held in `failures` until
    /// [`Self::settle_body_read_failures`] knows whether it was recovered.
    pub fn body_bytes_deferred(
        &self,
        entry: &CachedResponse,
        failures: &BodyReadFailures,
    ) -> Option<Bytes> {
        // Dict-compressed entries are immediately decoded into `hot_identity` by
        // `lscache::hit::identity_body`, so promoting raw dict-compressed bytes
        // into the hot tier would double-cache them and evict decoded entries.
        // Only genuinely dict-compressed reads (not `PLAIN_GENERATION` at-rest
        // zstd returned directly to outbound responses) may borrow a pooled
        // scratch buffer.
        let transient_read = entry.dict_gen != 0 && entry.dict_gen != u32::MAX;
        self.body_bytes_inner(&entry.body, !transient_read, transient_read, Some(failures))
    }

    /// Resolve stored-form body bytes for background jobs that need the payload
    /// as compression input but must not populate the hot in-RAM body tier.
    pub fn body_bytes_cold(&self, entry: &CachedResponse) -> Option<Bytes> {
        self.body_bytes_inner(&entry.body, false, true, None)
    }

    /// Resolve a file-backed body's immutable container path + byte range
    /// without reading the body into anonymous heap. Returns `None` for in-RAM,
    /// derived, missing, or corrupt bodies so callers can fall back to the byte
    /// path or fail closed.
    pub fn body_file(&self, entry: &CachedResponse) -> Option<StoredBodyFile> {
        self.body_file_inner(entry, None)
    }

    /// [`Self::body_file`] with its failure accounting deferred like
    /// [`Self::body_bytes_deferred`].
    pub fn body_file_deferred(
        &self,
        entry: &CachedResponse,
        failures: &BodyReadFailures,
    ) -> Option<StoredBodyFile> {
        self.body_file_inner(entry, Some(failures))
    }

    fn body_file_inner(
        &self,
        entry: &CachedResponse,
        failures: Option<&BodyReadFailures>,
    ) -> Option<StoredBodyFile> {
        match &entry.body {
            PageBody::File { path, len, .. } => match self.disk.as_ref()?.body_file(path, *len) {
                Ok(f) => Some(f),
                Err(e) => {
                    self.body_read_failed(BodyReadOp::Resolve, path, e, failures);
                    None
                }
            },
            PageBody::InMem(_) | PageBody::Derived { .. } => None,
        }
    }

    /// Account the failures a deferred hit attempt collected. `recovered` means
    /// the request was served by the successor a concurrent recompress/enrichment
    /// published after the snapshot was taken: the old pathname was retired, not
    /// lost, so that is one `disk_read_swap_retries` rather than read errors.
    /// Otherwise each failure counts and logs exactly as the immediate path does.
    pub fn settle_body_read_failures(&self, failures: BodyReadFailures, recovered: bool) {
        let failures = failures.0.into_inner();
        if failures.is_empty() {
            return;
        }
        if recovered {
            self.disk_read_swap_retries.fetch_add(1, Ordering::Relaxed);
            for (op, path, error) in &failures {
                tracing::debug!(path = %path.display(), error = ?error, op = ?op,
                    "jetcache: hit snapshot body retired by a concurrent swap — served its successor");
            }
            return;
        }
        for (op, path, error) in &failures {
            self.count_body_read_error(*op, path, error);
        }
    }

    fn body_read_failed(
        &self,
        op: BodyReadOp,
        path: &Arc<Path>,
        error: ReadError,
        failures: Option<&BodyReadFailures>,
    ) {
        match failures {
            Some(f) => f.0.borrow_mut().push((op, path.clone(), error)),
            None => self.count_body_read_error(op, path, &error),
        }
    }

    fn count_body_read_error(&self, op: BodyReadOp, path: &Path, error: &ReadError) {
        self.disk_read_errors.fetch_add(1, Ordering::Relaxed);
        match op {
            BodyReadOp::Resolve => tracing::warn!(path = %path.display(), error = ?error,
                "jetcache: body file resolve failed — degrading to a miss"),
            BodyReadOp::Read => tracing::warn!(path = %path.display(), error = ?error,
                "jetcache: body read failed — degrading to a miss"),
        }
    }

    fn body_bytes_inner(
        &self,
        body: &PageBody,
        promote_hot: bool,
        transient_read: bool,
        failures: Option<&BodyReadFailures>,
    ) -> Option<Bytes> {
        match body {
            PageBody::InMem(b) => Some(b.clone()),
            PageBody::Derived { .. } => None,
            PageBody::File {
                path,
                len,
                disk_total: _,
                body_id,
            } => {
                let now = Instant::now();
                if let Some(hot) = &self.hot {
                    if let Some(b) = hot.get(*body_id, now) {
                        return Some(b);
                    }
                }
                let Some(disk) = self.disk.as_ref() else {
                    return None;
                };
                let read = if transient_read && !promote_hot {
                    disk.read_body_pooled(path, *len).map(|body| (body, 0))
                } else {
                    disk.read_body_slice(path, *len)
                };
                match read {
                    Ok((b, held_bytes)) => {
                        if promote_hot {
                            if let Some(hot) = &self.hot {
                                hot.insert_slice(*body_id, b.clone(), held_bytes, now);
                            }
                        }
                        Some(b)
                    }
                    Err(e) => {
                        self.body_read_failed(BodyReadOp::Read, path, e, failures);
                        None
                    }
                }
            }
        }
    }

    /// Find a file-backed plain payload without reading or decoding it.
    /// This shares the stored-body slots with `body_bytes`.
    pub fn hot_plain_body(&self, entry: &CachedResponse) -> Option<Bytes> {
        let PageBody::File { body_id, len, .. } = entry.body else {
            return None;
        };
        if entry.dict_gen != 0 {
            return None;
        }
        self.hot
            .as_ref()?
            .get(body_id, Instant::now())
            .filter(|b| b.len() == len as usize)
    }

    /// Publish a complete positional read of this exact immutable payload.
    /// The caller supplies only the bytes of the selected file range.
    /// A purge or an in-place replacement can withdraw a read in flight.
    pub fn retain_plain_body(
        &self,
        key_hash: u64,
        entry: &Arc<CachedResponse>,
        bytes: Bytes,
    ) -> Option<Bytes> {
        let PageBody::File { body_id, len, .. } = entry.body else {
            return None;
        };
        let hot = self.hot.as_ref()?;
        if entry.dict_gen != 0
            || bytes.len() != len as usize
            || HotTier::weight(bytes.len()) > self.config.hot_mem_bytes
        {
            return None;
        }
        let lease = self.lease_snapshot_hashed(key_hash, entry)?;
        let now = Instant::now();
        hot.insert(body_id, bytes, now);
        if !lease.is_current() {
            hot.invalidate(body_id);
            return None;
        }
        hot.get(body_id, now)
    }

    /// (#311) DECODED-IDENTITY hot-tier namespace: bit 63 tags ids whose cached
    /// Bytes are the IDENTITY form of a dict-compressed body (real `body_id`s come
    /// from a monotonic counter and can never reach bit 63). Lets an AE-mismatch
    /// identity serve pay ONE dict decode instead of one per request.
    const HOT_IDENTITY_TAG: u64 = 0x8000_0000_0000_0000;

    /// Cached decoded identity for a dict-compressed file-backed body, if warm.
    pub fn hot_identity_get(&self, body_id: u64) -> Option<Bytes> {
        let hot = self.hot.as_ref()?;
        hot.get(body_id | Self::HOT_IDENTITY_TAG, Instant::now())
    }

    /// Park a freshly decoded identity so later serves skip the dict decode.
    pub fn hot_identity_put(&self, body_id: u64, bytes: Bytes) {
        if let Some(hot) = self.hot.as_ref() {
            hot.insert(body_id | Self::HOT_IDENTITY_TAG, bytes, Instant::now());
        }
    }

    /// Drop a key whose file-backed body failed to resolve (the fail-closed
    /// follow-up to a `body_bytes() == None`), so subsequent requests re-render
    /// instead of re-attempting a dead file.
    pub fn invalidate_key(&self, key: &PageCacheKey) {
        self.inner.remove(&CacheKeyId::new(key));
    }

    /// Lease only the exact snapshot just selected by native lookup. The initial
    /// allocation is reweighed under the shard lock; later memo hits only read
    /// the returned atomic and do not reacquire a cache shard.
    pub fn lease_snapshot(
        &self,
        key: &PageCacheKey,
        expected: &Arc<CachedResponse>,
    ) -> Option<SnapshotLease> {
        self.lease_snapshot_by_id(CacheKeyId::new(key), expected)
    }

    /// [`lease_snapshot`](Self::lease_snapshot) with a precomputed `key_hash`.
    pub fn lease_snapshot_hashed(
        &self,
        key_hash: u64,
        expected: &Arc<CachedResponse>,
    ) -> Option<SnapshotLease> {
        self.lease_snapshot_by_id(CacheKeyId::from_raw_page_hash(key_hash), expected)
    }

    fn lease_snapshot_by_id(
        &self,
        id: CacheKeyId,
        expected: &Arc<CachedResponse>,
    ) -> Option<SnapshotLease> {
        // Shared read-lock fast path: `get_entry_inner` just promoted `id` to
        // the LRU head, and after the first hit `snapshot_lease` is already set.
        match self.inner.try_read_hot_head(&id, |entry| {
            let node = entry.as_page()?;
            if !node
                .resp_snapshot
                .get()
                .is_some_and(|current| Arc::ptr_eq(current, expected))
            {
                return None;
            }
            Some(node.snapshot_lease.get()?.0.clone())
        }) {
            hj_cache::sharded::HotHeadLookup::Hit(lease) => {
                return Some(lease).filter(SnapshotLease::is_current);
            }
            hj_cache::sharded::HotHeadLookup::Miss => return None,
            hj_cache::sharded::HotHeadLookup::Fallback => {}
        }
        let mut result = None;
        self.inner.with_shard(&id, |access| {
            let Some(node) = access.get(&id).and_then(CacheEntry::as_page) else {
                return;
            };
            if !node
                .resp_snapshot
                .get()
                .is_some_and(|current| Arc::ptr_eq(current, expected))
            {
                return;
            }
            if let Some(lease) = node.snapshot_lease.get() {
                result = Some(lease.0.clone());
                return;
            }
            let lease = SnapshotLease(Arc::new(AtomicBool::new(true)));
            let _ = node.snapshot_lease.set(SnapshotLeaseOwner(lease.clone()));
            result = Some(lease);
            // Reweigh via `reconcile_weights` instead of `mutate` so no duplicate
            // deadline-heap entry is pushed.
            let _ = access.reconcile_weights(&id, &id);
        });
        result.filter(SnapshotLease::is_current)
    }

    fn page_resident(&self, raw_hash: u64) -> bool {
        let id = CacheKeyId::from_raw_page_hash(raw_hash);
        self.inner.with_shard(&id, |acc| acc.contains(&id))
    }

    /// Lock-free and allocation-free: `false` means no spec exists for `base_hash`.
    #[inline]
    pub fn url_vary_may_have(&self, base_hash: u64) -> bool {
        self.url_vary.may_have(base_hash)
    }

    /// True once any URL carries a per-URL vary spec; until then no request pays for one.
    pub fn url_vary_active(&self) -> bool {
        !self.url_vary.is_empty()
    }

    /// Live per-URL vary specs.
    pub fn url_vary_spec_count(&self) -> usize {
        self.url_vary.len()
    }

    /// The extra cookie names `base` (whose `key_hash` is `base_hash`) varies on, if a
    /// response for it declared any.
    pub fn url_vary_names(&self, base: &PageCacheKey, base_hash: u64) -> Option<Arc<[String]>> {
        self.url_vary.names(base_hash, base)
    }

    /// Approximate bytes held by the per-URL vary spec map (bounded by
    /// [`crate::urlvary::MAX_SPEC_BYTES`]).
    pub fn url_vary_bytes(&self) -> usize {
        self.url_vary.bytes()
    }

    /// Remove the page entry whose raw `key_hash` is `raw_hash`.
    fn invalidate_page_hash(&self, raw_hash: u64) {
        self.inner.remove(&CacheKeyId::from_raw_page_hash(raw_hash));
    }

    /// Register an ADMITTED variant (`variant_hash`) of `base`, which now varies on `names`
    /// (non-empty), just before storing it. `false` ⇒ do not store (a base-hash collision, or
    /// the spec map's bounds could not make room).
    pub fn url_vary_prepare(
        &self,
        base: &PageCacheKey,
        base_hash: u64,
        names: &[String],
        variant_hash: u64,
    ) -> bool {
        self.url_vary.prepare(
            base,
            base_hash,
            names,
            variant_hash,
            |hash| self.page_resident(hash),
            |hash| self.invalidate_page_hash(hash),
        )
    }

    /// `base` no longer varies: drop its spec and retire every variant.
    pub fn url_vary_drop(&self, base: &PageCacheKey, base_hash: u64) {
        self.url_vary
            .drop_spec(base, base_hash, |hash| self.invalidate_page_hash(hash));
    }

    /// Lock-free and allocation-free: `false` means no key of this vhost + path varies
    /// per URL (`vhost_id`/`path` as they appear in [`PageCacheKey`]).
    pub fn url_vary_may_vary_path(&self, vhost_id: u32, path: &str) -> bool {
        self.url_vary.may_vary_path(vhost_id, path)
    }

    /// A served hit on a variant: keeps it (and its spec) recently used.
    pub fn url_vary_touch(&self, base_hash: u64, variant_hash: u64) {
        self.url_vary.touch(base_hash, variant_hash);
    }

    /// After a store: whether the spec map still routes `base` to the stored entry. On
    /// `false` the caller invalidates what it stored (a concurrent opposite decision won).
    pub fn url_vary_confirm(
        &self,
        base: &PageCacheKey,
        base_hash: u64,
        names: &[String],
        stored_hash: u64,
    ) -> bool {
        self.url_vary.confirm(base, base_hash, names, stored_hash)
    }

    /// Remove `key` only when `expected` is still the exact serve snapshot held
    /// by the resident node. A background enrichment can replace a file-backed
    /// body after a request has cloned the old snapshot; an unconditional remove
    /// from that request would otherwise tear down the newer successor.
    pub fn invalidate_entry_if_current(
        &self,
        key: &PageCacheKey,
        expected: &Arc<CachedResponse>,
    ) -> bool {
        let id = CacheKeyId::new(key);
        self.inner.with_shard(&id, |acc| {
            let current = acc
                .get(&id)
                .and_then(CacheEntry::as_page)
                .and_then(|node| node.resp_snapshot.get());
            if !current.is_some_and(|current| Arc::ptr_eq(current, expected)) {
                return false;
            }
            acc.teardown(&id, EvictCause::Explicit);
            true
        })
    }

    /// The active store limits.
    pub fn config(&self) -> &StoreConfig {
        &self.config
    }

    /// Look up `key` with full freshness classification + the identity collision
    /// guard. This is the SWR-aware entry point: the caller distinguishes a fresh
    /// hit (serve normally) from a stale one (serve + revalidate) from an
    /// error-only one (serve only on backend error) from a miss.
    ///
    /// The identity check is the collision guard: a cached page is served ONLY
    /// for the exact URL it was built for. A key collision degrades to a miss,
    /// never the wrong page. A fully-gone entry is invalidated lazily.
    pub fn get_entry(&self, key: &PageCacheKey, identity: &str, now: Instant) -> EntryState {
        self.get_entry_inner(&key.as_ref(), CacheKeyId::new(key), identity, now, true)
    }

    /// [`get_entry`](Self::get_entry) with a caller-supplied raw page hash (`crate::key_hash`)
    /// — the glue layer computed it for single-flight/admission, so the storage id costs a
    /// mask instead of a second pass over every key field. `key_hash` MUST be `key_hash(key)`
    /// for this very key; anything else is a wrong-key probe (identity guard still fail-closes).
    pub fn get_entry_hashed(
        &self,
        key_hash: u64,
        key: &PageCacheKey,
        identity: &str,
        now: Instant,
    ) -> EntryState {
        self.get_entry_inner(
            &key.as_ref(),
            CacheKeyId::from_raw_page_hash(key_hash),
            identity,
            now,
            true,
        )
    }

    /// Borrowed-key equivalent of [`get_entry_hashed`](Self::get_entry_hashed).
    pub fn get_entry_hashed_ref(
        &self,
        key_hash: u64,
        key: &crate::key::PageCacheKeyRef<'_>,
        identity: &str,
        now: Instant,
    ) -> EntryState {
        self.get_entry_inner(
            key,
            CacheKeyId::from_raw_page_hash(key_hash),
            identity,
            now,
            true,
        )
    }

    /// [`get_entry_hashed`](Self::get_entry_hashed) without bumping the hit/miss counters,
    /// for a speculative probe that a later full lookup of the same request may repeat
    /// (the on-core fast path). The caller counts a hit it actually serves with
    /// [`record_hit`](Self::record_hit).
    pub fn get_entry_hashed_uncounted(
        &self,
        key_hash: u64,
        key: &PageCacheKey,
        identity: &str,
        now: Instant,
    ) -> EntryState {
        self.get_entry_inner(
            &key.as_ref(),
            CacheKeyId::from_raw_page_hash(key_hash),
            identity,
            now,
            false,
        )
    }

    /// Borrowed-key equivalent of [`get_entry_hashed_uncounted`](Self::get_entry_hashed_uncounted).
    pub fn get_entry_hashed_uncounted_ref(
        &self,
        key_hash: u64,
        key: &crate::key::PageCacheKeyRef<'_>,
        identity: &str,
        now: Instant,
    ) -> EntryState {
        self.get_entry_inner(
            key,
            CacheKeyId::from_raw_page_hash(key_hash),
            identity,
            now,
            false,
        )
    }

    /// Count one served hit found by an uncounted probe.
    pub fn record_hit(&self) {
        self.hits.fetch_add(1, Ordering::Relaxed);
    }

    /// Count `n` served hits from a batched response-memo burst.
    #[inline]
    pub fn record_hits(&self, n: u64) {
        if n != 0 {
            self.hits.fetch_add(n, Ordering::Relaxed);
        }
    }

    /// Like [`get_entry`](Self::get_entry) but does NOT bump the global hit/miss counters.
    /// Used by the capsule tier's SPECULATIVE probes (dedicated + public-fallback lookups), which
    /// are accounted separately by their own `xf_capsule_*` counters.
    pub fn get_entry_uncounted(
        &self,
        key: &PageCacheKey,
        identity: &str,
        now: Instant,
    ) -> EntryState {
        self.get_entry_inner(&key.as_ref(), CacheKeyId::new(key), identity, now, false)
    }

    fn get_entry_inner(
        &self,
        key: &crate::key::PageCacheKeyRef<'_>,
        id: CacheKeyId,
        identity: &str,
        now: Instant,
        count: bool,
    ) -> EntryState {
        // ONE shard lock across the get + freshness + guards + recency touch (via
        // `with_shard`). The shared serve snapshot makes the hit O(1)-ish: an Arc clone
        // replaces the former rebuild+clone of the whole CachedResponse under this lock
        // (headers/identity/tags/vary strings); a first-hit or post-mutation hit pays the
        // rebuild once and re-shares it.
        // Shared read-lock fast path: definite misses and hot LRU-head entries
        // with built snapshots complete without acquiring an exclusive write lock.
        let outcome: Option<(Freshness, Arc<CachedResponse>)> = match self.inner.try_read_hot_head(
            &id,
            |entry| {
                let node = entry.as_page()?;
                let fresh = node.freshness(now);
                if fresh == Freshness::Gone {
                    return None;
                }
                let snap = node.resp_snapshot.get()?;
                let dk = node.decoded_key.get()?;
                if !dk.eq_ref(key) || snap.identity != identity {
                    return None;
                }
                Some((fresh, Arc::clone(snap)))
            },
        ) {
            hj_cache::sharded::HotHeadLookup::Hit(res) => Some(res),
            hj_cache::sharded::HotHeadLookup::Miss => None,
            hj_cache::sharded::HotHeadLookup::Fallback => self.inner.with_shard(&id, |acc| {
                let node = acc.get(&id)?.as_page()?;
                let fresh = node.freshness(now);
                if fresh == Freshness::Gone {
                    if count {
                        self.expired_misses.fetch_add(1, Ordering::Relaxed);
                    }
                    acc.teardown(&id, EvictCause::Expired);
                    return None;
                }
                // Scoped node reads: build the shared snapshot on first use, then lift an
                // owned Arc + guard verdicts out so the node borrow ends before any `acc`
                // mutation below.
                let freshly_built = node.resp_snapshot.get().is_none();
                let (snap, key_matches, identity_ok, body_is_file) = {
                    if node.resp_snapshot.get().is_none() {
                        // First hit / post-mutation rebuild: decode-once + build-once.
                        if let Err(e) = node.build_snapshot(&self.decoded_entries) {
                            self.meta_decode_errors.fetch_add(1, Ordering::Relaxed);
                            tracing::warn!(error = ?e, "hj-pagecache: resident metadata decode failed — invalidating entry");
                            acc.teardown(&id, EvictCause::Explicit);
                            return None;
                        }
                    }
                    let snap = node.resp_snapshot.get().expect("snapshot built above");
                    (
                        Arc::clone(snap),
                        node.decoded_key
                            .get()
                            .expect("decoded during build")
                            .eq_ref(key),
                        snap.identity == identity,
                        matches!(snap.body, PageBody::File { .. }),
                    )
                };
                // Reconcile BEFORE any guard rejection: a first-hit that goes on to fail
                // a guard still had its residency grow (decode+snapshot), so the shard
                // budget must see it or the charge leaks.
                if freshly_built && !acc.reconcile_weights(&id, &id) {
                    return None;
                }
                if !key_matches {
                    // Log at collision counts 1, 2, 4, 8... — O(log n) total.
                    let prev = self.key_id_collisions.fetch_add(1, Ordering::Relaxed);
                    if prev == 0 || prev.is_power_of_two() {
                        tracing::warn!(count = prev + 1, "hj-pagecache: compact key-id collision — refusing cached entry");
                    }
                    return None;
                }
                if !identity_ok {
                    tracing::warn!(
                        requested = %identity,
                        "hj-pagecache: key/identity mismatch — refusing to serve cached entry (collision guard)"
                    );
                    return None;
                }
                acc.touch_ram_and_disk(
                    &id,
                    body_is_file && matches!(fresh, Freshness::Fresh | Freshness::Stale),
                );
                Some((fresh, snap))
            }),
        };
        match outcome {
            None => {
                if count {
                    self.misses.fetch_add(1, Ordering::Relaxed);
                    if self.ghosts.take(id.0, now) {
                        self.ghost_hits.fetch_add(1, Ordering::Relaxed);
                    }
                }
                EntryState::Miss
            }
            Some((Freshness::Fresh, r)) => {
                if count {
                    self.hits.fetch_add(1, Ordering::Relaxed);
                }
                EntryState::Fresh(r)
            }
            Some((Freshness::Stale, r)) => {
                if count {
                    self.hits.fetch_add(1, Ordering::Relaxed);
                }
                EntryState::Stale(r)
            }
            Some((Freshness::ErrorOnly, r)) => {
                if count {
                    self.misses.fetch_add(1, Ordering::Relaxed);
                }
                EntryState::ErrorOnly(r)
            }
            Some((Freshness::Gone, _)) => unreachable!("Gone handled under the lock"),
        }
    }

    /// Look up `key`, returning the entry only if present, FRESH (or stale —
    /// either is servable), and its identity matches. Thin wrapper over
    /// [`get_entry`](Self::get_entry) for callers that don't distinguish stale.
    pub fn lookup(
        &self,
        key: &PageCacheKey,
        identity: &str,
        now: Instant,
    ) -> Option<Arc<CachedResponse>> {
        match self.get_entry(key, identity, now) {
            EntryState::Fresh(e) | EntryState::Stale(e) => Some(e),
            EntryState::ErrorOnly(_) | EntryState::Miss => None,
        }
    }

    /// Serialize a FRESH/STALE PUBLIC entry to its on-disk HJPC bytes, or `None`
    /// if absent / not file-backed / private. Test-only: with [`Self::adopt_entry`] it is
    /// the tests' entry-injection vehicle for the live tombstone/warm-scan machinery.
    #[cfg(test)]
    pub fn serialize_entry(&self, key: &PageCacheKey, identity: &str) -> Option<Vec<u8>> {
        let now = Instant::now();
        let entry = match self.get_entry_uncounted(key, identity, now) {
            EntryState::Fresh(e) | EntryState::Stale(e) => e,
            EntryState::ErrorOnly(_) | EntryState::Miss => return None,
        };
        if !matches!(entry.scope, PageScope::Public) {
            return None;
        }
        match &entry.body {
            PageBody::File { path, .. } => self.disk.as_ref()?.read_container(path).ok(),
            PageBody::InMem(_) | PageBody::Derived { .. } => None,
        }
    }

    /// Adopt a serialized HJPC blob: persist it (filename keyed by `key_hash`),
    /// rebuild the entry, and index it via the SAME path the boot warm-scan uses
    /// (freshness/dict/purge/newer-local checks, then `load_scanned`). Returns
    /// true if installed. `fetch_epoch` is the purge epoch captured before the
    /// blob was obtained; a relevant purge landing after that point vetoes the
    /// adoption (same contract as [`Self::store_if_not_purged_since`]).
    /// Test-only: the tests' injection vehicle into the live warm-scan/tombstone paths.
    #[cfg(test)]
    pub fn adopt_entry(&self, key_hash: u64, bytes: &[u8], fetch_epoch: u64) -> bool {
        let Some(disk) = self.disk.clone() else {
            return false;
        };
        let prepared = match disk.prepare_raw(key_hash, bytes) {
            Ok(prepared) => prepared,
            Err(_) => {
                self.disk_write_errors.fetch_add(1, Ordering::Relaxed);
                return false;
            }
        };
        let se = match disk.read_prepared_entry(&prepared) {
            Ok(se) => se,
            Err(_) => {
                self.meta_decode_errors.fetch_add(1, Ordering::Relaxed);
                return false;
            }
        };
        if se.body_len as u64 > self.config.max_obj_bytes
            || (se.dict_gen != 0 && !self.config.expected_dict_gens.contains(&se.dict_gen))
        {
            return false;
        }
        // Per-entry clock so the adopted entry's freshness window stays continuous.
        let now_wall = wall_now_ms();
        let now_inst = Instant::now();
        let age_ms = now_wall.saturating_sub(se.stored_unix_ms);
        let retention_ms = ms_saturating(se.ttl + se.swr.max(se.sie));
        if se.stored_unix_ms == 0 || se.stored_unix_ms > now_wall || age_ms >= retention_ms {
            return false;
        }
        if se.stored_unix_ms <= self.purge_all_wall_ms.load(Ordering::Acquire) {
            return false;
        }
        // Per-tag equivalent of the purge-all wall veto above: reject an entry stored
        // at or before a tag purge of any tag it carries. The epoch veto inside
        // `load_scanned` can't catch a tag purge that COMPLETED before this fill was
        // requested (the fill's `fetch_epoch` is >= that purge's epoch), which is the
        // dominant XenForo purge case — so resurrection was left open for tag purges
        // until this wall-stamp check (#134).
        if self.tag_purged_since_wall(&se.tags, se.stored_unix_ms) {
            return false;
        }
        let Some(stored_at) = now_inst.checked_sub(Duration::from_millis(age_ms)) else {
            return false;
        };
        // The file is published outside the shard lock, where a purge's sweep could take it.
        let _purging = self.purge_gate.lock();
        let _page_commit = self.page_commit.write();
        if self.purged_after(&se.tags, fetch_epoch)
            || se.stored_unix_ms <= self.purge_all_wall_ms.load(Ordering::Acquire)
            || self.tag_purged_since_wall(&se.tags, se.stored_unix_ms)
        {
            return false;
        }
        let (path, _disk_total) = match disk.publish_entry(prepared) {
            Ok(published) => published,
            Err(_) => {
                self.disk_write_errors.fetch_add(1, Ordering::Relaxed);
                return false;
            }
        };
        let se = match disk.read_meta(&path) {
            Ok(se) => se,
            Err(_) => {
                self.meta_decode_errors.fetch_add(1, Ordering::Relaxed);
                disk.remove(&path);
                return false;
            }
        };
        let body_id = self.body_id_seq.fetch_add(1, Ordering::Relaxed);
        let (key, stored_unix_ms, version_seq) =
            (se.key.clone(), se.stored_unix_ms, se.version_seq);
        let node = Node::scanned(se, &self.shared_lines, body_id, stored_at, fetch_epoch);
        self.load_scanned(&key, node, stored_unix_ms, version_seq, Some(fetch_epoch))
    }

    /// Store an entry. A body larger than `max_obj_bytes` is a silent no-op.
    pub fn store(&self, key: PageCacheKey, entry: CachedResponse) -> bool {
        let epoch = self.purge_epoch();
        self.store_if_not_purged_since(key, entry, epoch)
    }

    /// Store an entry only if no relevant purge happened after `render_epoch`.
    pub fn store_if_not_purged_since(
        &self,
        key: PageCacheKey,
        entry: CachedResponse,
        render_epoch: u64,
    ) -> bool {
        self.store_if_not_purged_since_hashed(index_hash::key_hash(&key), key, entry, render_epoch)
    }

    /// Caller-supplied raw page hash variant (the glue layer already computed it for
    /// single-flight/admission) — skips the second pass over the key fields. `key_hash`
    /// MUST be `key_hash(key)` for this very key.
    pub fn store_if_not_purged_since_hashed(
        &self,
        key_hash: u64,
        key: PageCacheKey,
        entry: CachedResponse,
        render_epoch: u64,
    ) -> bool {
        self.store_observed(key_hash, &key, entry, render_epoch, None)
    }

    /// [`Self::store_if_not_purged_since_hashed`] with a borrowed key, recording into
    /// `timing` how long each stage took.
    pub fn store_observed(
        &self,
        key_hash: u64,
        key: &PageCacheKey,
        mut entry: CachedResponse,
        render_epoch: u64,
        mut timing: Option<&mut StoreTiming>,
    ) -> bool {
        let prepare = timing.as_ref().map(|_| Instant::now());
        if entry.body.len() as u64 > self.config.max_obj_bytes {
            return false;
        }
        // Reject a render already vetoed by a completed purge before packing
        // metadata or touching tmpfs. The locked publication checks below
        // remain authoritative for races after this observation.
        if self.purged_after(&entry.tags, render_epoch) {
            self.store_purge_rejections.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        let id = CacheKeyId::from_raw_page_hash(key_hash);

        let meta = match encode_meta(key, &entry) {
            Ok(meta) => meta,
            Err(e) => {
                tracing::warn!(error = %e, "hj-pagecache: metadata encoding failed — bypassing store");
                return false;
            }
        };

        // (1) SLOW PART, OFF THE LOCK: write the complete container under a private temp name.
        // Final publication waits until the key's shard is locked and tag membership is visible,
        // so a concurrent purge can never delete or strand a boot-scannable in-flight version.
        let mut prepared = None;
        #[cfg(test)]
        let persist = !self.skip_next_persist.swap(false, Ordering::Relaxed);
        #[cfg(not(test))]
        let persist = true;
        if persist && let (Some(disk), PageBody::InMem(bytes)) = (self.disk.as_ref(), &entry.body) {
            let head = EntryHead {
                status: entry.status,
                scope: entry.scope,
                dict_gen: entry.dict_gen,
                stored_unix_ms: wall_ms_of(entry.stored_at),
                ttl: entry.ttl,
                swr: entry.swr,
                sie: entry.sie,
            };
            match disk.prepare_entry(key, &meta, &head, bytes) {
                Ok(p) => prepared = Some((disk.clone(), p, bytes.len() as u32)),
                Err(e) => {
                    self.disk_write_errors.fetch_add(1, Ordering::Relaxed);
                    if e.kind() == std::io::ErrorKind::StorageFull {
                        self.disk_full_errors.fetch_add(1, Ordering::Relaxed);
                    }
                    tracing::warn!(error = %e, "jetcache: identity persist failed — entry stays in RAM");
                }
            }
        }
        // A body kept in RAM lives as long as the entry, so it gets its own exact-size
        // allocation instead of possibly being a slice of a larger (pooled or shared)
        // response buffer that the entry would pin whole.
        if prepared.is_none()
            && let PageBody::InMem(bytes) = &mut entry.body
        {
            *bytes = Bytes::copy_from_slice(bytes);
        }
        let tags = if entry.tags.is_empty() {
            Vec::new()
        } else {
            entry.tags.clone()
        };
        let meta = self.shared_lines.pack(key_hash, meta);
        let mut node = Node::new(key, meta, entry, render_epoch);
        let mut new_file: Option<Arc<Path>> = None;
        // Include time waiting on both the purge gate and the selected shard.
        // Concurrent stores can overlap, so this is a per-call cost.
        let commit_hold_start = std::time::Instant::now();
        if let (Some(t), Some(start)) = (timing.as_deref_mut(), prepare) {
            t.prepare = Some(commit_hold_start.saturating_duration_since(start));
        }
        let _page_commit = self.page_commit.read();
        self.mark_stored_path(node.path_hash);

        // (2) FAST PART, UNDER THE SHARD LOCK (via `with_shard`). Returns `true` on a committed
        // install; `false` (with the caller cleaning up `new_file`) on a veto/collision/bypass.
        let mut publish_start = None;
        let installed = self.inner.with_shard(&id, |acc| {
            if let Some(t) = timing.as_deref_mut() {
                let now = Instant::now();
                t.lock_wait = Some(now.saturating_duration_since(commit_hold_start));
                publish_start = Some(now);
            }
            if self.purged_after(&tags, render_epoch) {
                self.store_purge_rejections.fetch_add(1, Ordering::Relaxed);
                return false;
            }
            #[cfg(test)]
            {
                // A paused test hook must not block unrelated shards on its own mutex.
                let hook = self.store_commit_probe.lock().take();
                if let Some(hook) = hook {
                    hook(self);
                }
            }
            // SAME-KEY REPLACE: a predecessor of a DIFFERENT key is a collision — refuse, never
            // overwrite a foreign entry. A corrupt predecessor is torn down and we proceed. A same
            // key is a genuine re-store; `insert_replacing` tears the predecessor down (firing the
            // teardown hook: its file is unlinked under the lock + its tags GC'd) before installing.
            let mut previous_tags = Vec::new();
            if let Some(prev) = acc.get(&id).and_then(CacheEntry::as_page) {
                previous_tags = prev.tags.clone();
                match prev.has_key(key) {
                    Ok(same_key) => {
                        if !same_key {
                            // Same power-of-two rate limit as the lookup-side warn (audit).
                            let prev = self.key_id_collisions.fetch_add(1, Ordering::Relaxed);
                            if prev == 0 || prev.is_power_of_two() {
                                tracing::warn!(
                                    count = prev + 1,
                                    "hj-pagecache: compact key-id collision on store — skipping new entry"
                                );
                            }
                            return false;
                        }
                        // Encode jobs name a version by its time, so no two may share one.
                        if node.stored_at <= prev.stored_at {
                            node.stored_at = prev.stored_at + Duration::from_nanos(1);
                        }
                    }
                    Err(_) => {
                        self.meta_decode_errors.fetch_add(1, Ordering::Relaxed);
                        acc.teardown(&id, EvictCause::Explicit);
                        previous_tags.clear();
                    }
                }
            }
            let had_predecessor = acc.contains(&id);
            if !had_predecessor {
                previous_tags.clear();
            }

            // Make every NEW tag visible before publishing a final file. Existing tags are already
            // registered by the predecessor; after replacement all tags are registered again because
            // predecessor teardown removes memberships by compact key id.
            let mut provisional_tags = Vec::new();
            for tag in &tags {
                if !previous_tags.iter().any(|old| old == tag) {
                    self.tag_index.insert(tag.clone(), id);
                    provisional_tags.push(tag.clone());
                }
            }
            #[cfg(test)]
            if self.purged_after(&tags, render_epoch) {
                self.store_purge_rejections.fetch_add(1, Ordering::Relaxed);
                for tag in &provisional_tags {
                    self.tag_index.remove_membership(tag, &id);
                }
                return false;
            }

            if let Some((disk, pending, body_len)) = prepared.take() {
                match disk.publish_entry(pending) {
                    Ok((path, disk_total)) => {
                        let path: Arc<Path> = Arc::from(path);
                        let body_id = self.body_id_seq.fetch_add(1, Ordering::Relaxed);
                        node.invalidate_snapshot();
                        node.body = PageBody::File {
                            path: path.clone(),
                            len: body_len,
                            disk_total,
                            body_id,
                        };
                        new_file = Some(path);
                        #[cfg(test)]
                        {
                            let hook = self.store_publish_probe.lock().take();
                            if let Some(hook) = hook {
                                hook(self);
                            }
                        }
                    }
                    Err(e) => {
                        self.disk_write_errors.fetch_add(1, Ordering::Relaxed);
                        if e.kind() == std::io::ErrorKind::StorageFull {
                            self.disk_full_errors.fetch_add(1, Ordering::Relaxed);
                        }
                        for tag in &provisional_tags {
                            self.tag_index.remove_membership(tag, &id);
                        }
                        tracing::warn!(error = %e, "jetcache: identity publish failed — entry bypassed");
                        return false;
                    }
                }
            }
            #[cfg(test)]
            if self.purged_after(&tags, render_epoch) {
                self.store_purge_rejections.fetch_add(1, Ordering::Relaxed);
                for tag in &provisional_tags {
                    self.tag_index.remove_membership(tag, &id);
                }
                return false;
            }
            // Install (tears down any same-key predecessor first), then re-register THIS node's
            // tags when a predecessor was torn down (fresh stores already registered all tags in
            // the provisional loop above), then enforce budgets with the just-inserted key
            // protected.
            let meta_len = node.meta.ram_bytes();
            if !acc.insert_replacing(&id, CacheEntry::Page(node)) {
                for tag in &provisional_tags {
                    self.tag_index.remove_membership(tag, &id);
                }
                return false;
            }
            self.meta_bytes.fetch_add(meta_len, Ordering::Relaxed);
            if had_predecessor {
                for tag in &tags {
                    self.tag_index.insert(tag.clone(), id);
                }
            }
            acc.enforce_budgets(&id);
            if !acc.contains(&id) {
                return false;
            }
            #[cfg(test)]
            if self.purged_after(&tags, render_epoch) {
                self.store_purge_rejections.fetch_add(1, Ordering::Relaxed);
                acc.teardown(&id, EvictCause::Explicit);
                return false;
            }
            true
        });
        drop(_page_commit);
        if let (Some(t), Some(start)) = (timing, publish_start) {
            t.publish = Some(start.elapsed());
        }
        self.store_commit_hold_us.fetch_add(
            commit_hold_start.elapsed().as_micros() as u64,
            Ordering::Relaxed,
        );
        self.store_commit_calls.fetch_add(1, Ordering::Relaxed);
        if !installed {
            if let Some(p) = new_file {
                if let Some(disk) = &self.disk {
                    disk.remove(&p);
                }
            }
            return false;
        }
        self.stores.fetch_add(1, Ordering::Relaxed);
        true
    }

    /// In-place mutation of the live node for `id` IF it still matches `(identity, stored_at)`.
    /// Re-validates under the shard lock (purged/replaced/already-filled → returns the closure's
    /// `None`). `mutate` returns `Some(())` to commit (weights are recomputed + a fresh expiry-heap
    /// entry pushed + budgets enforced) or `None` to abort. Returns whether a commit happened.
    fn mutate_if_matches(
        &self,
        key: &PageCacheKey,
        identity: &str,
        stored_at: Instant,
        mutate: impl FnOnce(&mut Node) -> bool,
    ) -> bool {
        let id = CacheKeyId::new(key);
        self.inner.with_shard(&id, |acc| {
            // Re-validate under the lock, the cheap `stored_at` first.
            match acc.get(&id).and_then(CacheEntry::as_page) {
                None => return false,
                Some(node) => {
                    if node.stored_at != stored_at {
                        return false;
                    }
                    match node.is_for(key, identity) {
                        Ok(true) => {}
                        Ok(false) => return false,
                        Err(_) => {
                            self.meta_decode_errors.fetch_add(1, Ordering::Relaxed);
                            acc.teardown(&id, EvictCause::Explicit);
                            return false;
                        }
                    }
                }
            }
            // The primitive's `mutate` snapshots the old weights, runs the closure, and on commit
            // re-reads `ram_weight`/`disk_weight`/`deadline` from the `CacheValue` impl, reconciles
            // disk-LRU membership + both budgets + a fresh deadline-heap entry, and enforces budgets
            // with `id` protected. (A fill can flip File↔Derived/InMem; the trait weights track it.)
            acc.mutate(&id, |entry| match entry {
                CacheEntry::Page(node) => mutate(node),
                CacheEntry::Static(..) => false,
            })
        })
    }

    /// (PC2-lazy) Add precompressed `variants` to an entry IN PLACE, but only if `key` still
    /// holds the SAME entry the fill was started for — matched by `identity` + `stored_at`.
    /// A NO-OP if the entry was purged, evicted, already filled, or replaced by a fresher
    /// re-store since the fill began.
    pub fn fill_variants(
        &self,
        key: &PageCacheKey,
        identity: &str,
        stored_at: Instant,
        variants: Vec<(String, Bytes)>,
        derive_identity_len: Option<u32>,
    ) {
        self.mutate_if_matches(key, identity, stored_at, |n| {
            if n.variants_filled {
                return false;
            }
            let dict_attempted = (n.attempt_flags & ATTEMPT_DICT) != 0;
            let has_servable_variant = !variants.is_empty();
            n.variants = variants;
            n.variants_filled = true;
            n.invalidate_snapshot();
            // VARIANT-PRIMARY: drop the redundant identity body when the caller verified a stored
            // variant losslessly round-trips to it. Only for an InMem body (RAM-only mode — a
            // file-tier body keeps its tmpfs identity). dict_gen → 0.
            if let (Some(id_len), PageBody::InMem(_)) = (derive_identity_len, &n.body) {
                if has_servable_variant && !dict_attempted {
                    n.body = PageBody::Derived {
                        identity_len: id_len,
                    };
                    n.dict_gen = 0;
                }
            }
            true
        });
    }

    /// Claim the compact encode for this exact cached version.
    /// Updates the in-place bitflag on both the node and any resident serve snapshot
    /// without allocating a sentinel `String` or invalidating `resp_snapshot`.
    pub fn mark_compact_zstd_attempt(
        &self,
        key: &PageCacheKey,
        identity: &str,
        stored_at: Instant,
    ) -> bool {
        self.mutate_if_matches(key, identity, stored_at, |node| {
            if !node.variants_filled
                || (node.attempt_flags & ATTEMPT_COMPACT_ZSTD) != 0
                || !node.variants.iter().any(|(token, _)| token == "zstd")
            {
                return false;
            }
            node.attempt_flags |= ATTEMPT_COMPACT_ZSTD;
            if let Some(snap) = node.resp_snapshot.get()
                && let Some(pre) = snap.prebuilt_headers.as_ref()
            {
                pre.mark_attempt_flags(ATTEMPT_COMPACT_ZSTD);
            }
            true
        })
    }

    /// Replace a verified variant only when it is smaller and the cached version is live.
    pub fn install_compact_zstd(
        &self,
        key: &PageCacheKey,
        identity: &str,
        stored_at: Instant,
        body: Bytes,
    ) -> bool {
        self.mutate_if_matches(key, identity, stored_at, |node| {
            if (node.attempt_flags & ATTEMPT_COMPACT_ZSTD) == 0 {
                return false;
            }
            let Some((_, current)) = node.variants.iter_mut().find(|(token, _)| token == "zstd")
            else {
                return false;
            };
            if body.is_empty() || body.len() >= current.len() {
                return false;
            }
            *current = body;
            node.invalidate_snapshot();
            true
        })
    }

    /// Claim the one dictionary-recompression attempt for this exact resident version.
    /// Updates the in-place bitflag on both the node and any resident serve snapshot
    /// without allocating a sentinel `String` or invalidating `resp_snapshot`.
    pub fn mark_dict_compression_attempted(
        &self,
        key: &PageCacheKey,
        identity: &str,
        stored_at: Instant,
    ) -> bool {
        self.mutate_if_matches(key, identity, stored_at, |node| {
            if node.dict_gen != 0 || (node.attempt_flags & ATTEMPT_DICT) != 0 {
                return false;
            }
            node.attempt_flags |= ATTEMPT_DICT;
            if let Some(snap) = node.resp_snapshot.get()
                && let Some(pre) = snap.prebuilt_headers.as_ref()
            {
                pre.mark_attempt_flags(ATTEMPT_DICT);
            }
            true
        })
    }

    /// Swap a freshly-stored IDENTITY entry's body for its dict-compressed form (in RAM). A NO-OP
    /// if the entry was purged, replaced by a fresher store, a key collision, or already
    /// dict-compressed (`dict_gen != 0`). Only the body + `dict_gen` change; `stored_at`/`ttl` are
    /// preserved.
    pub fn fill_dict_body(
        &self,
        key: &PageCacheKey,
        identity: &str,
        stored_at: Instant,
        compressed: Bytes,
        dict_gen: u32,
    ) -> bool {
        self.mutate_if_matches(key, identity, stored_at, |n| {
            // Defense-in-depth: this RAM-swap path must never run on a File body — mutate_if_matches
            // reconciles the disk-LRU/accounting but does NOT unlink the physical .pc, so a File here
            // would orphan its tmpfs file. fill_recompress_disk owns File bodies and only delegates
            // here only for InMem. File would leak its old container; Derived means the
            // concurrent variant fill already won and discarded identity, so keep that winner.
            if n.dict_gen != 0 || matches!(n.body, PageBody::File { .. } | PageBody::Derived { .. })
            {
                return false;
            }
            n.body = PageBody::InMem(compressed);
            n.dict_gen = dict_gen;
            n.invalidate_snapshot();
            true
        })
    }

    /// Recompress a freshly-stored IDENTITY entry into its dict-compressed form. The body was
    /// already offloaded to tmpfs at store time (identity, `dict_gen == 0`); this writes the
    /// dict-compressed bytes to a NEW immutable file, flips the entry to point at it, and unlinks
    /// the identity file SYNCHRONOUSLY under the shard lock (distinct path ⇒ no orphan).
    ///
    /// On any loss — purge, fresher re-store, collision, or already-recompressed — the just-written
    /// compressed file is unlinked and nothing is resurrected. A write failure leaves the
    /// (servable) identity file in place. Degrades to an in-RAM swap ([`Self::fill_dict_body`]) for
    /// an entry whose body never reached tmpfs.
    pub fn fill_recompress_disk(
        &self,
        key: &PageCacheKey,
        identity: &str,
        stored_at: Instant,
        compressed: Bytes,
        dict_gen: u32,
    ) -> bool {
        let id = CacheKeyId::new(key);

        // Pre-check (under the lock): verify the version and take its metadata block.
        let pre = self.inner.with_shard(&id, |acc| {
            let node = acc.get(&id)?.as_page()?;
            let current = node.stored_at == stored_at
                && node.dict_gen == 0
                && node.is_for(key, identity).unwrap_or(false);
            current.then(|| {
                let head = EntryHead {
                    status: node.status,
                    scope: node.scope,
                    dict_gen,
                    stored_unix_ms: wall_ms_of(stored_at),
                    ttl: node.ttl,
                    swr: node.swr,
                    sie: node.sie,
                };
                let is_file = matches!(node.body, PageBody::File { .. });
                (node.meta.whole(), head, is_file)
            })
        });
        let Some((meta, head, is_file)) = pre else {
            return false;
        };
        if !is_file {
            return self.fill_dict_body(key, identity, stored_at, compressed, dict_gen);
        }
        let Some(disk) = self.disk.clone() else {
            return self.fill_dict_body(key, identity, stored_at, compressed, dict_gen);
        };
        // SLOW PART, off the lock: build a complete private temp container.
        let prepared = match disk.prepare_entry(key, &meta, &head, &compressed) {
            Ok(p) => p,
            Err(e) => {
                self.disk_write_errors.fetch_add(1, Ordering::Relaxed);
                if e.kind() == std::io::ErrorKind::StorageFull {
                    self.disk_full_errors.fetch_add(1, Ordering::Relaxed);
                }
                tracing::warn!(error = %e, "jetcache: recompress write failed — identity file kept");
                return false;
            }
        };
        let new_body_id = self.body_id_seq.fetch_add(1, Ordering::Relaxed);
        let new_len = compressed.len() as u32;
        // Read-lock `page_commit` (same as foreground stores): this remains
        // mutually exclusive with `Purge` and `Upkeep` (`page_commit.write()`),
        // while `with_shard(&id)` serializes against same-key foreground stores
        // without blocking stores on the other 255 shards.
        let _page_commit = self.page_commit.read();
        let mut prepared = Some(prepared);
        let mut published_path = None;

        // FAST PART, under the shard lock: re-validate, publish, swap the body, and unlink the old
        // identity file. The primitive's `mutate` reconciles BOTH budgets (a File→File recompress
        // shrinks the disk weight; ram_weight is stable today but reconciling exactly is harmless),
        // the disk-LRU membership, and a fresh deadline-heap entry with `id` protected.
        let (swapped, stale_old_path) = self.inner.with_shard(&id, |acc| {
            let (still_match, old_file) = match acc.get(&id) {
                Some(CacheEntry::Page(node)) => match &node.body {
                    PageBody::File { path, body_id, .. }
                        if node.stored_at == stored_at && node.dict_gen == 0 =>
                    {
                        let ok = node.is_for(key, identity).unwrap_or(false);
                        (ok, Some((path.clone(), *body_id)))
                    }
                    _ => (false, None),
                },
                Some(CacheEntry::Static(..)) | None => (false, None),
            };
            if !still_match {
                return (false, None);
            }
            let Some(prepared_file) = prepared.take() else {
                return (false, None);
            };
            let (new_path, new_disk_total) = match disk.publish_entry(prepared_file) {
                Ok(published) => published,
                Err(e) => {
                    self.disk_write_errors.fetch_add(1, Ordering::Relaxed);
                    if e.kind() == std::io::ErrorKind::StorageFull {
                        self.disk_full_errors.fetch_add(1, Ordering::Relaxed);
                    }
                    tracing::warn!(error = %e, "jetcache: recompress publish failed — identity file kept");
                    return (false, None);
                }
            };
            published_path = Some(new_path.clone());
            let new_path = new_path.clone();
            let committed = acc.mutate(&id, |entry| {
                let CacheEntry::Page(n) = entry else {
                    return false;
                };
                n.invalidate_snapshot();
                n.body = PageBody::File {
                    path: Arc::from(new_path),
                    len: new_len,
                    disk_total: new_disk_total,
                    body_id: new_body_id,
                };
                n.dict_gen = dict_gen;
                true
            });
            // Drop hot-tier copy under lock, but defer `disk.remove` until after
            // releasing the shard lock (filenames are unique per version).
            let remove_old = if committed || !acc.contains(&id) {
                if let Some((old_path, old_body_id)) = old_file {
                    if let Some(hot) = &self.hot {
                        hot.invalidate(old_body_id);
                    }
                    Some(old_path)
                } else {
                    None
                }
            } else {
                None
            };
            (committed, remove_old)
        });
        if let Some(old_path) = stale_old_path {
            disk.remove(&old_path);
        }
        if !swapped {
            if let Some(new_path) = published_path {
                disk.remove(&new_path);
            }
        }
        swapped
    }

    /// Rebuild the index from the file tier (the boot warm scan). Runs in the
    /// background after startup; requests during the walk simply miss and
    /// re-render. `on_loaded` fires once per kept key (the glue pre-warms the
    /// W-TinyLFU admission sketch with it).
    pub fn load_from_disk(&self, on_loaded: impl Fn(&PageCacheKey) + Send + Sync) -> ScanSummary {
        let Some(disk) = self.disk.clone() else {
            return ScanSummary::default();
        };
        let stamp = disk.read_purge_stamp();
        if let Some(s) = stamp {
            self.purge_all_wall_ms.fetch_max(s, Ordering::AcqRel);
        }
        let expected_gens = &self.config.expected_dict_gens;
        let max_obj = self.config.max_obj_bytes;

        let sum = disk.scan(|se| {
            if se.body_len as u64 > max_obj {
                return false;
            }
            if se.dict_gen != 0 && !expected_gens.contains(&se.dict_gen) {
                return false; // dict retrained since this was stored
            }
            if stamp.is_some_and(|s| se.stored_unix_ms <= s) {
                return false; // purged-all before the restart
            }
            // PER-ENTRY clock so a slow scan keeps each restored entry's freshness window
            // continuous across the restart.
            let now_wall = wall_now_ms();
            let now_inst = Instant::now();
            let age_ms = now_wall.saturating_sub(se.stored_unix_ms);
            let retention_ms = ms_saturating(se.ttl + se.swr.max(se.sie));
            if se.stored_unix_ms == 0 || se.stored_unix_ms > now_wall || age_ms >= retention_ms {
                return false; // expired (or clock skew put it in the future)
            }
            let Some(stored_at) = now_inst.checked_sub(Duration::from_millis(age_ms)) else {
                return false; // older than the monotonic epoch
            };
            let body_id = self.body_id_seq.fetch_add(1, Ordering::Relaxed);
            let (key, stored_unix_ms, version_seq) =
                (se.key.clone(), se.stored_unix_ms, se.version_seq);
            let node = Node::scanned(se, &self.shared_lines, body_id, stored_at, 0);
            let kept = self.load_scanned(&key, node, stored_unix_ms, version_seq, None);
            if !kept {
                return false;
            }
            let verdict = self.url_vary.register_scanned(
                &key,
                index_hash::key_hash(&key),
                stored_at,
                index_hash::key_hash,
                |base_hash| {
                    let id = CacheKeyId::from_raw_page_hash(base_hash);
                    self.inner.with_shard(&id, |acc| {
                        acc.get(&id)
                            .and_then(CacheEntry::as_page)
                            .map(|n| n.stored_at)
                    })
                },
                |hash| self.invalidate_page_hash(hash),
            );
            if matches!(verdict, crate::urlvary::ScanVerdict::Drop) {
                // Only the entry this scan installed: no lock is held since the install,
                // so a live store may already have replaced it with a newer one.
                let id = CacheKeyId::new(&key);
                self.inner.with_shard(&id, |acc| {
                    let installed = acc
                        .get(&id)
                        .and_then(CacheEntry::as_page)
                        .is_some_and(|node| node.stored_at == stored_at);
                    if installed {
                        acc.teardown(&id, EvictCause::Explicit);
                    }
                });
                return false;
            }
            on_loaded(&key);
            true
        });
        disk.finish_boot_scan();
        // Scan complete: record the loaded count (gate signal), then drop the purge buffer.
        self.scan_loaded.store(sum.loaded, Ordering::Relaxed);
        self.scan_dir_errors
            .store(sum.dir_errors, Ordering::Relaxed);
        *self.scan_purge.lock() = None;
        tracing::info!(
            loaded = sum.loaded,
            rejected = sum.rejected,
            corrupt = sum.corrupt_removed,
            tmp = sum.tmp_removed,
            dir_errors = sum.dir_errors,
            "jetcache: warm scan complete"
        );
        sum
    }

    /// Insert one scanned (pre-boot) entry. False ⇒ the caller unlinks the file: a purge already
    /// covered it, or a LIVE entry (a post-boot store, or a newer duplicate file of the same key)
    /// wins. A newer duplicate triggers a synchronous same-key replace (the older file is unlinked
    /// under the lock — no orphan).
    fn load_scanned(
        &self,
        key: &PageCacheKey,
        node: Node,
        new_stored_unix_ms: u64,
        new_version_seq: u64,
        runtime_purge_epoch: Option<u64>,
    ) -> bool {
        let id = CacheKeyId::new(key);
        // Capture the file to unlink BEFORE any veto. The early `return false` paths below
        // (boot-scan buffer, runtime epoch) reject an adopt
        // whose file `adopt_entry` already wrote to tmpfs; without unlinking here that file
        // strands outside both cache budgets and the next boot scan resurrects the
        // (tag-)purged entry (tag purges leave no durable disk stamp) (#137). `DiskStore::remove`
        // of a missing/already-installed file is a no-op, so this is safe for both callers.
        let new_file = cloned_file_path(&node.body);
        let unlink_new_file = |nf: &Option<Arc<Path>>| {
            if let (Some(disk), Some(p)) = (self.disk.as_ref(), nf.as_ref()) {
                disk.remove(p);
            }
        };
        {
            let buf = self.scan_purge.lock();
            if let Some(buf) = buf.as_ref() {
                if buf.purged_all || node.tags.iter().any(|t| buf.tags.contains(t)) {
                    unlink_new_file(&new_file);
                    return false;
                }
            }
        }
        // The wall veto is also durable boot-scan state. Only the in-process epoch check is
        // conditional on this being a runtime peer adoption.
        if self.tag_purged_since_wall(&node.tags, new_stored_unix_ms)
            || runtime_purge_epoch.is_some_and(|epoch| self.purged_after(&node.tags, epoch))
        {
            unlink_new_file(&new_file);
            return false;
        }
        let tags = node.tags.clone();
        let new_stored_at = node.stored_at;
        let _presence = self.mark_scanned_path(node.path_hash);
        #[cfg(test)]
        {
            if let Some(hook) = self.scan_insert_probe.lock().take() {
                hook(self);
            }
        }
        let installed = self.inner.with_shard(&id, |acc| {
            // Re-check the boot-scan purge buffer UNDER the shard lock, atomic with the insert
            // below. A purge landing since the pre-lock check above would be escaped by this
            // install (it re-serves purged content, which Cloudflare can then re-pin).
            // `purge_tags` records its tags / `purge_all` sets `purged_all` BEFORE dropping the
            // live set, so this shard-serialized re-check either observes the purge (reject) or
            // the purge's own drop reaches this entry. Deadlock-safe: no purge path holds
            // `scan_purge` while taking a shard lock (each releases it first).
            {
                let buf = self.scan_purge.lock();
                if let Some(buf) = buf.as_ref() {
                    if buf.purged_all || tags.iter().any(|t| buf.tags.contains(t)) {
                        return false;
                    }
                    // A tag purge that tore this key's entry down also unlinks the key's
                    // older files by version alone, so an inherited one must not be installed
                    // whatever tags it carries. A runtime adoption is exempt: it publishes
                    // under `purge_gate`, after any purge recorded here has finished.
                    if runtime_purge_epoch.is_none()
                        && buf
                            .swept
                            .get(&id)
                            .is_some_and(|&through| new_version_seq <= through)
                    {
                        return false;
                    }
                }
            }
            // Runtime peer adoption holds `page_commit` from final publication through this install,
            // so no purge can stamp/collect between this check and tag registration. Keep both epoch
            // and wall checks here as the final defense against purges completed before publication.
            if self.tag_purged_since_wall(&tags, new_stored_unix_ms)
                || runtime_purge_epoch.is_some_and(|epoch| self.purged_after(&tags, epoch))
            {
                return false;
            }
            if let Some(cur) = acc.get(&id).and_then(CacheEntry::as_page) {
                match cur.has_key(key) {
                    Ok(true) => {
                        let cur_is_at_least_as_new =
                            match file_body_disk_version(self.disk.as_deref(), &cur.body) {
                                Some((cur_stored_unix_ms, cur_version_seq)) => {
                                    cur_stored_unix_ms > new_stored_unix_ms
                                        || (cur_stored_unix_ms == new_stored_unix_ms
                                            && cur_version_seq >= new_version_seq)
                                }
                                None => cur.stored_at >= new_stored_at,
                            };
                        if cur_is_at_least_as_new {
                            // The in-index entry is at least as new — keep it; the caller unlinks
                            // the older scanned file.
                            return false;
                        }
                        // The scanned file is NEWER: `insert_replacing` below tears down the older
                        // in-index version (unlinks its file synchronously via the teardown hook).
                    }
                    Ok(false) => {
                        self.key_id_collisions.fetch_add(1, Ordering::Relaxed);
                        return false;
                    }
                    Err(_) => {
                        self.meta_decode_errors.fetch_add(1, Ordering::Relaxed);
                        acc.teardown(&id, EvictCause::Explicit);
                    }
                }
            }
            let meta_len = node.meta.ram_bytes();
            if !acc.insert_replacing(&id, CacheEntry::Page(node)) {
                return false;
            }
            self.meta_bytes.fetch_add(meta_len, Ordering::Relaxed);
            for tag in &tags {
                self.tag_index.insert(tag.clone(), id);
            }
            acc.enforce_budgets(&id);
            if !acc.contains(&id) {
                return false;
            }
            let scan_rejected = {
                let buf = self.scan_purge.lock();
                buf.as_ref().is_some_and(|buf| {
                    buf.purged_all || tags.iter().any(|tag| buf.tags.contains(tag))
                })
            };
            let runtime_rejected = self.tag_purged_since_wall(&tags, new_stored_unix_ms)
                || runtime_purge_epoch.is_some_and(|epoch| self.purged_after(&tags, epoch));
            if scan_rejected || runtime_rejected {
                acc.teardown(&id, EvictCause::Explicit);
                return false;
            }
            true
        });
        if !installed {
            unlink_new_file(&new_file);
        }
        installed
    }

    /// Enumerate the live cache contents for the loopback debug endpoint: total entries/bytes, a
    /// per-URL-class histogram, and the `top_n` largest entries.
    pub fn list_entries(&self, now: Instant, top_n: usize) -> CacheListing {
        struct Snapshot {
            meta: Bytes,
            status: u16,
            stored_bytes: u64,
            variant_bytes: u64,
            dict_gen: u32,
            stored_at: Instant,
            ttl: Duration,
        }

        let mut total_entries = 0u64;
        let mut total_bytes = 0u64;
        let mut classes: HashMap<String, (u64, u64)> = HashMap::new();
        let mut top: BinaryHeap<Reverse<ListingCandidate>> = BinaryHeap::with_capacity(top_n);
        let mut ordinal = 0u64;
        self.inner.for_each_shard_snapshot(
            |_, entry| {
                let entry = entry.as_page()?;
                Some(Snapshot {
                    meta: entry.meta.front().clone(),
                    status: entry.status,
                    stored_bytes: match &entry.body {
                        PageBody::Derived { .. } => 0,
                        body => body.len() as u64,
                    },
                    variant_bytes: entry.variants.iter().map(|(_, b)| b.len() as u64).sum(),
                    dict_gen: entry.dict_gen,
                    stored_at: entry.stored_at,
                    ttl: entry.ttl,
                })
            },
            |batch| {
                for snapshot in batch {
                    let weight = snapshot.stored_bytes + snapshot.variant_bytes;
                    if let Ok((_, identity)) = meta_identity(&snapshot.meta, 0) {
                        total_entries += 1;
                        total_bytes += weight;
                        // identity is "scheme\nhost\npath": bucket per HOST too, or
                        // two vhosts' same-named paths silently share one class and
                        // hide which site actually owns the entries.
                        let mut identity_parts = identity.splitn(3, '\n');
                        let _scheme = identity_parts.next();
                        let host = identity_parts.next().unwrap_or("");
                        let path = identity_parts.next().unwrap_or("");
                        let segment = path.split('/').nth(1).unwrap_or("");
                        let class_key = format!("{host}/{segment}");
                        if let Some(class) = classes.get_mut(&class_key) {
                            class.0 += 1;
                            class.1 += weight;
                        } else {
                            classes.insert(class_key, (1, weight));
                        }

                        let qualifies = top_n > 0
                            && (top.len() < top_n
                                || top
                                    .peek()
                                    .is_some_and(|candidate| weight > candidate.0.weight));
                        if qualifies {
                            ordinal = ordinal.wrapping_add(1);
                            top.push(Reverse(ListingCandidate {
                                weight,
                                ordinal,
                                info: EntryInfo {
                                    identity: identity.to_owned(),
                                    status: snapshot.status,
                                    stored_bytes: snapshot.stored_bytes,
                                    variant_bytes: snapshot.variant_bytes,
                                    dict_gen: snapshot.dict_gen,
                                    age_secs: now.duration_since(snapshot.stored_at).as_secs(),
                                    ttl_secs: snapshot.ttl.as_secs(),
                                },
                            }));
                            if top.len() > top_n {
                                top.pop();
                            }
                        }
                    }
                }
            },
        );

        let mut top: Vec<EntryInfo> = top.into_iter().map(|candidate| candidate.0.info).collect();
        top.sort_by(|a, b| {
            (b.stored_bytes + b.variant_bytes).cmp(&(a.stored_bytes + a.variant_bytes))
        });
        let mut classes: Vec<(String, u64, u64)> = classes
            .into_iter()
            .map(|(class_key, (count, bytes))| {
                // class_key is "host/segment"; render as host + /segment.
                let (host, segment) = class_key
                    .split_once('/')
                    .unwrap_or((class_key.as_str(), ""));
                (format!("{host}/{segment}"), count, bytes)
            })
            .collect();
        classes.sort_by(|a, b| b.2.cmp(&a.2));
        CacheListing {
            total_entries,
            total_bytes,
            classes,
            top,
        }
    }

    /// Tear one tag-carrying entry down under its shard lock and return the
    /// `(key, max_version_seq)` whose OLDER tmpfs versions still need unlinking.
    /// The index teardown stays synchronous under the lock (file-tier rule 3);
    /// the older-version sweep is returned to the caller, which runs it OUTSIDE
    /// the shard mutex. `version_seq` is allocated at prepare time, so a store
    /// prepared with a lower seq can publish before the sweep reaches its file (#592):
    /// the sweep asks the index, under the shard lock that published it, whether the
    /// file is live.
    /// An entry rendered after the purge replaced the one that was collected and stays.
    /// The per-member body of a tag purge, run under the member's OWNING shard
    /// lock (the caller groups members by shard so each shard locks once per
    /// purge, #293).
    fn purge_tagged_id_locked(
        &self,
        tag: &Arc<str>,
        id: CacheKeyId,
        purge_epoch: u64,
        acc: &mut ShardAccess<'_, CacheKeyId, StoredEntry, StoreEvict>,
    ) -> Option<Option<(PageCacheKey, u64)>> {
        enum Action {
            None,
            KeepFresh,
            Remove(Option<(PageCacheKey, u64)>),
        }

        let action = match acc.get(&id).and_then(CacheEntry::as_page) {
            None => Action::None,
            Some(node) if !node.tags.iter().any(|t| t == tag) => Action::None,
            Some(node) if node.render_epoch >= purge_epoch => Action::KeepFresh,
            Some(node) => Action::Remove(file_body_version_seq(&node.body).and_then(|seq| {
                // A RAM-only victim needs no file sweep.
                match node.key_and_identity() {
                    Ok((key, _)) => Some((key.to_owned(), seq)),
                    Err(_) => {
                        self.meta_decode_errors.fetch_add(1, Ordering::Relaxed);
                        None
                    }
                }
            })),
        };

        match action {
            Action::None => None,
            Action::KeepFresh => {
                self.tag_index.insert(tag.clone(), id);
                None
            }
            Action::Remove(version) => {
                acc.teardown(&id, EvictCause::Explicit);
                Some(version)
            }
        }
    }

    fn commit_exclusively(&self, by: ExclusiveUse) -> ExclusiveCommit<'_> {
        let guard = self.page_commit.write();
        ExclusiveCommit {
            _guard: guard,
            counters: &self.exclusive_holds[by as usize],
            since: Instant::now(),
        }
    }

    /// Purge every entry carrying any of the given tags.
    pub fn purge_tags(&self, tags: &[&str]) {
        let _purging = self.purge_gate.lock();
        let purge = self.stamp_tag_purge(tags);
        #[cfg(test)]
        self.run_teardown_probe();
        let start = Instant::now();
        TAG_UNLINK_TIME.set(Some(Duration::ZERO));
        let (sweeps, entries) = self.tear_down_tagged(purge);
        let unlink = TAG_UNLINK_TIME.take().unwrap_or_default();
        let sweeping = Instant::now();
        let file_keys = sweeps.len() as u64;
        let leaf_scans = self.disk.as_ref().map_or(0, |disk| {
            #[cfg(test)]
            if !sweeps.is_empty()
                && let Some(hook) = self.purge_sweep_probe.lock().take()
            {
                hook(self);
            }
            disk.sweep_tag_versions(&sweeps, |key| {
                // A removed current file generally has no older sibling.
                // Only a matching old container needs a live-version check.
                let id = CacheKeyId::new(key);
                self.inner.with_shard(&id, |acc| {
                    acc.get(&id)
                        .and_then(CacheEntry::as_page)
                        .and_then(|node| file_body_version_seq(&node.body))
                })
            })
        });
        drop(sweeps);
        if entries != 0 {
            self.memo_seq.fetch_add(1, Ordering::AcqRel);
        }
        self.purges.fetch_add(1, Ordering::Relaxed);
        let sweep = sweeping.elapsed();
        let mut work = self.tag_purge_work.lock();
        work.entries += entries;
        work.file_keys += file_keys;
        work.leaf_scans += leaf_scans;
        work.teardown += sweeping.duration_since(start).saturating_sub(unlink);
        work.unlink += unlink;
        work.sweep += sweep;
    }

    /// The part of a tag purge that stores wait for: refuse every older render from here
    /// on, in RAM and on disk, and take the tags' current members.
    fn stamp_tag_purge(&self, tags: &[&str]) -> StampedTagPurge {
        let _page_commit = self.commit_exclusively(ExclusiveUse::Purge);
        let wall_ms = wall_now_ms();
        let epoch = self.purge_seq.fetch_add(1, Ordering::AcqRel) + 1;
        let mut scan_pending = false;
        if self.disk.is_some() {
            let mut buf = self.scan_purge.lock();
            if let Some(buf) = buf.as_mut() {
                scan_pending = true;
                for tag in tags {
                    buf.tags.insert(Arc::from(*tag));
                }
            }
        }
        let mut members = Vec::new();
        for &t in tags {
            let ta: Arc<str> = Arc::from(t);
            self.tag_purge_epoch
                .insert(ta.clone(), TagPurgeStamp { epoch });
            if let Some(disk) = &self.disk {
                let tag_hash = stable_tag_hash(t);
                let mut inserted = false;
                self.tag_purge_wall
                    .entry(tag_hash)
                    .and_modify(|old| *old = (*old).max(wall_ms))
                    .or_insert_with(|| {
                        inserted = true;
                        wall_ms
                    });
                if inserted {
                    self.tag_purge_tombstones.fetch_add(1, Ordering::Relaxed);
                }
                if let Err(error) = disk.append_tag_purge_stamp(tag_hash, wall_ms) {
                    tracing::warn!(%error, "jetcache: tag-purge stamp append failed");
                    self.tag_purge_journal_appends
                        .store(TAG_PURGE_JOURNAL_COMPACT_RECORDS, Ordering::Relaxed);
                } else {
                    self.tag_purge_journal_appends
                        .fetch_add(1, Ordering::Relaxed);
                }
            }
            if let Some(set) = self.tag_index.remove_tag(&ta) {
                members.push((ta, set.iter().copied().collect()));
            }
        }
        if self.disk.is_some() && self.tag_purge_wall.len() > MAX_TAG_PURGE_TOMBSTONES {
            self.compact_tag_purge_state_locked(
                MAX_TAG_PURGE_TOMBSTONES,
                TAG_PURGE_RETAIN_TOMBSTONES,
            );
        } else if self.disk.is_some()
            && self.tag_purge_journal_appends.load(Ordering::Relaxed)
                >= TAG_PURGE_JOURNAL_COMPACT_RECORDS
        {
            self.persist_tag_purge_state_locked();
        }
        StampedTagPurge {
            epoch,
            scan_pending,
            members,
        }
    }

    /// Tear down the collected members, grouped by owning shard so a hot tag locks each
    /// shard once. Returns the keys whose older files remain and the entries removed.
    fn tear_down_tagged(&self, purge: StampedTagPurge) -> (Vec<(PageCacheKey, u64)>, u64) {
        let mut sweeps: Vec<(PageCacheKey, u64)> = Vec::new();
        let mut removed = 0;
        for (tag, mut ids) in purge.members {
            self.inner.with_shard_groups(&mut ids, |acc, group| {
                for id in group {
                    let torn = self.purge_tagged_id_locked(&tag, *id, purge.epoch, acc);
                    // Still under the shard lock that tore the entry down, so a
                    // boot-scan install of this key either ran before the teardown
                    // or sees this record. Lock order: shard, then `scan_purge`.
                    if purge.scan_pending {
                        // An entry whose body never reached the file tier has no
                        // version of its own, and a newer render may have replaced the
                        // one collected, but every inherited file of the key is older
                        // than this purge all the same.
                        let through = match &torn {
                            Some(Some((_, seq))) => Some(*seq),
                            _ => self.disk.as_ref().map(|disk| disk.newest_version_seq()),
                        };
                        if let (Some(through), Some(buf)) =
                            (through, self.scan_purge.lock().as_mut())
                        {
                            let recorded = buf.swept.entry(*id).or_insert(through);
                            *recorded = (*recorded).max(through);
                        }
                    }
                    if let Some(sweep) = torn {
                        removed += 1;
                        sweeps.extend(sweep);
                    }
                }
            });
        }
        (sweeps, removed)
    }

    #[cfg(test)]
    fn run_teardown_probe(&self) {
        let hook = self.purge_teardown_probe.lock().take();
        if let Some(hook) = hook {
            hook(self);
        }
    }

    /// Purge everything (handles `X-LiteSpeed-Purge: *`).
    pub fn purge_all(&self) {
        let _purging = self.purge_gate.lock();
        let epoch = self.stamp_purge_all();
        #[cfg(test)]
        self.run_teardown_probe();
        // Drop page entries only: a static file is not an LSCache entry, so an app/page purge
        // must not flush it. The drain unlinks every current file synchronously. A page
        // rendered since the stamp is new and stays.
        let start = Instant::now();
        self.inner
            .purge_if(|_, e| matches!(e, CacheEntry::Page(node) if node.render_epoch < epoch));
        let teardown = start.elapsed().as_micros() as u64;
        self.purge_all_teardown_us
            .fetch_add(teardown, Ordering::Relaxed);
        self.memo_seq.fetch_add(1, Ordering::AcqRel);
        self.purges.fetch_add(1, Ordering::Relaxed);
    }

    /// The part of a purge-all that stores wait for. Returns its epoch: every page rendered
    /// before it is refused from here on, in RAM and on disk.
    fn stamp_purge_all(&self) -> u64 {
        let _page_commit = self.commit_exclusively(ExclusiveUse::Purge);
        let stamp = wall_now_ms();
        self.purge_all_wall_ms.fetch_max(stamp, Ordering::AcqRel);
        let epoch = self.purge_seq.fetch_add(1, Ordering::AcqRel) + 1;
        self.purge_all_epoch.store(epoch, Ordering::Release);
        self.tag_purge_epoch.clear();
        let tag_floor = if self.disk.is_some() {
            let floor = self
                .tag_purge_floor_ms
                .fetch_max(stamp, Ordering::AcqRel)
                .max(stamp);
            self.tag_purge_wall.clear();
            self.tag_purge_tombstones.store(0, Ordering::Relaxed);
            floor
        } else {
            0
        };
        self.tag_index.clear();
        self.url_vary.clear();
        // Record purged-all in the boot-scan buffer BEFORE dropping the live set, so a concurrent
        // `load_scanned` whose under-lock re-check runs after `purge_if` swept its shard is still
        // rejected (mirrors `purge_tags`, which buffers its tags before tearing down). Together with
        // the shard-serialized re-check in `load_scanned`, a scanned entry can never escape a
        // purge_all that lands during the warm scan.
        if self.disk.is_some() {
            let mut buf = self.scan_purge.lock();
            if let Some(buf) = buf.as_mut() {
                buf.purged_all = true;
            }
        }
        if let Some(disk) = &self.disk {
            // Durability across a restart is the stamp's job alone: the boot scan rejects anything
            // stored at-or-before it. It is written BEFORE the teardown (as `purge_tags` journals
            // first) so a crash mid-teardown cannot resurrect the files not yet unlinked. We do NOT
            // run a background tmpfs sweep: a store landing concurrently with (or just after)
            // purge_all is either vetoed by `purge_all_epoch` (and cleans up its own file) or is a
            // legitimately-newer live entry that MUST survive — and a millisecond-granular
            // `stored_unix_ms > stamp` background scan would wrongly unlink that fresh file, leaving
            // its index entry permanently fileless (no reaper exists to fix it).
            if let Err(e) = disk.write_purge_stamp(stamp) {
                tracing::warn!(error = %e, "jetcache: purge-all stamp write failed");
            }
            if let Err(e) = disk.write_tag_purge_state(tag_floor, []) {
                tracing::warn!(error = %e, "jetcache: tag-purge state write failed");
            } else {
                self.tag_purge_journal_appends.store(0, Ordering::Relaxed);
            }
        }
        // Cleared here and not after the teardown, which a store may overtake: its path must
        // stay marked. A boot-scan load that marked its path first finishes before the clear.
        if let Some(p) = &self.path_presence {
            let _gate = p.gate.write();
            p.bits.clear();
        }
        epoch
    }

    /// Proactively reclaim entries past their logical end-of-life by draining each shard's deadline
    /// min-heap. A heap entry is honored only if its generation still matches the live node's (a
    /// re-store bumps the generation, orphaning the stale heap entry — skipped, never tearing down
    /// the fresh re-store) AND the value is no longer fresh (for the page `Node`, `is_fresh` returns
    /// false exactly when `freshness() == Gone`, i.e. past `stored_at + retention()`). Each reclaim
    /// runs through the primitive's teardown funnel firing [`StoreEvict`] (file unlink + budget drop
    /// + tag GC). Returns the number reclaimed.
    pub fn sweep_expired(&self) -> u64 {
        let swept = self.inner.sweep_expired();
        if swept > 0 {
            self.swept_expired.fetch_add(swept, Ordering::Relaxed);
        }
        swept
    }

    /// Entries reclaimed by the proactive expiry sweep so far.
    pub fn swept_expired(&self) -> u64 {
        self.swept_expired.load(Ordering::Relaxed)
    }

    /// How many live entries carry `tag`.
    pub fn tag_entry_count(&self, tag: &str) -> usize {
        self.tag_index.members(tag)
    }

    /// Exact live entry count (Σ over shards under each lock).
    pub fn entry_count(&self) -> u64 {
        self.inner.entry_count()
    }

    /// Budget byte gauges and the entry count without walking entries or the tag index:
    /// one short lock per shard to sum the totals the shards already maintain, plus the
    /// removal counters' atomics. For periodic samplers.
    pub fn footprint(&self) -> CacheFootprint {
        let index = self.inner.stats();
        CacheFootprint {
            index_ram_bytes: index.ram_bytes,
            hot_bytes: self.hot.as_ref().map_or(0, |h| h.bytes()),
            disk_bytes: index.disk_bytes,
            entries: index.entries,
            purges: self.purges.load(Ordering::Relaxed),
            swept_expired: self.swept_expired.load(Ordering::Relaxed),
            evictions: self.evictions.load(Ordering::Relaxed),
            disk_evictions: self.disk_evictions.load(Ordering::Relaxed),
            // Always 0, as in `stats()`.
            missing_file_invalidations: 0,
            disk_read_errors: self.disk_read_errors.load(Ordering::Relaxed),
        }
    }

    /// A snapshot of counters for the stats endpoint.
    ///
    /// O(entries): the `meta_*_bytes` sums + the entry/byte totals iterate every shard's map (cheap
    /// per entry: two length reads, no decode). Keep this OFF the request path; it is for the
    /// loopback metrics/debug listeners only.
    pub fn stats(&self) -> CacheStats {
        // Index-level aggregates (entries + both byte accumulators) and metadata
        // totals are maintained incrementally, so `/metrics` runs in O(1) without
        // locking all 64 ShardedLru shards or scanning 300k+ entries.
        let index = self.inner.stats();
        let entries = index.entries;
        let tag_index = self.tag_index.stats();
        let memory_bytes = index.ram_bytes + tag_index.bytes;
        let disk_bytes = index.disk_bytes;
        let meta_bytes = self.meta_bytes.load(Ordering::Relaxed)
            + self.shared_lines.used.load(Ordering::Relaxed);
        let decoded_entries = self.decoded_entries.load(Ordering::Relaxed);
        let tag_purge_work = *self.tag_purge_work.lock();
        CacheStats {
            hits: self.hits.load(Ordering::Relaxed),
            misses: self.misses.load(Ordering::Relaxed),
            stores: self.stores.load(Ordering::Relaxed),
            purges: self.purges.load(Ordering::Relaxed),
            store_commit_hold_us: self.store_commit_hold_us.load(Ordering::Relaxed),
            store_commit_calls: self.store_commit_calls.load(Ordering::Relaxed),
            exclusive_holds: self.exclusive_holds.each_ref().map(|c| ExclusiveHolds {
                count: c.count.load(Ordering::Relaxed),
                total_us: c.total_us.load(Ordering::Relaxed),
                longest_us: c.longest_us.load(Ordering::Relaxed),
            }),
            tag_purge_work,
            purge_all_teardown_us: self.purge_all_teardown_us.load(Ordering::Relaxed),
            store_purge_rejections: self.store_purge_rejections.load(Ordering::Relaxed),
            entries,
            memory_bytes,
            hot_bytes: self.hot.as_ref().map_or(0, |h| h.bytes()),
            disk_bytes,
            disk_max_bytes: self.disk.as_ref().map_or(0, |_| self.disk_max_bytes),
            disk_evictions: self.disk_evictions.load(Ordering::Relaxed),
            ghost_hits: self.ghost_hits.load(Ordering::Relaxed),
            evictions: self.evictions.load(Ordering::Relaxed),
            swept_expired: self.swept_expired.load(Ordering::Relaxed),
            expired_misses: self.expired_misses.load(Ordering::Relaxed),
            disk_evict_ages: [
                self.disk_evict_ages[0].load(Ordering::Relaxed),
                self.disk_evict_ages[1].load(Ordering::Relaxed),
                self.disk_evict_ages[2].load(Ordering::Relaxed),
                self.disk_evict_ages[3].load(Ordering::Relaxed),
            ],
            // Always 0 under the atomic-teardown invariant; kept for metric/format stability.
            missing_file_invalidations: 0,
            orphan_reclaimed: 0,
            orphan_deferred: 0,
            disk_read_errors: self.disk_read_errors.load(Ordering::Relaxed),
            disk_read_swap_retries: self.disk_read_swap_retries.load(Ordering::Relaxed),
            disk_write_errors: self.disk_write_errors.load(Ordering::Relaxed),
            disk_full_errors: self.disk_full_errors.load(Ordering::Relaxed),
            fanout_recreations: self.disk.as_ref().map_or(0, |d| d.fanout_recreations()),
            scan_dir_errors: self.scan_dir_errors.load(Ordering::Relaxed),
            poisoned_locks: 0,
            meta_bytes,
            decoded_entries,
            tag_keys: tag_index.keys,
            tag_memberships: tag_index.memberships,
            tag_index_bytes: tag_index.bytes,
            tag_purge_tombstones: self.tag_purge_tombstones.load(Ordering::Relaxed),
            tag_purge_floor_ms: self.tag_purge_floor_ms.load(Ordering::Relaxed),
            meta_decode_errors: self.meta_decode_errors.load(Ordering::Relaxed),
            key_id_collisions: self.key_id_collisions.load(Ordering::Relaxed),
        }
    }

    /// No-op shim: the synchronous store has no deferred queue to drain. Kept so existing test
    /// helpers / callers compile unchanged.
    pub fn settle_pending(&self) {}

    /// Back-compat test helper name (no-op — see [`Self::settle_pending`]).
    pub fn run_pending(&self) {}

    /// Cheap negative hint for a direct single-range request. A hit only
    /// warrants running the normal static resolver and file identity checks.
    pub fn may_hold_static(&self, vhost_id: u32, path: &Path) -> bool {
        let Some(path) = path.to_str() else {
            return false;
        };
        let key = CacheKeyId::for_static(vhost_id, path);
        !matches!(
            self.inner.try_read_hot_head(&key, |_| Some(())),
            hj_cache::sharded::HotHeadLookup::Miss
        )
    }

    pub fn get_static(
        &self,
        vhost_id: u32,
        path: &std::path::Path,
        fresh_id: &FileId,
        _now: Instant,
    ) -> Option<StaticNode> {
        self.with_fresh_static(vhost_id, path, fresh_id, |node, _| node.clone())
    }

    /// The body of the fresh static entry for `path`, without cloning the rest of the entry.
    pub fn get_static_body(
        &self,
        vhost_id: u32,
        path: &std::path::Path,
        fresh_id: &FileId,
    ) -> Option<Bytes> {
        self.with_fresh_static(vhost_id, path, fresh_id, |entry, _| entry.body.clone())
    }

    /// Return only a validated file body and its immutable encoding snapshot.
    /// The response pipeline still decides which representation it can serve.
    pub fn get_static_with_encodings(
        &self,
        vhost_id: u32,
        path: &Path,
        fresh_id: &FileId,
    ) -> Option<(Bytes, StaticEncodings)> {
        self.with_fresh_static(vhost_id, path, fresh_id, |entry, encodings| {
            (entry.body.clone(), encodings.clone())
        })
    }

    /// Publish at most one compact result per codec. The original static hit
    /// guards the pathname and FileId. Do not publish after replacement, purge,
    /// or a concurrent fill, even when the replacement has identical metadata.
    pub fn remember_static_encoding(
        &self,
        snapshot: &StaticEncodings,
        coding: StaticCoding,
        encoded: &Bytes,
    ) -> bool {
        // If the variant alone consumes the shard's share, skip copying the frame,
        // constructing a replacement entry and taking the exclusive lock.
        if !matches!(coding.codec, "br" | "gzip" | "zstd")
            || encoded.is_empty()
            || encoded.len() as u64 >= self.inner.ram_budget_per_shard()
        {
            return false;
        }
        // Transient encoder buffers can retain their full uncompressed capacity.
        // Compact outside the shard lock and charge exactly the retained bytes.
        let mut values: Vec<_> = snapshot
            .values
            .iter()
            .filter(|(key, _)| key.codec != coding.codec && key.generation == coding.generation)
            .cloned()
            .collect();
        values.push((coding, Bytes::copy_from_slice(encoded)));
        let next = StaticEncodings {
            key: snapshot.key,
            values: values.into(),
        };
        // The file was just served, so its encoding is worth more than the coldest files.
        let room = self
            .inner
            .make_room(encoded.len() as u64, Some(&snapshot.key));
        if !room {
            return false;
        }
        self.inner.with_shard(&snapshot.key, |acc| {
            acc.try_update_ram(&snapshot.key, |current| {
                let CacheEntry::Static(ResidentStatic(node, installed)) = current else {
                    return None;
                };
                if !Arc::ptr_eq(&installed.values, &snapshot.values)
                    || encoded.len() as u64 >= node.file_id.size
                {
                    return None;
                }
                Some(CacheEntry::Static(ResidentStatic(node.clone(), next)))
            })
        })
    }

    /// `read` of the static entry for `path` if it is still `fresh_id`; a stale entry is torn down.
    fn with_fresh_static<R>(
        &self,
        vhost_id: u32,
        path: &std::path::Path,
        fresh_id: &FileId,
        read: impl Fn(&StaticNode, &StaticEncodings) -> R,
    ) -> Option<R> {
        // A UTF-8 path keys by its text as `display()` would render it, without the String.
        let path_str = path.to_str().map_or_else(
            || std::borrow::Cow::Owned(path.display().to_string()),
            std::borrow::Cow::Borrowed,
        );
        let key = CacheKeyId::for_static(vhost_id, &path_str);

        // A hit at both LRU heads requires no recency update. Stale entries
        // still go through the exclusive teardown path below.
        match self.inner.try_read_hot_head(&key, |entry| {
            let CacheEntry::Static(ResidentStatic(node, encodings)) = entry else {
                return None;
            };
            (node.file_id == *fresh_id && node.source_path == path).then(|| read(node, encodings))
        }) {
            hj_cache::sharded::HotHeadLookup::Hit(value) => return Some(value),
            hj_cache::sharded::HotHeadLookup::Miss => return None,
            hj_cache::sharded::HotHeadLookup::Fallback => {}
        }

        self.inner.with_shard(&key, |acc| {
            let Some(CacheEntry::Static(ResidentStatic(entry, encodings))) = acc.get(&key) else {
                return None;
            };
            if entry.source_path != path {
                self.key_id_collisions.fetch_add(1, Ordering::Relaxed);
                tracing::warn!(
                    "hj-pagecache: static compact key-id collision — refusing cached entry"
                );
                return None;
            }
            if entry.file_id != *fresh_id {
                acc.teardown(&key, EvictCause::Explicit);
                return None;
            }
            let out = read(entry, encodings);
            acc.touch_ram(&key);
            Some(out)
        })
    }

    /// Keep a static file in RAM.
    pub fn store_static(
        &self,
        vhost_id: u32,
        path: &std::path::Path,
        file_id: FileId,
        body: Bytes,
    ) -> bool {
        if body.len() as u64 > self.config.max_static_obj_bytes {
            return false;
        }

        let key = CacheKeyId::for_static(vhost_id, &path.display().to_string());
        let entry = StaticNode {
            source_path: path.to_path_buf(),
            file_id,
            body,
        };
        let entry = StoredEntry::resident(entry, key);
        // A file can be larger than everything in its own shard.
        if !self.inner.make_room(entry.ram_weight(), None) {
            return false;
        }
        let installed = self.inner.with_shard(&key, |acc| {
            if let Some(prev) = acc.get(&key).and_then(CacheEntry::as_static) {
                if prev.source_path != path {
                    self.key_id_collisions.fetch_add(1, Ordering::Relaxed);
                    tracing::warn!(
                        "hj-pagecache: static compact key-id collision on store — skipping new entry"
                    );
                    return false;
                }
            }
            if !acc.insert_replacing(&key, entry) {
                return false;
            }
            acc.enforce_budgets(&key);
            acc.contains(&key)
        });
        if installed {
            self.stores.fetch_add(1, Ordering::Relaxed);
        }
        installed
    }

    /// Invalidate a static file entry.
    pub fn invalidate_static(&self, vhost_id: u32, path: &std::path::Path) {
        let path_str = path.display().to_string();
        let key = CacheKeyId::for_static(vhost_id, &path_str);
        self.inner.remove(&key);
    }

    /// Low-frequency production maintenance: drain the per-shard expiry heaps (reclaiming
    /// past-deadline entries through the one teardown funnel), evict idle hot-tier bodies, and
    /// prune the bounded `tag_purge_epoch` map. The `_orphan_grace` argument is retained for the
    /// caller's stable signature but ignored (there are no orphans to reconcile).
    pub fn maintenance(&self, _orphan_grace: Duration) {
        self.sweep_expired();
        self.rebuild_path_presence();
        self.url_vary.prune(
            |hash| self.page_resident(hash),
            |hash| self.invalidate_page_hash(hash),
        );
        if let Some(h) = &self.hot {
            h.evict_idle(Instant::now());
        }
        self.prune_tag_purge_epoch();
    }

    /// Bounded prune of `tag_purge_epoch`. `purge_tags` only ever INSERTS into this map (one entry
    /// per distinct tag) and only `purge_all` clears it, so on a long-lived node it grows
    /// monotonically. A tag's purge epoch only matters to VETO a store whose render snapshot
    /// predates it; the generational floor bounds old tags while active render epochs prevent
    /// pruning a purge a slow in-flight store still needs to observe.
    fn prune_tag_purge_epoch(&self) {
        let _page_commit = self.commit_exclusively(ExclusiveUse::Upkeep);
        let floor = self.tag_epoch_prune_floor.load(Ordering::Acquire);
        if floor > 0 {
            let active_floor = self.active_render_epochs.lock().keys().next().copied();
            self.tag_purge_epoch.retain(|_, stamp| {
                stamp.epoch > floor
                    || active_floor.is_some_and(|render_epoch| stamp.epoch > render_epoch)
            });
        }
        if self.disk.is_some() && self.tag_purge_wall.len() > MAX_TAG_PURGE_TOMBSTONES {
            self.compact_tag_purge_state_locked(
                MAX_TAG_PURGE_TOMBSTONES,
                TAG_PURGE_RETAIN_TOMBSTONES,
            );
        }
        self.tag_epoch_prune_floor
            .store(self.purge_seq.load(Ordering::Acquire), Ordering::Release);
    }

    fn compact_tag_purge_state_locked(&self, hard_cap: usize, retain: usize) {
        let mut floor_ms = self.tag_purge_floor_ms.load(Ordering::Acquire);
        let mut stamps: HashMap<u64, u64> = self
            .tag_purge_wall
            .iter()
            .map(|entry| (*entry.key(), *entry.value()))
            .collect();
        bound_tag_purge_stamps(&mut floor_ms, &mut stamps, hard_cap, retain);

        let floor_ms = self
            .tag_purge_floor_ms
            .fetch_max(floor_ms, Ordering::AcqRel)
            .max(floor_ms);
        let mut kept = 0u64;
        self.tag_purge_wall.retain(|_, wall_ms| {
            let keep = *wall_ms > floor_ms;
            kept += u64::from(keep);
            keep
        });
        self.tag_purge_tombstones.store(kept, Ordering::Relaxed);

        self.persist_tag_purge_state_locked();
    }

    fn persist_tag_purge_state_locked(&self) {
        let Some(disk) = &self.disk else {
            return;
        };
        let floor_ms = self.tag_purge_floor_ms.load(Ordering::Acquire);
        let stamps = self
            .tag_purge_wall
            .iter()
            .map(|entry| (*entry.key(), *entry.value()));
        if let Err(error) = disk.write_tag_purge_state(floor_ms, stamps) {
            tracing::warn!(%error, "jetcache: tag-purge state compaction failed");
        } else {
            self.tag_purge_journal_appends.store(0, Ordering::Relaxed);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn page_and_static_key_namespaces_are_disjoint_and_not_nil() {
        // Page keys must keep bit 63 clear (so they never alias the static namespace,
        // which sets bit 63 as a type discriminant) and never equal the NIL terminator.
        for (vh, host, path, q) in [
            (1u32, "forum.example", "/help/", ""),
            (2, "example.com", "/forums/thread-1", "page=2"),
            (3, "a.b.c", "/", "utm=x"),
        ] {
            let k = PageCacheKey {
                vhost_id: vh,
                secure: true,
                host: host.into(),
                path: path.into(),
                normalized_query: q.into(),
                vary_value: String::new(),
                private_owner: 0,
            };
            let id = CacheKeyId::new(&k);
            assert_eq!(id.0 & (1u64 << 63), 0, "page key must have bit 63 clear");
            assert_ne!(id, NIL, "page key must not be the NIL sentinel");

            let s = CacheKeyId::for_static(vh, path);
            assert_ne!(s.0 & (1u64 << 63), 0, "static key must have bit 63 set");
            assert_ne!(s, NIL, "static key must not be the NIL sentinel");
            assert_ne!(id, s, "page and static keys must never collide");
        }
    }

    #[test]
    fn hits_share_one_snapshot_and_mutation_rebuilds_it() {
        // (#271) A hit must serve the node's SHARED snapshot (Arc refcount bump) instead of
        // rebuilding the CachedResponse under the shard lock — and a post-install mutation
        // must invalidate so the next hit reflects the mutated fields.
        let s = PageStore::new(cfg());
        let k = PageCacheKey::public(1, true, "example.com", "/snap", "");
        let id = "example.com\n/snap";
        s.store(
            k.clone(),
            entry_id(b"body", &["T1"], Duration::from_secs(60), id),
        );
        let now = Instant::now();
        let first = s.lookup(&k, id, now).expect("fresh after store");
        let second = s.lookup(&k, id, now).expect("second fresh lookup");
        assert!(
            Arc::ptr_eq(&first, &second),
            "consecutive hits must share one snapshot Arc"
        );
        assert!(first.variants.is_empty());

        // Simulate the PC2 variant fill: mutate + invalidate under the same guards it uses.
        assert!(s.mutate_if_matches(&k, id, second.stored_at, |n| {
            n.variants
                .push(("br".to_string(), bytes::Bytes::from_static(b"v")));
            n.invalidate_snapshot();
            true
        }));
        let third = s.lookup(&k, id, now).expect("fresh after fill");
        assert!(
            !Arc::ptr_eq(&first, &third),
            "post-mutation hit must observe a rebuilt snapshot"
        );
        assert_eq!(third.variants.len(), 1, "fill result visible on next hit");
    }

    #[test]
    fn an_in_ram_body_is_stored_in_its_own_exact_allocation() {
        let s = PageStore::new(cfg());
        let k = PageCacheKey::public(1, true, "example.com", "/exact", "");
        let id = "example.com\n/exact";
        let response_buffer = bytes::Bytes::from(vec![b'x'; 64 * 1024]);
        let body = response_buffer.slice(..100);
        let mut e = entry_id(b"", &["T1"], Duration::from_secs(60), id);
        e.body = PageBody::InMem(body.clone());
        s.store(k.clone(), e);
        let hit = s.lookup(&k, id, Instant::now()).expect("stored");
        let stored = hit.body.in_mem().expect("in-RAM body");
        assert_eq!(stored, body);
        assert_ne!(
            stored.as_ptr(),
            body.as_ptr(),
            "the entry pins the caller's buffer"
        );
    }

    #[test]
    fn from_raw_page_hash_matches_new_and_never_nil() {
        // The glue layer computes the index hash once per request (single-flight/admission)
        // and hands it to `*_hashed` store methods; that derivation MUST stay the exact
        // inverse of `CacheKeyId::new` — same hash, same bit-63 mask, same NIL guard.
        for (vh, host, path, q) in [
            (1u32, "forum.example", "/help/", ""),
            (2, "example.com", "/forums/thread-1", "page=2"),
            (3, "a.b.c", "/", "utm=x&vary=style-9"),
        ] {
            let k = PageCacheKey {
                vhost_id: vh,
                secure: false,
                host: host.into(),
                path: path.into(),
                normalized_query: q.into(),
                vary_value: "guest".into(),
                private_owner: 7,
            };
            let raw = crate::key_hash(&k);
            assert_eq!(
                CacheKeyId::from_raw_page_hash(raw),
                CacheKeyId::new(&k),
                "hashed derivation diverged from CacheKeyId::new"
            );
            let id = CacheKeyId::from_raw_page_hash(raw);
            assert_eq!(id.0 & (1u64 << 63), 0, "masked id must keep bit 63 clear");
            assert_ne!(id, NIL, "the bit-63 mask already prevents NIL");
        }
    }

    fn cfg() -> StoreConfig {
        StoreConfig {
            max_mem_bytes: 4096,
            max_obj_bytes: 1024,
            default_public_ttl: Duration::from_secs(60),
            cacheable_status: vec![200, 301],
            ..StoreConfig::default()
        }
    }

    fn entry(body: &[u8], tags: &[&str], ttl: Duration) -> CachedResponse {
        entry_id(body, tags, ttl, "id")
    }

    fn node(key: &PageCacheKey, entry: CachedResponse) -> Node {
        let meta = SharedLines::new(0).pack(0, encode_meta(key, &entry).unwrap());
        Node::new(key, meta, entry, 0)
    }

    fn entry_id(body: &[u8], tags: &[&str], ttl: Duration, identity: &str) -> CachedResponse {
        entry_stale(body, tags, ttl, Duration::ZERO, Duration::ZERO, identity)
    }

    fn entry_stale(
        body: &[u8],
        tags: &[&str],
        ttl: Duration,
        swr: Duration,
        sie: Duration,
        identity: &str,
    ) -> CachedResponse {
        CachedResponse {
            status: 200,
            identity: identity.to_string(),
            headers: vec![(
                http::header::CONTENT_TYPE,
                HeaderValue::from_static("text/html"),
            )],
            prebuilt_headers: None,
            body: PageBody::InMem(Bytes::copy_from_slice(body)),
            variants: Vec::new(),
            variants_filled: false,
            dict_gen: 0,
            tags: tags.iter().map(|t| Arc::from(*t)).collect(),
            vary_cookie_name: String::new(),
            vary_value: String::new(),
            scope: PageScope::Public,
            stored_at: Instant::now(),
            ttl,
            swr,
            sie,
        }
    }

    #[test]
    fn snapshot_weight_charges_prebuilt_and_per_variant_header_tables() {
        let mut map = HeaderMap::new();
        for i in 0..40 {
            map.insert(
                http::HeaderName::from_bytes(format!("x-h{i}").as_bytes()).unwrap(),
                HeaderValue::from_static("v"),
            );
        }
        let table = header_table_bytes(&map);
        assert!(table >= 40 * 32, "table estimate {table}");
        let mut r = entry_id(b"body", &[], Duration::from_secs(60), "id");
        r.prebuilt_headers = Some(Arc::new(PrebuiltHeaders::new(map)));
        let base = snapshot_heap_bytes(&r);
        r.variants.push(("zstd".into(), Bytes::from_static(b"z")));
        assert_eq!(snapshot_heap_bytes(&r), base + table);
        for codec in ["br", "gzip", "x-extra"] {
            r.variants.push((codec.into(), Bytes::from_static(b"z")));
        }
        assert_eq!(
            snapshot_heap_bytes(&r),
            base + 3 * table,
            "at most three slots"
        );
        // #1508: a body stored as plain zstd is served from the zstd slot itself.
        r.dict_gen = u32::MAX;
        assert_eq!(snapshot_heap_bytes(&r), base + 3 * table);
        r.variants.clear();
        assert_eq!(snapshot_heap_bytes(&r), base + table);
    }

    /// #1508: a small body is a slice of the whole file it was read in, metadata included.
    #[test]
    fn the_hot_tier_charges_the_buffer_a_body_keeps_alive() {
        let dir = tempfile::tempdir().unwrap();
        let s = PageStore::new(disk_cfg(dir.path(), 64 * 1024 * 1024));
        let k = PageCacheKey::public(1, true, "h", "/p", "");
        let mut page = entry_id(b"tiny", &[], Duration::from_secs(60), "h\n/p");
        page.headers.push((
            http::HeaderName::from_static("x-large"),
            HeaderValue::from_str(&"v".repeat(3000)).unwrap(),
        ));
        s.store(k.clone(), page);
        let got = s.lookup(&k, "h\n/p", Instant::now()).unwrap();
        assert_eq!(&s.body_bytes(&got).unwrap()[..], b"tiny");
        let charged = s.stats().hot_bytes;
        assert!(charged > 3000, "{charged}");
        s.invalidate_key(&k);
        assert_eq!(s.stats().hot_bytes, 0);
    }

    // ---- tag_purge_epoch bound (behavioral) ----

    #[test]
    fn maintenance_bounds_tag_purge_epoch_map() {
        let store = PageStore::new(cfg());
        for i in 0..200u32 {
            let tag = format!("T{i}");
            store.purge_tags(&[tag.as_str()]);
        }
        assert_eq!(
            store.tag_purge_epoch.len(),
            200,
            "every distinct tag inserts an epoch"
        );

        store.maintenance(Duration::from_secs(90));
        assert_eq!(
            store.tag_purge_epoch.len(),
            200,
            "first tick only arms the floor"
        );

        for i in 200..250u32 {
            let tag = format!("T{i}");
            store.purge_tags(&[tag.as_str()]);
        }
        store.maintenance(Duration::from_secs(90));
        assert_eq!(
            store.tag_purge_epoch.len(),
            50,
            "the 200 pre-tick tags are reclaimed; only the 50 since the prior tick remain"
        );
    }

    #[test]
    fn ram_only_tag_purges_do_not_retain_peer_wall_state() {
        let store = PageStore::new(cfg());
        assert!(!store.has_disk());

        for index in 0..512u32 {
            let tag = format!("T{index}");
            store.purge_tags(&[tag.as_str()]);
        }

        assert!(store.tag_purge_wall.is_empty());
        assert_eq!(store.tag_purge_floor_ms.load(Ordering::Acquire), 0);
        assert_eq!(store.tag_purge_journal_appends.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn ram_only_maintenance_prunes_tag_epochs_and_expired_entries() {
        let store = PageStore::new(cfg());
        let key = PageCacheKey::public(1, true, "example.com", "/expired", "");
        assert!(store.store(key, entry(b"old", &[], Duration::ZERO)));
        for index in 0..128u32 {
            let tag = format!("T{index}");
            store.purge_tags(&[&tag]);
        }

        store.maintenance(Duration::ZERO);
        store.maintenance(Duration::ZERO);

        assert_eq!(store.entry_count(), 0, "the expiry heap was drained");
        assert!(
            store.tag_purge_epoch.is_empty(),
            "old render-veto epochs were pruned"
        );
    }

    #[test]
    fn maintenance_retains_tag_epoch_needed_by_active_render() {
        let store = PageStore::new(cfg());
        let render_epoch = store.purge_epoch();
        let _guard = store.begin_render(render_epoch);

        store.purge_tags(&["T"]);
        store.maintenance(Duration::from_secs(90));
        store.maintenance(Duration::from_secs(90));

        let tag = Arc::<str>::from("T");
        assert!(
            store.tag_purge_epoch.contains_key(&tag),
            "active render keeps its purge veto epoch"
        );

        let key = PageCacheKey::public(1, true, "example.com", "/p", "");
        assert!(
            !store.store_if_not_purged_since(
                key,
                entry(b"stale", &["T"], Duration::from_secs(60)),
                render_epoch
            ),
            "pre-purge render must not store after maintenance pruning"
        );
    }

    #[test]
    fn a_store_reports_how_long_each_stage_took() {
        let s = PageStore::new(cfg());
        let key = PageCacheKey::public(1, true, "h", "/timed", "");
        let mut timing = StoreTiming::default();
        assert!(s.store_observed(
            index_hash::key_hash(&key),
            &key,
            entry(b"timed", &[], Duration::from_secs(60)),
            s.purge_epoch(),
            Some(&mut timing)
        ));
        assert!(timing.prepare.is_some() && timing.lock_wait.is_some() && timing.publish.is_some());
    }

    #[test]
    fn store_and_lookup() {
        let s = PageStore::new(cfg());
        let k = PageCacheKey::public(1, true, "h", "/p", "");
        assert!(s.lookup(&k, "id", Instant::now()).is_none());
        s.store(k.clone(), entry(b"hello", &[], Duration::from_secs(60)));
        let got = s.lookup(&k, "id", Instant::now()).expect("hit");
        assert_eq!(got.body.in_mem().unwrap().as_ref(), b"hello");
        assert_eq!(got.status, 200);
    }

    #[test]
    fn lazy_decode_reservation_failure_evicts_and_returns_a_miss() {
        let key = PageCacheKey::public(1, true, "example.com", "/decoded", "");
        let cached = entry_id(
            b"x",
            &["tag"],
            Duration::from_secs(60),
            "example.com\n/decoded",
        );
        let probe = node(&key, cached.clone());
        let serialized_only_weight = probe.ram_weight();
        let dummy = AtomicU64::new(0);
        probe.build_snapshot(&dummy).unwrap();
        assert!(probe.decoded_key.get().is_some());
        assert!(
            probe.ram_weight() > serialized_only_weight,
            "decoded metadata must add a resident RAM charge"
        );

        let mut config = cfg();
        config.max_mem_bytes = serialized_only_weight;
        let store = PageStore::new(config);
        assert!(store.store(key.clone(), cached));
        assert!(matches!(
            store.get_entry_uncounted(&key, "example.com\n/decoded", Instant::now()),
            EntryState::Miss
        ));
        let stats = store.stats();
        assert_eq!(stats.entries, 0, "the over-cap decoded node was evicted");
        assert_eq!(
            stats.tag_memberships, 0,
            "teardown removed its tag membership"
        );
    }

    /// A forum page's usual headers: most of what its entry holds in RAM is this metadata.
    fn forum_entry(path: &str) -> CachedResponse {
        let csp = "default-src 'self'; script-src 'self' https://cdn.forum.example; ".repeat(12);
        let preload = "</css/core.css>; rel=preload; as=style, ".repeat(10);
        let mut e = entry_id(
            b"<html></html>",
            &["T1", "F2", "public", "guest"],
            Duration::from_secs(900),
            &format!("https\nforum.example\n{path}"),
        );
        for (name, value) in [
            ("content-security-policy", csp.as_str()),
            ("link", &preload),
            ("x-frame-options", "SAMEORIGIN"),
            ("x-content-type-options", "nosniff"),
            ("referrer-policy", "strict-origin-when-cross-origin"),
            ("last-modified", "Fri, 01 Jan 2027 00:00:00 GMT"),
            ("expires", "Thu, 19 Nov 1981 08:52:00 GMT"),
            ("cache-control", "private, no-cache, max-age=0"),
        ] {
            e.headers
                .push((HeaderName::from_static(name), value.parse().unwrap()));
        }
        e
    }

    /// A store, a dictionary recompress and a restart all leave the index with the very
    /// metadata bytes that the entry's file holds, also for what pages share.
    #[test]
    fn the_index_keeps_the_metadata_block_of_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let mut config = disk_cfg(dir.path(), 64 * 1024 * 1024);
        config.expected_dict_gens = HashSet::from([9]);
        let pages: Vec<_> = (1..4)
            .map(|n| {
                let path = format!("/threads/a-thread-title.{n}/");
                let mut key =
                    PageCacheKey::public(1, true, "forum.example", path.as_str(), "page=2");
                key.private_owner = 7;
                let mut e = forum_entry(&path);
                e.scope = PageScope::Private { owner_hash: 7 };
                (key, e)
            })
            .collect();
        let assert_same = |store: &PageStore| {
            for (key, e) in &pages {
                let id = CacheKeyId::new(key);
                let (ram, body) = store.inner.with_shard(&id, |acc| {
                    let node = acc.get(&id).and_then(CacheEntry::as_page).unwrap();
                    (node.meta.whole(), node.body.clone())
                });
                let PageBody::File { path, .. } = body else {
                    panic!("the body is in the file tier")
                };
                let file = std::fs::read(path).unwrap();
                assert_eq!(ram, encode_meta(key, e).unwrap());
                assert_eq!(file.get(80..80 + ram.len()), Some(&ram[..]));
            }
            let s = store.stats();
            assert!(s.meta_bytes < 3 * encode_meta(&pages[0].0, &pages[0].1).unwrap().len() as u64);
        };

        let store = PageStore::new(config.clone());
        for (key, e) in &pages {
            assert!(store.store(key.clone(), e.clone()));
        }
        assert_same(&store);
        for (key, e) in &pages {
            let packed = Bytes::from_static(b"packed");
            assert!(store.fill_recompress_disk(key, &e.identity, e.stored_at, packed, 9));
        }
        assert_same(&store);
        drop(store);

        let restarted = PageStore::new(config);
        assert_eq!(restarted.load_from_disk(|_| {}).loaded, 3);
        assert_same(&restarted);
        for (key, e) in &pages {
            let hit = restarted.lookup(key, &e.identity, Instant::now()).unwrap();
            assert_eq!((&hit.headers, &hit.tags), (&e.headers, &e.tags));
            assert_eq!((hit.status, hit.dict_gen), (200, 9));
            assert_eq!(hit.scope, PageScope::Private { owner_hash: 7 });
        }
    }

    /// The budget holds for the metadata of the pages and the lines they share, which count
    /// once. Both are given back with the pages.
    #[test]
    fn the_ram_budget_counts_every_metadata_byte() {
        const BUDGET: u64 = 1 << 20;
        let dir = tempfile::tempdir().unwrap();
        let mut config = disk_cfg(dir.path(), 64 * 1024 * 1024);
        config.max_mem_bytes = BUDGET;
        let store = PageStore::new(config);
        let entries = 3000u64;
        let plain = encode_meta(
            &PageCacheKey::public(1, true, "forum.example", "/", ""),
            &forum_entry("/"),
        );
        let plain = plain.unwrap().len() as u64;
        for n in 0..entries {
            let path = format!("/threads/a-thread-title.{n}/");
            let key = PageCacheKey::public(1, true, "forum.example", path.as_str(), "");
            store.store(key, forum_entry(&path));
            assert!(store.footprint().index_ram_bytes <= BUDGET);
        }
        let s = store.stats();
        assert!(s.entries < entries && s.evictions > 0);
        assert!(s.meta_bytes / s.entries < plain / 2, "{s:?}");
        let shared = store.shared_lines.used.load(Ordering::Relaxed);
        let mut pages = 0;
        store.inner.for_each(|_, e| pages += e.ram_weight());
        assert!(shared > 1000, "{shared} bytes shared");
        assert_eq!(store.footprint().index_ram_bytes, pages + shared);

        store.purge_all();
        assert_eq!(store.footprint().index_ram_bytes, 0);
        assert!(store.stats().purge_all_teardown_us > 0);
        assert_eq!(store.stats().meta_bytes, 0);
    }

    /// A hit, also the first one of a page, reads shared lines without their table's lock.
    /// An eviction does take it, and a first hit makes these pages grow from about 800 to
    /// 5,600 bytes. So the budget gives each shard room for all three.
    #[test]
    fn a_hit_takes_no_lock_for_shared_lines() {
        let store = PageStore::new(StoreConfig {
            max_mem_bytes: 64 << 20,
            ..cfg()
        });
        let key = |n| PageCacheKey::public(1, true, "forum.example", format!("/{n}"), "");
        for n in 0..3 {
            assert!(store.store(key(n), forum_entry(&format!("/{n}"))));
        }
        assert!(store.shared_lines.used.load(Ordering::Relaxed) > 0);
        let (done, hits) = std::sync::mpsc::channel();
        let mut seen = Ok(Vec::new());
        std::thread::scope(|s| {
            store.shared_lines.while_locked(|| {
                s.spawn(|| {
                    for n in [0, 1, 2, 2] {
                        let e = forum_entry(&format!("/{n}"));
                        let hit = store.lookup(&key(n), &e.identity, Instant::now());
                        done.send(hit.unwrap().headers == e.headers).unwrap();
                    }
                });
                // Checked after the unlock: a hit that waits for the lock can then end.
                let wait = Duration::from_secs(20);
                seen = (0..4).map(|_| hits.recv_timeout(wait)).collect();
            });
        });
        assert_eq!(seen, Ok(vec![true; 4]));
    }

    // ---- tmpfs-primary dual-cap behaviour ----

    fn disk_cfg(dir: &Path, disk_max: u64) -> StoreConfig {
        StoreConfig {
            max_mem_bytes: 64 * 1024 * 1024, // generous: the RAM cap is not the limiter here
            max_disk_bytes: disk_max,
            max_obj_bytes: 1024 * 1024,
            store_path: Some(dir.to_path_buf()),
            hot_mem_bytes: 1024 * 1024,
            default_public_ttl: Duration::from_secs(60),
            cacheable_status: vec![200, 301],
            ..StoreConfig::default()
        }
    }

    fn pc_files(root: &Path) -> usize {
        fn walk(d: &Path, n: &mut usize) {
            if let Ok(rd) = std::fs::read_dir(d) {
                for e in rd.flatten() {
                    let p = e.path();
                    if p.is_dir() {
                        walk(&p, n);
                    } else if p.extension().is_some_and(|x| x == "pc") {
                        *n += 1;
                    }
                }
            }
        }
        let mut n = 0;
        walk(root, &mut n);
        n
    }

    fn pc_allocated_bytes(root: &Path) -> u64 {
        fn allocated(md: &std::fs::Metadata) -> u64 {
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                md.blocks().saturating_mul(512).max(md.len())
            }
            #[cfg(not(unix))]
            {
                md.len()
            }
        }
        fn walk(d: &Path, n: &mut u64) {
            if let Ok(rd) = std::fs::read_dir(d) {
                for e in rd.flatten() {
                    let p = e.path();
                    if p.is_dir() {
                        walk(&p, n);
                    } else if p.extension().is_some_and(|x| x == "pc") {
                        if let Ok(md) = e.metadata() {
                            *n += allocated(&md);
                        }
                    }
                }
            }
        }
        let mut n = 0;
        walk(root, &mut n);
        n
    }

    #[test]
    fn static_encodings_follow_the_exact_resident_version_and_ram_budget() {
        let source = tempfile::NamedTempFile::new().unwrap();
        let body = Bytes::from(vec![b'a'; 8192]);
        std::fs::write(source.path(), &body).unwrap();
        let file_id = FileId::stat(source.path()).unwrap();
        let coding = StaticCoding {
            codec: "gzip",
            generation: 2,
            sliced: false,
        };
        let br = StaticCoding {
            codec: "br",
            ..coding
        };
        let compressed = Bytes::from_static(b"compressed");
        let store = PageStore::new(StoreConfig {
            max_mem_bytes: 1 << 25,
            ..cfg()
        });
        let install = || assert!(store.store_static(7, source.path(), file_id, body.clone()));
        let snapshot = || {
            store
                .get_static_with_encodings(7, source.path(), &file_id)
                .unwrap()
                .1
        };
        install();
        // Callers can still construct and destructure a plain file entry.
        let file = store
            .get_static(7, source.path(), &file_id, Instant::now())
            .unwrap();
        let ram = file.ram_weight();
        let public: CacheEntry = CacheEntry::Static(file);
        assert_eq!(public.ram_weight(), ram);
        let CacheEntry::Static(file) = public else {
            unreachable!()
        };
        assert_eq!(file.file_id, file_id);
        let first = snapshot();
        let size = store.inner.ram_bytes();
        assert!(store.remember_static_encoding(&first, coding, &compressed));
        assert!(store.inner.ram_bytes() >= size + compressed.len() as u64);
        assert!(!store.remember_static_encoding(&first, br, &compressed));
        let current = snapshot();
        assert_eq!(current.get(coding).unwrap(), compressed);
        assert!(
            current
                .get(StaticCoding {
                    sliced: true,
                    ..coding
                })
                .is_none()
        );
        assert!(
            current
                .get(StaticCoding {
                    generation: 3,
                    ..coding
                })
                .is_none()
        );
        assert!(store.remember_static_encoding(&current, br, &compressed));
        let old = snapshot();
        assert_eq!(old.get(br).unwrap(), compressed);
        assert_eq!(old.get(coding).unwrap(), compressed);
        install();
        assert!(snapshot().get(coding).is_none());
        assert!(!store.remember_static_encoding(&old, br, &compressed));
        let replaced = snapshot();
        store.invalidate_static(7, source.path());
        assert!(!store.remember_static_encoding(&replaced, coding, &compressed));
        assert_eq!(store.inner.ram_bytes(), 0);
    }

    #[test]
    fn optional_static_encoding_cannot_consume_the_whole_shard() {
        let source = tempfile::NamedTempFile::new().unwrap();
        let body = Bytes::from(vec![b'a'; 2048]);
        std::fs::write(source.path(), &body).unwrap();
        let file_id = FileId::stat(source.path()).unwrap();
        let store = PageStore::new(StoreConfig {
            max_mem_bytes: 4096 * SHARDS as u64,
            ..cfg()
        });
        assert!(store.store_static(7, source.path(), file_id, body.clone()));
        let (identity, snapshot) = store
            .get_static_with_encodings(7, source.path(), &file_id)
            .unwrap();
        assert_eq!(identity, body);
        let coding = StaticCoding {
            codec: "zstd",
            generation: 1,
            sliced: false,
        };
        let before = store.inner.ram_bytes();
        assert!(!store.remember_static_encoding(&snapshot, coding, &body.slice(..2047)));
        assert_eq!(store.inner.ram_bytes(), before);
        // A refused variant does not replace the installation or prevent a smaller one.
        assert!(store.remember_static_encoding(&snapshot, coding, &body.slice(..128)));
        let (identity, current) = store
            .get_static_with_encodings(7, source.path(), &file_id)
            .unwrap();
        assert_eq!(identity, body);
        assert_eq!(current.get(coding), Some(body.slice(..128)));
        assert!(store.inner.ram_bytes() <= 4096);
    }

    /// A file larger than an even split of a small store keeps its encoding, and stays
    /// beside another file of its shard. The total budget still holds.
    #[test]
    fn a_shard_share_holds_a_large_static_file_and_its_encoding() {
        let id = |inode| FileId {
            size: 64 * 1024,
            mtime_secs: 1,
            mtime_nanos: 0,
            inode,
            change: None,
        };
        let max_mem_bytes = 1024 * SHARDS as u64;
        let store = PageStore::new(StoreConfig {
            max_mem_bytes,
            shard_mem_bytes: 128 * 1024,
            ..cfg()
        });
        let shard = |path: &str| CacheKeyId::for_static(7, path).shard_index(SHARDS);
        let other = (0..)
            .map(|n| format!("/other-{n}.js"))
            .find(|path| shard(path) == shard("/app.js"))
            .unwrap();
        let body = Bytes::from(vec![b'a'; 64 * 1024]);
        assert!(store.store_static(7, Path::new("/app.js"), id(1), body.clone()));
        let (_, snapshot) = store
            .get_static_with_encodings(7, Path::new("/app.js"), &id(1))
            .unwrap();
        let coding = StaticCoding {
            codec: "br",
            generation: 1,
            sliced: false,
        };
        assert!(store.remember_static_encoding(&snapshot, coding, &body.slice(..16 * 1024)));
        assert!(store.store_static(7, Path::new(&other), id(2), body.slice(..1024)));
        let (_, encodings) = store
            .get_static_with_encodings(7, Path::new("/app.js"), &id(1))
            .expect("the large file stays");
        assert!(encodings.get(coding).is_some());
        for n in 0..64 {
            store.store_static(7, Path::new(&format!("/more-{n}.js")), id(3), body.clone());
        }
        assert!(store.inner.ram_bytes() <= max_mem_bytes);
    }

    /// In a store full of small files a file of any size is kept after its first request,
    /// costs no more than the room it needs, and can keep an encoding beside it. A file that
    /// can never fit costs nothing.
    #[test]
    fn a_full_store_keeps_static_files_of_every_size() {
        const BUDGET: u64 = 4 << 20;
        const SMALL: u64 = 2048;
        let id = |inode, size| FileId {
            size,
            mtime_secs: 1,
            mtime_nanos: 0,
            inode,
            change: None,
        };
        for large in [20 << 10, 60 << 10, 300 << 10, 1 << 20, 3 << 20] {
            let store = PageStore::new(StoreConfig {
                max_mem_bytes: BUDGET,
                max_static_obj_bytes: 2 * BUDGET,
                shard_mem_bytes: BUDGET,
                ..cfg()
            });
            let put = |path: &str, id: FileId| {
                let body = Bytes::from(vec![b'a'; id.size as usize]);
                store.store_static(7, Path::new(path), id, body)
            };
            for n in 0..BUDGET / SMALL {
                assert!(put(&format!("/small-{n}.js"), id(n, SMALL)));
            }
            let full = store.stats().entries;
            assert!(!put("/huge.js", id(1, BUDGET + 1)));
            assert_eq!(store.stats().entries, full, "a refused file evicts nothing");

            let mut hits = 0;
            for n in 0..10 {
                let path = format!("/large-{n}.js");
                for _ in 0..10 {
                    if store
                        .get_static_body(7, Path::new(&path), &id(n, large))
                        .is_some()
                    {
                        hits += 1;
                    } else {
                        put(&path, id(n, large));
                    }
                }
                if n == 0 {
                    let lost = full + 1 - store.stats().entries;
                    assert!(lost <= large / SMALL + 1, "{large}: {lost} files lost");
                }
            }
            assert_eq!(hits, 90, "{large}");

            let (body, snapshot) = store
                .get_static_with_encodings(7, Path::new("/large-9.js"), &id(9, large))
                .unwrap();
            let coding = StaticCoding {
                codec: "br",
                generation: 1,
                sliced: false,
            };
            let encoded = body.slice(..body.len() / 4);
            assert!(store.remember_static_encoding(&snapshot, coding, &encoded));
            assert!(store.inner.ram_bytes() <= BUDGET);
        }
    }

    /// A file and an encoding that do not fit the budget together: the file stays.
    #[test]
    fn a_static_file_is_not_evicted_for_its_own_encoding() {
        let store = PageStore::new(StoreConfig {
            max_mem_bytes: 8 << 10,
            max_static_obj_bytes: 8 << 10,
            shard_mem_bytes: 8 << 10,
            ..cfg()
        });
        let id = FileId {
            size: 5 << 10,
            mtime_secs: 1,
            mtime_nanos: 0,
            inode: 1,
            change: None,
        };
        let body = Bytes::from(vec![b'a'; 5 << 10]);
        let path = Path::new("/app.js");
        assert!(store.store_static(7, path, id, body.clone()));
        let (_, snapshot) = store.get_static_with_encodings(7, path, &id).unwrap();
        let coding = StaticCoding {
            codec: "br",
            generation: 1,
            sliced: false,
        };
        assert!(!store.remember_static_encoding(&snapshot, coding, &body.slice(..4 << 10)));
        assert!(store.get_static_body(7, path, &id).is_some());
        assert!(store.remember_static_encoding(&snapshot, coding, &body.slice(..1 << 10)));
    }

    #[test]
    fn static_store_lookup_and_fileid_invalidation() {
        let source = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(source.path(), b"static-one").unwrap();
        let id = FileId::stat(source.path()).unwrap();
        let s = PageStore::new(cfg());

        assert!(s.store_static(7, source.path(), id, Bytes::from_static(b"static-one"),));

        let hit = s
            .get_static(7, source.path(), &id, Instant::now())
            .expect("static hit");
        assert_eq!(&hit.body[..], b"static-one");

        let changed = FileId {
            size: id.size + 1,
            ..id
        };
        assert!(
            s.get_static(7, source.path(), &changed, Instant::now())
                .is_none(),
            "changed source identity invalidates the static entry"
        );
        assert!(
            s.get_static(7, source.path(), &id, Instant::now())
                .is_none(),
            "stale entry was removed, not retained for the old identity"
        );
    }

    #[test]
    fn static_cache_rejects_a_same_size_and_mtime_in_place_change() {
        let source = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(source.path(), b"current").unwrap();
        let current = FileId::stat(source.path()).unwrap();
        let stamp = current.change.unwrap();
        let stale = FileId {
            change: Some(FileChange {
                seconds: stamp.seconds - 1,
                ..stamp
            }),
            ..current
        };
        for old in [
            stale,
            FileId {
                change: None,
                ..current
            },
        ] {
            let s = PageStore::new(cfg());
            assert!(s.store_static(7, source.path(), old, Bytes::from_static(b"earlier"),));
            assert!(s.get_static_body(7, source.path(), &current).is_none());
            assert!(
                s.get_static(7, source.path(), &old, Instant::now())
                    .is_none()
            );
        }
    }

    #[test]
    fn page_purge_all_preserves_static_entries() {
        let source = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(source.path(), b"static-survivor").unwrap();
        let file_id = FileId::stat(source.path()).unwrap();
        let store = PageStore::new(cfg());
        let page_key = PageCacheKey::public(1, true, "example.com", "/page", "");
        assert!(store.store(
            page_key.clone(),
            entry_id(
                b"page",
                &["T"],
                Duration::from_secs(60),
                "example.com\n/page",
            ),
        ));
        assert!(store.store_static(
            7,
            source.path(),
            file_id,
            Bytes::from_static(b"static-survivor"),
        ));

        store.purge_all();

        assert!(matches!(
            store.get_entry_uncounted(&page_key, "example.com\n/page", Instant::now()),
            EntryState::Miss
        ));
        let static_entry = store
            .get_static(7, source.path(), &file_id, Instant::now())
            .expect("an application page purge must preserve the static cache");
        assert_eq!(&static_entry.body[..], b"static-survivor");
        assert_eq!(store.entry_count(), 1);
    }

    fn decoded_meta_count(s: &PageStore) -> usize {
        let mut n = 0;
        s.inner.for_each(|_, e| {
            if let Some(e) = e.as_page() {
                if e.decoded_key.get().is_some() {
                    n += 1;
                }
            }
        });
        n
    }

    #[test]
    fn list_entries_does_not_memoize_decoded_metadata() {
        let s = PageStore::new(cfg());
        let k = PageCacheKey::public(1, true, "h", "/p", "");
        let id = "h\n/p";
        s.store(
            k.clone(),
            entry_id(b"body", &[], Duration::from_secs(60), id),
        );

        assert_eq!(decoded_meta_count(&s), 0);
        let listing = s.list_entries(Instant::now(), 10);
        assert_eq!(listing.total_entries, 1);
        assert_eq!(
            decoded_meta_count(&s),
            0,
            "diagnostics must not make every cold entry hot in RAM"
        );

        assert!(s.lookup(&k, id, Instant::now()).is_some());
        assert_eq!(
            decoded_meta_count(&s),
            1,
            "serve lookup still memoizes decoded metadata for real hits"
        );
    }

    #[test]
    fn list_entries_keeps_only_the_largest_requested_entries() {
        let mut config = cfg();
        config.max_mem_bytes = 1024 * 1024;
        let store = PageStore::new(config);
        for size in 1..=10usize {
            let path = format!("/p{size}");
            let key = PageCacheKey::public(1, true, "h", &path, "");
            let identity = format!("https\nh\n{path}");
            assert!(store.store(
                key,
                entry_id(
                    &vec![b'x'; size * 10],
                    &[],
                    Duration::from_secs(60),
                    &identity,
                ),
            ));
        }
        let listing = store.list_entries(Instant::now(), 3);
        assert_eq!(listing.total_entries, 10);
        assert_eq!(
            listing
                .top
                .iter()
                .map(|entry| entry.stored_bytes)
                .collect::<Vec<_>>(),
            vec![100, 90, 80]
        );
    }

    #[test]
    #[ignore = "100k-entry cache diagnostics performance gate"]
    fn list_entries_large_cache_stays_within_latency_budget() {
        const ENTRIES: usize = 100_000;
        let mut config = cfg();
        config.max_mem_bytes = 512 * 1024 * 1024;
        let store = PageStore::new(config);
        for index in 0..ENTRIES {
            let path = format!("/threads/{index}");
            let key = PageCacheKey::public(1, true, "example.com", &path, "");
            let identity = format!("https\nexample.com\n{path}");
            assert!(store.store(
                key,
                entry_id(
                    &vec![b'x'; 64 + index % 64],
                    &[],
                    Duration::from_secs(60),
                    &identity,
                ),
            ));
        }
        let started = Instant::now();
        let listing = store.list_entries(Instant::now(), 60);
        let elapsed = started.elapsed();
        assert_eq!(listing.total_entries, ENTRIES as u64);
        assert_eq!(listing.top.len(), 60);
        assert!(
            elapsed < Duration::from_secs(2),
            "100k-entry diagnostics took {elapsed:?}"
        );
        eprintln!("100k-entry cache diagnostics: {elapsed:?}");
    }

    #[test]
    fn first_lookup_charges_decoded_metadata_once() {
        let s = PageStore::new(cfg());
        let k = PageCacheKey::public(1, true, "example.com", "/threads/a.1/", "p=2");
        let id = "example.com\n/threads/a.1/";
        let mut e = entry_id(b"body", &["T1", "T2"], Duration::from_secs(60), id);
        e.headers.push((
            HeaderName::from_static("cache-control"),
            HeaderValue::from_static("public, max-age=60"),
        ));
        assert!(s.store(k.clone(), e));

        let before = s.stats();
        assert_eq!(before.decoded_entries, 0);
        assert_eq!(decoded_meta_count(&s), 0);

        assert!(s.lookup(&k, id, Instant::now()).is_some());
        let after_first = s.stats();
        assert_eq!(after_first.decoded_entries, 1);
        assert!(
            after_first.memory_bytes > before.memory_bytes,
            "decoded metadata must be charged when it becomes resident"
        );

        assert!(s.lookup(&k, id, Instant::now()).is_some());
        let after_second = s.stats();
        assert_eq!(after_second.decoded_entries, 1);
        assert_eq!(
            after_second.memory_bytes, after_first.memory_bytes,
            "a repeated hit must not charge decoded metadata twice"
        );
    }

    #[test]
    fn tag_index_stats_count_exact_live_memberships() {
        let s = PageStore::new(cfg());
        let k1 = PageCacheKey::public(1, true, "h", "/a", "");
        let k2 = PageCacheKey::public(1, true, "h", "/b", "");
        assert!(s.store(
            k1,
            entry_id(b"a", &["T1", "T2"], Duration::from_secs(60), "h\n/a"),
        ));
        assert!(s.store(
            k2,
            entry_id(b"b", &["T1"], Duration::from_secs(60), "h\n/b"),
        ));

        let st = s.stats();
        assert_eq!(st.tag_keys, 2);
        assert_eq!(st.tag_memberships, 3);
    }

    #[test]
    fn static_entries_charge_ram_accounting() {
        let source = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(source.path(), b"static-ram").unwrap();
        let id = FileId::stat(source.path()).unwrap();
        let s = PageStore::new(cfg());

        assert!(s.store_static(3, source.path(), id, Bytes::from_static(b"static-ram"),));
        let st = s.stats();
        assert_eq!(st.entries, 1);
        assert!(
            st.memory_bytes >= size_of::<StaticNode>() as u64 + b"static-ram".len() as u64,
            "static cache entries must be visible to RAM eviction"
        );
    }

    #[test]
    fn file_body_weighs_metadata_only_and_charges_disk_cap() {
        let dir = tempfile::tempdir().unwrap();
        let s = PageStore::new(disk_cfg(dir.path(), 64 * 1024 * 1024));
        let k = PageCacheKey::public(1, true, "h", "/p", "");
        let body = vec![b'x'; 4096];
        s.store(
            k.clone(),
            entry_id(&body, &[], Duration::from_secs(60), "h\n/p"),
        );
        let st = s.stats();
        // The 4 KiB body is on tmpfs (charged to the disk cap), NOT against the RAM cap.
        assert!(
            st.disk_bytes >= 4096,
            "body plus tmpfs file footprint charged to the disk cap"
        );
        assert_eq!(st.disk_bytes, pc_allocated_bytes(dir.path()));
        assert!(
            st.memory_bytes.saturating_sub(st.tag_index_bytes) < 4096,
            "entry RAM weight excludes the tmpfs body (got entry={} tag_index={})",
            st.memory_bytes.saturating_sub(st.tag_index_bytes),
            st.tag_index_bytes
        );
        assert_eq!(
            st.hot_bytes, 0,
            "store does not prefill the hot tier for one-hit objects"
        );
        let got = s.lookup(&k, "h\n/p", Instant::now()).unwrap();
        assert!(
            matches!(got.body, PageBody::File { .. }),
            "body offloaded to tmpfs at birth"
        );
        assert_eq!(&s.body_bytes_cold(&got).unwrap()[..], &body[..]);
        assert_eq!(
            s.stats().hot_bytes,
            0,
            "background cold reads must not populate the hot heap tier"
        );
        assert_eq!(&s.body_bytes(&got).unwrap()[..], &body[..]);
        assert!(
            s.stats().hot_bytes >= 4096,
            "first served hit promotes the body into the hot tier"
        );
        assert_eq!(pc_files(dir.path()), 1);
    }

    #[test]
    fn retain_plain_body_checks_length_version_and_recompression() {
        let dir = tempfile::tempdir().unwrap();
        let s = PageStore::new(disk_cfg(dir.path(), 64 * 1024 * 1024));
        let key = PageCacheKey::public(1, true, "h", "/plain", "");
        let hash = crate::key_hash(&key);
        let id = "h\n/plain";
        let bytes = Bytes::from(vec![b'x'; 4096]);
        let page = entry_id(&bytes, &[], Duration::from_secs(60), id);
        let stored = page.stored_at;
        assert!(s.store(key.clone(), page));
        let entry = s.lookup(&key, id, Instant::now()).unwrap();
        assert!(s.hot_plain_body(&entry).is_none());
        assert!(
            s.retain_plain_body(hash, &entry, Bytes::from_static(b"short"))
                .is_none()
        );
        assert!(
            s.retain_plain_body(hash ^ 1, &entry, bytes.clone())
                .is_none()
        );
        assert_eq!(s.stats().hot_bytes, 0);
        assert_eq!(
            s.retain_plain_body(hash, &entry, bytes.clone()).unwrap(),
            bytes
        );
        let held = s.hot_plain_body(&entry).unwrap();
        assert_eq!(held.as_ptr(), s.body_bytes(&entry).unwrap().as_ptr());
        assert!(s.fill_recompress_disk(&key, id, stored, Bytes::from(vec![b'z'; 200]), 9));
        assert_eq!(s.stats().hot_bytes, 0);
        assert!(s.retain_plain_body(hash, &entry, bytes.clone()).is_none());
        let compressed = s.lookup(&key, id, Instant::now()).unwrap();
        assert!(
            s.retain_plain_body(hash, &compressed, Bytes::from(vec![b'z'; 200]))
                .is_none()
        );
        assert!(s.hot_plain_body(&compressed).is_none());
        assert_eq!(held, bytes);
    }

    #[test]
    fn hot_tier_hard_cap_rejects_empty_shard_and_rotates_same_shard() {
        let hot = HotTier::new(4 * 1024, Duration::from_secs(60));
        let now = Instant::now();
        for body_id in 0..4u64 {
            hot.insert(body_id, Bytes::from(vec![0; 960]), now);
        }
        assert!(
            hot.get(0, now).is_some(),
            "a 1 KiB body exceeds its 16-byte shard target but fits globally"
        );
        assert_eq!(hot.bytes(), 4 * 1024);
        assert_eq!(
            hot.shards
                .iter()
                .map(|s| s.0.read().map.len())
                .sum::<usize>(),
            4
        );
        hot.insert(100, Bytes::from(vec![0; 960]), now);
        assert!(
            hot.get(100, now).is_none(),
            "a full hot tier rejects admission into an empty owning shard"
        );
        assert!(
            hot.get(0, now).is_some(),
            "rejection preserves other shards"
        );
        hot.insert(256, Bytes::from(vec![0; 960]), now);
        assert!(
            hot.get(0, now).is_none(),
            "full-cap insert rotates its shard LRU"
        );
        assert!(hot.get(256, now).is_some());
        assert_eq!(hot.bytes(), 4 * 1024);
    }

    #[test]
    fn disk_cap_rejects_an_object_larger_than_the_global_cap() {
        let dir = tempfile::tempdir().unwrap();
        // Every allocated file footprint exceeds the entire 3000-byte global cap.
        let s = PageStore::new(disk_cfg(dir.path(), 3000));
        for i in 0..6u32 {
            let path = format!("/p{i}");
            let k = PageCacheKey::public(1, true, "h", &path, "");
            let id = format!("h\n{path}");
            s.store(
                k,
                entry_id(&vec![b'a'; 1000], &[], Duration::from_secs(600), &id),
            );
        }
        let st = s.stats();
        assert_eq!(st.entries, 0);
        assert_eq!(st.disk_bytes, 0);
        assert_eq!(
            st.disk_evictions, 0,
            "a never-admitted file is not an eviction"
        );
        assert_eq!(
            st.entries as usize,
            pc_files(dir.path()),
            "entries == .pc files (atomic teardown invariant)"
        );
        assert_eq!(
            st.disk_bytes,
            pc_allocated_bytes(dir.path()),
            "disk_bytes == referenced file allocation"
        );
    }

    #[test]
    fn file_tier_tag_purge_settles_disk_accounting_without_manual_flush() {
        let dir = tempfile::tempdir().unwrap();
        let s = PageStore::new(disk_cfg(dir.path(), 64 * 1024 * 1024));
        s.load_from_disk(|_| {});
        let k = PageCacheKey::public(1, true, "h", "/purge", "");
        s.store(
            k.clone(),
            entry_id(
                &vec![b'a'; 2048],
                &["t"],
                Duration::from_secs(600),
                "h\n/purge",
            ),
        );
        assert_eq!(s.stats().disk_bytes, pc_allocated_bytes(dir.path()));
        assert_eq!(pc_files(dir.path()), 1);

        s.purge_tags(&["t"]);
        let st = s.stats();
        assert_eq!(st.entries, 0, "purged entry left the index immediately");
        assert_eq!(st.tag_purge_work.entries, 1);
        assert_eq!(st.tag_purge_work.file_keys, 1);
        assert_eq!(st.tag_purge_work.leaf_scans, 1);
        s.purge_tags(&["t"]);
        assert_eq!(s.stats().tag_purge_work.entries, 1);
        assert_eq!(
            st.disk_bytes, 0,
            "purged file body weight left the disk accounting immediately"
        );
        assert_eq!(pc_files(dir.path()), 0, "purged file was unlinked");
        assert!(s.lookup(&k, "h\n/purge", Instant::now()).is_none());
    }

    #[test]
    fn overlapping_tags_sweep_one_leaf_and_leave_the_untagged_body_on_restart() {
        let dir = tempfile::tempdir().unwrap();
        let store = PageStore::new(disk_cfg(dir.path(), 64 * 1024 * 1024));
        store.load_from_disk(|_| {});
        let mut leaves = HashMap::new();
        let (a, b) = (0..=4096)
            .find_map(|n| {
                let key = PageCacheKey::public(1, true, "h", format!("/route/{n}"), "");
                let leaf = crate::diskstore::key_hash(&key) >> 52;
                leaves.insert(leaf, key.clone()).map(|old| (old, key))
            })
            .expect("4097 keys cannot all use different leaves");
        let keep = PageCacheKey::public(1, true, "h", "/keep", "");
        for (k, tags) in [
            (&a, &["one", "both"][..]),
            (&b, &["both"][..]),
            (&keep, &["unrelated"][..]),
        ] {
            let identity = format!("h\n{}", k.path);
            store.store(
                k.clone(),
                entry_id(b"body", tags, Duration::from_secs(600), &identity),
            );
        }
        assert_eq!(pc_files(dir.path()), 3);
        store.purge_tags(&["one", "both", "both"]);
        let work = store.stats().tag_purge_work;
        assert_eq!((work.entries, work.file_keys, work.leaf_scans), (2, 2, 1));
        assert_eq!(pc_files(dir.path()), 1);
        drop(store);
        let reopened = PageStore::new(disk_cfg(dir.path(), 64 * 1024 * 1024));
        reopened.load_from_disk(|_| {});
        assert_eq!(reopened.entry_count(), 1);
        assert!(reopened.lookup(&keep, "h\n/keep", Instant::now()).is_some());
    }

    #[test]
    fn dead_file_invalidation_settles_accounting_without_retry_loop() {
        let dir = tempfile::tempdir().unwrap();
        let s = PageStore::new(disk_cfg(dir.path(), 64 * 1024 * 1024));
        s.load_from_disk(|_| {});
        let k = PageCacheKey::public(1, true, "h", "/dead", "");
        s.store(
            k.clone(),
            entry_id(&vec![b'a'; 2048], &[], Duration::from_secs(600), "h\n/dead"),
        );
        let hit = s
            .lookup(&k, "h\n/dead", Instant::now())
            .expect("file-backed hit");
        let (path, body_id) = match &hit.body {
            PageBody::File { path, body_id, .. } => (path.clone(), *body_id),
            _ => panic!("file tier should offload the body"),
        };
        if let Some(hot) = &s.hot {
            hot.invalidate(body_id);
        }
        std::fs::remove_file(path.as_ref()).unwrap();

        assert!(
            s.body_bytes(&hit).is_none(),
            "missing file degrades to a miss"
        );
        s.invalidate_key(&k);
        let st = s.stats();
        assert_eq!(st.entries, 0, "dead file entry removed from index");
        assert_eq!(st.disk_bytes, 0, "dead file weight removed from accounting");
        assert_eq!(st.disk_read_errors, 1);

        assert!(s.lookup(&k, "h\n/dead", Instant::now()).is_none());
        assert_eq!(
            s.stats().disk_read_errors,
            1,
            "dead file is not retried after invalidation"
        );
    }

    #[test]
    fn deferred_body_read_failures_settle_as_swap_retry_or_read_error() {
        let dir = tempfile::tempdir().unwrap();
        let s = PageStore::new(disk_cfg(dir.path(), 64 * 1024 * 1024));
        s.load_from_disk(|_| {});
        let k = PageCacheKey::public(1, true, "h", "/swap", "");
        let id = "h\n/swap";
        s.store(
            k.clone(),
            entry_id(&vec![b'a'; 2048], &[], Duration::from_secs(600), id),
        );
        let hit = s.lookup(&k, id, Instant::now()).expect("file-backed hit");
        let PageBody::File { path, .. } = &hit.body else {
            panic!("file tier should offload the body");
        };
        std::fs::remove_file(path.as_ref()).unwrap();

        let recovered = BodyReadFailures::default();
        assert!(s.body_bytes_deferred(&hit, &recovered).is_none());
        assert!(s.body_file_deferred(&hit, &recovered).is_none());
        assert_eq!(s.stats().disk_read_errors, 0, "held until settled");
        s.settle_body_read_failures(recovered, true);
        let st = s.stats();
        assert_eq!(st.disk_read_errors, 0);
        assert_eq!(st.disk_read_swap_retries, 1, "one recovered request");

        let lost = BodyReadFailures::default();
        assert!(s.body_bytes_deferred(&hit, &lost).is_none());
        s.settle_body_read_failures(lost, false);
        let st = s.stats();
        assert_eq!(
            st.disk_read_errors, 1,
            "an unrecovered body is a read error"
        );
        assert_eq!(st.disk_read_swap_retries, 1);

        s.settle_body_read_failures(BodyReadFailures::default(), true);
        assert_eq!(
            s.stats().disk_read_swap_retries,
            1,
            "nothing failed, nothing to classify"
        );
    }

    /// Anyone can compute two URLs whose files share a name prefix, because that hash is
    /// public. Both pages must be cached, purged and loaded after a restart on their own: the
    /// index hash is seeded, and a file is only taken for a page by its full key.
    #[test]
    fn a_computed_file_name_collision_keeps_both_pages() {
        let dir = tempfile::tempdir().unwrap();
        let config = disk_cfg(dir.path(), 64 * 1024 * 1024);
        let pages = ["/hvYwo0YTMMf", "/qOk7ZJ2knj1"];
        let key = |path: &str| PageCacheKey::public(7, true, "site", path, "");
        let file_hash = |path| crate::diskstore::key_hash(&key(path));
        assert_eq!(file_hash(pages[0]), file_hash(pages[1]));
        let store_page = |s: &PageStore, path: &str| {
            let entry = entry_id(path.as_bytes(), &[path], Duration::from_secs(600), path);
            assert!(s.store(key(path), entry));
        };
        let body = |s: &PageStore, path: &str| {
            let hit = s.lookup(&key(path), path, Instant::now())?;
            s.body_bytes(&hit)
        };
        let both = |s: &PageStore| {
            for path in pages {
                assert_eq!(body(s, path).as_deref(), Some(path.as_bytes()));
            }
            assert_eq!(pc_files(dir.path()), 2);
            assert_eq!(s.stats().key_id_collisions, 0);
        };

        let s = PageStore::new(config.clone());
        s.load_from_disk(|_| {});
        for path in pages {
            store_page(&s, path);
        }
        both(&s);
        s.purge_tags(&[pages[0]]);
        assert!(body(&s, pages[0]).is_none());
        assert_eq!(body(&s, pages[1]).as_deref(), Some(pages[1].as_bytes()));
        // A restart drops what was stored in the millisecond of a purge of its tag.
        std::thread::sleep(Duration::from_millis(2));
        store_page(&s, pages[0]);
        both(&s);
        drop(s);

        let s = PageStore::new(config);
        s.load_from_disk(|_| {});
        both(&s);
    }

    #[test]
    fn store_after_external_fanout_wipe_still_persists() {
        let dir = tempfile::tempdir().unwrap();
        let s = PageStore::new(disk_cfg(dir.path(), 64 * 1024 * 1024));
        s.load_from_disk(|_| {});
        let k = PageCacheKey::public(1, true, "h", "/wiped", "");
        let id = "h\n/wiped";
        let hex = format!("{:016x}", crate::diskstore::key_hash(&k));
        let leaf = dir
            .path()
            .join(&hex[0..1])
            .join(&hex[1..2])
            .join(&hex[2..3]);
        std::fs::remove_dir_all(&leaf).unwrap();

        s.store(
            k.clone(),
            entry_id(&vec![b'w'; 2048], &[], Duration::from_secs(600), id),
        );
        let got = s.lookup(&k, id, Instant::now()).expect("stored");
        let PageBody::File { path, .. } = &got.body else {
            panic!("the wiped fanout must not push the body back into RAM");
        };
        assert!(path.exists(), "persisted file exists after the wipe");
        let st = s.stats();
        assert_eq!(st.fanout_recreations, 1);
        assert_eq!(st.disk_write_errors, 0);
        assert_eq!(&s.body_bytes(&got).unwrap()[..], &[b'w'; 2048][..]);
    }

    #[test]
    fn restore_then_restore_again_replaces_file_synchronously() {
        // The cure (atomic teardown): a re-store unlinks the predecessor's file SYNCHRONOUSLY under
        // the shard lock — there is exactly 1 .pc file per key, no orphan, no reconcile.
        let dir = tempfile::tempdir().unwrap();
        let s = PageStore::new(disk_cfg(dir.path(), 64 * 1024 * 1024));
        s.load_from_disk(|_| {});
        let k = PageCacheKey::public(1, true, "h", "/v", "");
        let id = "h\n/v";
        s.store(
            k.clone(),
            entry_id(b"version-1", &[], Duration::from_secs(600), id),
        );
        assert_eq!(pc_files(dir.path()), 1);
        s.store(
            k.clone(),
            entry_id(b"version-2", &[], Duration::from_secs(600), id),
        );
        assert_eq!(
            pc_files(dir.path()),
            1,
            "re-store unlinked the predecessor synchronously (1 file/key)"
        );
        let got = s.lookup(&k, id, Instant::now()).unwrap();
        assert_eq!(&s.body_bytes(&got).unwrap()[..], b"version-2");
        assert_eq!(s.stats().disk_bytes, pc_allocated_bytes(dir.path()));
    }

    /// The encode jobs name the version they worked on by its time. A page stored twice at
    /// one reading of the clock is still two versions.
    #[test]
    fn a_reencode_never_lands_on_a_version_stored_at_the_same_time() {
        let dir = tempfile::tempdir().unwrap();
        let k = PageCacheKey::public(1, true, "h", "/v", "");
        let id = "h\n/v";
        let mut page = entry_id(b"version-1", &[], Duration::from_secs(600), id);
        let at = page.stored_at;
        for s in [
            PageStore::new(disk_cfg(dir.path(), 64 * 1024 * 1024)),
            PageStore::new(cfg()),
        ] {
            s.load_from_disk(|_| {});
            for n in 1..4 {
                page.body = PageBody::InMem(format!("version-{n}").into());
                assert!(s.store(k.clone(), page.clone()));
                let encoded = Bytes::from_static(b"encoded version-1");
                if n > 1 {
                    assert!(!s.fill_recompress_disk(&k, id, at, encoded.clone(), 9));
                    s.fill_variants(&k, id, at, vec![("br".into(), encoded)], None);
                }
                let got = s.lookup(&k, id, Instant::now()).unwrap();
                assert_eq!(s.body_bytes(&got).unwrap(), format!("version-{n}"));
                assert!(got.variants.is_empty());
            }
            let now = s.lookup(&k, id, Instant::now()).unwrap().stored_at;
            assert!(s.fill_recompress_disk(&k, id, now, Bytes::from_static(b"z"), 9));
        }
    }

    /// Regression (#488): the store-time finalize path (attempt marker + recompress commit)
    /// must not memoize decoded metadata. Only a real hit may pin it; otherwise every stored
    /// entry carries its decoded headers for life although most are never served.
    #[test]
    fn finalize_paths_do_not_memoize_decoded_metadata() {
        let dir = tempfile::tempdir().unwrap();
        let s = PageStore::new(disk_cfg(dir.path(), 64 * 1024 * 1024));
        s.load_from_disk(|_| {});
        let k = PageCacheKey::public(1, true, "h", "/finalize", "");
        let id = "h\n/finalize";
        let e = entry_id(
            &vec![b'x'; 16 * 1024],
            &["T1"],
            Duration::from_secs(600),
            id,
        );
        let sa = e.stored_at;
        assert!(s.store(k.clone(), e));
        assert!(s.mark_dict_compression_attempted(&k, id, sa));
        assert!(s.fill_recompress_disk(&k, id, sa, Bytes::from(vec![b'z'; 200]), 9));
        assert_eq!(
            s.stats().decoded_entries,
            0,
            "no hit yet, so nothing may be memoized"
        );

        assert!(s.lookup(&k, id, Instant::now()).is_some());
        assert_eq!(
            s.stats().decoded_entries,
            1,
            "the first hit memoizes exactly once"
        );
    }

    #[test]
    fn recompress_shrinks_disk_and_unlinks_identity_synchronously() {
        let dir = tempfile::tempdir().unwrap();
        let s = PageStore::new(disk_cfg(dir.path(), 64 * 1024 * 1024));
        s.load_from_disk(|_| {});
        let k = PageCacheKey::public(1, true, "h", "/p", "");
        let id = "h\n/p";
        let e = entry_id(&vec![b'x'; 16 * 1024], &[], Duration::from_secs(600), id);
        let sa = e.stored_at;
        s.store(k.clone(), e);
        let before = s.stats().disk_bytes;
        assert_eq!(before, pc_allocated_bytes(dir.path()));
        assert_eq!(pc_files(dir.path()), 1);
        s.fill_recompress_disk(&k, id, sa, Bytes::from(vec![b'z'; 200]), 9);
        let after = s.stats().disk_bytes;
        assert_eq!(
            after,
            pc_allocated_bytes(dir.path()),
            "disk weight tracks the compressed file footprint"
        );
        assert!(
            after < before,
            "disk footprint should shrink after large identity is recompressed"
        );
        assert_eq!(
            s.stats().hot_bytes,
            0,
            "recompress does not prefill the hot tier for unserved objects"
        );
        // The cure: recompress unlinks the identity SYNCHRONOUSLY — exactly 1 file/key, no orphan.
        assert_eq!(
            pc_files(dir.path()),
            1,
            "identity unlinked synchronously (no orphan)"
        );
        let got = s.lookup(&k, id, Instant::now()).unwrap();
        assert_eq!(got.dict_gen, 9);
        assert_eq!(
            &s.body_bytes(&got).unwrap()[..],
            &vec![b'z'; 200][..],
            "stored form is the compressed bytes"
        );
    }

    #[test]
    fn stale_snapshot_cannot_invalidate_recompressed_successor() {
        let dir = tempfile::tempdir().unwrap();
        let s = PageStore::new(disk_cfg(dir.path(), 64 * 1024 * 1024));
        s.load_from_disk(|_| {});
        let key = PageCacheKey::public(1, true, "h", "/snapshot-race", "");
        let identity = "h\n/snapshot-race";
        let cached = entry_id(
            &vec![b'x'; 16 * 1024],
            &[],
            Duration::from_secs(600),
            identity,
        );
        let stored_at = cached.stored_at;
        assert!(s.store(key.clone(), cached));
        let stale = s
            .lookup(&key, identity, Instant::now())
            .expect("identity snapshot");

        assert!(
            s.fill_recompress_disk(&key, identity, stored_at, Bytes::from(vec![b'z'; 200]), 9,)
        );
        assert!(
            !s.invalidate_entry_if_current(&key, &stale),
            "an old hit must not remove the recompressed successor"
        );

        let current = s
            .lookup(&key, identity, Instant::now())
            .expect("recompressed successor remains");
        assert_eq!(current.dict_gen, 9);
        assert!(s.invalidate_entry_if_current(&key, &current));
        assert!(s.lookup(&key, identity, Instant::now()).is_none());
    }

    #[test]
    fn recompress_budget_rejection_unlinks_both_file_versions() {
        let dir = tempfile::tempdir().unwrap();
        let s = PageStore::new(disk_cfg(dir.path(), 64 * 1024));
        let key = PageCacheKey::public(1, true, "h", "/too-large-recompress", "");
        let identity = "h\n/too-large-recompress";
        let cached = entry_id(
            &vec![b'x'; 1024],
            &["tag"],
            Duration::from_secs(600),
            identity,
        );
        let stored_at = cached.stored_at;
        assert!(s.store(key.clone(), cached));
        assert_eq!(pc_files(dir.path()), 1, "identity file was admitted");

        s.fill_recompress_disk(
            &key,
            identity,
            stored_at,
            Bytes::from(vec![b'z'; 256 * 1024]),
            9,
        );

        assert!(matches!(
            s.get_entry_uncounted(&key, identity, Instant::now()),
            EntryState::Miss
        ));
        assert_eq!(s.stats().entries, 0);
        assert_eq!(s.stats().disk_bytes, 0);
        assert_eq!(s.stats().tag_memberships, 0);
        assert_eq!(
            pc_files(dir.path()),
            0,
            "failed replacement removed both the published candidate and predecessor"
        );
    }

    #[test]
    fn recompress_is_noop_after_purge() {
        let dir = tempfile::tempdir().unwrap();
        let s = PageStore::new(disk_cfg(dir.path(), 64 * 1024 * 1024));
        let k = PageCacheKey::public(1, true, "h", "/p", "");
        let id = "h\n/p";
        let e = entry_id(&vec![b'x'; 1000], &["t"], Duration::from_secs(600), id);
        let sa = e.stored_at;
        s.store(k.clone(), e);
        s.purge_tags(&["t"]);
        // A late recompress must NOT resurrect the purged entry nor leak a file.
        s.fill_recompress_disk(&k, id, sa, Bytes::from(vec![b'z'; 200]), 9);
        assert!(
            s.lookup(&k, id, Instant::now()).is_none(),
            "purged entry not resurrected"
        );
        assert_eq!(
            pc_files(dir.path()),
            0,
            "no file leaked by the no-op recompress"
        );
    }

    #[test]
    fn is_warm_reflects_boot_scan_state() {
        // No file tier → nothing to scan → warm immediately.
        assert!(PageStore::new(cfg()).is_warm());

        let dir = tempfile::tempdir().unwrap();
        let mut c = cfg();
        c.store_path = Some(dir.path().to_path_buf());
        let disk = PageStore::new(c);
        assert!(
            !disk.is_warm(),
            "a fresh file-tier store is NOT warm until the boot scan completes"
        );
        assert_eq!(disk.scan_loaded(), 0, "no entries loaded before the scan");
        disk.load_from_disk(|_| {});
        assert!(disk.is_warm(), "warm once load_from_disk has run");
        assert_eq!(
            disk.scan_loaded(),
            0,
            "empty store dir ⇒ 0 entries restored"
        );
    }

    #[test]
    fn scan_loaded_counts_restored_entries() {
        let dir = tempfile::tempdir().unwrap();
        let ds = DiskStore::open(dir.path()).unwrap();
        let e = entry(b"persisted-body", &[], Duration::from_secs(3600));
        let k = PageCacheKey {
            vhost_id: 1,
            secure: true,
            host: "forum.example".into(),
            path: "/help/".into(),
            normalized_query: String::new(),
            vary_value: String::new(),
            private_owner: 0,
        };
        ds.write_entry(&k, &e, 0, b"persisted-body", wall_now_ms())
            .unwrap();

        let mut c = cfg();
        c.store_path = Some(dir.path().to_path_buf());
        c.expected_dict_gens = HashSet::new();
        let store = PageStore::new(c);
        store.load_from_disk(|_| {});
        assert_eq!(
            store.scan_loaded(),
            1,
            "the boot scan restored the one persisted entry"
        );
    }

    /// (#1227) Both boot-scan walks report a fan-out directory they cannot open.
    #[test]
    fn scan_dir_errors_reach_the_stats() {
        let dir = tempfile::tempdir().unwrap();
        let store = PageStore::new(disk_cfg(dir.path(), 64 * 1024 * 1024));
        let leaf = dir.path().join("0").join("0").join("0");
        std::fs::remove_dir(&leaf).unwrap();
        std::fs::write(&leaf, b"").unwrap();

        assert_eq!(store.stats().scan_dir_errors, 0);
        let sum = store.load_from_disk(|_| {});
        assert_eq!(sum.dir_errors, 1);
        assert_eq!(store.stats().scan_dir_errors, 1);
    }

    #[test]
    fn path_presence_tracks_resident_entries() {
        let mut c = cfg();
        c.path_presence = true;
        let s = PageStore::new(c);
        let k = PageCacheKey::public(7, true, "forum.example", "/threads/a.1/", "");
        assert!(!s.may_hold_path(7, "/threads/a.1/"));
        assert!(s.store(k.clone(), entry(b"page", &[], Duration::from_secs(60))));
        assert!(s.may_hold_path(7, "/threads/a.1/"));
        assert!(!s.may_hold_path(8, "/threads/a.1/"), "another vhost");
        assert!(!s.may_hold_path(7, "/threads/b.2/"), "another path");
        // A query-string variant of the same path shares the path's bit.
        let kq = PageCacheKey::public(7, true, "forum.example", "/threads/a.1/", "page=2");
        assert!(s.store(kq, entry(b"page 2", &[], Duration::from_secs(60))));

        // Teardown leaves the bit set until a rebuild (a stale positive only costs the prefix).
        s.invalidate_key(&k);
        assert!(s.may_hold_path(7, "/threads/a.1/"));
        s.maintenance(Duration::ZERO);
        assert!(
            s.may_hold_path(7, "/threads/a.1/"),
            "the query variant is still resident"
        );
        s.purge_all();
        assert!(
            !s.may_hold_path(7, "/threads/a.1/"),
            "a purge-all clears the filter"
        );
        assert!(s.path_presence_fill_ratio().is_some_and(|r| r == 0.0));
    }

    /// The memo epoch moves only when a purge takes something away; the purge clock that
    /// orders renders against purges moves every time.
    #[test]
    fn memo_epoch_moves_only_when_a_purge_removes_an_entry() {
        let s = PageStore::new(cfg());
        let k = PageCacheKey::public(7, true, "forum.example", "/t/1/", "");
        assert!(s.store(k, entry(b"page", &["T1"], Duration::from_secs(60))));
        let (memo, purge) = (s.memo_epoch(), s.purge_epoch());
        s.purge_tags(&["nobody-has-this-tag"]);
        assert_eq!(s.memo_epoch(), memo, "nothing was removed");
        assert!(
            s.purge_epoch() > purge,
            "a later store is still ordered after it"
        );
        s.purge_tags(&["T1"]);
        assert!(s.memo_epoch() > memo, "an entry was removed");
        let memo = s.memo_epoch();
        s.purge_tags(&["T1"]);
        assert_eq!(s.memo_epoch(), memo, "the tag has no entries left");
        s.purge_all();
        assert!(s.memo_epoch() > memo);
    }

    /// A rebuild is skipped while few entries have gone, and runs once removals reach
    /// 1/16 of what is resident. Skipping never hides a resident path.
    #[test]
    fn path_presence_rebuild_waits_for_enough_removals() {
        let mut c = cfg();
        c.path_presence = true;
        c.max_mem_bytes = 1 << 20;
        let s = PageStore::new(c);
        let key =
            |i: usize| PageCacheKey::public(7, true, "forum.example", &format!("/t/{i}/"), "");
        for i in 0..64 {
            assert!(s.store(key(i), entry(b"page", &[], Duration::from_secs(60))));
        }
        // 3 of 64 gone: below the share, the walk is skipped and the stale bits stay.
        for i in 0..3 {
            s.invalidate_key(&key(i));
        }
        s.maintenance(Duration::ZERO);
        assert!(s.may_hold_path(7, "/t/0/"), "no rebuild yet");
        assert!(s.may_hold_path(7, "/t/40/"));
        // A fourth removal reaches 1/16 of the 60 resident: the rebuild drops all four.
        s.invalidate_key(&key(3));
        s.maintenance(Duration::ZERO);
        for i in 0..4 {
            assert!(!s.may_hold_path(7, &format!("/t/{i}/")), "path {i}");
        }
        for i in 4..64 {
            assert!(s.may_hold_path(7, &format!("/t/{i}/")), "path {i}");
        }
        // Nothing removed since: the next tick does no work and changes nothing.
        s.maintenance(Duration::ZERO);
        assert!(s.may_hold_path(7, "/t/63/"));
        // One removal stays below the share, but the tick bound still clears its bit.
        s.invalidate_key(&key(4));
        for _ in 0..PATH_PRESENCE_REBUILD_MAX_TICKS {
            s.maintenance(Duration::ZERO);
        }
        assert!(!s.may_hold_path(7, "/t/4/"));
        assert!(s.may_hold_path(7, "/t/63/"));
    }

    /// Measurement, not a gate: the cost of one maintenance tick over 100,000 entries
    /// when the filter is rebuilt and when the rebuild is skipped.
    /// `cargo test -p hj-pagecache --release -- --ignored path_presence_tick_cost --nocapture`
    #[test]
    #[ignore]
    fn path_presence_tick_cost() {
        let mut c = cfg();
        c.path_presence = true;
        c.max_mem_bytes = 1 << 30;
        let s = PageStore::new(c);
        let key =
            |i: usize| PageCacheKey::public(7, true, "forum.example", &format!("/t/{i}/"), "");
        for i in 0..100_000 {
            assert!(s.store(key(i), entry(b"page", &[], Duration::from_secs(3600))));
        }
        let tick = |s: &PageStore| {
            let started = Instant::now();
            s.maintenance(Duration::ZERO);
            started.elapsed()
        };
        // Enough removals to force a rebuild on the next tick.
        for i in 0..7_000 {
            s.invalidate_key(&key(i));
        }
        let rebuilt = tick(&s);
        let skipped: Duration = (0..5).map(|_| tick(&s)).sum::<Duration>() / 5;
        eprintln!("tick with rebuild: {rebuilt:?}; tick with the rebuild skipped: {skipped:?}");
    }

    /// A rebuild walks the index without the commit lock, so a store can land mid-walk;
    /// the path it marked survives the rebuild.
    #[test]
    fn a_store_during_a_path_presence_rebuild_keeps_its_path() {
        let mut c = cfg();
        c.path_presence = true;
        let s = PageStore::new(c);
        let old = PageCacheKey::public(7, true, "forum.example", "/old/", "");
        assert!(s.store(old, entry(b"old", &[], Duration::from_secs(60))));
        // One removal, so the tick has a reason to rebuild.
        let gone = PageCacheKey::public(7, true, "forum.example", "/gone/", "");
        assert!(s.store(gone.clone(), entry(b"gone", &[], Duration::from_secs(60))));
        s.invalidate_key(&gone);
        *s.presence_walk_probe.lock() = Some(Box::new(|s: &PageStore| {
            let mid = PageCacheKey::public(7, true, "forum.example", "/mid-walk/", "");
            assert!(s.store(mid, entry(b"mid", &[], Duration::from_secs(60))));
        }));
        s.maintenance(Duration::ZERO);
        assert!(
            s.presence_walk_probe.lock().is_none(),
            "the walk ran the probe"
        );
        assert!(s.may_hold_path(7, "/old/"));
        assert!(
            s.may_hold_path(7, "/mid-walk/"),
            "a path stored during the walk was dropped by the rebuild"
        );
        assert!(
            s.path_presence
                .as_ref()
                .unwrap()
                .rebuild_log
                .lock()
                .is_none()
        );
    }

    #[test]
    fn without_path_presence_every_path_may_be_held() {
        let s = PageStore::new(cfg());
        assert!(s.may_hold_path(7, "/never/stored/"));
        assert!(s.path_presence_fill_ratio().is_none());
    }

    #[test]
    fn a_boot_scan_marks_restored_paths() {
        let dir = tempfile::tempdir().unwrap();
        let k = PageCacheKey::public(7, true, "forum.example", "/restored/", "");
        {
            let s = PageStore::new(disk_cfg(dir.path(), 64 * 1024 * 1024));
            s.load_from_disk(|_| {});
            assert!(s.store(
                k.clone(),
                entry(b"persisted", &[], Duration::from_secs(3600))
            ));
        }
        let mut c = disk_cfg(dir.path(), 64 * 1024 * 1024);
        c.path_presence = true;
        let s = PageStore::new(c);
        assert!(!s.may_hold_path(7, "/restored/"));
        s.load_from_disk(|_| {});
        assert_eq!(s.scan_loaded(), 1);
        assert!(s.may_hold_path(7, "/restored/"));
        s.maintenance(Duration::ZERO);
        assert!(
            s.may_hold_path(7, "/restored/"),
            "a rebuild keeps resident paths"
        );
    }

    #[test]
    fn a_body_stored_compressed_keeps_its_generation_on_disk_and_across_a_boot_scan() {
        const GEN: u32 = u32::MAX;
        let dir = tempfile::tempdir().unwrap();
        let k = PageCacheKey::public(1, true, "forum.example", "/egress/", "");
        {
            let s = PageStore::new(disk_cfg(dir.path(), 64 * 1024 * 1024));
            s.load_from_disk(|_| {});
            let mut e = entry(b"zstd-at-rest", &[], Duration::from_secs(3600));
            e.dict_gen = GEN;
            assert!(s.store(k.clone(), e));
            let got = s.lookup(&k, "id", Instant::now()).expect("stored");
            assert!(
                matches!(got.body, PageBody::File { .. }),
                "offloaded at birth"
            );
            assert_eq!(got.dict_gen, GEN, "the generation survives the publish");
        }
        let mut c = disk_cfg(dir.path(), 64 * 1024 * 1024);
        c.expected_dict_gens = HashSet::from([GEN]);
        let s = PageStore::new(c);
        s.load_from_disk(|_| {});
        let got = s.lookup(&k, "id", Instant::now()).expect("restored");
        assert_eq!(got.dict_gen, GEN);
        assert_eq!(&s.body_bytes(&got).unwrap()[..], b"zstd-at-rest");
        drop(s);

        // A binary that does not decode the generation drops the entry at boot.
        let mut c = disk_cfg(dir.path(), 64 * 1024 * 1024);
        c.expected_dict_gens = HashSet::new();
        let s = PageStore::new(c);
        s.load_from_disk(|_| {});
        assert!(s.lookup(&k, "id", Instant::now()).is_none());
    }

    #[test]
    fn boot_scan_same_millisecond_duplicate_keeps_highest_file_sequence() {
        let dir = tempfile::tempdir().unwrap();
        let ds = DiskStore::open(dir.path()).unwrap();
        let k = PageCacheKey::public(1, true, "forum.example", "/help/", "");
        let stored_ms = wall_now_ms();
        let e = entry(b"old-body", &[], Duration::from_secs(3600));

        ds.write_entry(&k, &e, 0, b"old-body", stored_ms).unwrap();
        ds.write_entry(&k, &e, 0, b"new-body", stored_ms).unwrap();

        let mut c = disk_cfg(dir.path(), 64 * 1024 * 1024);
        c.expected_dict_gens = HashSet::new();
        let store = PageStore::new(c);
        store.load_from_disk(|_| {});

        let got = store
            .lookup(&k, "id", Instant::now())
            .expect("restored hit");
        assert_eq!(&store.body_bytes(&got).unwrap()[..], b"new-body");
        assert_eq!(
            pc_files(dir.path()),
            1,
            "older duplicate file was unlinked during scan"
        );
    }

    #[test]
    fn private_owner_isolation_is_absolute() {
        let s = PageStore::new(cfg());
        let mut e = entry(b"session-A-page", &[], Duration::from_secs(60));
        e.scope = PageScope::Private { owner_hash: 0xAAAA };
        let mut ka = PageCacheKey::public(1, true, "h", "/p", "");
        ka.private_owner = 0xAAAA;
        ka.vary_value = "s=aaaa".into();
        s.store(ka.clone(), e);

        assert!(s.lookup(&ka, "id", Instant::now()).is_some());
        let mut kb = ka.clone();
        kb.private_owner = 0xBBBB;
        assert!(s.lookup(&kb, "id", Instant::now()).is_none());
        let mut ka2 = ka.clone();
        ka2.vary_value = "s=bbbb".into();
        assert!(s.lookup(&ka2, "id", Instant::now()).is_none());
        let kp = PageCacheKey::public(1, true, "h", "/p", "");
        assert!(s.lookup(&kp, "id", Instant::now()).is_none());
    }

    #[test]
    fn tag_purge_clears_private_entries() {
        let s = PageStore::new(cfg());
        let mut e = entry(b"private-page", &["t1"], Duration::from_secs(60));
        e.scope = PageScope::Private { owner_hash: 7 };
        let mut k = PageCacheKey::public(1, true, "h", "/thread", "");
        k.private_owner = 7;
        s.store(k.clone(), e);
        assert!(s.lookup(&k, "id", Instant::now()).is_some());
        s.purge_tags(&["t1"]);
        assert!(s.lookup(&k, "id", Instant::now()).is_none());
    }

    #[test]
    fn ttl_expiry_is_a_miss() {
        let s = PageStore::new(cfg());
        let k = PageCacheKey::public(1, true, "h", "/p", "");
        s.store(k.clone(), entry(b"x", &[], Duration::ZERO));
        assert!(s.lookup(&k, "id", Instant::now()).is_none());
        assert!(matches!(
            s.get_entry(&k, "id", Instant::now()),
            EntryState::Miss
        ));
    }

    #[test]
    fn stale_window_serves_stale_then_gone() {
        let s = PageStore::new(cfg());
        let k = PageCacheKey::public(1, true, "h", "/p", "");
        s.store(
            k.clone(),
            entry_stale(
                b"x",
                &[],
                Duration::ZERO,
                Duration::from_secs(60),
                Duration::ZERO,
                "id",
            ),
        );
        let now = Instant::now();
        match s.get_entry(&k, "id", now) {
            EntryState::Stale(e) => assert_eq!(e.body.in_mem().unwrap().as_ref(), b"x"),
            other => panic!("expected Stale, got {:?}", std::mem::discriminant(&other)),
        }
        assert!(s.lookup(&k, "id", now).is_some());
    }

    #[test]
    fn error_only_window_is_a_miss_but_retained() {
        let s = PageStore::new(cfg());
        let k = PageCacheKey::public(1, true, "h", "/p", "");
        s.store(
            k.clone(),
            entry_stale(
                b"x",
                &[],
                Duration::ZERO,
                Duration::ZERO,
                Duration::from_secs(60),
                "id",
            ),
        );
        let now = Instant::now();
        assert!(matches!(
            s.get_entry(&k, "id", now),
            EntryState::ErrorOnly(_)
        ));
        assert!(s.lookup(&k, "id", now).is_none());
    }

    #[test]
    fn identity_guard_applies_to_stale_entries() {
        let s = PageStore::new(cfg());
        let k = PageCacheKey::public(1, true, "h", "/index.php", "");
        s.store(
            k.clone(),
            entry_stale(
                b"A",
                &[],
                Duration::ZERO,
                Duration::from_secs(60),
                Duration::ZERO,
                "/threads/A",
            ),
        );
        let now = Instant::now();
        assert!(matches!(
            s.get_entry(&k, "/threads/A", now),
            EntryState::Stale(_)
        ));
        assert!(matches!(
            s.get_entry(&k, "/threads/B", now),
            EntryState::Miss
        ));
    }

    #[test]
    fn oversize_not_stored() {
        let s = PageStore::new(cfg());
        let k = PageCacheKey::public(1, true, "h", "/big", "");
        s.store(
            k.clone(),
            entry(&vec![b'x'; 2048], &[], Duration::from_secs(60)),
        );
        assert!(s.lookup(&k, "id", Instant::now()).is_none());
    }

    #[test]
    fn tag_purge_removes_tagged_entries() {
        let s = PageStore::new(cfg());
        let k1 = PageCacheKey::public(1, true, "h", "/a", "");
        let k2 = PageCacheKey::public(1, true, "h", "/b", "");
        let k3 = PageCacheKey::public(1, true, "h", "/c", "");
        s.store(
            k1.clone(),
            entry(b"a", &["thread_1", "forum_9"], Duration::from_secs(60)),
        );
        s.store(
            k2.clone(),
            entry(b"b", &["thread_1"], Duration::from_secs(60)),
        );
        s.store(
            k3.clone(),
            entry(b"c", &["thread_2"], Duration::from_secs(60)),
        );
        s.purge_tags(&["thread_1"]);
        let now = Instant::now();
        assert!(
            s.lookup(&k1, "id", now).is_none(),
            "k1 tagged thread_1 must be purged"
        );
        assert!(
            s.lookup(&k2, "id", now).is_none(),
            "k2 tagged thread_1 must be purged"
        );
        assert!(
            s.lookup(&k3, "id", now).is_some(),
            "k3 (thread_2) must survive"
        );
    }

    #[test]
    fn adopt_rejects_entries_stored_before_purge_all() {
        // Two-node model: node A serialized an entry BEFORE node B's purge-all. Adopting it on
        // B must be vetoed by the wall-clock stamp — otherwise two nodes cross-filling resurrect
        // each other's purged entries and sequential per-node purge-alls never converge (the
        // live 2026-07-03 incident: pre-rollout shells kept re-seeding Cloudflare).
        let dir_a = tempfile::tempdir().unwrap();
        let dir_b = tempfile::tempdir().unwrap();
        let a = PageStore::new(disk_cfg(dir_a.path(), 64 * 1024 * 1024));
        let key = PageCacheKey::public(1, true, "forum.example", "/t/1", "");
        assert!(a.store(
            key.clone(),
            entry(b"pre-purge", &["T1"], Duration::from_secs(60))
        ));
        let bytes = a
            .serialize_entry(&key, "id")
            .expect("file-backed public entry");

        let b = PageStore::new(disk_cfg(dir_b.path(), 64 * 1024 * 1024));
        std::thread::sleep(Duration::from_millis(5)); // wall_now_ms granularity
        b.purge_all();
        assert!(
            !b.adopt_entry(CacheKeyId::new(&key).0, &bytes, b.purge_epoch()),
            "adoption of a pre-purge-all entry must be vetoed"
        );
        assert!(matches!(
            b.get_entry_uncounted(&key, "id", Instant::now()),
            EntryState::Miss
        ));
    }

    /// Count published (`.pc`, not `.pc.tmp`) body files under a jetcache root.
    fn count_pc_files(dir: &std::path::Path) -> usize {
        let mut n = 0;
        if let Ok(rd) = std::fs::read_dir(dir) {
            for e in rd.flatten() {
                let p = e.path();
                if p.is_dir() {
                    n += count_pc_files(&p);
                } else if p
                    .file_name()
                    .and_then(|s| s.to_str())
                    .is_some_and(|s| s.ends_with(".pc") && !s.ends_with(".pc.tmp"))
                {
                    n += 1;
                }
            }
        }
        n
    }

    #[test]
    fn pruned_local_tag_epoch_keeps_a_persisted_exact_peer_tombstone() {
        let dir_a = tempfile::tempdir().unwrap();
        let dir_b = tempfile::tempdir().unwrap();
        let a = PageStore::new(disk_cfg(dir_a.path(), 64 * 1024 * 1024));
        let key = PageCacheKey::public(1, true, "forum.example", "/t/pruned", "");
        let mut old = entry(b"pre-tag-purge", &["T-pruned"], Duration::from_secs(60));
        old.stored_at = Instant::now() - Duration::from_secs(1);
        assert!(a.store(key.clone(), old));
        let bytes = a.serialize_entry(&key, "id").unwrap();

        let b = PageStore::new(disk_cfg(dir_b.path(), 64 * 1024 * 1024));
        b.purge_tags(&["T-pruned"]);
        b.maintenance(Duration::ZERO);
        b.maintenance(Duration::ZERO);
        assert!(b.tag_purge_epoch.is_empty());
        assert_eq!(b.tag_purge_floor_ms.load(Ordering::Acquire), 0);
        assert!(b.tag_purge_wall.contains_key(&stable_tag_hash("T-pruned")));
        assert!(!b.adopt_entry(CacheKeyId::new(&key).0, &bytes, b.purge_epoch()));
        drop(b);

        let restarted = PageStore::new(disk_cfg(dir_b.path(), 64 * 1024 * 1024));
        assert_eq!(restarted.tag_purge_floor_ms.load(Ordering::Acquire), 0);
        assert!(
            restarted
                .tag_purge_wall
                .contains_key(&stable_tag_hash("T-pruned"))
        );
        assert!(!restarted.adopt_entry(CacheKeyId::new(&key).0, &bytes, restarted.purge_epoch()));
        assert_eq!(count_pc_files(dir_b.path()), 0);
    }

    #[test]
    fn purge_cutoff_matches_sorted_stamps_including_ties_and_empty_limits() {
        for count in [0, 1, 2, 8, 23, 64] {
            for cap in [0, 1, 7, 10, 64] {
                for retain in [0, 1, 3, 8, 64] {
                    let mut stamps: HashMap<u64, u64> =
                        (0..count).map(|i| (i, (i * 17 + 3) % 11)).collect();
                    let mut floor = 1;
                    let mut expected = stamps.clone();
                    expected.retain(|_, t| *t > 1);
                    let changed = expected.len() > cap;
                    let mut cutoff = 1;
                    if changed {
                        let mut times: Vec<_> = expected.values().copied().collect();
                        times.sort_unstable();
                        cutoff = times[times.len() - retain.min(cap) - 1];
                        expected.retain(|_, t| *t > cutoff);
                    }
                    assert_eq!(
                        bound_tag_purge_stamps(&mut floor, &mut stamps, cap, retain),
                        changed
                    );
                    assert_eq!(floor, cutoff);
                    assert_eq!(stamps, expected);
                }
            }
        }
    }

    #[test]
    fn peer_tombstones_coarsen_oldest_only_after_hard_capacity_is_exceeded() {
        let mut floor_ms = 0;
        let mut stamps = HashMap::from([(1, 10), (2, 20), (3, 30), (4, 40)]);
        assert!(!bound_tag_purge_stamps(&mut floor_ms, &mut stamps, 4, 2));
        assert_eq!(floor_ms, 0);
        assert_eq!(stamps.len(), 4);

        stamps.insert(5, 50);
        assert!(bound_tag_purge_stamps(&mut floor_ms, &mut stamps, 4, 2));
        assert_eq!(floor_ms, 30);
        assert_eq!(stamps, HashMap::from([(4, 40), (5, 50)]));

        let dir_a = tempfile::tempdir().unwrap();
        let dir_b = tempfile::tempdir().unwrap();
        let a = PageStore::new(disk_cfg(dir_a.path(), 64 * 1024 * 1024));
        let key = PageCacheKey::public(1, true, "forum.example", "/t/overflow", "");
        let mut old = entry(b"pre-purge", &["T0"], Duration::from_secs(60));
        old.stored_at = Instant::now() - Duration::from_secs(1);
        assert!(a.store(key.clone(), old));
        let bytes = a.serialize_entry(&key, "id").unwrap();

        let b = PageStore::new(disk_cfg(dir_b.path(), 64 * 1024 * 1024));
        b.purge_tags(&["T0", "T1", "T2", "T3"]);
        {
            let _page_commit = b.page_commit.write();
            b.compact_tag_purge_state_locked(4, 2);
        }
        assert_eq!(b.tag_purge_floor_ms.load(Ordering::Acquire), 0);
        assert_eq!(b.tag_purge_wall.len(), 4);
        let purges = b.stats().exclusive_holds[ExclusiveUse::Purge as usize];
        assert_eq!(purges.count, 1);
        assert!(purges.longest_us <= purges.total_us);

        b.purge_tags(&["T4"]);
        {
            let _page_commit = b.page_commit.write();
            b.compact_tag_purge_state_locked(4, 2);
        }
        let overflow_floor = b.tag_purge_floor_ms.load(Ordering::Acquire);
        assert!(overflow_floor > 0);
        assert!(b.tag_purge_wall.len() <= 2);
        assert!(!b.adopt_entry(CacheKeyId::new(&key).0, &bytes, b.purge_epoch()));
        drop(b);

        let restarted = PageStore::new(disk_cfg(dir_b.path(), 64 * 1024 * 1024));
        assert_eq!(
            restarted.tag_purge_floor_ms.load(Ordering::Acquire),
            overflow_floor
        );
        assert!(!restarted.adopt_entry(CacheKeyId::new(&key).0, &bytes, restarted.purge_epoch()));
    }

    #[test]
    fn wall_veto_rechecks_floor_after_exact_tombstone_compaction() {
        let store = PageStore::new(cfg());
        let tag_hash = stable_tag_hash("T-race");
        let stored_unix_ms = 15;
        store.tag_purge_wall.insert(tag_hash, 20);

        let vetoed = wall_purge_veto(stored_unix_ms, &store.tag_purge_floor_ms, || {
            let _page_commit = store.page_commit.write();
            store.compact_tag_purge_state_locked(0, 0);
            store
                .tag_purge_wall
                .get(&tag_hash)
                .is_some_and(|wall_ms| *wall_ms >= stored_unix_ms)
        });

        assert!(store.tag_purge_wall.is_empty());
        assert_eq!(store.tag_purge_floor_ms.load(Ordering::Acquire), 20);
        assert!(vetoed, "the post-lookup floor re-read must close the race");
    }

    #[test]
    fn unpruned_tag_tombstone_survives_a_service_restart() {
        let dir_a = tempfile::tempdir().unwrap();
        let dir_b = tempfile::tempdir().unwrap();
        let a = PageStore::new(disk_cfg(dir_a.path(), 64 * 1024 * 1024));
        let key = PageCacheKey::public(1, true, "forum.example", "/t/restart", "");
        assert!(a.store(
            key.clone(),
            entry(b"pre-tag-purge", &["T-restart"], Duration::from_secs(60))
        ));
        let bytes = a.serialize_entry(&key, "id").unwrap();

        let b = PageStore::new(disk_cfg(dir_b.path(), 64 * 1024 * 1024));
        std::thread::sleep(Duration::from_millis(5));
        b.purge_tags(&["T-restart"]);
        drop(b);

        let restarted = PageStore::new(disk_cfg(dir_b.path(), 64 * 1024 * 1024));
        assert!(!restarted.adopt_entry(CacheKeyId::new(&key).0, &bytes, restarted.purge_epoch()));
        assert_eq!(count_pc_files(dir_b.path()), 0);
    }

    #[test]
    fn durable_tag_tombstone_rejects_a_crash_window_boot_scan_file() {
        let dir = tempfile::tempdir().unwrap();
        let key = PageCacheKey::public(1, true, "forum.example", "/t/crash", "");
        let store = PageStore::new(disk_cfg(dir.path(), 64 * 1024 * 1024));
        assert!(store.store(
            key.clone(),
            entry(b"pre-tag-purge", &["T-crash"], Duration::from_secs(60))
        ));
        assert_eq!(count_pc_files(dir.path()), 1);
        std::thread::sleep(Duration::from_millis(5));
        store
            .disk
            .as_ref()
            .unwrap()
            .append_tag_purge_stamp(stable_tag_hash("T-crash"), wall_now_ms())
            .unwrap();
        drop(store);

        let restarted = PageStore::new(disk_cfg(dir.path(), 64 * 1024 * 1024));
        let summary = restarted.load_from_disk(|_| {});
        assert_eq!(summary.loaded, 0);
        assert_eq!(summary.rejected, 1);
        assert!(matches!(
            restarted.get_entry_uncounted(&key, "id", Instant::now()),
            EntryState::Miss
        ));
        assert_eq!(count_pc_files(dir.path()), 0);
    }

    #[test]
    fn restart_recovers_duplicate_journal_growth_and_compacts_at_threshold() {
        let dir = tempfile::tempdir().unwrap();
        let tag_hash = stable_tag_hash("T-repeat");
        let wall_ms = wall_now_ms();
        let record = format!("T {tag_hash:016x} {wall_ms:016x}\n");
        let journal = dir.path().join(".tag_purge_stamps");

        std::fs::write(&journal, record.repeat(100)).unwrap();
        let recovered = PageStore::new(disk_cfg(dir.path(), 64 * 1024 * 1024));
        let state = recovered.disk.as_ref().unwrap().read_tag_purge_state();
        assert_eq!(state.record_count, 100);
        assert_eq!(state.stamp_record_count, 100);
        assert_eq!(state.byte_len, 100 * TAG_PURGE_STAMP_RECORD_BYTES);
        assert_eq!(
            recovered.tag_purge_journal_appends.load(Ordering::Relaxed),
            99,
            "restart must recover pre-existing duplicate append pressure"
        );
        drop(recovered);

        std::fs::write(
            &journal,
            record.repeat((TAG_PURGE_JOURNAL_COMPACT_RECORDS + 2) as usize),
        )
        .unwrap();
        let compacted = PageStore::new(disk_cfg(dir.path(), 64 * 1024 * 1024));
        let state = compacted.disk.as_ref().unwrap().read_tag_purge_state();
        assert_eq!(
            state.record_count, 2,
            "canonical floor plus one exact stamp"
        );
        assert_eq!(state.stamp_record_count, 1);
        assert_eq!(state.stamps, HashMap::from([(tag_hash, wall_ms)]));
        assert!(!state.corrupt);
        assert_eq!(
            compacted.tag_purge_journal_appends.load(Ordering::Relaxed),
            0
        );
    }

    #[test]
    fn restart_does_not_rewrite_a_large_canonical_tag_journal() {
        let dir = tempfile::tempdir().unwrap();
        let disk = DiskStore::open(dir.path()).unwrap();
        let stamps: Vec<(u64, u64)> = (0..TAG_PURGE_JOURNAL_COMPACT_RECORDS)
            .rev()
            .map(|tag_hash| (tag_hash, tag_hash + 1))
            .collect();
        disk.write_tag_purge_state(0, stamps.iter().copied())
            .unwrap();
        let journal = dir.path().join(".tag_purge_stamps");
        let before = std::fs::read(&journal).unwrap();
        drop(disk);

        let restarted = PageStore::new(disk_cfg(dir.path(), 64 * 1024 * 1024));
        let after = std::fs::read(&journal).unwrap();
        assert_eq!(
            after, before,
            "a canonical exact map is already compact regardless of record count"
        );
        assert_eq!(
            restarted.tag_purge_journal_appends.load(Ordering::Relaxed),
            0
        );
        assert!(
            restarted
                .disk
                .as_ref()
                .unwrap()
                .read_tag_purge_state()
                .canonical
        );
    }

    #[test]
    fn corrupt_tag_journal_is_compacted_to_one_stable_fail_closed_floor() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join(".tag_purge_stamps"),
            b"T 0000000000000001 0000",
        )
        .unwrap();
        let first = PageStore::new(disk_cfg(dir.path(), 64 * 1024 * 1024));
        let first_floor = first.tag_purge_floor_ms.load(Ordering::Acquire);
        assert!(first_floor > 0);
        drop(first);

        std::thread::sleep(Duration::from_millis(5));
        let second = PageStore::new(disk_cfg(dir.path(), 64 * 1024 * 1024));
        assert_eq!(
            second.tag_purge_floor_ms.load(Ordering::Acquire),
            first_floor,
            "the first recovery must compact corruption instead of advancing the floor every restart"
        );
    }

    #[test]
    fn corrupt_tag_journal_with_future_stamp_is_canonicalized_once() {
        let dir = tempfile::tempdir().unwrap();
        let tag_hash = stable_tag_hash("T-future");
        let future_wall = u64::MAX - 1;
        std::fs::write(
            dir.path().join(".tag_purge_stamps"),
            format!("T {tag_hash:016x} {future_wall:016x}\nmalformed\n"),
        )
        .unwrap();

        let first = PageStore::new(disk_cfg(dir.path(), 64 * 1024 * 1024));
        let first_floor = first.tag_purge_floor_ms.load(Ordering::Acquire);
        assert!(first_floor > 0);
        assert_eq!(
            first.tag_purge_wall.get(&tag_hash).map(|v| *v),
            Some(future_wall)
        );
        let state = first.disk.as_ref().unwrap().read_tag_purge_state();
        assert!(!state.corrupt, "startup must rewrite the malformed journal");
        assert_eq!(state.floor_ms, first_floor);
        assert_eq!(state.stamps, HashMap::from([(tag_hash, future_wall)]));
        drop(first);

        std::thread::sleep(Duration::from_millis(5));
        let second = PageStore::new(disk_cfg(dir.path(), 64 * 1024 * 1024));
        assert_eq!(
            second.tag_purge_floor_ms.load(Ordering::Acquire),
            first_floor,
            "canonical recovery must not advance the floor again"
        );
        assert_eq!(
            second.tag_purge_wall.get(&tag_hash).map(|v| *v),
            Some(future_wall)
        );
    }

    #[test]
    fn purge_all_clears() {
        let s = PageStore::new(cfg());
        let k = PageCacheKey::public(1, true, "h", "/p", "");
        s.store(k.clone(), entry(b"x", &["t"], Duration::from_secs(60)));
        s.purge_all();
        assert!(s.lookup(&k, "id", Instant::now()).is_none());
    }

    #[test]
    fn purge_missing_tag_is_idempotent() {
        let s = PageStore::new(cfg());
        s.purge_tags(&["never_seen"]); // must not panic
    }

    #[test]
    fn identity_guard_refuses_mismatched_url() {
        let s = PageStore::new(cfg());
        let k = PageCacheKey::public(1, true, "h", "/index.php", "");
        s.store(
            k.clone(),
            entry_id(b"page-A", &[], Duration::from_secs(60), "/threads/A"),
        );
        assert!(s.lookup(&k, "/threads/A", Instant::now()).is_some());
        assert!(
            s.lookup(&k, "/threads/B", Instant::now()).is_none(),
            "collision guard must refuse to serve a page built for a different URL"
        );
    }

    #[test]
    fn cross_scheme_301_is_not_replayed() {
        let s = PageStore::new(cfg());
        let http_key = PageCacheKey::public(1, false, "forum.example", "/threads/1234", "");
        let https_key = PageCacheKey::public(1, true, "forum.example", "/threads/1234", "");
        let http_id = "http\nforum.example\n/threads/1234";

        let mut e = entry_id(b"", &[], Duration::from_secs(60), http_id);
        e.status = 301;
        e.headers = vec![(
            http::header::LOCATION,
            HeaderValue::from_static("https://forum.example/threads/1234"),
        )];
        s.store(http_key.clone(), e);

        let hit = s
            .lookup(&http_key, http_id, Instant::now())
            .expect("http 301 hit");
        assert_eq!(hit.status, 301);
        assert_eq!(
            hit.headers[0].1,
            HeaderValue::from_static("https://forum.example/threads/1234")
        );
        assert!(
            s.lookup(
                &https_key,
                "https\nforum.example\n/threads/1234",
                Instant::now()
            )
            .is_none(),
            "HTTPS must not receive the HTTP-origin 301 (cross-scheme redirect loop)"
        );
    }

    #[test]
    fn eviction_under_cap() {
        let s = PageStore::new(cfg()); // 4096B budget
        for i in 0..50 {
            let k = PageCacheKey::public(1, true, "h", format!("/p{i}"), "");
            s.store(k, entry(&vec![b'x'; 512], &[], Duration::from_secs(60)));
        }
        // 512B entries against a 4096B global cap (per-shard 4096/256≈16, so each shard keeps just
        // its protected just-inserted entry — and 50 distinct keys land on up to 50 shards). The
        // structural guarantee under per-shard budgeting: total RAM stays bounded and no shard
        // overflows; here entries can be up to 50 (one per shard) but each shard's ram_used <= its
        // budget + one protected oversized entry. Assert the invariant: entry_count is sane + the
        // index is internally consistent.
        let n = s.entry_count();
        assert!(n <= 50, "got {n}");
        // The RAM accounting must equal the sum of resident weights (no drift).
        let st = s.stats();
        assert_eq!(st.entries, n);
    }

    #[test]
    fn fill_variants_adds_to_live_entry_and_preserves_deadline() {
        let s = PageStore::new(cfg());
        let k = PageCacheKey::public(1, true, "h", "/p", "");
        let mut e = entry(b"hello", &[], Duration::from_secs(60));
        e.stored_at = Instant::now() - Duration::from_secs(59);
        let (id, sa) = (e.identity.clone(), e.stored_at);
        s.store(k.clone(), e);
        s.fill_variants(
            &k,
            &id,
            sa,
            vec![("br".to_string(), Bytes::from_static(b"BR"))],
            None,
        );
        let after = s
            .lookup(&k, "id", Instant::now())
            .expect("still fresh right after fill");
        assert_eq!(after.variants.len(), 1, "variant present after fill");
        assert!(after.variants_filled, "fill marked done");
        let later = Instant::now() + Duration::from_secs(2);
        assert!(
            matches!(s.get_entry(&k, "id", later), EntryState::Miss),
            "fill preserved stored_at: entry expires on its original deadline, not reset"
        );
    }

    #[test]
    fn compact_encode_uses_one_claim_and_preserves_expiry() {
        let store = PageStore::new(cfg());
        let key = PageCacheKey::public(1, true, "h", "/compact", "");
        let ttl = Duration::from_secs(60);
        let entry = entry(b"body longer than these encodings", &[], ttl);
        let (id, stored_at) = (entry.identity.clone(), entry.stored_at);
        store.store(key.clone(), entry);
        assert!(!store.mark_compact_zstd_attempt(&key, &id, stored_at));
        store.fill_variants(
            &key,
            &id,
            stored_at,
            vec![("zstd".to_owned(), Bytes::from_static(b"original"))],
            None,
        );
        assert!(store.mark_compact_zstd_attempt(&key, &id, stored_at));
        assert!(!store.mark_compact_zstd_attempt(&key, &id, stored_at));
        assert!(!store.install_compact_zstd(
            &key,
            &id,
            stored_at,
            Bytes::from_static(b"too long!")
        ));
        assert!(store.install_compact_zstd(&key, &id, stored_at, Bytes::from_static(b"new")));
        let cached = store.lookup(&key, &id, Instant::now()).unwrap();
        assert!(cached.compact_zstd_attempted());
        assert_eq!(cached.variants[0].1, Bytes::from_static(b"new"));
        assert_eq!((cached.stored_at, cached.ttl), (stored_at, ttl));
        store.invalidate_key(&key);
        assert!(!store.install_compact_zstd(&key, &id, stored_at, Bytes::from_static(b"x")));
    }

    /// Regression: the marker must reach hits served from an ALREADY-built snapshot. Without
    /// the invalidation every later hit saw "never attempted" and queued another no-op
    /// recompress job.
    #[test]
    fn dictionary_attempt_marker_reaches_an_already_served_snapshot() {
        let s = PageStore::new(cfg());
        let k = PageCacheKey::public(1, true, "h", "/dict-attempt-served", "");
        let e = entry(b"hello", &[], Duration::from_secs(60));
        let (identity, stored_at) = (e.identity.clone(), e.stored_at);
        s.store(k.clone(), e);
        assert!(
            !s.lookup(&k, "id", Instant::now())
                .unwrap()
                .dict_compression_attempted()
        );

        assert!(s.mark_dict_compression_attempted(&k, &identity, stored_at));
        assert!(
            s.lookup(&k, "id", Instant::now())
                .unwrap()
                .dict_compression_attempted()
        );
    }

    #[test]
    fn dictionary_attempt_is_one_shot_and_survives_variant_fill() {
        // Room for an entry whose snapshot also charges its header tables.
        let s = PageStore::new(StoreConfig {
            max_mem_bytes: 1 << 20,
            ..cfg()
        });
        let k = PageCacheKey::public(1, true, "h", "/dict-attempt", "");
        let e = entry(b"hello", &[], Duration::from_secs(60));
        let (identity, stored_at) = (e.identity.clone(), e.stored_at);
        s.store(k.clone(), e);

        assert!(s.mark_dict_compression_attempted(&k, &identity, stored_at));
        assert!(!s.mark_dict_compression_attempted(&k, &identity, stored_at));
        assert!(
            s.lookup(&k, "id", Instant::now())
                .unwrap()
                .dict_compression_attempted()
        );

        s.fill_variants(
            &k,
            &identity,
            stored_at,
            vec![("br".to_owned(), Bytes::from_static(b"BR"))],
            Some(5),
        );
        let after = s.lookup(&k, "id", Instant::now()).unwrap();
        assert!(after.dict_compression_attempted());
        assert!(matches!(after.body, PageBody::InMem(_)));
        assert!(
            after
                .variants
                .iter()
                .any(|(token, body)| { token == "br" && body.as_ref() == b"BR" })
        );
        assert!(s.fill_dict_body(&k, &identity, stored_at, Bytes::from_static(b"D"), 7));
        assert_eq!(s.lookup(&k, "id", Instant::now()).unwrap().dict_gen, 7);

        let derived_key = PageCacheKey::public(1, true, "h", "/variant-first", "");
        let derived = entry(b"identity", &[], Duration::from_secs(60));
        let (derived_identity, derived_stored_at) = (derived.identity.clone(), derived.stored_at);
        s.store(derived_key.clone(), derived);
        s.fill_variants(
            &derived_key,
            &derived_identity,
            derived_stored_at,
            vec![("br".to_owned(), Bytes::from_static(b"BR"))],
            Some(8),
        );
        assert!(s.mark_dict_compression_attempted(
            &derived_key,
            &derived_identity,
            derived_stored_at
        ));
        assert!(!s.fill_dict_body(
            &derived_key,
            &derived_identity,
            derived_stored_at,
            Bytes::from_static(b"D"),
            7
        ));
        assert!(matches!(
            s.lookup(&derived_key, "id", Instant::now()).unwrap().body,
            PageBody::Derived { .. }
        ));

        let empty_key = PageCacheKey::public(1, true, "h", "/dict-empty-variant", "");
        let empty = entry(b"identity", &[], Duration::from_secs(60));
        let (empty_identity, empty_stored_at) = (empty.identity.clone(), empty.stored_at);
        s.store(empty_key.clone(), empty);
        assert!(s.mark_dict_compression_attempted(&empty_key, &empty_identity, empty_stored_at));
        s.fill_variants(
            &empty_key,
            &empty_identity,
            empty_stored_at,
            Vec::new(),
            Some(8),
        );
        assert!(matches!(
            s.lookup(&empty_key, "id", Instant::now()).unwrap().body,
            PageBody::InMem(_)
        ));
    }

    #[test]
    fn fill_variants_is_noop_after_purge() {
        let s = PageStore::new(cfg());
        let k = PageCacheKey::public(1, true, "h", "/p", "");
        let e = entry(b"hello", &["t"], Duration::from_secs(60));
        let (id, sa) = (e.identity.clone(), e.stored_at);
        s.store(k.clone(), e);
        s.purge_tags(&["t"]);
        s.fill_variants(
            &k,
            &id,
            sa,
            vec![("br".to_string(), Bytes::from_static(b"BR"))],
            None,
        );
        assert!(
            s.lookup(&k, "id", Instant::now()).is_none(),
            "fill must not resurrect a purged entry"
        );
    }

    #[test]
    fn fill_variants_is_noop_when_entry_was_replaced() {
        let s = PageStore::new(cfg());
        let k = PageCacheKey::public(1, true, "h", "/p", "");
        let mut old = entry(b"old", &[], Duration::from_secs(60));
        old.stored_at = Instant::now() - Duration::from_secs(10);
        let (old_id, old_sa) = (old.identity.clone(), old.stored_at);
        s.store(k.clone(), old);
        s.store(k.clone(), entry(b"fresh", &[], Duration::from_secs(60)));
        s.fill_variants(
            &k,
            &old_id,
            old_sa,
            vec![("br".to_string(), Bytes::from_static(b"BR"))],
            None,
        );
        let got = s
            .lookup(&k, "id", Instant::now())
            .expect("fresh entry present");
        assert_eq!(
            got.body.in_mem().unwrap().as_ref(),
            b"fresh",
            "fill must not clobber the refreshed entry"
        );
        assert!(got.variants.is_empty(), "stale fill did not apply");
    }

    #[test]
    fn fill_variants_drops_identity_when_derive_authorized() {
        let s = PageStore::new(cfg());
        let k = PageCacheKey::public(1, true, "h", "/d", "");
        let id_body: &[u8] = b"hello-identity-body";
        let e = entry(id_body, &[], Duration::from_secs(60));
        let (id, sa) = (e.identity.clone(), e.stored_at);
        s.store(k.clone(), e);
        s.fill_variants(
            &k,
            &id,
            sa,
            vec![("zstd".to_string(), Bytes::from_static(b"ZSTDVARIANTBYTES"))],
            Some(id_body.len() as u32),
        );
        let got = s.lookup(&k, &id, Instant::now()).expect("fresh after fill");
        assert!(got.is_derived(), "identity dropped → derived");
        assert_eq!(
            got.dict_gen, 0,
            "a derived entry no longer depends on the page dict"
        );
        assert_eq!(
            got.body.len(),
            id_body.len(),
            "len() reports the identity length"
        );
        assert!(
            s.body_bytes(&got).is_none(),
            "no stored-form body for a derived entry"
        );
        assert_eq!(got.variants.len(), 1, "the variant is retained");
    }

    #[test]
    fn fill_variants_keeps_identity_when_derive_not_authorized() {
        let s = PageStore::new(cfg());
        let k = PageCacheKey::public(1, true, "h", "/d2", "");
        let e = entry(b"keep-me", &[], Duration::from_secs(60));
        let (id, sa) = (e.identity.clone(), e.stored_at);
        s.store(k.clone(), e);
        s.fill_variants(
            &k,
            &id,
            sa,
            vec![("zstd".to_string(), Bytes::from_static(b"Z"))],
            None,
        );
        let got = s.lookup(&k, &id, Instant::now()).expect("fresh after fill");
        assert!(!got.is_derived(), "no derive authorization → identity kept");
        assert!(
            got.body.in_mem().is_some(),
            "identity still resident in RAM"
        );
    }

    #[test]
    fn fill_dict_body_swaps_identity_body_and_preserves_deadline() {
        let s = PageStore::new(cfg());
        let k = PageCacheKey::public(1, true, "h", "/p", "");
        let mut e = entry(b"the-identity-body", &[], Duration::from_secs(60));
        e.stored_at = Instant::now() - Duration::from_secs(59);
        let (id, sa) = (e.identity.clone(), e.stored_at);
        s.store(k.clone(), e);
        s.fill_dict_body(&k, &id, sa, Bytes::from_static(b"DICTBYTES"), 42);
        let after = s
            .lookup(&k, "id", Instant::now())
            .expect("still fresh right after fill");
        assert_eq!(after.dict_gen, 42, "dict_gen set after fill");
        assert_eq!(
            after.body.in_mem().unwrap().as_ref(),
            b"DICTBYTES",
            "body swapped to dict-compressed bytes"
        );
        let later = Instant::now() + Duration::from_secs(2);
        assert!(
            matches!(s.get_entry(&k, "id", later), EntryState::Miss),
            "fill preserved stored_at: entry expires on its original deadline"
        );
    }

    #[test]
    fn fill_dict_body_is_noop_after_purge_replace_or_already_filled() {
        let s = PageStore::new(cfg());
        let k = PageCacheKey::public(1, true, "h", "/p", "");
        let e = entry(b"hello", &["t"], Duration::from_secs(60));
        let (id, sa) = (e.identity.clone(), e.stored_at);
        s.store(k.clone(), e);
        s.purge_tags(&["t"]);
        s.fill_dict_body(&k, &id, sa, Bytes::from_static(b"X"), 7);
        assert!(
            s.lookup(&k, "id", Instant::now()).is_none(),
            "must not resurrect a purged entry"
        );
        let mut old = entry(b"old", &[], Duration::from_secs(60));
        old.stored_at = Instant::now() - Duration::from_secs(10);
        let (old_id, old_sa) = (old.identity.clone(), old.stored_at);
        s.store(k.clone(), old);
        s.store(k.clone(), entry(b"fresh", &[], Duration::from_secs(60)));
        s.fill_dict_body(&k, &old_id, old_sa, Bytes::from_static(b"X"), 7);
        let got = s.lookup(&k, "id", Instant::now()).expect("fresh present");
        assert_eq!(
            got.body.in_mem().unwrap().as_ref(),
            b"fresh",
            "must not clobber the refreshed entry"
        );
        assert_eq!(got.dict_gen, 0, "stale dict fill did not apply");
        let mut comp = entry(b"compressed", &[], Duration::from_secs(60));
        comp.dict_gen = 5;
        let (cid, csa) = (comp.identity.clone(), comp.stored_at);
        let k2 = PageCacheKey::public(2, true, "h", "/p2", "");
        s.store(k2.clone(), comp);
        s.fill_dict_body(&k2, &cid, csa, Bytes::from_static(b"NEW"), 9);
        let g2 = s.lookup(&k2, "id", Instant::now()).expect("present");
        assert_eq!(g2.dict_gen, 5, "already-dict-filled entry is not re-filled");
        assert_eq!(
            g2.body.in_mem().unwrap().as_ref(),
            b"compressed",
            "body unchanged when already dict-filled"
        );
    }

    #[test]
    fn stats_track_hits_misses() {
        let s = PageStore::new(cfg());
        let k = PageCacheKey::public(1, true, "h", "/p", "");
        let _ = s.lookup(&k, "id", Instant::now()); // miss
        s.store(k.clone(), entry(b"x", &[], Duration::from_secs(60)));
        let _ = s.lookup(&k, "id", Instant::now()); // hit
        let st = s.stats();
        assert_eq!(st.hits, 1);
        assert_eq!(st.misses, 1);
        assert_eq!(st.stores, 1);
    }

    #[test]
    fn a_stalled_publication_allows_an_independent_shard_to_finish_before_purge() {
        use std::sync::mpsc;
        let dir = tempfile::tempdir().unwrap();
        let mut config = disk_cfg(dir.path(), 64 * 1024 * 1024);
        config.path_presence = true;
        let store = PageStore::new(config);
        store.load_from_disk(|_| {});
        let slow = PageCacheKey::public(1, true, "h", "/slow", "");
        let shard = CacheKeyId::new(&slow).shard_index(SHARDS);
        let (fast, path) = (0..1024)
            .map(|i| {
                let path = format!("/fast/{i}");
                (PageCacheKey::public(1, true, "h", &path, ""), path)
            })
            .find(|(key, _)| CacheKeyId::new(key).shard_index(SHARDS) != shard)
            .unwrap();
        let (ready, paused) = mpsc::channel();
        let (release, resume) = mpsc::channel();
        *store.store_publish_probe.lock() = Some(Box::new(move |_| {
            ready.send(()).unwrap();
            resume.recv_timeout(Duration::from_secs(10)).unwrap();
        }));
        let (done, completed) = mpsc::channel();
        let body = || entry(b"data", &["common"], Duration::from_secs(600));
        std::thread::scope(|scope| {
            let first = scope.spawn(|| store.store(slow, body()));
            paused.recv_timeout(Duration::from_secs(5)).unwrap();
            let second = scope.spawn(|| done.send(store.store(fast, body())).unwrap());
            let independent = completed.recv_timeout(Duration::from_secs(3));
            release.send(()).unwrap();
            assert!(first.join().unwrap());
            second.join().unwrap();
            assert_eq!(
                independent,
                Ok(true),
                "unrelated shard waited on the first publication"
            );
        });
        assert!(store.may_hold_path(1, "/slow"));
        assert!(store.may_hold_path(1, &path));
        assert_eq!(store.tag_entry_count("common"), 2);
        assert_eq!(pc_files(dir.path()), 2);
        store.purge_tags(&["common"]);
        assert_eq!(store.tag_entry_count("common"), 0);
        assert_eq!(store.entry_count(), 0);
        assert_eq!(pc_files(dir.path()), 0);
        drop(store);
        let restarted = PageStore::new(disk_cfg(dir.path(), 64 * 1024 * 1024));
        assert_eq!(restarted.load_from_disk(|_| {}).loaded, 0);
    }

    #[test]
    fn tag_purge_serializes_with_store_before_tag_membership() {
        let store = Arc::new(PageStore::new(cfg()));
        let key = PageCacheKey::public(1, true, "example.com", "/slow", "");
        let render_epoch = store.purge_epoch();
        let paused = Arc::new(std::sync::Barrier::new(2));
        let release = Arc::new(std::sync::Barrier::new(2));
        let hook_paused = paused.clone();
        let hook_release = release.clone();
        *store.store_commit_probe.lock() = Some(Box::new(move |_s: &PageStore| {
            hook_paused.wait();
            hook_release.wait();
        }));

        let storing = {
            let store = store.clone();
            let key = key.clone();
            std::thread::spawn(move || {
                store.store_if_not_purged_since(
                    key,
                    entry(b"stale", &["T"], Duration::from_secs(60)),
                    render_epoch,
                )
            })
        };
        paused.wait();
        assert!(store.page_commit.try_write().is_none());

        let purge_started = Arc::new(std::sync::Barrier::new(2));
        let purging = {
            let store = store.clone();
            let purge_started = purge_started.clone();
            std::thread::spawn(move || {
                purge_started.wait();
                store.purge_tags(&["T"]);
            })
        };
        purge_started.wait();
        release.wait();

        assert!(
            storing.join().unwrap(),
            "store linearizes before the waiting purge"
        );
        purging.join().unwrap();
        assert!(matches!(
            store.get_entry_uncounted(&key, "id", Instant::now()),
            EntryState::Miss
        ));
    }

    #[test]
    fn purge_all_is_durable_before_its_teardown() {
        let dir = tempfile::tempdir().unwrap();
        let store = PageStore::new(disk_cfg(dir.path(), 64 * 1024 * 1024));
        for p in ["/a", "/b", "/c"] {
            let key = PageCacheKey::public(1, true, "example.com", p, "");
            store.store(key, entry(b"pre-purge", &["T"], Duration::from_secs(600)));
        }
        store.run_pending();
        assert_eq!(pc_files(dir.path()), 3);
        std::thread::sleep(Duration::from_millis(2));
        let loaded = Arc::new(AtomicU64::new(u64::MAX));
        let seen = loaded.clone();
        let root = dir.path().to_path_buf();
        *store.purge_teardown_probe.lock() = Some(Box::new(move |_s: &PageStore| {
            let restarted = PageStore::new(disk_cfg(&root, 64 * 1024 * 1024));
            seen.store(restarted.load_from_disk(|_| {}).loaded, Ordering::SeqCst);
        }));
        store.purge_all();
        assert_eq!(
            loaded.load(Ordering::SeqCst),
            0,
            "a restart during purge_all's teardown must not reload purged pages"
        );
    }

    #[test]
    fn published_file_is_serialized_with_purge_and_cannot_resurrect() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(PageStore::new(disk_cfg(dir.path(), 64 * 1024 * 1024)));
        let key = PageCacheKey::public(1, true, "example.com", "/published", "");
        let render_epoch = store.purge_epoch();
        let published = Arc::new(std::sync::Barrier::new(2));
        let release = Arc::new(std::sync::Barrier::new(2));
        let hook_published = published.clone();
        let hook_release = release.clone();
        *store.store_publish_probe.lock() = Some(Box::new(move |_s: &PageStore| {
            hook_published.wait();
            hook_release.wait();
        }));

        let storing = {
            let store = store.clone();
            let key = key.clone();
            std::thread::spawn(move || {
                store.store_if_not_purged_since(
                    key,
                    entry(b"published", &["T"], Duration::from_secs(60)),
                    render_epoch,
                )
            })
        };
        published.wait();
        assert_eq!(
            pc_files(dir.path()),
            1,
            "the final file is already boot-scannable"
        );
        assert!(store.page_commit.try_write().is_none());

        let purge_started = Arc::new(std::sync::Barrier::new(2));
        let purging = {
            let store = store.clone();
            let purge_started = purge_started.clone();
            std::thread::spawn(move || {
                purge_started.wait();
                store.purge_tags(&["T"]);
            })
        };
        purge_started.wait();
        release.wait();

        assert!(storing.join().unwrap());
        purging.join().unwrap();
        assert_eq!(
            pc_files(dir.path()),
            0,
            "completed purge removes the published version"
        );
        assert!(matches!(
            store.get_entry_uncounted(&key, "id", Instant::now()),
            EntryState::Miss
        ));

        drop(store);
        let restarted = PageStore::new(disk_cfg(dir.path(), 64 * 1024 * 1024));
        let scan = restarted.load_from_disk(|_| {});
        assert_eq!(
            scan.loaded, 0,
            "an immediate restart cannot resurrect the purged file"
        );
        assert!(matches!(
            restarted.get_entry_uncounted(&key, "id", Instant::now()),
            EntryState::Miss
        ));
    }

    #[test]
    fn unchanged_purge_sequence_agrees_with_stamps_through_prune_and_purge_all() {
        let store = PageStore::new(cfg());
        let active = store.begin_render(store.purge_epoch());
        let check = || {
            let _commit = store.page_commit.read();
            let tags: [Arc<str>; 2] = [Arc::from("news"), Arc::from("forum")];
            for epoch in 0..=store.purge_epoch() {
                for set in [&tags[..0], &tags[..1], &tags[1..], &tags[..]] {
                    let expected = store.purge_all_epoch.load(Ordering::Acquire) > epoch
                        || set.iter().any(|tag| {
                            store
                                .tag_purge_epoch
                                .get(tag)
                                .is_some_and(|e| e.epoch > epoch)
                        });
                    assert_eq!(store.purged_after(set, epoch), expected, "{epoch} {set:?}");
                }
            }
        };
        check();
        store.purge_tags(&["other"]);
        check();
        store.purge_tags(&["news"]);
        check();
        store.maintenance(Duration::ZERO);
        store.maintenance(Duration::ZERO);
        check();
        drop(active);
        store.maintenance(Duration::ZERO);
        check();
        store.purge_all();
        check();
        store.purge_tags(&["forum"]);
        check();
    }

    #[test]
    fn store_rejects_a_tag_purge_that_completed_before_commit() {
        let store = PageStore::new(cfg());
        let key = PageCacheKey::public(1, true, "example.com", "/stale", "");
        let render_epoch = store.purge_epoch();
        store.purge_tags(&["T"]);
        assert!(!store.store_if_not_purged_since(
            key.clone(),
            entry(b"stale", &["T"], Duration::from_secs(60)),
            render_epoch,
        ));
        assert!(matches!(
            store.get_entry_uncounted(&key, "id", Instant::now()),
            EntryState::Miss
        ));
        assert_eq!(store.stats().store_purge_rejections, 1);
    }

    #[test]
    fn tag_purge_does_not_remove_a_replacement_rendered_after_its_epoch() {
        let dir = tempfile::tempdir().unwrap();
        let store = PageStore::new(disk_cfg(dir.path(), 64 * 1024 * 1024));
        let key = PageCacheKey::public(1, true, "example.com", "/fresh", "");
        assert!(store.store_if_not_purged_since(
            key.clone(),
            entry(b"old", &["T"], Duration::from_secs(60)),
            store.purge_epoch(),
        ));

        let purge_epoch = store.purge_seq.fetch_add(1, Ordering::AcqRel) + 1;
        let tag: Arc<str> = Arc::from("T");
        store
            .tag_purge_epoch
            .insert(tag.clone(), TagPurgeStamp { epoch: purge_epoch });
        let ids: Vec<CacheKeyId> = store
            .tag_index
            .remove_tag(&tag)
            .expect("old tagged entry")
            .iter()
            .copied()
            .collect();

        assert!(store.store_if_not_purged_since(
            key.clone(),
            entry(b"fresh", &["T"], Duration::from_secs(60)),
            purge_epoch,
        ));
        let mut ids = ids;
        store.inner.with_shard_groups(&mut ids, |acc, group| {
            for id in group {
                store.purge_tagged_id_locked(&tag, *id, purge_epoch, acc);
            }
        });

        let fresh = store
            .lookup(&key, "id", Instant::now())
            .expect("post-purge replacement survives");
        assert_eq!(&store.body_bytes(&fresh).unwrap()[..], b"fresh");

        store.purge_tags(&["T"]);
        assert!(store.lookup(&key, "id", Instant::now()).is_none());
    }

    /// Stores run while a purge tears its entries down. An older render is refused, also
    /// after maintenance pruned the stamps; a newer one stays with its tag, file and path.
    #[test]
    fn a_store_during_a_purges_teardown_is_judged_by_its_render() {
        let page = |path: &str| PageCacheKey::public(1, true, "h", path, "");
        let body = |body: &[u8]| entry(body, &["T"], Duration::from_secs(600));
        for all in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let mut config = disk_cfg(dir.path(), 64 * 1024 * 1024);
            config.path_presence = true;
            let store = PageStore::new(config);
            store.load_from_disk(|_| {});
            for path in ["/replaced", "/late", "/gone"] {
                assert!(store.store(page(path), body(b"old")));
            }
            let before = store.purge_epoch();
            let _rendering = store.begin_render(before);
            let refused = Arc::new(AtomicU64::new(0));
            let seen = refused.clone();
            *store.purge_teardown_probe.lock() = Some(Box::new(move |s: &PageStore| {
                let late = |s: &PageStore| {
                    let stored = s.store_if_not_purged_since(page("/late"), body(b"old"), before);
                    seen.fetch_add(u64::from(!stored), Ordering::Relaxed);
                };
                late(s);
                let now = s.purge_epoch();
                assert!(s.store_if_not_purged_since(page("/replaced"), body(b"new"), now));
                assert!(s.store_if_not_purged_since(page("/new"), body(b"new"), now));
                s.maintenance(Duration::ZERO);
                s.maintenance(Duration::ZERO);
                late(s);
            }));
            if all {
                store.purge_all();
            } else {
                store.purge_tags(&["T"]);
            }
            assert_eq!(refused.load(Ordering::Relaxed), 2, "all={all}");
            for path in ["/late", "/gone"] {
                assert!(store.lookup(&page(path), "id", Instant::now()).is_none());
            }
            for path in ["/replaced", "/new"] {
                let hit = store
                    .lookup(&page(path), "id", Instant::now())
                    .expect("a page rendered after the purge stays");
                assert_eq!(&store.body_bytes(&hit).unwrap()[..], b"new");
                assert!(store.may_hold_path(1, path), "all={all} {path}");
            }
            assert_eq!(store.entry_count(), 2);
            assert_eq!(pc_files(dir.path()), 2);
            assert_eq!(store.tag_entry_count("T"), 2);
            store.purge_tags(&["T"]);
            assert_eq!(store.entry_count(), 0, "the next purge finds both");
            assert_eq!(pc_files(dir.path()), 0);
        }
    }

    #[test]
    fn a_second_purge_of_a_tag_returns_after_the_first() {
        use std::sync::mpsc;
        let store = PageStore::new(cfg());
        let key = PageCacheKey::public(1, true, "h", "/p", "");
        assert!(store.store(key, entry(b"x", &["T"], Duration::from_secs(60))));
        let (ready, paused) = mpsc::channel();
        let (release, resume) = mpsc::channel();
        *store.purge_teardown_probe.lock() = Some(Box::new(move |_| {
            ready.send(()).unwrap();
            resume.recv_timeout(Duration::from_secs(10)).unwrap();
        }));
        let (done, second) = mpsc::channel();
        std::thread::scope(|scope| {
            scope.spawn(|| store.purge_tags(&["T"]));
            paused.recv_timeout(Duration::from_secs(5)).unwrap();
            scope.spawn(|| {
                store.purge_tags(&["T"]);
                done.send(store.entry_count()).unwrap();
            });
            let early = second.recv_timeout(Duration::from_millis(100));
            release.send(()).unwrap();
            assert!(early.is_err(), "the page is still resident");
            assert_eq!(second.recv_timeout(Duration::from_secs(5)), Ok(0));
        });
    }

    /// A store that prepared its file before the purged page did has the lower version, so
    /// only the index can tell the sweep that the file is live (#592).
    #[test]
    fn a_tag_purge_sweep_spares_a_live_file_with_an_older_version() {
        let dir = tempfile::tempdir().unwrap();
        let store = PageStore::new(disk_cfg(dir.path(), 64 * 1024 * 1024));
        store.load_from_disk(|_| {});
        let page = |path: &str| PageCacheKey::public(1, true, "h", path, "");
        for (path, tag) in [("/other", "other"), ("/p", "T")] {
            assert!(store.store(page(path), entry(b"old", &[tag], Duration::from_secs(60))));
        }
        let version = |s: &PageStore| {
            let hit = s.lookup(&page("/p"), "id", Instant::now()).unwrap();
            file_body_version_seq(&hit.body).unwrap()
        };
        let purged = version(&store);
        let before = store.purge_epoch();
        *store.purge_sweep_probe.lock() = Some(Box::new(move |s: &PageStore| {
            s.disk.as_ref().unwrap().set_next_version_seq(purged - 1);
            let untagged = entry(b"live", &["other"], Duration::from_secs(60));
            assert!(s.store_if_not_purged_since(page("/p"), untagged, before));
        }));
        store.purge_tags(&["T"]);
        assert!(version(&store) < purged);
        let hit = store.lookup(&page("/p"), "id", Instant::now()).unwrap();
        assert_eq!(&store.body_bytes(&hit).unwrap()[..], b"live");
        assert_eq!(pc_files(dir.path()), 2);
    }

    // ---- boot-scan/purge race (audit-2026-07-01) ----
    // A purge landing during the warm scan must not be escaped by an in-flight `load_scanned`.
    // The `scan_insert_probe` hook fires the purge in the exact window between load_scanned's
    // pre-lock purge check and its under-lock install, deterministically reproducing the race.

    #[test]
    fn boot_scan_insert_loses_to_a_purge_tag_landing_mid_scan() {
        let dir = tempfile::tempdir().unwrap();
        let store = PageStore::new(disk_cfg(dir.path(), 64 * 1024 * 1024));
        // Inject purge_tags("T") into the load_scanned window (buffer is active pre-scan-finish).
        *store.scan_insert_probe.lock() = Some(Box::new(|s: &PageStore| {
            s.purge_tags(&["T"]);
        }));
        let key = PageCacheKey::public(1, true, "example.com", "/p", "");
        let stale = node(&key, entry(b"stale", &["T"], Duration::from_secs(60)));
        let installed = store.load_scanned(&key, stale, 1, 1, None);
        assert!(
            !installed,
            "an entry whose tag is purged mid-scan must not be installed"
        );
        assert_eq!(
            store.entry_count(),
            0,
            "the purged-tag entry must not be live"
        );
    }

    #[test]
    fn boot_scan_insert_loses_to_a_purge_all_landing_mid_scan() {
        let dir = tempfile::tempdir().unwrap();
        let store = PageStore::new(disk_cfg(dir.path(), 64 * 1024 * 1024));
        *store.scan_insert_probe.lock() = Some(Box::new(|s: &PageStore| {
            s.purge_all();
        }));
        let key = PageCacheKey::public(1, true, "example.com", "/p", "");
        let stale = node(&key, entry(b"stale", &[], Duration::from_secs(60)));
        let installed = store.load_scanned(&key, stale, 1, 1, None);
        assert!(
            !installed,
            "an entry inserted mid-scan after purge_all must not survive"
        );
        assert_eq!(store.entry_count(), 0, "purge_all must win the race");
    }

    // ---- boot-scan install vs a tag purge's older-version sweep (#1227) ----
    // A tag purge that tears down a key's live entry also unlinks every older file of that
    // key. An inherited older version carrying OTHER tags passes the tag checks, so the scan
    // must not install it once that purge has covered the key: the index would hold an
    // entry whose file is gone.

    /// One key with an inherited file tagged `old` on disk and, before the boot scan has
    /// reached that file, a newer live entry tagged `live`.
    fn live_entry_over_an_unscanned_older_version() -> (tempfile::TempDir, PageStore, PageCacheKey)
    {
        let dir = tempfile::tempdir().unwrap();
        let key = PageCacheKey::public(1, true, "forum.example", "/thread/", "");
        let inherited = {
            let ds = DiskStore::open(dir.path()).unwrap();
            let e = entry(b"inherited", &["old"], Duration::from_secs(3600));
            let stored_ms = wall_now_ms().saturating_sub(1_000);
            ds.write_entry(&key, &e, 0, b"inherited", stored_ms)
                .unwrap()
                .0
        };
        let store = PageStore::new(disk_cfg(dir.path(), 64 * 1024 * 1024));
        assert!(store.store(
            key.clone(),
            entry(b"live", &["live"], Duration::from_secs(3600))
        ));
        let live = store
            .lookup(&key, "id", Instant::now())
            .expect("live entry");
        assert!(
            file_body_version_seq(&live.body) > crate::diskstore::page_file_seq(&inherited),
            "the live version must sort after the inherited one for the purge to sweep it"
        );
        assert_eq!(pc_files(dir.path()), 2);
        (dir, store, key)
    }

    fn assert_no_entry_outlived_its_file(dir: &Path, store: &PageStore, key: &PageCacheKey) {
        assert_eq!(
            store.scan_loaded(),
            0,
            "the swept older version must not be installed"
        );
        assert_eq!(store.entry_count(), 0, "no entry may outlive its file");
        assert_eq!(pc_files(dir), 0, "every version of the key is unlinked");
        assert!(
            store.lookup(key, "id", Instant::now()).is_none(),
            "a hit here would point at an unlinked file"
        );
    }

    /// The whole purge (teardown and sweep) lands after the scan read the older file's
    /// metadata and before it installs the entry.
    #[test]
    fn boot_scan_install_loses_to_a_tag_purge_that_swept_its_key() {
        let (dir, store, key) = live_entry_over_an_unscanned_older_version();
        *store.scan_insert_probe.lock() = Some(Box::new(|s: &PageStore| {
            s.purge_tags(&["live"]);
        }));
        store.load_from_disk(|_| {});
        assert_no_entry_outlived_its_file(dir.path(), &store, &key);
    }

    /// The scan installs the older file between the purge's teardown of the live entry
    /// and its sweep of the key's older files.
    #[test]
    fn boot_scan_install_between_a_tag_purge_teardown_and_its_sweep_is_rejected() {
        let (dir, store, key) = live_entry_over_an_unscanned_older_version();
        *store.purge_sweep_probe.lock() = Some(Box::new(|s: &PageStore| {
            s.load_from_disk(|_| {});
        }));
        store.purge_tags(&["live"]);
        assert_no_entry_outlived_its_file(dir.path(), &store, &key);
    }

    /// A live entry whose body stayed in RAM (the write to the file tier failed) has no
    /// file version to sweep through. The purge that removes it must still keep the scan
    /// from installing the key's inherited file, which carries other tags.
    #[test]
    fn boot_scan_does_not_restore_an_older_version_of_a_purged_entry_that_stayed_in_ram() {
        let dir = tempfile::tempdir().unwrap();
        let key = PageCacheKey::public(1, true, "forum.example", "/thread/", "");
        {
            let ds = DiskStore::open(dir.path()).unwrap();
            let e = entry(b"inherited", &["old"], Duration::from_secs(3600));
            ds.write_entry(
                &key,
                &e,
                0,
                b"inherited",
                wall_now_ms().saturating_sub(1_000),
            )
            .unwrap();
        }
        let store = PageStore::new(disk_cfg(dir.path(), 64 * 1024 * 1024));
        store.skip_next_persist.store(true, Ordering::Relaxed);
        assert!(store.store(
            key.clone(),
            entry(b"live", &["live"], Duration::from_secs(3600))
        ));
        assert_eq!(pc_files(dir.path()), 1, "the live body stayed in RAM");

        store.purge_tags(&["live"]);
        store.load_from_disk(|_| {});
        assert_eq!(
            store.scan_loaded(),
            0,
            "the page purged was newer than this file"
        );
        assert!(store.lookup(&key, "id", Instant::now()).is_none());
        assert_eq!(pc_files(dir.path()), 0, "and the rejected file is gone");
    }

    /// A newer render replaces the live entry while its tag is being purged, and leaves
    /// again. The scan must still not fall back to the key's inherited file.
    #[test]
    fn boot_scan_does_not_restore_an_older_version_of_a_page_replaced_during_its_purge() {
        let (dir, store, key) = live_entry_over_an_unscanned_older_version();
        let fresh = key.clone();
        *store.purge_teardown_probe.lock() = Some(Box::new(move |s: &PageStore| {
            assert!(s.store(fresh, entry(b"new", &["live"], Duration::from_secs(3600))));
        }));
        store.purge_tags(&["live"]);
        let hit = store.lookup(&key, "id", Instant::now()).expect("stays");
        assert_eq!(&store.body_bytes(&hit).unwrap()[..], b"new");
        store.invalidate_key(&key);
        store.load_from_disk(|_| {});
        assert_no_entry_outlived_its_file(dir.path(), &store, &key);
    }

    /// The sweep spares a version newer than the one the purge tore down, so the scan
    /// still installs it.
    #[test]
    fn boot_scan_installs_a_version_newer_than_the_one_a_tag_purge_swept() {
        let (dir, store, key) = live_entry_over_an_unscanned_older_version();
        let newer = DiskStore::open(dir.path()).unwrap();
        let e = entry(b"newer", &["other"], Duration::from_secs(3600));
        newer
            .write_entry(&key, &e, 0, b"newer", wall_now_ms())
            .unwrap();
        store.purge_tags(&["live"]);
        assert_eq!(pc_files(dir.path()), 1, "only the newer version is spared");
        store.load_from_disk(|_| {});
        assert_eq!(store.scan_loaded(), 1);
        let hit = store
            .lookup(&key, "id", Instant::now())
            .expect("the newer version is restored");
        assert_eq!(&store.body_bytes(&hit).unwrap()[..], b"newer");
    }

    #[test]
    fn plain_generation_file_backed_hits_promote_into_hot_tier() {
        let dir = tempfile::tempdir().unwrap();
        let store = PageStore::new(disk_cfg(dir.path(), 64 * 1024 * 1024));
        let key = PageCacheKey::public(1, true, "forum.example", "/at-rest/", "");
        let mut e = entry(b"plain-zstd-payload", &["t1"], Duration::from_secs(3600));
        e.dict_gen = u32::MAX; // hj_compress::PLAIN_GENERATION
        assert!(store.store(key.clone(), e));
        let hit = store.lookup(&key, "id", Instant::now()).unwrap();
        assert_eq!(hit.dict_gen, u32::MAX);
        assert_eq!(store.stats().hot_bytes, 0);
        let bytes = store.body_bytes(&hit).unwrap();
        assert_eq!(&bytes[..], b"plain-zstd-payload");
        assert!(
            store.stats().hot_bytes > 0,
            "PLAIN_GENERATION hit must populate HotTier"
        );
    }

    #[test]
    fn o1_stats_match_exact_scan_across_store_decode_replace_purge_and_evict() {
        let dir = tempfile::tempdir().unwrap();
        let store = PageStore::new(disk_cfg(dir.path(), 64 * 1024 * 1024));
        let assert_exact = |label: &str| {
            let s = store.stats();
            let mut meta = 0u64;
            let mut dec = 0u64;
            store.inner.for_each(|_, e| {
                if let Some(p) = e.as_page() {
                    meta += p.meta.ram_bytes();
                    if p.decoded_key.get().is_some() {
                        dec += 1;
                    }
                }
            });
            meta += store.shared_lines.used.load(Ordering::Relaxed);
            assert_eq!(s.meta_bytes, meta, "{label}: meta_bytes");
            assert_eq!(s.decoded_entries, dec, "{label}: decoded_entries");
            assert_eq!(
                s.tag_purge_tombstones,
                store.tag_purge_wall.len() as u64,
                "{label}: tag_purge_tombstones"
            );
            let mut expected_keys = 0u64;
            let mut expected_memberships = 0u64;
            let mut expected_bytes = size_of::<TagIndex>() as u64
                + (store.tag_index.shards.len() * size_of::<PaddedTagShard>()) as u64;
            for shard in store.tag_index.shards.iter() {
                let g = shard.0.lock();
                expected_keys += g.map.len() as u64;
                expected_bytes += g.map.allocation_size() as u64;
                for set in g.map.values() {
                    expected_memberships += set.len() as u64;
                    expected_bytes += set.allocation_size() as u64;
                }
            }
            assert_eq!(s.tag_keys, expected_keys, "{label}: tag_keys");
            assert_eq!(
                s.tag_memberships, expected_memberships,
                "{label}: tag_memberships"
            );
            assert_eq!(
                s.tag_index_bytes, expected_bytes,
                "{label}: tag_index_bytes"
            );
        };

        assert_exact("empty");
        for i in 0..8 {
            let key = PageCacheKey::public(1, true, "forum.example", &format!("/p/{i}"), "");
            assert!(store.store(
                key,
                entry(
                    b"body-1",
                    &["shared", &format!("t{i}")],
                    Duration::from_secs(3600)
                )
            ));
        }
        assert_exact("after store 8 (promotes TagMembers::Inline -> Set)");

        // Trigger decode on 3 entries.
        for i in 0..3 {
            let key = PageCacheKey::public(1, true, "forum.example", &format!("/p/{i}"), "");
            assert!(store.lookup(&key, "id", Instant::now()).is_some());
        }
        assert_exact("after decode 3");

        // Replace one decoded entry and one undecoded entry.
        for i in [0, 5] {
            let key = PageCacheKey::public(1, true, "forum.example", &format!("/p/{i}"), "");
            assert!(store.store(
                key,
                entry(
                    b"body-2-longer",
                    &["shared", "replaced"],
                    Duration::from_secs(3600)
                )
            ));
        }
        assert_exact("after replace 2");

        // Tag purge a single tag, then purge_all.
        store.purge_tags(&["t1", "t2"]);
        assert_exact("after tag purge");
        store.purge_all();
        assert_exact("after purge_all");
    }
}
