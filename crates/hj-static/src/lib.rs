//! Static file serving handler for httpjet.
//!
//! [`StaticFiles`] implements [`hj_core::Handler`] and serves files from a
//! virtual host's document root. It is a zero-field unit struct: everything it
//! needs (`doc_root`, `index_files`, `allow_symbol_link`, the MIME map and ETag
//! convention) is read from [`hj_core::ReqCtx`] at request time, so a single
//! instance can serve every vhost.
//!
//! # Safety / traversal
//!
//! Path resolution is done with Linux `openat2(2)` using `RESOLVE_BENEATH`
//! (via [`rustix`]), so a request can never escape the document root via `..`
//! or an absolute path. When `allow_symbol_link` is `false` we additionally
//! pass `RESOLVE_NO_SYMLINKS`. If `openat2` is unavailable on this kernel or
//! filesystem (`ENOSYS`/`EOPNOTSUPP`) while symlinks are disallowed, we **fail
//! closed** (404) rather than degrading to `openat(O_NOFOLLOW)`, which only
//! guards the final path component and would let an intermediate in-docroot
//! symlink escape the tree.
//!
//! # Responses
//!
//! A successful hit yields `Body::File(FileBody { path, len, range, cached:None })`
//! with these headers set:
//!   - `Content-Type` from `ctx.server.mime.content_type(ext)`
//!     (default `application/octet-stream`),
//!   - `Content-Length`,
//!   - `Last-Modified` (RFC 1123 / `httpdate`),
//!   - `Accept-Ranges: bytes`,
//!   - `ETag`.
//!
//! ## ETag format
//!
//! LiteSpeed builds the ETag from the `fileETag` bitmask (server `<fileETag>`),
//! where the bits are `INode=4`, `MTime=8`, `Size=16` (OLS
//! `httpcontext.h` / `staticfilecachedata.cpp::buildFixedHeaders`). The live
//! config sets `fileETag=28`, which is `Size | MTime | INode` — **all three**
//! components enabled (not "Size|MTime" as older comments claimed).
//!
//! The validator is a **strong** ETag laid out as:
//!
//! ```text
//! "<size-hex>-<seconds-hex>.<nanoseconds-hex>-<inode-hex>;;;"
//! ```
//!
//! Components are emitted in the fixed order Size, MTime, INode — each only if
//! its bit is set — joined by `-`, each formatted with C `%lx` (lowercase hex,
//! no leading zeros). A literal `;;;` is appended *inside* the quotes; those are
//! three empty variant slots LiteSpeed reserves for compression/charset markers
//! (e.g. `;gz`, `;br`). MTime includes elapsed seconds and nanoseconds from
//! the Unix epoch, prefixed by `n` for a time before it. The fractional field
//! distinguishes the new format from previously issued whole-second validators.
//! An empty bitmask emits no `ETag` header.
//!
//! # Conditional & range requests
//!
//!   - `If-None-Match` / `If-Modified-Since` → `304 Not Modified` (no body).
//!   - `Range: bytes=` (single range) → `206 Partial Content` with
//!     `Content-Range` and `FileBody.range` set.
//!   - Multi-range sets → a materialized `multipart/byteranges` 206 (≤ 8 ranges,
//!     ≤ 8 MiB of part bytes; anything beyond falls back to a full `200`).
//!   - Unsatisfiable range → `416 Range Not Satisfiable` with `Content-Range:
//!     bytes */<len>`.
//!   - `If-Range` gates the range: if it does not match the current validator
//!     the full entity is returned (`200`).

use std::fs::File;
use std::hash::{Hash, Hasher};
use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use dashmap::DashMap;
use http::header::{
    ACCEPT_RANGES, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE, ETAG, IF_MATCH,
    IF_MODIFIED_SINCE, IF_NONE_MATCH, IF_RANGE, IF_UNMODIFIED_SINCE, LAST_MODIFIED, LOCATION,
    RANGE, VARY,
};
use http::{HeaderValue, Method, Request, Response, StatusCode};

use hj_compress::{AcceptEncoding, Encoding};
use hj_core::{Body, FileBody, Handler, HandlerError, ReqCtx};
use rustix::fs::{Mode, OFlags, ResolveFlags};

/// Last-resort content type when a configured type is not a valid header value.
const DEFAULT_CONTENT_TYPE: &str = "application/octet-stream";

// LiteSpeed `fileETag` bitmask bits (OLS `http/httpcontext.h`):
//   ETAG_INODE = 4, ETAG_MTIME = 8, ETAG_SIZE = 16.
// The deployed default `fileETag=28` is SIZE|MTIME|INODE (all three).
const ETAG_INODE: u32 = 4;
const ETAG_MTIME: u32 = 8;
const ETAG_SIZE: u32 = 16;
const ETAG_ALL: u32 = ETAG_INODE | ETAG_MTIME | ETAG_SIZE;

/// Bounded caps for the per-file header caches. A full cache is cleared before
/// the next insert (see [`admit`]), so memory stays bounded without a per-entry
/// eviction policy and new file versions keep being cached.
const META_CACHE_CAP: usize = 16_384;

/// How long a docroot that failed the symlink-free open keeps opening with a plain
/// (symlink-following) `open`, and how many such docroots are remembered.
const SYMLINKED_ROOT_TTL: Duration = Duration::from_secs(1);
const SYMLINKED_ROOT_CAP: usize = 256;

/// Path-resolution cache cap + freshness window. A successful directory→file
/// resolution is memoized for this short window. A memo hit re-opens the final
/// target through the same beneath-root resolver and accepts it only when its
/// descriptor identity matches, so an atomic replacement cannot combine stale
/// validators with current bytes. The TTL bounds how long an unchanged identity
/// stays memoized.
const RESOLVE_CACHE_CAP: usize = 16_384;
const RESOLVE_TTL: Duration = Duration::from_secs(1);

/// Identity of a file *version* that determines its cacheable static headers:
/// ETag (size/mtime/inode under the `fileETag` mask), Last-Modified (mtime), and
/// Content-Length (size). Content-Type depends on the extension, so it is cached
/// separately (keeps hardlinks with differing extensions correct).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct MetaKey {
    inode: u64,
    len: u64,
    mtime: SystemTime,
    file_etag: u32,
}

/// `httpdate` panics outside 1970..=9999 (and release builds abort on panic), so
/// a file whose mtime is out of that range gets no `Last-Modified` at all.
fn http_date_header(t: SystemTime) -> Option<HeaderValue> {
    let secs = t.duration_since(UNIX_EPOCH).ok()?.as_secs();
    if secs > hj_compress::expires::MAX_HTTP_DATE_UNIX as u64 {
        return None;
    }
    HeaderValue::from_str(&httpdate::fmt_http_date(t)).ok()
}

/// The modification time in seconds when it is representable as an HTTP date (the
/// same range as [`http_date_header`]). Without a `Last-Modified`, date validators
/// must be ignored (RFC 9110 §13.1.3-13.1.5) rather than compared against 0.
fn http_date_secs(t: SystemTime) -> Option<u64> {
    let secs = t.duration_since(UNIX_EPOCH).ok()?.as_secs();
    (secs <= hj_compress::expires::MAX_HTTP_DATE_UNIX as u64).then_some(secs)
}

/// Pre-built static response headers for a file version. Cheap `HeaderValue`
/// clones replace per-request date formatting, hex-ETag building, and
/// `HeaderValue` validation.
struct CachedMeta {
    etag: Option<HeaderValue>,
    last_modified: Option<HeaderValue>,
    content_length: HeaderValue,
}

struct SiblingEntry {
    doc_root: PathBuf,
    path: PathBuf,
    allow_symlink: bool,
    mask: u8,
    expires_ns: AtomicU64,
}

struct RootDirEntry {
    root: Arc<RootDir>,
    expires_ns: AtomicU64,
}

struct HdrCache {
    /// Monotonic epoch for `AtomicU64` nanosecond deadlines, allowing 1-second TTL
    /// entries (`resolve`, `siblings`, `root_dirs`) to refresh in place without
    /// taking a `DashMap` write lock or reallocating `PathBuf`/`Arc` wrappers.
    base: Instant,
    /// File-version -> (ETag, Last-Modified, Content-Length).
    meta: DashMap<MetaKey, Arc<CachedMeta>, rustc_hash::FxBuildHasher>,
    /// (doc_root, rel, wants_dir) hash -> the resolved file, TTL-coalesced.
    /// Keyed by a hash with the originating (root, rel, wants_dir) stored in the
    /// entry for a collision guard (a hash clash degrades to a re-resolve, never
    /// wrong content). See [`RESOLVE_TTL`].
    resolve: DashMap<u64, Arc<ResolveEntry>, rustc_hash::FxBuildHasher>,
    /// Docroot -> deadline of its "a symlink is on the path" verdict. See
    /// [`StaticFiles::open_root`].
    symlinked_roots: DashMap<PathBuf, Instant, rustc_hash::FxBuildHasher>,
    /// (doc_root, primary_path, allow_symlink) hash -> bitmask + atomic TTL.
    /// Avoids 1-3 ENOENT `openat2` syscalls per unmemoized static request when no
    /// precompressed sibling exists, with zero PathBuf allocation on hit.
    siblings: DashMap<u64, SiblingEntry, rustc_hash::FxBuildHasher>,
    /// Docroot -> (opened `RootDir` fd, atomic TTL). Avoids `openat2` + `close` (2 syscalls)
    /// on every unmemoized static request; capped and refreshed on `RESOLVE_TTL` (1 s).
    root_dirs: DashMap<PathBuf, RootDirEntry, rustc_hash::FxBuildHasher>,
    /// Approximate entry counts for the cap gates — `DashMap::len()` sweeps every
    /// shard, and a full map paid that sweep on every uncached request. Bumped on
    /// new-key insert and reset when a full map is cleared, so they are exact up
    /// to insert races.
    meta_count: AtomicUsize,
    resolve_count: AtomicUsize,
    symlinked_roots_count: AtomicUsize,
    siblings_count: AtomicUsize,
    root_dirs_count: AtomicUsize,
    evicting: std::sync::atomic::AtomicBool,
    evict_cursor: AtomicUsize,
}

impl Default for HdrCache {
    fn default() -> Self {
        Self {
            base: Instant::now(),
            meta: DashMap::with_hasher(rustc_hash::FxBuildHasher),
            resolve: DashMap::with_hasher(rustc_hash::FxBuildHasher),
            symlinked_roots: DashMap::with_hasher(rustc_hash::FxBuildHasher),
            siblings: DashMap::with_hasher(rustc_hash::FxBuildHasher),
            root_dirs: DashMap::with_hasher(rustc_hash::FxBuildHasher),
            meta_count: AtomicUsize::new(0),
            resolve_count: AtomicUsize::new(0),
            symlinked_roots_count: AtomicUsize::new(0),
            siblings_count: AtomicUsize::new(0),
            root_dirs_count: AtomicUsize::new(0),
            evicting: std::sync::atomic::AtomicBool::new(false),
            evict_cursor: AtomicUsize::new(0),
        }
    }
}

impl HdrCache {
    #[inline]
    fn now_ns(&self, now: Instant) -> u64 {
        u64::try_from(now.saturating_duration_since(self.base).as_nanos()).unwrap_or(u64::MAX)
    }

    #[inline]
    fn deadline_ns(&self, now: Instant, ttl: Duration) -> u64 {
        self.now_ns(now)
            .saturating_add(u64::try_from(ttl.as_nanos()).unwrap_or(u64::MAX))
    }
}

const SIBLING_BR_PROBED: u8 = 1 << 0;
const SIBLING_BR_PRESENT: u8 = 1 << 1;
const SIBLING_GZ_PROBED: u8 = 1 << 2;
const SIBLING_GZ_PRESENT: u8 = 1 << 3;
const SIBLING_ZST_PROBED: u8 = 1 << 4;
const SIBLING_ZST_PRESENT: u8 = 1 << 5;

struct EvictGuard<'a>(&'a std::sync::atomic::AtomicBool);
impl Drop for EvictGuard<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// Insert into a capped cache, pruning ~25% of entries uniformly across all
/// shards (rotating `phase = 0..4`) under a single-flight CAS guard so
/// concurrent misses cannot stampede or pin upper shards.
fn admit<K: Eq + Hash + Clone, V, S: std::hash::BuildHasher + Clone>(
    map: &DashMap<K, V, S>,
    count: &AtomicUsize,
    evicting: &std::sync::atomic::AtomicBool,
    cursor: &AtomicUsize,
    cap: usize,
    key: K,
    value: V,
) {
    if count.load(Ordering::Relaxed) >= cap
        && !map.contains_key(&key)
        && evicting
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
    {
        let _guard = EvictGuard(evicting);
        let phase = cursor.fetch_add(1, Ordering::Relaxed) & 3;
        let mut seen = 0usize;
        let mut evicted = 0usize;
        map.retain(|_, _| {
            let drop = (seen & 3) == phase;
            seen = seen.wrapping_add(1);
            if drop {
                evicted += 1;
                false
            } else {
                true
            }
        });
        if evicted > 0 {
            let _ = count.try_update(Ordering::Relaxed, Ordering::Relaxed, |cur| {
                Some(cur.saturating_sub(evicted))
            });
        }
    }
    if map.insert(key, value).is_none() {
        count.fetch_add(1, Ordering::Relaxed);
    }
}

/// The document root, opened once per request: every beneath-root open of the
/// request (target, directory index, memo re-open, precompressed siblings)
/// resolves against this one descriptor.
struct RootDir {
    fd: OwnedFd,
    /// The docroot path was opened with `RESOLVE_NO_SYMLINKS`, so it crossed no
    /// symlink and its normalized lexical form names the opened directory.
    symlink_free: bool,
}

/// A memoized successful path resolution and its freshness deadline. The stored
/// (root, rel, wants_dir, allow_symlink) are the collision guard for the hashed
/// key — `index_files` also feeds the hash (it can change a directory→index
/// resolution) but is not compared, as a hash clash on it is astronomically
/// unlikely and still degrades to a re-resolve, never to wrong content.
struct ResolveEntry {
    root: PathBuf,
    rel: PathBuf,
    wants_dir: bool,
    allow_symlink: bool,
    file: ResolvedFile,
    expires_ns: AtomicU64,
}

struct MimeHeaders {
    server: Arc<hj_core::config::ServerConfig>,
    by_suffix: rustc_hash::FxHashMap<Box<str>, HeaderValue>,
    fallback: HeaderValue,
}

/// The file caches are shared across virtual hosts. Each server generation
/// can also provide its immutable, charset-independent MIME headers.
#[derive(Clone, Default)]
pub struct StaticFiles {
    egress_conditions: bool,
    cf_send_zstd: bool,
    hdr: Arc<HdrCache>,
    mime: Option<Arc<MimeHeaders>>,
}

impl StaticFiles {
    /// Create a new static-file handler.
    pub fn new() -> Self {
        StaticFiles::default()
    }

    /// The server selects dynamically encoded representations after file resolution.
    /// Pass full-response conditionals to that stage; standalone users serve the
    /// file representation selected here.
    pub fn with_egress_conditions() -> Self {
        Self {
            egress_conditions: true,
            ..Self::default()
        }
    }

    /// Prepare the MIME headers shared by this configuration generation.
    pub fn with_mime_types(mut self, server: &Arc<hj_core::config::ServerConfig>) -> Self {
        let map = &server.mime;
        self.mime = Some(Arc::new(MimeHeaders {
            server: Arc::clone(server),
            by_suffix: map
                .by_suffix
                .iter()
                .map(|(suffix, mime)| (Box::from(suffix.as_str()), content_type_value(mime, None)))
                .collect(),
            fallback: content_type_value(map.default_type(), None),
        }));
        self
    }

    /// Enable preferring `.zst` precompressed siblings for trusted-proxy peers
    /// (matching `--cf-send-zstd` / `CF_SEND_ZSTD=1`).
    pub fn with_cf_send_zstd(mut self, enabled: bool) -> Self {
        self.cf_send_zstd = enabled;
        self
    }

    /// Verify that `candidate` is a regular file beneath `doc_root` reachable
    /// without traversing any symlink component beneath `doc_root`. Uses the
    /// cached `RootDir` descriptor and `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)`
    /// (falling back to the `O_NOFOLLOW` descriptor walk when `openat2` is unavailable).
    pub fn verify_regular_file_no_symlinks(&self, doc_root: &Path, candidate: &Path) -> bool {
        let Ok(rel) = candidate.strip_prefix(doc_root) else {
            return false;
        };
        let Some(rel_str) = rel.to_str() else {
            return false;
        };
        if rel_str.is_empty() {
            return false;
        }
        let Ok(root) = self.open_root(doc_root) else {
            return false;
        };
        matches!(
            open_beneath(&root.fd, rel_str, false),
            Ok((_, meta, false)) if meta.is_file()
        )
    }

    /// Pre-built (ETag, Last-Modified, Content-Length) for a file version,
    /// formatted once per version and cloned thereafter. Byte-identical to the
    /// uncached path: it calls the same [`ResolvedFile::etag`] + `httpdate`
    /// formatting.
    fn meta_for(&self, key: MetaKey, resolved: &ResolvedFile) -> Arc<CachedMeta> {
        if let Some(v) = self.hdr.meta.get(&key) {
            return v.clone();
        }
        let etag = resolved
            .etag(key.file_etag)
            .and_then(|s| HeaderValue::from_str(&s).ok());
        let last_modified = http_date_header(resolved.mtime);
        let content_length = HeaderValue::from_str(&resolved.len.to_string())
            .unwrap_or_else(|_| HeaderValue::from_static("0"));
        let built = Arc::new(CachedMeta {
            etag,
            last_modified,
            content_length,
        });
        admit(
            &self.hdr.meta,
            &self.hdr.meta_count,
            &self.hdr.evicting,
            &self.hdr.evict_cursor,
            META_CACHE_CAP,
            key,
            built.clone(),
        );
        built
    }

    fn content_type_for(
        &self,
        ctx: &ReqCtx,
        ext: &str,
        default_charset: Option<&str>,
    ) -> HeaderValue {
        if default_charset.is_none()
            && let Some(mime) = &self.mime
            && Arc::ptr_eq(&mime.server, &ctx.server)
        {
            let lower;
            let suffix = if ext.bytes().any(|b| b.is_ascii_uppercase()) {
                lower = ext.to_ascii_lowercase();
                &*lower
            } else {
                ext
            };
            return mime.by_suffix.get(suffix).unwrap_or(&mime.fallback).clone();
        }
        let map = &ctx.server.mime;
        content_type_value(
            map.content_type(ext).unwrap_or(map.default_type()),
            default_charset,
        )
    }

    /// [`resolve_file`] with a short TTL memo on success, so a file requested
    /// repeatedly within [`RESOLVE_TTL`] re-opens the memoized final target and
    /// skips directory/index discovery after a descriptor identity check. A
    /// changed identity or expired directory selection re-runs the resolver. Only `File` outcomes are cached;
    /// `DirectorySlash` (a redirect) and errors fall through.
    #[allow(clippy::too_many_arguments)]
    fn resolve_cached(
        &self,
        root: &RootDir,
        doc_root: &Path,
        rel: &Path,
        wants_dir: bool,
        index_files: &[String],
        allow_symlink: bool,
        want_resolved: bool,
        allow_listing: bool,
    ) -> Result<Resolved, HandlerError> {
        let mut h = rustc_hash::FxHasher::default();
        doc_root.hash(&mut h);
        rel.hash(&mut h);
        wants_dir.hash(&mut h);
        allow_symlink.hash(&mut h);
        index_files.hash(&mut h);
        let key = h.finish();

        let now = Instant::now();
        let now_ns = self.hdr.now_ns(now);
        let cached_entry = self.hdr.resolve.get(&key).and_then(|e| {
            (e.wants_dir == wants_dir
                && e.allow_symlink == allow_symlink
                && e.root == doc_root
                && e.rel == rel)
                .then(|| Arc::clone(e.value()))
        });
        // A matching index inode says nothing about newly added earlier candidates.
        if let Some(entry) = cached_entry
            && (!wants_dir || entry.expires_ns.load(Ordering::Acquire) > now_ns)
        {
            let mut resolved = entry.file.clone();
            if let Some((file, resolved_path)) =
                resolved.reopen_matching(root, doc_root, allow_symlink)
            {
                if !wants_dir && entry.expires_ns.load(Ordering::Acquire) <= now_ns {
                    // File identity still matches after TTL expiry: refresh deadline
                    // atomically in place without taking a DashMap write lock or
                    // reallocating `ResolveEntry`/`PathBuf`.
                    entry
                        .expires_ns
                        .store(self.hdr.deadline_ns(now, RESOLVE_TTL), Ordering::Release);
                }
                resolved.file = Some(file);
                resolved.resolved_path = resolved_path;
                return Ok(Resolved::File(resolved));
            }
        }
        let resolved = resolve_file(
            root,
            doc_root,
            rel,
            wants_dir,
            index_files,
            allow_symlink,
            want_resolved,
            allow_listing,
        )?;
        if let Resolved::File(ref f) = resolved {
            // Refreshing an existing (now-expired) key never needs room.
            if self.hdr.resolve_count.load(Ordering::Relaxed) >= RESOLVE_CACHE_CAP
                && !self.hdr.resolve.contains_key(&key)
            {
                self.make_resolve_room(now);
            }
            let prev = self.hdr.resolve.insert(
                key,
                Arc::new(ResolveEntry {
                    root: doc_root.to_path_buf(),
                    rel: rel.to_path_buf(),
                    wants_dir,
                    allow_symlink,
                    file: f.clone(),
                    expires_ns: AtomicU64::new(self.hdr.deadline_ns(now, RESOLVE_TTL)),
                }),
            );
            if prev.is_none() {
                self.hdr.resolve_count.fetch_add(1, Ordering::Relaxed);
            }
        }
        Ok(resolved)
    }

    /// Free room in the resolve memo: sweep expired entries first, then uniformly
    /// prune ~25% across all shards (rotating `phase = 0..4`) under a single-flight
    /// CAS guard so concurrent misses cannot stampede or starve shard 0.
    fn make_resolve_room(&self, now: Instant) {
        if self
            .hdr
            .evicting
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Relaxed)
            .is_err()
        {
            return;
        }
        let _guard = EvictGuard(&self.hdr.evicting);
        let now_ns = self.hdr.now_ns(now);
        let mut evicted = 0usize;
        self.hdr.resolve.retain(|_, e| {
            if e.expires_ns.load(Ordering::Acquire) > now_ns {
                true
            } else {
                evicted += 1;
                false
            }
        });
        if evicted > 0 {
            let _ =
                self.hdr
                    .resolve_count
                    .try_update(Ordering::Relaxed, Ordering::Relaxed, |cur| {
                        Some(cur.saturating_sub(evicted))
                    });
        }
        if self.hdr.resolve_count.load(Ordering::Relaxed) >= (RESOLVE_CACHE_CAP * 3) / 4 {
            let phase = self.hdr.evict_cursor.fetch_add(1, Ordering::Relaxed) & 3;
            let mut seen = 0usize;
            let mut extra = 0usize;
            self.hdr.resolve.retain(|_, _| {
                let drop = (seen & 3) == phase;
                seen = seen.wrapping_add(1);
                if drop {
                    extra += 1;
                    false
                } else {
                    true
                }
            });
            if extra > 0 {
                let _ = self.hdr.resolve_count.try_update(
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                    |cur| Some(cur.saturating_sub(extra)),
                );
            }
        }
    }

    /// Open `doc_root` with `RESOLVE_NO_SYMLINKS`, so a symlink-free docroot is
    /// known to be one. A docroot with a symlink on its path (or a kernel without
    /// `openat2`) falls back to the plain open every request used before, and is
    /// remembered for [`SYMLINKED_ROOT_TTL`] so it does not also pay a failing
    /// `openat2` each time.
    fn open_root(&self, doc_root: &Path) -> io::Result<Arc<RootDir>> {
        let now = Instant::now();
        let now_ns = self.hdr.now_ns(now);
        if let Some(entry) = self.hdr.root_dirs.get(doc_root)
            && now_ns < entry.expires_ns.load(Ordering::Acquire)
        {
            return Ok(Arc::clone(&entry.root));
        }
        let symlinked = self.hdr.symlinked_roots_count.load(Ordering::Relaxed) != 0
            && self
                .hdr
                .symlinked_roots
                .get(doc_root)
                .is_some_and(|until| *until > now);
        if !symlinked && !openat2_unavailable() {
            use rustix::io::Errno;
            match rustix::fs::openat2(
                rustix::fs::CWD,
                doc_root,
                ROOT_OFLAGS,
                Mode::empty(),
                ResolveFlags::NO_SYMLINKS,
            ) {
                Ok(fd) => {
                    let deadline = self.hdr.deadline_ns(now, RESOLVE_TTL);
                    // Refresh in place when the docroot inode/device did not change.
                    if let Some(entry) = self.hdr.root_dirs.get(doc_root)
                        && entry.root.symlink_free
                        && same_dir_fd(&entry.root.fd, &fd)
                    {
                        entry.expires_ns.store(deadline, Ordering::Release);
                        return Ok(Arc::clone(&entry.root));
                    }
                    let rd = Arc::new(RootDir {
                        fd,
                        symlink_free: true,
                    });
                    admit(
                        &self.hdr.root_dirs,
                        &self.hdr.root_dirs_count,
                        &self.hdr.evicting,
                        &self.hdr.evict_cursor,
                        SYMLINKED_ROOT_CAP,
                        doc_root.to_path_buf(),
                        RootDirEntry {
                            root: Arc::clone(&rd),
                            expires_ns: AtomicU64::new(deadline),
                        },
                    );
                    return Ok(rd);
                }
                // The walk stopped at a missing name or a non-directory, every
                // earlier component a real directory: a following open fails alike.
                Err(e) if e == Errno::NOENT || e == Errno::NOTDIR => {
                    return Err(io::Error::from(e));
                }
                Err(e)
                    if e == Errno::LOOP
                        || e == Errno::XDEV
                        || e == Errno::NOSYS
                        || e == Errno::OPNOTSUPP =>
                {
                    note_openat2_error(e);
                    admit(
                        &self.hdr.symlinked_roots,
                        &self.hdr.symlinked_roots_count,
                        &self.hdr.evicting,
                        &self.hdr.evict_cursor,
                        SYMLINKED_ROOT_CAP,
                        doc_root.to_path_buf(),
                        Instant::now() + SYMLINKED_ROOT_TTL,
                    );
                }
                Err(_) => {}
            }
        }
        let fd = open_dir(doc_root)?;
        let deadline = self.hdr.deadline_ns(now, RESOLVE_TTL);
        if let Some(entry) = self.hdr.root_dirs.get(doc_root)
            && !entry.root.symlink_free
            && same_dir_fd(&entry.root.fd, &fd)
        {
            entry.expires_ns.store(deadline, Ordering::Release);
            return Ok(Arc::clone(&entry.root));
        }
        let rd = Arc::new(RootDir {
            fd,
            symlink_free: false,
        });
        admit(
            &self.hdr.root_dirs,
            &self.hdr.root_dirs_count,
            &self.hdr.evicting,
            &self.hdr.evict_cursor,
            SYMLINKED_ROOT_CAP,
            doc_root.to_path_buf(),
            RootDirEntry {
                root: Arc::clone(&rd),
                expires_ns: AtomicU64::new(deadline),
            },
        );
        Ok(rd)
    }
}

#[inline]
fn same_dir_fd(a: &OwnedFd, b: &OwnedFd) -> bool {
    match (rustix::fs::fstat(a), rustix::fs::fstat(b)) {
        (Ok(sa), Ok(sb)) => sa.st_dev == sb.st_dev && sa.st_ino == sb.st_ino,
        _ => false,
    }
}

/// Verified identity and change time of the exact `std::fs::File`
/// descriptor attached to a `Body::File` response. Consumed by the static
/// cache lookup to skip a redundant `fstat` on the already-verified fd.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VerifiedFileId {
    pub size: u64,
    pub mtime_secs: u64,
    pub mtime_nanos: u32,
    pub inode: u64,
    pub device: u64,
    pub ctime_secs: i64,
    pub ctime_nanos: u32,
}

impl VerifiedFileId {
    fn from_resolved(resolved: &ResolvedFile) -> Self {
        let dur = resolved
            .mtime
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap_or_default();
        Self {
            size: resolved.len,
            mtime_secs: dur.as_secs(),
            mtime_nanos: dur.subsec_nanos(),
            inode: resolved.inode,
            device: resolved.dev,
            ctime_secs: resolved.ctime.0,
            ctime_nanos: resolved.ctime.1,
        }
    }
}

/// Metadata about a resolved, openable regular file.
struct ResolvedFile {
    /// Absolute path on disk (doc_root joined with the cleaned request path).
    path: Arc<Path>,
    len: u64,
    mtime: SystemTime,
    /// `st_ino` of the resolved file; used for the INode component of the ETag.
    inode: u64,
    dev: u64,
    ctime: (i64, u32),
    /// Canonical path of the exact fd opened during resolution. This is used by
    /// `accessDenyDir` and the transport; `path` remains the lexical identity for
    /// URI-derived metadata and resolve-memo revalidation.
    resolved_path: Arc<Path>,
    /// The verified fd from resolution, pinned into the response (`FileBody.file`)
    /// so the transport streams it WITHOUT re-opening by path — one open/close pair
    /// per uncached static serve removed, and for followSymbolLink-off vhosts the
    /// TOCTOU window between verify-by-fd and re-open-by-path disappears entirely
    /// (the served bytes ARE the verified inode). Single-owner: a fresh resolve
    /// carries `Some`; clones (the resolve memo's stored copy) drop to `None`.
    file: Option<std::fs::File>,
}

impl Clone for ResolvedFile {
    fn clone(&self) -> Self {
        ResolvedFile {
            path: Arc::clone(&self.path),
            len: self.len,
            mtime: self.mtime,
            inode: self.inode,
            dev: self.dev,
            ctime: self.ctime,
            resolved_path: Arc::clone(&self.resolved_path),
            file: None,
        }
    }
}

impl ResolvedFile {
    /// Re-open this memoized final target through the same resolver and return
    /// the descriptor only when its fstat identity still matches the memo.
    /// The identity check and selected descriptor are therefore one operation:
    /// an atomic pathname replacement can never pair the memo's validators with
    /// bytes from the replacement inode.
    fn reopen_matching(
        &self,
        root: &RootDir,
        doc_root: &Path,
        allow_symlink: bool,
    ) -> Option<(std::fs::File, Arc<Path>)> {
        let rel = self.path.strip_prefix(doc_root).ok()?.to_string_lossy();
        let (fd, meta, followed_symlink) =
            open_beneath(&root.fd, rel.as_ref(), allow_symlink).ok()?;
        if !meta.is_file()
            || meta.len != self.len
            || meta.inode != self.inode
            || meta.dev != self.dev
            || meta.ctime != self.ctime
            || meta.mtime != self.mtime
        {
            return None;
        }
        let resolved_path = if followed_symlink || self.resolved_path != self.path {
            Arc::<Path>::from(opened_path(root, &fd, &self.path, followed_symlink).ok()?)
        } else {
            Arc::clone(&self.path)
        };
        Some((std::fs::File::from(fd), resolved_path))
    }

    /// Build the ETag for the LiteSpeed `fileETag` bitmask using full mtime precision.
    fn etag(&self, file_etag: u32) -> Option<String> {
        let bits = file_etag & ETAG_ALL;
        if bits == 0 {
            return None;
        }
        use std::fmt::Write as _;

        let mut s = String::with_capacity(64);
        s.push('"');
        let mut first = true;
        let mut separate_part = |s: &mut String| {
            if first {
                first = false;
            } else {
                s.push('-');
            }
        };
        if bits & ETAG_SIZE != 0 {
            separate_part(&mut s);
            write!(s, "{:x}", self.len).unwrap();
        }
        if bits & ETAG_MTIME != 0 {
            separate_part(&mut s);
            let elapsed = match self.mtime.duration_since(UNIX_EPOCH) {
                Ok(elapsed) => elapsed,
                Err(before_epoch) => {
                    s.push('n');
                    before_epoch.duration()
                }
            };
            write!(s, "{:x}.{:x}", elapsed.as_secs(), elapsed.subsec_nanos()).unwrap();
        }
        if bits & ETAG_INODE != 0 {
            separate_part(&mut s);
            write!(s, "{:x}", self.inode).unwrap();
        }
        // Trailing three empty variant markers (compression/charset slots).
        s.push_str(";;;");
        s.push('"');
        Some(s)
    }
}

/// `mime` as a `Content-Type` value, with the configured default charset where
/// [`needs_charset`] applies; an invalid value degrades to the default type.
fn content_type_value(mime: &str, default_charset: Option<&str>) -> HeaderValue {
    if let Some(charset) = default_charset {
        let mut ct = mime.to_string();
        // An explicit `.htaccess` type may already name its charset (#931).
        if needs_charset(&ct) && !ct.to_ascii_lowercase().contains("charset=") {
            ct.push_str("; charset=");
            ct.push_str(charset);
        }
        HeaderValue::from_str(&ct)
    } else {
        HeaderValue::from_str(mime)
    }
    .unwrap_or_else(|_| HeaderValue::from_static(DEFAULT_CONTENT_TYPE))
}

/// Decide whether a charset suffix should be appended to `Content-Type`,
/// mirroring OLS `HttpMime::needCharset`: `text/*` always, plus
/// `application/{javascript,x-javascript,json}` (subtype matched
/// case-insensitively).
fn needs_charset(mime: &str) -> bool {
    let bytes = mime.as_bytes();
    match bytes.first() {
        Some(b't') => mime.starts_with("text/"),
        Some(b'a') => {
            if let Some(sub) = mime.strip_prefix("application/") {
                let sub = sub.to_ascii_lowercase();
                sub.starts_with("x-javascript")
                    || sub.starts_with("javascript")
                    || sub.starts_with("json")
            } else {
                false
            }
        }
        _ => false,
    }
}

/// Request extension selecting the effective static-context default charset.
/// Absence means `addDefaultCharset off`.
#[derive(Clone)]
pub struct DefaultCharsetOverride(pub String);

/// Request extension carrying a per-directory MIME mapping (`.htaccess`
/// `AddType`/`ForceType`) that outranks the server's suffix table for the
/// selected file. `Fixed` applies to the requested file itself; `ByName` maps
/// the basename the resolver selected (a `DirectoryIndex` file) and may decline.
#[derive(Clone)]
pub enum ContentTypeOverride {
    Fixed(String),
    ByName(Arc<dyn Fn(&str) -> Option<String> + Send + Sync>),
}

/// Effective .htaccess validator mask. Index selection may determine the scope.
#[derive(Clone)]
pub enum FileEtagOverride {
    Fixed(u32),
    ByName(Arc<dyn Fn(&str) -> u32 + Send + Sync>),
}

/// Request extension that disables precompressed-sibling selection: a body
/// filter (sub_filter) must see the identity file, not encoded `.br`/`.gz` bytes.
#[derive(Clone, Copy)]
pub struct NoPrecompressedSibling;

/// A HEAD on a filtered file can need its contents to calculate GET metadata.
/// Keep the opened file version for that calculation, across pathname changes.
#[derive(Clone)]
pub struct HeadFilterFile(pub Arc<std::fs::File>);

/// Response extension: the targets describe a precompressed `.br`/`.gz` sibling
/// substituted for the requested file. A policy layer that refuses the sibling
/// re-serves the request with [`NoPrecompressedSibling`] so the identity file
/// is judged on its own rules instead of inheriting the sibling's refusal.
#[derive(Clone, Copy, Debug)]
pub struct PrecompressedSiblingSelected;

/// Canonical filesystem target selected by the static resolver. The pipeline
/// consumes this response extension for `accessDenyDir` parity.
#[derive(Clone, Debug)]
pub struct ResolvedTargetPath(pub PathBuf);

/// Lexical filesystem target selected by the static resolver before symlink
/// resolution. This extension is present only when it differs from
/// [`ResolvedTargetPath`], keeping the common static path allocation-free while
/// preserving the declared filename for script-handler and `<Files>` policy.
#[derive(Clone, Debug)]
pub struct LexicalTargetPath(pub PathBuf);

/// Request extension that overrides the document root the [`StaticFiles`] handler
/// resolves against, for a static `<context>` whose `location` differs from the
/// vhost docroot (LiteSpeed parity — e.g. a hybrid-docroot context). Set by the
/// pipeline before dispatch; absent ⇒ the vhost docroot is used as before.
/// The second field is the context URI: like OLS `translate()`, the part of the path
/// after it is what resolves under the location (`/assets/x.css` → `<loc>/x.css`).
#[derive(Clone)]
pub struct DocRootOverride(pub std::path::PathBuf, pub String);

/// The docroot-relative path a static context `location` maps `rel` to: `rel` with the
/// context URI's leading components removed. A URI that is not a component prefix
/// (a regex context) keeps the full path, which is still confined under the location.
pub fn context_relative_path<'a>(rel: &'a Path, context_uri: &str) -> &'a Path {
    rel.strip_prefix(context_uri.trim_matches('/'))
        .unwrap_or(rel)
}

/// Request extension that overrides the directory-index file list for this
/// request, after `.htaccess` `DirectoryIndex` resolution.
#[derive(Clone)]
pub struct IndexFilesOverride(pub Vec<String>);

/// Borrowed HTTP fields used by static serving without owning a request body.
#[derive(Clone, Copy)]
pub struct StaticRequestHead<'a> {
    method: &'a Method,
    uri: &'a http::Uri,
    headers: &'a http::HeaderMap,
}

impl<'a> StaticRequestHead<'a> {
    pub fn new(method: &'a Method, uri: &'a http::Uri, headers: &'a http::HeaderMap) -> Self {
        Self {
            method,
            uri,
            headers,
        }
    }

    fn method(&self) -> &Method {
        self.method
    }

    fn uri(&self) -> &http::Uri {
        self.uri
    }

    fn headers(&self) -> &http::HeaderMap {
        self.headers
    }
}

/// Trusted pipeline overrides kept separate from the borrowed wire head. A body
/// filter can suppress ranges without cloning and editing the inbound headers.
#[derive(Clone, Copy, Default)]
pub struct StaticRequestOverrides<'a> {
    pub doc_root: Option<(&'a Path, &'a str)>,
    pub index_files: Option<&'a [String]>,
    pub default_charset: Option<&'a str>,
    pub content_type: Option<&'a ContentTypeOverride>,
    pub file_etag: Option<&'a FileEtagOverride>,
    pub no_precompressed_sibling: bool,
    pub ignore_range: bool,
}

impl StaticFiles {
    /// Serve a request while leaving its head available to the caller after
    /// dispatch.  The main pipeline uses this for post-dispatch authorization
    /// and ErrorDocument policy without cloning the complete header map on
    /// every successful static response.
    pub async fn handle_borrowed(
        &self,
        ctx: &mut ReqCtx,
        req: &mut Request<hj_core::IncomingBody>,
    ) -> Result<Response<Body>, HandlerError> {
        self.handle_head(
            ctx,
            StaticRequestHead::new(req.method(), req.uri(), req.headers()),
            StaticRequestOverrides {
                doc_root: req
                    .extensions()
                    .get::<DocRootOverride>()
                    .map(|o| (o.0.as_path(), o.1.as_str())),
                index_files: req
                    .extensions()
                    .get::<IndexFilesOverride>()
                    .map(|o| o.0.as_slice()),
                default_charset: req
                    .extensions()
                    .get::<DefaultCharsetOverride>()
                    .map(|o| o.0.as_str()),
                content_type: req.extensions().get::<ContentTypeOverride>(),
                file_etag: req.extensions().get::<FileEtagOverride>(),
                no_precompressed_sibling: req
                    .extensions()
                    .get::<NoPrecompressedSibling>()
                    .is_some(),
                ignore_range: false,
            },
        )
        .await
    }

    /// Serve an immutable request head with explicit trusted pipeline overrides.
    pub async fn handle_head(
        &self,
        ctx: &ReqCtx,
        req: StaticRequestHead<'_>,
        overrides: StaticRequestOverrides<'_>,
    ) -> Result<Response<Body>, HandlerError> {
        // Only GET/HEAD are servable as static content. Anything else is the
        // pipeline's concern (e.g. POST to a script handler); we 405 here so a
        // mistaken static route doesn't silently swallow the method. The 405 is
        // decided AFTER resolution (#948): a path that does not exist (or is
        // denied) answers 404/403 for every method, as LSWS does, so its
        // ErrorDocument runs.
        let is_head = req.method() == Method::HEAD;
        let method_not_allowed = !is_head && req.method() != Method::GET;

        // A static <context> with a `location` differing from the vhost docroot
        // pins it here via the DocRootOverride extension (set by the pipeline);
        // otherwise resolve against the vhost docroot.
        let doc_root_override = overrides.doc_root;
        let doc_root: &Path = match doc_root_override {
            Some((root, _)) => root,
            None => &ctx.vhost.doc_root,
        };
        let allow_symlink = ctx.vhost.allow_symbol_link;

        // Decode and clean the request path into doc_root-relative components.
        let mut rel = clean_request_path(req.uri().path()).ok_or(HandlerError::Forbidden)?;
        if let Some((_, uri)) = doc_root_override {
            rel = context_relative_path(&rel, uri).to_path_buf();
        }
        let wants_dir = path_names_directory(req.uri().path());

        // Resolve to a concrete regular file (handling directory -> index).
        // Borrow the index list (lives as long as `ctx`) instead of cloning the Vec<String>
        // on every static request — resolve_cached takes a slice.
        let index_files: &[String] = match overrides.index_files {
            Some(index) => index,
            None if ctx.vhost.index_files.is_empty() => &ctx.server.index_files,
            None => &ctx.vhost.index_files,
        };

        // Only compute the canonical fd path when an accessDenyDir rule could ask
        // for it (#285): with no deny rules the per-resolve /proc readlink is pure
        // waste on the uncached static path.
        let want_resolved = !ctx.server.security.access_deny_dir.is_empty();
        let root = self
            .open_root(&doc_root)
            .map_err(|_| HandlerError::NotFound)?;
        let mut resolved = match self.resolve_cached(
            &root,
            &doc_root,
            &rel,
            wants_dir,
            index_files,
            allow_symlink,
            want_resolved,
            ctx.vhost.autoindex && !method_not_allowed,
        )? {
            Resolved::File(_) | Resolved::DirectorySlash(_) if method_not_allowed => {
                let mut resp =
                    hj_core::text_response(StatusCode::METHOD_NOT_ALLOWED, "method not allowed");
                resp.headers_mut()
                    .insert(http::header::ALLOW, HeaderValue::from_static("GET, HEAD"));
                return Ok(resp);
            }
            Resolved::File(f) => f,
            // DirectorySlash: the request maps to an existing directory but has
            // no trailing slash → 301 to the canonical slashed URL (Apache
            // mod_dir / LiteSpeed redirectDir). Done across the board so a bare
            // /dir never serves un-canonicalized or, behind a front-controller
            // `!-d` rule, gets routed into the app and 404s.
            Resolved::DirectorySlash(path) => {
                return Ok(with_resolved_target(
                    directory_slash_redirect(req.uri()),
                    path,
                ));
            }
        };
        // Static response headers are formatted once per file version / extension
        // and cached, then cloned per request — byte-identical to building them
        // inline. Content-Type depends on the extension; ETag / Last-Modified /
        // Content-Length on the file version. (AddDefaultCharset handling lives in
        // `content_type_for`; the deployed config is `addDefaultCharset off`.)
        let ext = resolved
            .path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("");
        let default_charset = overrides.default_charset;
        let mime_override = match overrides.content_type {
            None => None,
            Some(ContentTypeOverride::Fixed(mime)) => Some(mime.clone()),
            Some(ContentTypeOverride::ByName(map)) => resolved
                .path
                .file_name()
                .and_then(|name| name.to_str())
                .and_then(|name| map(name)),
        };
        let content_type = match mime_override {
            Some(mime) => content_type_value(&mime, default_charset),
            None => self.content_type_for(ctx, ext, default_charset),
        };
        let fallback_etag = ctx.server.tuning.file_etag;
        let file_etag = match overrides.file_etag {
            None => fallback_etag,
            Some(FileEtagOverride::Fixed(mask)) => *mask,
            Some(FileEtagOverride::ByName(map)) => resolved
                .path
                .file_name()
                .and_then(|name| name.to_str())
                .map_or(fallback_etag, |name| map(name)),
        };

        // (Tier 2) Precompressed sibling serving (nginx gzip_static/brotli_static
        // parity): when the client accepts zstd/br/gzip and a `.zst`/`.br`/`.gz`
        // sibling exists, serve it with Content-Encoding instead of letting the
        // compress transform re-encode per request. Resolve the sibling through
        // the same confined/nonblocking opener as the primary, and carry that
        // exact resolved path + pinned descriptor into the response. The
        // ETag/length describe the sibling bytes and `Vary: Accept-Encoding`
        // marks the variant for caches. Ranged requests skip the swap (they
        // operate on the primary's bytes).
        let mut content_encoding: Option<Encoding> = None;
        // HEAD ignores Range (RFC 9110 §14.2), so it describes the GET's sibling (#789).
        if (is_head || overrides.ignore_range || !req.headers().contains_key(RANGE))
            && !overrides.no_precompressed_sibling
        {
            let accepted = if self.cf_send_zstd && ctx.trusted_proxy {
                AcceptEncoding::parse("zstd")
            } else {
                AcceptEncoding::parse(
                    hj_compress::combined_accept_encoding(req.headers())
                        .as_deref()
                        .unwrap_or_default(),
                )
            };
            let tuning = &ctx.server.tuning;
            let accepts_zstd = tuning.enable_zstd && accepted.accepts(Encoding::Zstd);
            let accepts_br = tuning.enable_brotli && accepted.accepts(Encoding::Brotli);
            let accepts_gz = tuning.enable_gzip && accepted.accepts(Encoding::Gzip);
            if accepts_zstd || accepts_br || accepts_gz {
                let now = Instant::now();
                let now_ns = self.hdr.now_ns(now);
                let mut sib_h = rustc_hash::FxHasher::default();
                doc_root.hash(&mut sib_h);
                resolved.path.hash(&mut sib_h);
                allow_symlink.hash(&mut sib_h);
                let sib_key = sib_h.finish();
                let (cached_mask, stale_entry_mask) = match self.hdr.siblings.get(&sib_key) {
                    Some(e)
                        if e.doc_root == doc_root
                            && e.path.as_path() == resolved.path.as_ref()
                            && e.allow_symlink == allow_symlink =>
                    {
                        if now_ns < e.expires_ns.load(Ordering::Acquire) {
                            (Some(e.mask), None)
                        } else {
                            (None, Some(e.mask))
                        }
                    }
                    _ => (None, None),
                };
                let mut mask = cached_mask.unwrap_or(0);
                let mut mask_dirty = false;
                let mut primary_path: Option<Arc<Path>> = None;
                for (enc, ext_suffix, probed_bit, present_bit, wanted) in [
                    (
                        Encoding::Zstd,
                        ".zst",
                        SIBLING_ZST_PROBED,
                        SIBLING_ZST_PRESENT,
                        accepts_zstd,
                    ),
                    (
                        Encoding::Brotli,
                        ".br",
                        SIBLING_BR_PROBED,
                        SIBLING_BR_PRESENT,
                        accepts_br,
                    ),
                    (
                        Encoding::Gzip,
                        ".gz",
                        SIBLING_GZ_PROBED,
                        SIBLING_GZ_PRESENT,
                        accepts_gz,
                    ),
                ] {
                    if !wanted {
                        continue;
                    }
                    if (mask & probed_bit) != 0 && (mask & present_bit) == 0 {
                        continue;
                    }
                    if let Some(sibling) = resolve_precompressed_sibling(
                        &root,
                        &doc_root,
                        &resolved.path,
                        ext_suffix,
                        allow_symlink,
                        want_resolved,
                    ) {
                        if (mask & (probed_bit | present_bit)) != (probed_bit | present_bit) {
                            mask |= probed_bit | present_bit;
                            mask_dirty = true;
                        }
                        // Always capture the primary path before swapping `resolved`
                        // to the sibling, even if the sibling bit was already cached (#1299).
                        primary_path.get_or_insert_with(|| resolved.path.clone());
                        // Judged only once a sibling exists: a `no-gzip` request gets identity.
                        if hj_compress::no_gzip(ctx) {
                            break;
                        }
                        content_encoding = Some(enc);
                        resolved = sibling;
                        break;
                    } else if (mask & probed_bit) == 0 || (mask & present_bit) != 0 {
                        mask = (mask | probed_bit) & !present_bit;
                        mask_dirty = true;
                    }
                }
                if mask_dirty {
                    let deadline = self.hdr.deadline_ns(now, RESOLVE_TTL);
                    let refreshed_in_place = stale_entry_mask == Some(mask)
                        && self.hdr.siblings.get(&sib_key).is_some_and(|e| {
                            if e.mask == mask
                                && e.doc_root == doc_root
                                && e.allow_symlink == allow_symlink
                            {
                                e.expires_ns.store(deadline, Ordering::Release);
                                true
                            } else {
                                false
                            }
                        });
                    if !refreshed_in_place {
                        let stored_path = primary_path
                            .unwrap_or_else(|| Arc::clone(&resolved.path))
                            .to_path_buf();
                        admit(
                            &self.hdr.siblings,
                            &self.hdr.siblings_count,
                            &self.hdr.evicting,
                            &self.hdr.evict_cursor,
                            RESOLVE_CACHE_CAP,
                            sib_key,
                            SiblingEntry {
                                doc_root: doc_root.to_path_buf(),
                                path: stored_path,
                                allow_symlink,
                                mask,
                                expires_ns: AtomicU64::new(deadline),
                            },
                        );
                    }
                }
            }
        }
        drop(root);
        // These must be captured after precompressed selection: every response
        // extension and FileBody path has to identify the representation whose
        // metadata and pinned descriptor are being returned. Retain the lexical
        // target only when canonicalization changed it (normally a symlink), so
        // ordinary static responses pay no additional PathBuf allocation.
        let lexical_target =
            (resolved.path != resolved.resolved_path).then(|| resolved.path.to_path_buf());
        let resolved_target = resolved.resolved_path.to_path_buf();

        // The selected validator mask is part of the metadata cache key.
        let meta = self.meta_for(
            MetaKey {
                inode: resolved.inode,
                len: resolved.len,
                mtime: resolved.mtime,
                file_etag,
            },
            &resolved,
        );
        let etag_str = meta.etag.as_ref().and_then(|h| h.to_str().ok());
        // RFC 9110 §8.8.2.1: Last-Modified must not be later than the response
        // Date, so a future mtime is reported as the request time (Apache
        // `ap_set_last_modified`). Only that rare case formats per request; the
        // cached per-version value stays the plain mtime.
        let now = ctx.request_time;
        let clamped_last_modified;
        let last_modified = if resolved.mtime > now {
            clamped_last_modified = http_date_header(now);
            clamped_last_modified.as_ref()
        } else {
            meta.last_modified.as_ref()
        };

        let range = if !is_head && !overrides.ignore_range {
            req.headers()
                .get(RANGE)
                .filter(|_| {
                    req.headers()
                        .get(IF_RANGE)
                        .is_none_or(|ir| if_range_matches(ir, etag_str, resolved.mtime, now))
                })
                .map(|value| parse_ranges(value.as_bytes(), resolved.len))
        } else {
            None
        };

        let conditional = req.headers().contains_key(IF_MATCH)
            || req.headers().contains_key(IF_NONE_MATCH)
            || req.headers().contains_key(IF_MODIFIED_SINCE)
            || req.headers().contains_key(IF_UNMODIFIED_SINCE);
        let conditions = StaticPreconditions {
            mtime: resolved.mtime,
        };
        let full_representation = matches!(range, None | Some(RangeOutcome::Ignore));
        let defer = conditional && self.egress_conditions && full_representation;
        if conditional
            && !defer
            && let Some(status) =
                conditions.status(req.headers(), etag_str, last_modified.is_some(), now)
        {
            let mut resp = Response::new(Body::Empty);
            *resp.status_mut() = status;
            let h = resp.headers_mut();
            if status == StatusCode::PRECONDITION_FAILED {
                h.insert(CONTENT_LENGTH, HeaderValue::from_static("0"));
            } else {
                if let Some(enc) = content_encoding {
                    h.insert(CONTENT_ENCODING, HeaderValue::from_static(enc.token()));
                    h.insert(VARY, HeaderValue::from_static("Accept-Encoding"));
                } else {
                    h.insert(ACCEPT_RANGES, HeaderValue::from_static("bytes"));
                }
                if let Some(e) = &meta.etag {
                    h.insert(ETAG, e.clone());
                }
                if let Some(lm) = last_modified {
                    h.insert(LAST_MODIFIED, lm.clone());
                }
                h.insert(CONTENT_TYPE, content_type.clone());
            }
            return Ok(with_file_targets(
                resp,
                resolved_target,
                lexical_target,
                content_encoding.is_some(),
            ));
        }

        if let Some(range) = range {
            match range {
                RangeOutcome::Single(start, end) => {
                    let verified_id = if !is_head && resolved.file.is_some() {
                        Some(VerifiedFileId::from_resolved(&resolved))
                    } else {
                        None
                    };
                    let body = if is_head {
                        Body::Empty
                    } else {
                        Body::File(FileBody {
                            path: resolved_target.clone(),
                            file: resolved.file.take(),
                            len: resolved.len,
                            range: Some((start, end)),
                            cached: None,
                        })
                    };
                    let mut resp = Response::new(body);
                    if let Some(id) = verified_id {
                        resp.extensions_mut().insert(id);
                    }
                    *resp.status_mut() = StatusCode::PARTIAL_CONTENT;
                    let h = resp.headers_mut();
                    h.insert(CONTENT_TYPE, content_type.clone());
                    h.insert(ACCEPT_RANGES, HeaderValue::from_static("bytes"));
                    if let Some(ref e) = meta.etag {
                        h.insert(ETAG, e.clone());
                    }
                    if let Some(lm) = last_modified {
                        h.insert(LAST_MODIFIED, lm.clone());
                    }
                    let clen = end - start + 1;
                    insert_static(h, CONTENT_LENGTH, &clen.to_string());
                    insert_static(
                        h,
                        CONTENT_RANGE,
                        &format!("bytes {}-{}/{}", start, end, resolved.len),
                    );
                    return Ok(with_file_targets(
                        resp,
                        resolved_target,
                        lexical_target,
                        content_encoding.is_some(),
                    ));
                }
                RangeOutcome::Unsatisfiable => {
                    let mut resp = hj_core::text_response(
                        StatusCode::RANGE_NOT_SATISFIABLE,
                        "requested range not satisfiable",
                    );
                    let h = resp.headers_mut();
                    insert_static(h, CONTENT_RANGE, &format!("bytes */{}", resolved.len));
                    h.insert(ACCEPT_RANGES, HeaderValue::from_static("bytes"));
                    return Ok(with_file_targets(
                        resp,
                        resolved_target,
                        lexical_target,
                        content_encoding.is_some(),
                    ));
                }
                RangeOutcome::Multi(ranges) => {
                    let total: u64 = ranges.iter().map(|(s, e)| e - s + 1).sum();
                    let content_type_str =
                        content_type.to_str().unwrap_or("application/octet-stream");
                    let boundary = multipart_boundary();
                    if total <= MAX_MULTIPART_PART_BYTES
                        && let Some((body, wire_len)) = materialize_multipart(
                            &boundary,
                            content_type_str,
                            resolved.len,
                            &ranges,
                            resolved.file.as_ref(),
                            is_head,
                        )
                        .await
                    {
                        let mut resp = Response::new(body);
                        *resp.status_mut() = StatusCode::PARTIAL_CONTENT;
                        let h = resp.headers_mut();
                        insert_static(
                            h,
                            CONTENT_TYPE,
                            &format!("multipart/byteranges; boundary={boundary}"),
                        );
                        h.insert(ACCEPT_RANGES, HeaderValue::from_static("bytes"));
                        if let Some(ref e) = meta.etag {
                            h.insert(ETAG, e.clone());
                        }
                        if let Some(lm) = last_modified {
                            h.insert(LAST_MODIFIED, lm.clone());
                        }
                        insert_static(h, CONTENT_LENGTH, &wire_len.to_string());
                        return Ok(with_file_targets(
                            resp,
                            resolved_target,
                            lexical_target,
                            content_encoding.is_some(),
                        ));
                    }
                    // Over the materialization cap (or a failed part read): ignore
                    // Range and serve the full entity below — always RFC-permitted.
                }
                // Unparseable: ignore Range, serve full entity.
                RangeOutcome::Ignore => {}
            }
        }

        // ---- Full 200 response -------------------------------------------
        // (#504) The descriptor selected by the confined resolver remains attached to
        // the body. Every transport consumes it before considering `path`, so
        // followSymbolLink=off keeps its resolve-to-serve guarantee without a
        // request-sized allocation for the whole file.
        let verified_id = if !is_head && resolved.file.is_some() {
            Some(VerifiedFileId::from_resolved(&resolved))
        } else {
            None
        };
        let body = if is_head {
            Body::Empty
        } else {
            Body::File(FileBody {
                path: resolved_target.clone(),
                file: resolved.file.take(),
                len: resolved.len,
                range: None,
                cached: None,
            })
        };
        let mut resp = Response::new(body);
        if let Some(id) = verified_id {
            resp.extensions_mut().insert(id);
        }
        *resp.status_mut() = StatusCode::OK;
        let h = resp.headers_mut();
        h.insert(CONTENT_TYPE, content_type.clone());
        if let Some(enc) = content_encoding {
            h.insert(CONTENT_ENCODING, HeaderValue::from_static(enc.token()));
            h.insert(VARY, HeaderValue::from_static("Accept-Encoding"));
        }
        h.insert(CONTENT_LENGTH, meta.content_length.clone());
        if let Some(lm) = last_modified {
            h.insert(LAST_MODIFIED, lm.clone());
        }
        // A Range request is served from the primary's identity bytes, so a sibling
        // must not invite a resume of its encoded bytes (as the compress transform
        // drops it for the same reason).
        if content_encoding.is_none() {
            h.insert(ACCEPT_RANGES, HeaderValue::from_static("bytes"));
        }
        if let Some(ref e) = meta.etag {
            h.insert(ETAG, e.clone());
        }
        if conditional && self.egress_conditions {
            // A multipart request can also fall back to a complete response.
            resp.extensions_mut().insert(conditions);
        }
        if is_head && content_encoding.is_none() {
            if overrides.no_precompressed_sibling
                && let Some(file) = resolved.file.take()
            {
                resp.extensions_mut().insert(HeadFilterFile(Arc::new(file)));
            }
            resp.extensions_mut()
                .insert(hj_compress::StaticIdentityLength(resolved.len));
        }
        Ok(with_file_targets(
            resp,
            resolved_target,
            lexical_target,
            content_encoding.is_some(),
        ))
    }
}

#[async_trait]
impl Handler for StaticFiles {
    async fn handle(
        &self,
        ctx: &mut ReqCtx,
        mut req: Request<hj_core::IncomingBody>,
    ) -> Result<Response<Body>, HandlerError> {
        self.handle_borrowed(ctx, &mut req).await
    }
}

fn with_resolved_target(mut resp: Response<Body>, path: PathBuf) -> Response<Body> {
    resp.extensions_mut().insert(ResolvedTargetPath(path));
    resp
}

fn with_file_targets(
    mut resp: Response<Body>,
    resolved: PathBuf,
    lexical: Option<PathBuf>,
    sibling: bool,
) -> Response<Body> {
    resp.extensions_mut().insert(ResolvedTargetPath(resolved));
    if let Some(path) = lexical {
        resp.extensions_mut().insert(LexicalTargetPath(path));
    }
    if sibling {
        resp.extensions_mut().insert(PrecompressedSiblingSelected);
    }
    resp
}

/// Insert a header from a runtime string, ignoring invalid values (which can
/// only arise from corrupt config / paths, never from the literals above).
fn insert_static(headers: &mut http::HeaderMap, name: http::header::HeaderName, value: &str) {
    if let Ok(v) = HeaderValue::from_str(value) {
        headers.insert(name, v);
    }
}

/// Percent-decode and lexically clean a URL path into a sequence of safe,
/// doc_root-relative components.
///
/// Returns `None` if the path tries to escape the root (a `..` that would pop
/// above the top, or a NUL byte). An empty result (root request) is `Some` of
/// an empty `PathBuf`.
/// Whether the DECODED request path ends in `/`. The raw `ends_with('/')` missed
/// `/x.bak%2F`, which the access checks see as `/x.bak/` while the file was still
/// served (#697).
fn path_names_directory(uri_path: &str) -> bool {
    if uri_path.ends_with('/') {
        return true;
    }
    uri_path.contains('%') && hj_core::percent_decode(uri_path).is_some_and(|d| d.ends_with(b"/"))
}

fn clean_request_path(uri_path: &str) -> Option<PathBuf> {
    let decoded = hj_core::percent_decode_cow(uri_path)?;
    // Reject embedded NULs outright.
    if decoded.as_bytes().contains(&0) {
        return None;
    }
    let s: &str = decoded.as_ref();

    // Fast path: clean relative path with no `.`, `..`, or repeated/trailing `/`
    // (the overwhelming majority of static URLs) needs a single PathBuf allocation.
    let trimmed = s.trim_start_matches('/');
    if !trimmed.is_empty()
        && !trimmed.ends_with('/')
        && !trimmed.contains("//")
        && trimmed.split('/').all(|seg| seg != "." && seg != "..")
    {
        return Some(PathBuf::from(trimmed));
    }

    let mut out: Vec<&str> = Vec::new();
    for seg in s.split('/') {
        match seg {
            "" | "." => continue,
            ".." => {
                // Escape attempt if there is nothing to pop.
                out.pop()?;
            }
            other => {
                out.push(other);
            }
        }
    }

    let mut pb = PathBuf::with_capacity(trimmed.len());
    for seg in out {
        pb.push(seg);
    }
    Some(pb)
}

/// Outcome of resolving a request path beneath the doc root.
enum Resolved {
    /// A concrete regular file to serve.
    File(ResolvedFile),
    /// The path is an existing directory requested WITHOUT a trailing slash.
    /// The caller must 301-redirect to the same path with `/` appended
    /// (DirectorySlash); index resolution happens on the slashed re-request.
    DirectorySlash(PathBuf),
}

/// Open `rel` beneath `doc_root` safely and resolve directories to an index
/// file. Returns a concrete regular file, a [`Resolved::DirectorySlash`] signal
/// for a slashless directory, or an appropriate [`HandlerError`].
fn resolve_file(
    root: &RootDir,
    doc_root: &Path,
    rel: &Path,
    wants_dir: bool,
    index_files: &[String],
    allow_symlink: bool,
    want_resolved: bool,
    allow_listing: bool,
) -> Result<Resolved, HandlerError> {
    let root_fd = &root.fd;
    let rel_str = rel.to_string_lossy();
    let rel_open = if rel_str.is_empty() {
        "."
    } else {
        rel_str.as_ref()
    };

    // First, stat the target itself (whether file or directory).
    let (fd, stat, followed_symlink) = match open_beneath(root_fd, rel_open, allow_symlink) {
        Ok(pair) => pair,
        Err(e) => return Err(map_open_err(e)),
    };

    if stat.is_dir() {
        // DirectorySlash (Apache mod_dir / OLS `redirectDir`): a directory
        // requested WITHOUT a trailing slash gets a 301 to add the slash, so
        // the index file and any relative links resolve against the canonical
        // `/dir/` URL. We signal it to the caller (which owns redirect
        // building) rather than serving the index off the bare path — serving
        // it un-canonicalized leaves relative links broken and, when a
        // front-controller `!-d` rule sits in front, lets the bare path fall
        // into the app and 404.
        if !wants_dir {
            let lexical = doc_root.join(rel);
            let resolved = if want_resolved || followed_symlink {
                opened_path(root, &fd, &lexical, followed_symlink).map_err(map_open_err)?
            } else {
                // No deny rules and no symlink traversal => no canonical-path
                // consumer; the lexical join is only a redirect-building hint.
                lexical
            };
            return Ok(Resolved::DirectorySlash(resolved));
        }
        // With the trailing slash: serve an index file if one exists; otherwise
        // 404 (no autoindex). This matches OLS `HttpReq` directory handling:
        // with a trailing slash, no index found, and autoindex off, it returns
        // SC_404 (NOT 403). 403 is reserved for EACCES on open/stat, which
        // `map_open_err` already produces.
        for idx in index_files {
            if !safe_index_name(idx) {
                // (#244) Fail closed: skip the entry entirely, never open it.
                continue;
            }
            let child_rel = if rel_str.is_empty() {
                idx.clone()
            } else {
                format!("{}/{}", rel_str.trim_end_matches('/'), idx)
            };
            if let Ok((cfd, cstat, followed_symlink)) =
                open_beneath(root_fd, &child_rel, allow_symlink)
            {
                if cstat.is_file() {
                    let abs: Arc<Path> = doc_root.join(&child_rel).into();
                    let resolved_path = if want_resolved || followed_symlink {
                        Arc::<Path>::from(
                            opened_path(root, &cfd, &abs, followed_symlink)
                                .map_err(map_open_err)?,
                        )
                    } else {
                        // No deny rule or symlink traversal needs a canonical
                        // policy target. Transports still consume the pinned fd.
                        Arc::clone(&abs)
                    };
                    return Ok(Resolved::File(ResolvedFile {
                        path: abs,
                        len: cstat.len,
                        mtime: cstat.mtime,
                        inode: cstat.inode,
                        dev: cstat.dev,
                        ctime: cstat.ctime,
                        resolved_path,
                        file: Some(std::fs::File::from(cfd)),
                    }));
                }
            }
        }
        // Carry the selected inode only for vhosts that can use a listing.
        // A later pathname lookup would bypass the resolver's confinement.
        if allow_listing {
            let lexical = doc_root.join(rel);
            let resolved_path =
                opened_path(root, &fd, &lexical, followed_symlink).map_err(map_open_err)?;
            return Err(HandlerError::DirectoryListing(Box::new(
                hj_core::DirectoryListingTarget {
                    directory: std::fs::File::from(fd),
                    lexical_path: (lexical != resolved_path).then_some(lexical),
                    resolved_path,
                },
            )));
        }
        return Err(HandlerError::DirWithoutIndex);
    }

    if !stat.is_file() {
        // Special file (socket, device, fifo): refuse.
        return Err(HandlerError::Forbidden);
    }
    // `/file.ext/` is path info on a static file: 404 like OLS, or a `$`-anchored
    // `.htaccess` deny (`\.bak$ - [F]`) is bypassed by appending a slash.
    if wants_dir {
        return Err(HandlerError::NotFound);
    }

    let abs: Arc<Path> = doc_root.join(rel).into();
    let resolved_path = if want_resolved || followed_symlink {
        Arc::<Path>::from(opened_path(root, &fd, &abs, followed_symlink).map_err(map_open_err)?)
    } else {
        // See above: without accessDenyDir or symlink traversal, no policy
        // consumer needs the canonical form.
        Arc::clone(&abs)
    };
    Ok(Resolved::File(ResolvedFile {
        path: abs,
        len: stat.len,
        mtime: stat.mtime,
        inode: stat.inode,
        dev: stat.dev,
        ctime: stat.ctime,
        resolved_path,
        file: Some(std::fs::File::from(fd)),
    }))
}

/// The canonical path of `fd`, opened as `lexical`. When neither the docroot nor
/// the beneath-root walk crossed a symlink, the normalized lexical form IS the
/// path the kernel would report, so the `/proc/self/fd` readlink is skipped.
fn opened_path(
    root: &RootDir,
    fd: &OwnedFd,
    lexical: &Path,
    followed_symlink: bool,
) -> io::Result<PathBuf> {
    if root.symlink_free
        && !followed_symlink
        && let Some(path) = symlink_free_candidate(lexical)
    {
        return Ok(path);
    }
    resolved_fd_path(fd, lexical)
}

/// The normalized form of an absolute path with no `..` component (separators
/// collapsed, `.` dropped), or `None` when only a resolving walk can name its
/// canonical target. Opened without crossing a symlink, such a path's normalized
/// form is the canonical path of the opened inode.
pub fn symlink_free_candidate(path: &Path) -> Option<PathBuf> {
    use std::path::Component;
    let mut out = PathBuf::new();
    for c in path.components() {
        match c {
            Component::RootDir => out.push("/"),
            Component::Normal(seg) => out.push(seg),
            Component::CurDir => {}
            Component::ParentDir | Component::Prefix(_) => return None,
        }
    }
    path.is_absolute().then_some(out)
}

fn resolved_fd_path(fd: &OwnedFd, _lexical: &Path) -> io::Result<PathBuf> {
    let proc_path = PathBuf::from(format!("/proc/self/fd/{}", fd.as_raw_fd()));
    // The response serves this pinned descriptor, so policy must classify that
    // exact inode. Falling back to canonicalizing `lexical` would race a pathname
    // replacement and could describe a different file. This Linux-only server
    // fails closed if procfs cannot identify the opened target.
    std::fs::read_link(proc_path)
}

/// Resolve a precompressed sibling with the same path and file-type guarantees
/// as the primary request target. A missing or unusable representation is just
/// a candidate miss, allowing the caller to try the next accepted encoding.
fn resolve_precompressed_sibling(
    root: &RootDir,
    doc_root: &Path,
    primary_path: &Path,
    suffix: &str,
    allow_symlink: bool,
    want_resolved: bool,
) -> Option<ResolvedFile> {
    let mut sibling_os = primary_path.as_os_str().to_os_string();
    sibling_os.push(suffix);
    let sibling: Arc<Path> = PathBuf::from(sibling_os).into();
    let rel = sibling.strip_prefix(doc_root).ok()?;
    let rel = rel.to_string_lossy();
    let (fd, stat, followed_symlink) = open_beneath(&root.fd, rel.as_ref(), allow_symlink).ok()?;
    if !stat.is_file() {
        return None;
    }
    let resolved_path = if want_resolved || followed_symlink {
        Arc::<Path>::from(opened_path(root, &fd, &sibling, followed_symlink).ok()?)
    } else {
        Arc::clone(&sibling)
    };
    Some(ResolvedFile {
        path: sibling,
        len: stat.len,
        mtime: stat.mtime,
        inode: stat.inode,
        dev: stat.dev,
        ctime: stat.ctime,
        resolved_path,
        file: Some(std::fs::File::from(fd)),
    })
}

/// Build the DirectorySlash 301: the request path with a trailing `/` appended,
/// preserving the query string. The `Location` is path-absolute (resolved by the
/// client against the request origin) — robust behind Cloudflare and free of any
/// scheme/host guessing. Mirrors Apache mod_dir DirectorySlash / OLS redirectDir.
fn directory_slash_redirect(uri: &http::Uri) -> Response<Body> {
    // Build a CANONICAL, same-origin Location from the request path: split on '/', drop empty
    // ("//") and "." segments, resolve ".." by popping, and re-join with single slashes — then a
    // single leading slash and the trailing slash. Normalizing (not just trimming leading slashes,
    // the old behavior) gives a canonical Location free of redundant `//`/`.`/`..` segments, and
    // the single leading slash means it can never become a protocol-relative `//host` off-origin
    // redirect. Each segment's percent-encoding is preserved VERBATIM (the path came from an
    // already-parsed URI, so no decode/re-encode hazard). We split on BOTH `/` and `\` because a
    // LITERAL backslash IS passed through by the http/httparse parsers (it is NOT rejected — #93);
    // treating `\` as a path separator stops `/\evil.com` from yielding a `/\evil.com/` Location
    // that WHATWG browsers fold to the off-origin `//evil.com/`. `%5C` stays percent-encoded
    // (same-origin) and is untouched. CR/LF/control chars can't appear and are rejected by
    // `HeaderValue::from_str` below regardless.
    let mut segs: Vec<&str> = Vec::new();
    for seg in uri.path().split(['/', '\\']) {
        match seg {
            "" | "." => continue,
            ".." => {
                segs.pop();
            }
            other => segs.push(other),
        }
    }
    let joined = segs.join("/");
    let mut location =
        String::with_capacity(joined.len() + 3 + uri.query().map_or(0, |q| q.len() + 1));
    location.push('/');
    location.push_str(&joined);
    if !joined.is_empty() {
        location.push('/');
    }
    if let Some(q) = uri.query() {
        location.push('?');
        location.push_str(q);
    }
    let mut resp = Response::new(Body::Empty);
    *resp.status_mut() = StatusCode::MOVED_PERMANENTLY;
    let h = resp.headers_mut();
    // The path/query come from an already-parsed URI, so this is valid; if it
    // somehow is not, fall back to a bare 404 rather than a Location-less 301.
    match HeaderValue::from_str(&location) {
        Ok(v) => {
            h.insert(LOCATION, v);
            h.insert(CONTENT_LENGTH, HeaderValue::from_static("0"));
        }
        Err(e) => {
            // (item 7) A directory-slash redirect we can't encode is a routing bug,
            // not a missing file — surface it instead of silently 404ing.
            tracing::warn!(target: "hj_static", %location, error = %e, "could not build redirect Location; serving 404");
            *resp.status_mut() = StatusCode::NOT_FOUND;
        }
    }
    resp
}

/// Lightweight stat result decoupled from the `rustix`/`std` metadata types.
struct MetaInfo {
    len: u64,
    mtime: SystemTime,
    inode: u64,
    dev: u64,
    ctime: (i64, u32),
    mode_is_dir: bool,
    mode_is_file: bool,
}

impl MetaInfo {
    fn is_dir(&self) -> bool {
        self.mode_is_dir
    }
    fn is_file(&self) -> bool {
        self.mode_is_file
    }
}

const ROOT_OFLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::CLOEXEC);

/// Open the document root as a directory fd.
fn open_dir(path: &Path) -> io::Result<OwnedFd> {
    // CWD-relative open of an absolute path is fine here; this is the root.
    rustix::fs::open(path, ROOT_OFLAGS, Mode::empty()).map_err(io::Error::from)
}

/// Open `rel` beneath `root_fd`, returning the opened fd, its metadata, and
/// whether the permitted-symlink fallback was used.
///
/// Two safety regimes, mirroring LiteSpeed's `followSymbolicLink`:
///
///   - `allow_symlink == false`: use `openat2` with
///     `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS`, so neither `..` nor any symlink
///     can leave the document root. If `openat2` is unavailable on this kernel
///     *or filesystem* (`ENOSYS`/`EOPNOTSUPP` — overlayfs, some FUSE/NFS), we
///     **fail closed** with `ENOENT` rather than degrading to a single
///     `openat(O_NOFOLLOW)`. `O_NOFOLLOW` only rejects a symlink in the *final*
///     component, so an in-docroot intermediate symlink (`/link_to_etc/passwd`)
///     would traverse out of the tree; refusing to serve is the only safe
///     option when the filesystem cannot enforce `RESOLVE_NO_SYMLINKS`.
///   - `allow_symlink == true`: first try the same no-symlink `openat2` fast
///     path. A symlink (`ELOOP`/`EXDEV`) falls back to plain `openat`, which may
///     follow it wherever it points (LiteSpeed semantics), and reports that fact
///     so the caller can retain the canonical fd path for policy. The request
///     path has already been lexically cleaned of `..`; the remaining escape is
///     an intentional in-tree symlink, which the operator opted into.
/// (#244) A `.htaccess` `DirectoryIndex` entry reaches this module verbatim —
/// it is operator/app-controlled config, NOT the lexically-cleaned request
/// path. An entry like `../../../etc/passwd` formatted into `child_rel` would
/// escape the docroot through [`open_beneath`]'s follow-symlink `openat` arm,
/// whose safety rests on the caller having already cleaned `..` away. Reject
/// any index name that is not a safe root-confined relative path.
///
/// Also consumed by the pipeline's PHP dir-index resolver (`suffix_routing`),
/// which joins the same untrusted tokens onto docroot-relative paths — keep
/// both call sites on this one guard so they can never drift apart.
pub fn safe_index_name(idx: &str) -> bool {
    !idx.is_empty() && !idx.starts_with('/') && !idx.split(['/', '\\']).any(|seg| seg == "..")
}

/// Set once `openat2` came back ENOSYS: it is missing, or blocked by a seccomp sandbox
/// (systemd's `RestrictSUIDSGID=` blocks it outright, since its mode argument cannot be
/// inspected). Every later call would fail the same way, so callers skip it.
static OPENAT2_UNAVAILABLE: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Whether this process has found `openat2` unavailable (see [`note_openat2_error`]).
pub fn openat2_unavailable() -> bool {
    OPENAT2_UNAVAILABLE.load(Ordering::Relaxed)
}

/// Record an `openat2` failure; ENOSYS means no later call can succeed either.
pub fn note_openat2_error(error: rustix::io::Errno) {
    if error == rustix::io::Errno::NOSYS && !OPENAT2_UNAVAILABLE.swap(true, Ordering::Relaxed) {
        tracing::warn!(
            "openat2 is unavailable (ENOSYS: a seccomp sandbox such as systemd's \
             RestrictSUIDSGID= blocks it); resolving paths one component at a time"
        );
    }
}

/// `openat2(root, rel, RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` for when the syscall is
/// unavailable: each directory is opened `O_PATH | O_NOFOLLOW` from the descriptor of
/// the one before (search permission, as the kernel walk needs), and the last name
/// with `O_NOFOLLOW`, so a symlink anywhere is refused with ELOOP and a `..` that
/// would leave the root with EXDEV, as those flags refuse them.
fn open_beneath_no_symlinks(
    root_fd: &OwnedFd,
    rel: &str,
    oflags: OFlags,
) -> rustix::io::Result<OwnedFd> {
    use std::os::fd::AsFd;
    let symlink_or = |at: std::os::fd::BorrowedFd<'_>, name: &str, error: rustix::io::Errno| {
        match rustix::fs::statat(at, name, rustix::fs::AtFlags::SYMLINK_NOFOLLOW) {
            Ok(st) if rustix::fs::FileType::from_raw_mode(st.st_mode).is_symlink() => {
                rustix::io::Errno::LOOP
            }
            _ => error,
        }
    };
    if rel.is_empty() {
        return Err(rustix::io::Errno::NOENT);
    }
    if rel.starts_with('/') {
        return Err(rustix::io::Errno::XDEV);
    }
    let mut names = rel
        .split('/')
        .filter(|name| !name.is_empty() && *name != ".")
        .peekable();
    let mut dirs: Vec<OwnedFd> = Vec::new();
    while let Some(name) = names.next() {
        if name == ".." {
            if dirs.pop().is_none() {
                return Err(rustix::io::Errno::XDEV);
            }
            continue;
        }
        let at = dirs.last().map_or(root_fd.as_fd(), |d| d.as_fd());
        if names.peek().is_none() {
            let mut flags = oflags | OFlags::NOFOLLOW;
            if rel.ends_with('/') {
                flags |= OFlags::DIRECTORY;
            }
            return rustix::fs::openat(at, name, flags, Mode::empty()).map_err(|e| {
                if e == rustix::io::Errno::LOOP {
                    e
                } else {
                    symlink_or(at, name, e)
                }
            });
        }
        let path_flags = OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let next = rustix::fs::openat(at, name, path_flags, Mode::empty())
            .map_err(|e| symlink_or(at, name, e))?;
        dirs.push(next);
    }
    let at = dirs.last().map_or(root_fd.as_fd(), |d| d.as_fd());
    rustix::fs::openat(at, ".", oflags, Mode::empty())
}

fn open_beneath(
    root_fd: &OwnedFd,
    rel: &str,
    allow_symlink: bool,
) -> io::Result<(OwnedFd, MetaInfo, bool)> {
    // NONBLOCK: the path components here come from request URLs (or .htaccess
    // config), so an attacker able to plant files in the served tree (e.g. via a
    // PHP write bug) could otherwise park this executor thread FOREVER inside
    // open(2) by naming a FIFO — one stalled thread per request.
    let oflags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK;

    let resolve = ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS;
    let beneath = if openat2_unavailable() {
        Err(rustix::io::Errno::NOSYS)
    } else {
        rustix::fs::openat2(root_fd, rel, oflags, Mode::empty(), resolve).inspect_err(|e| {
            note_openat2_error(*e);
        })
    };
    let (fd, followed_symlink) = if allow_symlink {
        // Keep ordinary files at one open syscall while learning whether a
        // symlink was traversed. Only the exceptional symlink case falls back
        // to the operator-authorized openat path and pays canonical readlink
        // work; this preserves both names for script classification without
        // slowing normal static files.
        match beneath {
            Ok(fd) => (fd, false),
            Err(e)
                if e == rustix::io::Errno::LOOP
                    || e == rustix::io::Errno::XDEV
                    || e == rustix::io::Errno::NOSYS
                    || e == rustix::io::Errno::OPNOTSUPP =>
            {
                (
                    rustix::fs::openat(root_fd, rel, oflags, Mode::empty())?,
                    true,
                )
            }
            Err(e) => return Err(io::Error::from(e)),
        }
    } else {
        match beneath {
            Ok(fd) => (fd, false),
            // openat2 unsupported by this kernel, sandbox *or filesystem* (overlayfs /
            // Docker, some FUSE/NFS — even on kernels >=5.6). A single openat(O_NOFOLLOW)
            // would only block a symlink in the FINAL component, so an in-docroot
            // intermediate symlink (e.g. `/link_to_etc/passwd`, where `link_to_etc` ->
            // `/etc`) would be traversed and leak files outside the root: walk the path
            // one no-follow component at a time instead.
            Err(e) if e == rustix::io::Errno::NOSYS || e == rustix::io::Errno::OPNOTSUPP => {
                (open_beneath_no_symlinks(root_fd, rel, oflags)?, false)
            }
            Err(e) => return Err(io::Error::from(e)),
        }
    };

    // Use std metadata for portable size/mtime/type extraction.
    let file = File::from(fd);
    let meta = file.metadata()?;
    // The NONBLOCK open above returns instantly whatever the name resolves to;
    // now fstat tells us what that IS. Only plain files/dirs continue — every
    // other type (fifo, socket, device) is refused here rather than at the
    // caller, because holding the fd would keep the kernel object alive.
    if !meta.is_file() && !meta.is_dir() {
        return Err(io::Error::from(rustix::io::Errno::NXIO));
    }
    // `O_NONBLOCK` was passed only to prevent opening a FIFO from blocking;
    // regular files (`S_ISREG`) ignore `O_NONBLOCK` on Linux, so skip the
    // extra `fcntl(F_SETFL)` syscall on every static file open.
    let mtime = meta.modified().unwrap_or(UNIX_EPOCH);
    let info = MetaInfo {
        len: meta.len(),
        mtime,
        inode: meta.ino(),
        dev: meta.dev(),
        ctime: (meta.ctime(), meta.ctime_nsec() as u32),
        mode_is_dir: meta.is_dir(),
        mode_is_file: meta.is_file(),
    };
    Ok((OwnedFd::from(file), info, followed_symlink))
}

/// Map an open error to a handler error: NotFound for ENOENT, Forbidden for
/// EACCES / escape attempts (EXDEV/ELOOP from RESOLVE_BENEATH), else Io.
fn map_open_err(e: io::Error) -> HandlerError {
    use io::ErrorKind::*;
    match e.kind() {
        NotFound => HandlerError::NotFound,
        PermissionDenied => HandlerError::Forbidden,
        _ => {
            // RESOLVE_BENEATH escape returns EXDEV; NO_SYMLINKS returns ELOOP.
            // Both surface as "Other" io errorkinds across libc versions; treat
            // any directory/loop/xdev style failure as Forbidden, else 404.
            match e.raw_os_error() {
                Some(18) => HandlerError::Forbidden, // EXDEV
                Some(40) => HandlerError::Forbidden, // ELOOP
                Some(13) => HandlerError::Forbidden, // EACCES
                Some(2) => HandlerError::NotFound,   // ENOENT
                _ => HandlerError::NotFound,
            }
        }
    }
}

/// Outcome of parsing a `Range` header.
#[derive(Debug)]
enum RangeOutcome {
    /// A single satisfiable byte range `[start, end_inclusive]`.
    Single(u64, u64),
    /// (Tier 2) ≥2 satisfiable ranges, clamped + coalesced, sorted ascending —
    /// served as one `multipart/byteranges` entity.
    Multi(Vec<(u64, u64)>),
    /// Range syntax present but unsatisfiable for this entity → 416.
    Unsatisfiable,
    /// Unparseable, non-bytes unit, or unusable multi-range → ignore and serve 200.
    Ignore,
}

/// Ranges accepted in one `multipart/byteranges` entity; beyond this the whole
/// header is ignored (a 200 full entity is always RFC-permitted).
const MAX_RANGES: usize = 8;
/// Total part-bytes a materialized multipart entity may carry before falling back
/// to the full 200 entity — multipart bodies are buffered, and the transports
/// serve `Body::File` (zero-copy ranges) for everything this cap excludes.
const MAX_MULTIPART_PART_BYTES: u64 = 8 * 1024 * 1024;

/// Parse a `Range` header value against a known entity length, handling the
/// single-range forms via [`parse_range`] and comma-separated sets via a
/// `multipart/byteranges`-capable path:
///   - syntactically invalid components make the WHOLE header invalid (`Ignore`);
///   - valid-but-unsatisfiable components are dropped (RFC 9110 §14.2);
///   - if nothing remains satisfiable → `Unsatisfiable` (416);
///   - >[`MAX_RANGES`] components → `Ignore`.
fn parse_ranges(value: &[u8], len: u64) -> RangeOutcome {
    let s = match std::str::from_utf8(value) {
        Ok(s) => s.trim(),
        Err(_) => return RangeOutcome::Ignore,
    };
    let spec = match s.strip_prefix("bytes=") {
        Some(rest) => rest.trim(),
        None => return RangeOutcome::Ignore,
    };
    if spec.is_empty() {
        return RangeOutcome::Ignore;
    }
    if !spec.contains(',') {
        return parse_range(value, len);
    }

    let mut ranges: Vec<(u64, u64)> = Vec::new();
    let mut parts_seen: usize = 0;
    for part in spec.split(',').map(str::trim) {
        parts_seen += 1;
        if parts_seen > MAX_RANGES {
            return RangeOutcome::Ignore;
        }
        let Some((start_s, end_s)) = part.split_once('-') else {
            return RangeOutcome::Ignore;
        };
        let start_s = start_s.trim();
        let end_s = end_s.trim();
        if start_s.is_empty() {
            // Suffix form `-N`: N=0 is invalid → whole header invalid; the last
            // N bytes of an empty entity are unsatisfiable.
            if end_s.is_empty() || !end_s.bytes().all(|b| b.is_ascii_digit()) {
                return RangeOutcome::Ignore;
            }
            let Ok(n) = end_s.parse::<u64>() else {
                return RangeOutcome::Ignore;
            };
            if n == 0 {
                return RangeOutcome::Ignore;
            }
            if len == 0 {
                continue;
            }
            ranges.push((len.saturating_sub(n), len - 1));
            continue;
        }
        if !start_s.bytes().all(|b| b.is_ascii_digit()) {
            return RangeOutcome::Ignore;
        }
        let Ok(start) = start_s.parse::<u64>() else {
            return RangeOutcome::Ignore;
        };
        let parsed_end = if end_s.is_empty() {
            None
        } else {
            if !end_s.bytes().all(|b| b.is_ascii_digit()) {
                return RangeOutcome::Ignore;
            }
            let Ok(n) = end_s.parse::<u64>() else {
                return RangeOutcome::Ignore;
            };
            if n < start {
                // last-byte-pos < first-byte-pos is INVALID (not unsatisfiable).
                return RangeOutcome::Ignore;
            }
            Some(n)
        };
        if start >= len {
            continue; // valid but unsatisfiable: dropped
        }
        let end = parsed_end.map_or(len - 1, |n| n.min(len - 1));
        ranges.push((start, end));
    }

    if ranges.is_empty() {
        return RangeOutcome::Unsatisfiable;
    }
    ranges.sort_unstable();
    let mut coalesced: Vec<(u64, u64)> = Vec::with_capacity(ranges.len());
    for (start, end) in ranges {
        // Overlapping/adjacent ranges merge: duplicate bytes in a multipart entity
        // are legal but waste part framing, and one canonical form is easier to pin.
        match coalesced.last_mut() {
            Some(last) if start <= last.1.saturating_add(1) => {
                last.1 = last.1.max(end);
            }
            _ => coalesced.push((start, end)),
        }
    }
    match coalesced.len() {
        1 => RangeOutcome::Single(coalesced[0].0, coalesced[0].1),
        _ => RangeOutcome::Multi(coalesced),
    }
}

// All retained multipart payload bytes, including clones in transport queues,
// share this budget. Admission precedes allocation and blocking file reads.
const MULTIPART_MEMORY_BUDGET: usize = 64 * 1024 * 1024;
static MULTIPART_BUDGET: std::sync::LazyLock<std::sync::Arc<tokio::sync::Semaphore>> =
    std::sync::LazyLock::new(|| {
        std::sync::Arc::new(tokio::sync::Semaphore::new(MULTIPART_MEMORY_BUDGET))
    });
struct MultipartAllocation {
    data: Vec<u8>,
    _permit: tokio::sync::OwnedSemaphorePermit,
}
impl AsRef<[u8]> for MultipartAllocation {
    fn as_ref(&self) -> &[u8] {
        &self.data
    }
}

async fn materialize_multipart(
    boundary: &str,
    content_type: &str,
    len: u64,
    ranges: &[(u64, u64)],
    pinned: Option<&std::fs::File>,
    is_head: bool,
) -> Option<(Body, usize)> {
    let headers: Vec<_> = ranges.iter().map(|(start, end)| format!(
        "\r\n--{boundary}\r\nContent-Type: {content_type}\r\nContent-Range: bytes {start}-{end}/{len}\r\n\r\n"
    )).collect();
    let closing = format!("\r\n--{boundary}--\r\n");
    let wire_len =
        ranges
            .iter()
            .zip(&headers)
            .try_fold(closing.len(), |n, ((start, end), header)| {
                n.checked_add(header.len())?
                    .checked_add(usize::try_from(end - start + 1).ok()?)
            })?;
    if is_head {
        return Some((Body::Empty, wire_len));
    }
    let permit = MULTIPART_BUDGET
        .clone()
        .try_acquire_many_owned(u32::try_from(wire_len).ok()?)
        .ok()?;
    // A missing pinned descriptor declines materialization; do not reopen a
    // validated pathname. The existing full-file response remains streamed.
    let file = pinned?.try_clone().ok()?;
    let ranges = ranges.to_vec();
    let body = tokio::task::spawn_blocking(move || {
        use std::os::unix::fs::FileExt;
        let mut data = Vec::with_capacity(wire_len);
        for ((start, end), header) in ranges.iter().zip(&headers) {
            data.extend_from_slice(header.as_bytes());
            let begin = data.len();
            data.resize(begin + (*end - *start + 1) as usize, 0);
            file.read_exact_at(&mut data[begin..], *start).ok()?;
        }
        data.extend_from_slice(closing.as_bytes());
        Some(bytes::Bytes::from_owner(MultipartAllocation {
            data,
            _permit: permit,
        }))
    })
    .await
    .ok()??;
    Some((Body::Full(body), wire_len))
}

/// A per-response multipart boundary: a counter keyed through SipHash with a
/// per-process key from the OS, so it reveals nothing about the process and
/// cannot be predicted.
fn multipart_boundary() -> String {
    use std::hash::BuildHasher;
    static KEY: std::sync::OnceLock<std::collections::hash_map::RandomState> =
        std::sync::OnceLock::new();
    static COUNTER: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let key = KEY.get_or_init(std::collections::hash_map::RandomState::new);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    format!(
        "{:016x}{:016x}",
        key.hash_one((n, 0u8)),
        key.hash_one((n, 1u8))
    )
}

/// Parse a `Range` header value against a known entity length (single-range
/// forms only; multi-range sets go through [`parse_ranges`]).
fn parse_range(value: &[u8], len: u64) -> RangeOutcome {
    let s = match std::str::from_utf8(value) {
        Ok(s) => s.trim(),
        Err(_) => return RangeOutcome::Ignore,
    };
    let spec = match s.strip_prefix("bytes=") {
        Some(rest) => rest.trim(),
        None => return RangeOutcome::Ignore,
    };
    if spec.is_empty() {
        return RangeOutcome::Ignore;
    }
    // Multiple ranges: not supported as a single body.
    if spec.contains(',') {
        return RangeOutcome::Ignore;
    }

    let (start_s, end_s) = match spec.split_once('-') {
        Some(parts) => parts,
        None => return RangeOutcome::Ignore,
    };
    let start_s = start_s.trim();
    let end_s = end_s.trim();

    if start_s.is_empty() {
        // Suffix range: last N bytes.
        if end_s.is_empty() || !end_s.bytes().all(|b| b.is_ascii_digit()) {
            return RangeOutcome::Ignore;
        }
        let n: u64 = match end_s.parse() {
            Ok(n) => n,
            Err(_) => return RangeOutcome::Ignore,
        };
        if n == 0 {
            // RFC 9110 §14.1.1: a zero suffix-length is invalid, not
            // unsatisfiable — the whole Range header is ignored.
            return RangeOutcome::Ignore;
        }
        if len == 0 {
            return RangeOutcome::Unsatisfiable;
        }
        let start = len.saturating_sub(n);
        return RangeOutcome::Single(start, len - 1);
    }

    if !start_s.bytes().all(|b| b.is_ascii_digit()) {
        return RangeOutcome::Ignore;
    }
    let start: u64 = match start_s.parse() {
        Ok(n) => n,
        Err(_) => return RangeOutcome::Ignore,
    };

    let parsed_end = if end_s.is_empty() {
        None
    } else {
        if !end_s.bytes().all(|b| b.is_ascii_digit()) {
            return RangeOutcome::Ignore;
        }
        let Ok(n) = end_s.parse::<u64>() else {
            return RangeOutcome::Ignore;
        };
        if n < start {
            // RFC 9110 §14.1.1: last-byte-pos < first-byte-pos is invalid — ignore.
            return RangeOutcome::Ignore;
        }
        Some(n)
    };

    if start >= len {
        // First-byte-pos beyond the entity → unsatisfiable.
        return RangeOutcome::Unsatisfiable;
    }

    let end = parsed_end.map_or(len - 1, |n| n.min(len - 1));
    RangeOutcome::Single(start, end)
}

/// Whether a single range is bounded by `limit` bytes even before the file
/// is opened. Use only for scheduling. Resolve against the actual length
/// and validators when serving the request.
pub fn single_range_fits(value: &[u8], limit: u64) -> bool {
    matches!(parse_range(value, u64::MAX), RangeOutcome::Single(start, end) if end - start < limit)
}

#[cfg(test)]
mod range_bounds_tests {
    use super::*;

    #[test]
    fn single_range_bound_includes_both_endpoints_and_suffixes() {
        assert!(single_range_fits(b"bytes=10-13", 4));
        assert!(single_range_fits(b"bytes=-4", 4));
        assert!(!single_range_fits(b"bytes=1-1", 0));
        for value in [
            "bytes=10-14",
            "bytes=10-",
            "bytes=-5",
            "bytes=0-0,2-2",
            "bytes=5-4",
            "bytes=0-18446744073709551615",
            "bytes=0-18446744073709551616",
        ] {
            assert!(!single_range_fits(value.as_bytes(), 4), "{value}");
        }
    }

    #[test]
    fn parse_ranges_rejects_signed_numbers_and_caps_components_early() {
        assert!(matches!(
            parse_ranges(b"bytes=+0-5", 100),
            RangeOutcome::Ignore
        ));
        assert!(matches!(
            parse_ranges(b"bytes=0-+5", 100),
            RangeOutcome::Ignore
        ));
        assert!(matches!(
            parse_ranges(b"bytes=-+5", 100),
            RangeOutcome::Ignore
        ));
        assert!(matches!(
            parse_ranges(b"bytes=+0-1,2-3", 100),
            RangeOutcome::Ignore
        ));
        let many = format!(
            "bytes={}",
            (0..=MAX_RANGES)
                .map(|i| format!("{i}-{i}"))
                .collect::<Vec<_>>()
                .join(",")
        );
        assert!(matches!(
            parse_ranges(many.as_bytes(), 100),
            RangeOutcome::Ignore
        ));
    }
}

/// File modification time retained while the host selects the representation.
#[derive(Clone, Copy)]
pub struct StaticPreconditions {
    mtime: SystemTime,
}

impl StaticPreconditions {
    /// RFC 9110 §13.2.2, for an existing file on GET or HEAD.
    pub fn status(
        &self,
        headers: &http::HeaderMap,
        etag: Option<&str>,
        has_last_modified: bool,
        now: SystemTime,
    ) -> Option<StatusCode> {
        let failed = if headers.contains_key(IF_MATCH) {
            !headers
                .get_all(IF_MATCH)
                .iter()
                .any(|v| if_match_passes(v, etag))
        } else {
            has_last_modified
                && headers
                    .get(IF_UNMODIFIED_SINCE)
                    .is_some_and(|v| !if_unmodified_since_passes(v, self.mtime))
        };
        if failed {
            return Some(StatusCode::PRECONDITION_FAILED);
        }
        let unchanged = if headers.contains_key(IF_NONE_MATCH) {
            headers.get_all(IF_NONE_MATCH).iter().any(|v| {
                v.to_str().is_ok_and(|s| s.trim() == "*")
                    || etag.is_some_and(|e| if_none_match_matches(v.as_bytes(), e))
            })
        } else {
            has_last_modified
                && headers
                    .get(IF_MODIFIED_SINCE)
                    .is_some_and(|v| if_modified_since_not_modified(v, self.mtime, now))
        };
        unchanged.then_some(StatusCode::NOT_MODIFIED)
    }
}

/// Evaluate an `If-None-Match` header value (raw header bytes) against the entity
/// ETag. Returns `true` if the precondition means "not modified". Delegates the
/// RFC 7232 weak comparison to the single-sourced [`hj_core::if_none_match_matches`].
fn if_none_match_matches(value: &[u8], etag: &str) -> bool {
    match std::str::from_utf8(value) {
        Ok(s) => hj_core::if_none_match_matches(s, etag),
        Err(_) => false,
    }
}

/// `If-Match`: true when the existing entity satisfies at least one strong validator.
fn if_match_passes(value: &HeaderValue, etag: Option<&str>) -> bool {
    let Ok(s) = value.to_str() else {
        return true; // malformed conditional headers are ignored
    };
    for tok in hj_core::entity_tags(s) {
        if tok == "*" {
            return true;
        }
        if tok.starts_with("W/") {
            continue;
        }
        if etag == Some(tok) {
            return true;
        }
    }
    false
}

/// `If-Modified-Since`: returns true (304) if the entity has NOT been modified
/// since the given date (mtime <= header date). A date later than `now` is
/// invalid (RFC 9110 §13.1.3) and ignored, as Apache `ap_meets_conditions`
/// does: otherwise a client clock (or a past future-mtime Last-Modified) ahead
/// of the server would pin a 304 across later edits.
fn if_modified_since_not_modified(value: &HeaderValue, mtime: SystemTime, now: SystemTime) -> bool {
    let Ok(s) = value.to_str() else {
        return false;
    };
    let Ok(since) = httpdate::parse_http_date(s) else {
        return false;
    };
    // HTTP dates have 1-second resolution; truncate mtime before comparing.
    let Some(mtime_secs) = http_date_secs(mtime) else {
        return false;
    };
    let since_secs = since
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let now_secs = now
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    since_secs <= now_secs && mtime_secs <= since_secs
}

/// `If-Unmodified-Since`: true when the entity has not changed since the date.
/// Malformed dates are ignored and therefore pass.
fn if_unmodified_since_passes(value: &HeaderValue, mtime: SystemTime) -> bool {
    let Ok(s) = value.to_str() else {
        return true;
    };
    let Ok(since) = httpdate::parse_http_date(s) else {
        return true;
    };
    let Some(mtime_secs) = http_date_secs(mtime) else {
        return true;
    };
    let since_secs = since
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    mtime_secs <= since_secs
}

/// `If-Range`: returns true if the validator (ETag or HTTP-date) still matches
/// the current entity, meaning the `Range` should be honored. When the entity
/// has no ETag (`fileETag` NONE), an ETag-form If-Range can never match. A
/// future mtime is never a usable date validator (it was not the
/// Last-Modified this server sent; see the request-time clamp).
fn if_range_matches(
    value: &HeaderValue,
    etag: Option<&str>,
    mtime: SystemTime,
    now: SystemTime,
) -> bool {
    let Ok(s) = value.to_str() else {
        return false;
    };
    let s = s.trim();
    if s.starts_with('"') || s.starts_with("W/") {
        // ETag form: strong comparison required for If-Range.
        etag == Some(s)
    } else if let Ok(date) = httpdate::parse_http_date(s) {
        let Some(mtime_secs) = http_date_secs(mtime) else {
            return false;
        };
        let date_secs = date
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        mtime <= now && mtime_secs == date_secs
    } else {
        false
    }
}

#[cfg(test)]
mod tests;
