//! [`HtaccessCache`]: per-directory `.htaccess` loading with mtime-based
//! invalidation, plus chain assembly for a request path.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak, mpsc};
use std::time::{Duration, Instant};

static CACHE_EPOCH: OnceLock<Instant> = OnceLock::new();

#[inline]
fn cache_epoch() -> Instant {
    *CACHE_EPOCH.get_or_init(|| {
        let now = Instant::now();
        for secs in [60u64, 30, 10, 2, 1] {
            if let Some(t) = now.checked_sub(Duration::from_secs(secs)) {
                return t;
            }
        }
        now
    })
}

/// Nanoseconds since `cache_epoch()`, biased by `+1` so `0` is reserved strictly
/// as the "never validated" sentinel even on hosts/containers with `< 60s` uptime.
#[inline]
fn instant_to_ns(t: Instant) -> u64 {
    t.saturating_duration_since(cache_epoch())
        .as_nanos()
        .min((u64::MAX - 1) as u128) as u64
        + 1
}

#[inline]
fn ns_to_instant(ns: u64) -> Instant {
    cache_epoch() + Duration::from_nanos(ns.saturating_sub(1))
}

#[derive(Hash)]
struct AbsentSegRef<'a>(&'a Path, &'a str);

impl dashmap::Equivalent<(PathBuf, Box<str>)> for AbsentSegRef<'_> {
    fn equivalent(&self, key: &(PathBuf, Box<str>)) -> bool {
        key.0.as_path() == self.0 && key.1.as_ref() == self.1
    }
}

use dashmap::DashMap;

use crate::htaccess::Htaccess;

/// Within this window we trust a cached entry without re-`stat`-ing the file.
/// Bounds `.htaccess`-change visibility latency (mirrors how LiteSpeed/OLS avoid
/// a stat per request) while removing the dominant per-request syscall.
const REVALIDATE_TTL: Duration = Duration::from_secs(1);

/// Soft cap on the number of cached directory entries. The map is keyed by the
/// per-directory access-file path, which is derived from the (attacker-controlled)
/// request path, so without a bound an htaccess-enabled vhost (`allowOverride`) lets
/// a flood of high-cardinality URLs grow the process-wide map without limit. Real
/// docroot depth is tiny, so a few tens of thousands of slots never evicts a live
/// directory; beyond the cap a new path still pays its stat but is not memoized
/// (mirrors `hj-static`'s `META_CACHE_CAP`).
const MAX_HTACCESS_ENTRIES: usize = 16_384;

/// Access-file paths longer than this are never memoized as absent: real
/// directories are short, and a long attacker-chosen key would pin its bytes.
const MAX_NEGATIVE_KEY_BYTES: usize = 1024;

/// Minimum spacing of the sweeps that reclaim absent-file entries once their
/// class is full, so a flood cannot make every request scan the map.
const NEGATIVE_SWEEP_INTERVAL: Duration = Duration::from_secs(1);

/// Upper bound for one `.htaccess` file (#620). A tenant-writable access file
/// must not be buffered whole (OOM) or block a worker (FIFO): read via
/// O_NONBLOCK regular-file open under this cap, failing closed beyond it. A file
/// is parsed on the thread that needs it, so the caps also bound how long one
/// tenant's file can hold that thread (the largest production file is ~50 KB).
const MAX_HTACCESS_BYTES: u64 = 1 << 20;
/// Most lines one access file may hold; past it the file fails closed.
const MAX_HTACCESS_LINES: usize = 20_000;

fn read_htaccess_capped(file: &Path) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    #[cfg(unix)]
    let f = {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(file)?
    };
    #[cfg(not(unix))]
    let f = std::fs::File::open(file)?;
    if !f.metadata()?.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            ".htaccess is not a regular file",
        ));
    }
    let mut bytes = Vec::new();
    (&f).take(MAX_HTACCESS_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_HTACCESS_BYTES {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            ".htaccess exceeds size cap",
        ));
    }
    if bytes
        .iter()
        .filter(|&&b| b == b'\n')
        .nth(MAX_HTACCESS_LINES)
        .is_some()
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            ".htaccess exceeds line cap",
        ));
    }
    Ok(bytes)
}

/// Cap on how many ancestor directories a request may make the chain walk
/// consult. The walk stats one directory per `/` segment and `maxReqURLLen`
/// (default 8192) admits ~4096 segments, so a single cold deep path — or a
/// flood of unique ones — buys thousands of syscalls apiece. Real docroots are
/// a few levels deep. An over-deep path yields the deny-all sentinel (fail
/// CLOSED: truncating the walk would skip a deeper ancestor's deny and serve).
const MAX_CHAIN_DEPTH: usize = 64;

/// A path whose directory chain is deeper than the loader walks: it gets the
/// deny-all chain, so a cached shallower chain must not stand in for it.
pub fn exceeds_chain_depth(request_path: &str) -> bool {
    chain_dir_count(request_path) >= MAX_CHAIN_DEPTH
}

/// Directories below the docroot on the way to `request_path`'s resource.
fn chain_dir_count(request_path: &str) -> usize {
    let rel = request_path.trim_start_matches('/');
    let ends_with_slash = request_path.ends_with('/') || rel.is_empty();
    let seg_count = rel.split('/').filter(|s| !s.is_empty()).count();
    if ends_with_slash {
        seg_count
    } else {
        seg_count.saturating_sub(1)
    }
}

/// What tells one version of an access or password file from the next. The modification time
/// alone survives a content change made by `cp -p`, `rsync -t` or a deploy tree with
/// fixed timestamps; the inode change time cannot be set from user space.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct FileStamp {
    mtime: (i64, i64),
    ctime: (i64, i64),
    size: u64,
    inode: (u64, u64),
}

impl FileStamp {
    /// `None`: there is no such file. An error says that there may be one.
    fn of(file: &Path) -> std::io::Result<Option<Self>> {
        match std::fs::metadata(file) {
            Ok(m) => Ok(Some(Self::from(&m))),
            Err(e) if counts_as_absent(&e) => Ok(None),
            Err(e) => Err(e),
        }
    }
}

impl From<&std::fs::Metadata> for FileStamp {
    fn from(m: &std::fs::Metadata) -> Self {
        use std::os::unix::fs::MetadataExt;
        Self {
            mtime: (m.mtime(), m.mtime_nsec()),
            ctime: (m.ctime(), m.ctime_nsec()),
            size: m.size(),
            inode: (m.dev(), m.ino()),
        }
    }
}

/// Whether a failed `stat` means that an access file does not exist. A directory that may
/// not be searched counts too: a name below it cannot be told from a missing one.
fn counts_as_absent(error: &std::io::Error) -> bool {
    use std::io::ErrorKind as K;
    matches!(
        error.kind(),
        K::NotFound | K::NotADirectory | K::InvalidFilename | K::InvalidInput | K::PermissionDenied
    )
}

/// A cache entry: the parsed `.htaccess`, the stamp it was parsed at, and when
/// we last validated it (for `REVALIDATE_TTL` coalescing).
struct Entry {
    /// `None` means "we checked and there is no `.htaccess` in this dir".
    parsed: Option<Arc<Htaccess>>,
    stamp: Option<FileStamp>,
    /// Nanoseconds since `CACHE_EPOCH` when this entry was last validated.
    /// Atomic so `revalidated()` refreshes unchanged files under a shared DashMap
    /// read lock instead of an exclusive write lock.
    checked_at_ns: AtomicU64,
    /// Single-flight revalidation flag: prevents concurrent threads from
    /// stampeding `stat(2)` when `REVALIDATE_TTL` ticks.
    revalidating: AtomicBool,
    /// The file exists but could not be read, so `parsed` is the deny-all
    /// sentinel standing in for rules we could not see. Re-read on every
    /// revalidation instead of trusting an unchanged stamp: recovering from a
    /// transient `read()` failure (EMFILE, EIO) changes nothing about the file.
    read_failed: bool,
    /// The directory itself does not exist (or is not a directory), so neither
    /// it nor anything beneath it can hold an access file: the chain walk stops
    /// here. Re-checked on every revalidation, because the directory may appear.
    dir_missing: bool,
}

static NEXT_CACHE_ID: AtomicU64 = AtomicU64::new(1);

/// Per-worker thread-local micro-cache for [`HtaccessCache`] directory lookups.
/// Bounded by `valid_until` (`checked_at + revalidate_ttl`) and keyed by
/// `(cache_id, epoch, path)`, avoiding `DashMap` shard locks and SipHash on
/// cold-path directory walks while preventing pointer ABA and invalidating
/// immediately on `HtaccessCache::clear()` (#1289). Bypassed when
/// `revalidate_ttl.is_zero()`.
struct TlsHtaccessEntry {
    cache_id: u64,
    epoch: u64,
    path: PathBuf,
    parsed: Option<Arc<Htaccess>>,
    dir_missing: bool,
    valid_until: Instant,
}

const TLS_HTACCESS_SLOTS: usize = 256;

/// Two immutable views of one directory walk, both ordered outermost first.
/// Rewrites use the directory names, while access and header rules only
/// need the parsed files. Neither view holds a borrow of the worker cache.
#[derive(Clone, Default)]
pub struct HtaccessChain {
    pub with_dirs: Arc<[(PathBuf, Arc<Htaccess>)]>,
    pub files: Arc<[Arc<Htaccess>]>,
}

impl HtaccessChain {
    fn new(entries: Vec<(PathBuf, Arc<Htaccess>)>) -> Self {
        if entries.is_empty() {
            return Self::default();
        }
        Self {
            files: entries.iter().map(|(_, file)| file.clone()).collect(),
            with_dirs: entries.into(),
        }
    }
}

struct TlsChainEntry {
    cache_id: u64,
    epoch: u64,
    docroot: PathBuf,
    dir_prefix: String,
    access_file_name: String,
    chain: HtaccessChain,
    deadline: Instant,
}

const TLS_CHAIN_SLOTS: usize = 64;

thread_local! {
    static HTACCESS_TLS_CACHE: std::cell::RefCell<[Option<TlsHtaccessEntry>; TLS_HTACCESS_SLOTS]> =
        const { std::cell::RefCell::new([const { None }; TLS_HTACCESS_SLOTS]) };
    static HTACCESS_CHAIN_TLS_CACHE: std::cell::RefCell<[Option<TlsChainEntry>; TLS_CHAIN_SLOTS]> =
        const { std::cell::RefCell::new([const { None }; TLS_CHAIN_SLOTS]) };
}

fn tls_htaccess_slot(cache_id: u64, path: &Path) -> usize {
    use std::hash::{Hash, Hasher};
    let mut h = rustc_hash::FxHasher::default();
    cache_id.hash(&mut h);
    path.as_os_str().as_encoded_bytes().hash(&mut h);
    (h.finish() as usize) & (TLS_HTACCESS_SLOTS - 1)
}

fn tls_chain_slot(
    cache_id: u64,
    docroot: &Path,
    dir_prefix: &str,
    access_file_name: &str,
) -> usize {
    use std::hash::{Hash, Hasher};
    let mut h = rustc_hash::FxHasher::default();
    cache_id.hash(&mut h);
    docroot.as_os_str().as_encoded_bytes().hash(&mut h);
    dir_prefix.as_bytes().hash(&mut h);
    access_file_name.as_bytes().hash(&mut h);
    (h.finish() as usize) & (TLS_CHAIN_SLOTS - 1)
}

/// Thread-safe cache of parsed `.htaccess` files, keyed by absolute directory.
///
/// On each [`load_chain`](HtaccessCache::load_chain), every directory from the
/// docroot down to the request's directory is consulted; an entry is reparsed
/// whenever the file's mtime changes (or it appears/disappears).
pub struct HtaccessCache {
    /// Sharded concurrent map: every request reads this on the hot path, so a
    /// single `Mutex` here was the dominant lock-contention (futex) source under
    /// load. `DashMap` shards the locking across many sub-maps with `FxBuildHasher`.
    inner: DashMap<PathBuf, Entry, rustc_hash::FxBuildHasher>,
    /// How long a validated entry is trusted before re-`stat`-ing. Production
    /// uses [`REVALIDATE_TTL`]; tests can set `0` to force per-call revalidation.
    revalidate_ttl: Duration,
    /// Approximate count of entries WITH an access file (`parsed` set). Their
    /// keys name real files, so request floods cannot grow this class; it has its
    /// own budget so absent-path floods can never crowd a real file out.
    count: AtomicUsize,
    /// Approximate count of absent-file / missing-directory entries. These keys
    /// are attacker-chosen, so when the class is full a rate-limited sweep drops
    /// them all (each costs one or two stats to rebuild).
    negative_count: AtomicUsize,
    created: Instant,
    /// Milliseconds after `created` of the last negative sweep (+1; 0 = never).
    last_sweep_ms: std::sync::atomic::AtomicU64,
    /// Serializes the read + parse of one access file (striped by path): requests
    /// that miss together wait for the first parse instead of each repeating it.
    parse_locks: Box<[Mutex<()>]>,
    /// Access files parsed since this cache was created.
    parses: AtomicU64,
    /// Monotonic cache instance ID (prevents pointer ABA in `HTACCESS_TLS_CACHE`).
    id: u64,
    /// Invalidated on `clear()` so worker TLS micro-caches never serve cleared entries.
    epoch: AtomicU64,
    /// Bounded negative cache of absent first-level directories under a docroot
    /// (`(docroot, first_seg) -> expires_ns`), accelerating virtual front-controller
    /// routes across both `fast_serve` and bridged `dispatch()`.
    absent_first_seg: DashMap<(PathBuf, Box<str>), u64, rustc_hash::FxBuildHasher>,
    absent_first_seg_len: AtomicUsize,
}

/// Stripes of [`HtaccessCache::parse_locks`].
const PARSE_LOCK_STRIPES: usize = 64;

/// The hook the `hj-prefilter` thread runs before a build once startup has settled (the
/// server lowers the thread's scheduling priority with it; `hj-rewrite` has no `unsafe`).
static PREFILTER_SETTLED: OnceLock<fn()> = OnceLock::new();

enum PrefilterJob {
    Build(Weak<Htaccess>),
    /// Every build queued before this one is done: report it.
    Settle(mpsc::SyncSender<()>),
}

static PREFILTER_BUILDER: OnceLock<Option<mpsc::Sender<PrefilterJob>>> = OnceLock::new();

/// Wait until every prefilter build queued so far has finished, then have the
/// `hj-prefilter` thread run `settled` before any later build.
///
/// A server calls this once, after it parsed its access files and before it accepts:
/// the builds it asked for run at normal priority and are done when this returns, and
/// the builds that requests queue later run after `settled` (a lowered priority), so
/// they never take a CPU from a serving thread.
pub fn settle_prefilter_builds(settled: fn()) {
    if let Some(Some(jobs)) = PREFILTER_BUILDER.get() {
        let (done, wait) = mpsc::sync_channel(1);
        if jobs.send(PrefilterJob::Settle(done)).is_ok() {
            let _ = wait.recv();
        }
    }
    let _ = PREFILTER_SETTLED.set(settled);
}

/// Hand a freshly parsed access file to the thread that builds deferred rewrite
/// prefilters, one at a time and off the request path. The job holds only a weak
/// reference, so an entry replaced before its turn is skipped.
fn queue_prefilter_build(parsed: &Arc<Htaccess>) {
    if !parsed.prefilter_pending() {
        return;
    }
    let builder = PREFILTER_BUILDER.get_or_init(|| {
        let (jobs, queue) = mpsc::channel::<PrefilterJob>();
        std::thread::Builder::new()
            .name("hj-prefilter".into())
            .spawn(move || {
                let mut settled = false;
                for job in queue {
                    match job {
                        PrefilterJob::Build(parsed) => {
                            if !settled && let Some(hook) = PREFILTER_SETTLED.get() {
                                hook();
                                settled = true;
                            }
                            if let Some(parsed) = parsed.upgrade() {
                                parsed.build_prefilter();
                            }
                        }
                        PrefilterJob::Settle(done) => {
                            let _ = done.send(());
                        }
                    }
                }
            })
            .ok()
            .map(|_| jobs)
    });
    match builder {
        Some(jobs)
            if jobs
                .send(PrefilterJob::Build(Arc::downgrade(parsed)))
                .is_ok() => {}
        // No builder thread: build here, as an eager parse would have.
        _ => parsed.build_prefilter(),
    }
}

impl Default for HtaccessCache {
    fn default() -> Self {
        Self::new()
    }
}

/// Whether `path` is a directory, or may be one: what is below it can hold rules.
fn is_dir(path: &Path) -> bool {
    match std::fs::metadata(path) {
        Ok(m) => m.is_dir(),
        Err(e) => !counts_as_absent(&e),
    }
}

/// The fail-closed stand-in for "this request must not be served": an
/// unparseable access file (Apache 500s instead) and an over-deep path
/// ([`MAX_CHAIN_DEPTH`]) both resolve to it, so the pipeline's access check
/// denies instead of trusting a truncated/absent chain.
fn deny_all_sentinel() -> Arc<Htaccess> {
    Arc::new(Htaccess::parse("Require all denied").expect("built-in deny-all sentinel must parse"))
}

impl HtaccessCache {
    /// Soft cap on cached directory entries (see [`MAX_HTACCESS_ENTRIES`]). Exposed
    /// so callers/tests can reason about the bound without duplicating the constant.
    pub const MAX_ENTRIES: usize = MAX_HTACCESS_ENTRIES;

    /// Create an empty cache with the default revalidation TTL.
    pub fn new() -> Self {
        Self::with_revalidate_ttl(REVALIDATE_TTL)
    }

    /// Create a cache with an explicit revalidation TTL (`0` = stat every call).
    pub fn with_revalidate_ttl(revalidate_ttl: Duration) -> Self {
        HtaccessCache {
            inner: DashMap::with_hasher(rustc_hash::FxBuildHasher),
            revalidate_ttl,
            count: AtomicUsize::new(0),
            negative_count: AtomicUsize::new(0),
            created: Instant::now(),
            last_sweep_ms: std::sync::atomic::AtomicU64::new(0),
            parse_locks: (0..PARSE_LOCK_STRIPES).map(|_| Mutex::new(())).collect(),
            parses: AtomicU64::new(0),
            id: NEXT_CACHE_ID.fetch_add(1, Ordering::Relaxed),
            epoch: AtomicU64::new(0),
            absent_first_seg: DashMap::with_hasher(rustc_hash::FxBuildHasher),
            absent_first_seg_len: AtomicUsize::new(0),
        }
    }

    /// An empty cache for a new configuration generation that starts with
    /// `previous`'s parsed files, so a reload does not parse every access file
    /// again. A seeded entry is `stat`ed before its first use (an edit made around
    /// the reload still applies); absent files and failed reads are not carried over.
    pub fn seeded_from(previous: &HtaccessCache) -> Self {
        let cache = Self::with_revalidate_ttl(previous.revalidate_ttl);
        let _ = cache_epoch();
        for entry in previous.inner.iter() {
            if entry.parsed.is_none() || entry.read_failed || entry.stamp.is_none() {
                continue;
            }
            cache.inner.insert(
                entry.key().clone(),
                Entry {
                    parsed: entry.parsed.clone(),
                    stamp: entry.stamp,
                    checked_at_ns: AtomicU64::new(0),
                    revalidating: AtomicBool::new(false),
                    read_failed: false,
                    dir_missing: false,
                },
            );
            cache.count.fetch_add(1, Ordering::Relaxed);
        }
        cache
    }

    /// Access files parsed since this cache was created (re-parses included).
    pub fn parse_count(&self) -> u64 {
        self.parses.load(Ordering::Relaxed)
    }

    /// The cached entry for `file` if it is still the file at `cur_stamp`, with its
    /// check time refreshed under a shared read lock (no DashMap write lock).
    fn revalidated(
        &self,
        file: &Path,
        dir: &Path,
        cur_stamp: Option<FileStamp>,
    ) -> Option<(Option<Arc<Htaccess>>, bool, Instant)> {
        let entry = self.inner.get(file)?;
        // A missing directory must still be missing: a newly created one may carry rules.
        if entry.stamp == cur_stamp && !entry.read_failed && (!entry.dir_missing || !is_dir(dir)) {
            let now = Instant::now();
            entry
                .checked_at_ns
                .store(instant_to_ns(now), Ordering::Release);
            entry.revalidating.store(false, Ordering::Release);
            return Some((
                entry.parsed.clone(),
                entry.dir_missing,
                now + self.revalidate_ttl,
            ));
        }
        None
    }

    /// Load (and cache) the access-file chain that applies to `request_path`
    /// under `docroot`, from the docroot down to the request's directory, using
    /// the default `.htaccess` file name.
    ///
    /// `request_path` is the URL path (with leading `/`). The returned vector
    /// is ordered outermost-first (docroot's `.htaccess` first), matching
    /// Apache's merge order. Directories without a readable access file are
    /// skipped.
    pub fn load_chain(&self, docroot: &Path, request_path: &str) -> Vec<Arc<Htaccess>> {
        self.load_chain_named(docroot, request_path, ".htaccess")
    }

    /// Like [`load_chain`](Self::load_chain) but with an explicit per-directory
    /// access file name (LiteSpeed `<htAccess><accessFileName>`). The pipeline
    /// passes the vhost's configured name (defaulting to `.htaccess`).
    pub fn load_chain_named(
        &self,
        docroot: &Path,
        request_path: &str,
        access_file_name: &str,
    ) -> Vec<Arc<Htaccess>> {
        self.load_shared_chain_at(docroot, request_path, access_file_name, Instant::now())
            .0
            .files
            .to_vec()
    }

    /// Like [`load_chain_named`](Self::load_chain_named) but pairs each parsed
    /// access file with the **absolute directory** it was loaded from. The
    /// pipeline uses the directory to derive Apache's per-directory rule prefix
    /// (`RewriteInput::per_directory_prefix`). Directories without an access
    /// file are omitted, so the directory is needed to recover the prefix
    /// (a positional chain index cannot, since gaps are skipped).
    pub fn load_chain_with_dirs(
        &self,
        docroot: &Path,
        request_path: &str,
        access_file_name: &str,
    ) -> Vec<(PathBuf, Arc<Htaccess>)> {
        self.load_chain_with_dirs_and_deadline(docroot, request_path, access_file_name)
            .0
    }

    /// Chain plus the earliest freshness deadline of every consulted entry,
    /// including absent access files and missing directories.
    pub fn load_chain_with_dirs_and_deadline(
        &self,
        docroot: &Path,
        request_path: &str,
        access_file_name: &str,
    ) -> (Vec<(PathBuf, Arc<Htaccess>)>, Instant) {
        self.load_chain_with_dirs_and_deadline_at(
            docroot,
            request_path,
            access_file_name,
            Instant::now(),
        )
    }

    /// Same as [`Self::load_chain_with_dirs_and_deadline`] reusing a caller-captured `now`.
    pub fn load_chain_with_dirs_and_deadline_at(
        &self,
        docroot: &Path,
        request_path: &str,
        access_file_name: &str,
        now: Instant,
    ) -> (Vec<(PathBuf, Arc<Htaccess>)>, Instant) {
        let (chain, deadline) =
            self.load_shared_chain_at(docroot, request_path, access_file_name, now);
        (chain.with_dirs.to_vec(), deadline)
    }

    /// Return the shared views and the earliest deadline of the consulted
    /// directories, including missing files. A hit clones only the two Arcs.
    pub fn load_shared_chain_at(
        &self,
        docroot: &Path,
        request_path: &str,
        access_file_name: &str,
        now: Instant,
    ) -> (HtaccessChain, Instant) {
        let dir_prefix = if request_path.ends_with('/') {
            request_path
        } else if let Some(idx) = request_path.rfind('/') {
            &request_path[..=idx]
        } else {
            ""
        };
        let use_chain_tls = !self.revalidate_ttl.is_zero() && dir_prefix.len() <= 512;
        let cur_epoch = if use_chain_tls {
            let epoch = self.epoch.load(Ordering::Acquire);
            let slot = tls_chain_slot(self.id, docroot, dir_prefix, access_file_name);
            let hit = HTACCESS_CHAIN_TLS_CACHE.with(|cell| {
                let table = cell.borrow();
                let entry = table.get(slot)?.as_ref()?;
                if entry.cache_id == self.id
                    && entry.epoch == epoch
                    && now < entry.deadline
                    && entry.docroot.as_path() == docroot
                    && entry.dir_prefix == dir_prefix
                    && entry.access_file_name == access_file_name
                {
                    Some((entry.chain.clone(), entry.deadline))
                } else {
                    None
                }
            });
            if let Some(hit) = hit {
                return hit;
            }
            epoch
        } else {
            0
        };

        let mut deadline = now + self.revalidate_ttl;
        let mut chain = Vec::new();

        // The directories to check, in order: docroot, docroot/seg1, ... up to the directory
        // containing the requested resource (the last path segment is the resource/file unless the
        // path ends in '/'). Walk them WITHOUT materializing a `segments` Vec or a full `dirs` Vec,
        // growing one cumulative `cur` PathBuf in place and cloning a directory into the chain only
        // when it actually has an access file. The SET and ORDER of directories stat'd is IDENTICAL
        // to the prior list-then-loop form — load-bearing: a per-directory deny depends on every
        // intermediate directory being checked (see the M1 note in pipeline::dispatch).
        let rel = request_path.trim_start_matches('/');
        let dir_count = chain_dir_count(request_path);
        if dir_count >= MAX_CHAIN_DEPTH {
            return (
                HtaccessChain::new(vec![(docroot.to_path_buf(), deny_all_sentinel())]),
                now,
            );
        }

        // A directory that does not exist ends the walk: nothing beneath it can hold an
        // access file. Front-controller URLs (`/threads/slug.123/`) name directories that
        // never exist, and walking (and memoizing) every such level used to fill the
        // cache with one entry per URL.
        thread_local! {
            static WALK_SCRATCH: std::cell::RefCell<PathBuf> =
                const { std::cell::RefCell::new(PathBuf::new()) };
        }
        let mut cur = WALK_SCRATCH.with(|cell| {
            cell.try_borrow_mut()
                .map(|mut b| std::mem::take(&mut *b))
                .unwrap_or_default()
        });
        cur.clear();
        cur.push(docroot);
        let first_seg_opt = if dir_count >= 1 && !self.revalidate_ttl.is_zero() {
            rel.split('/').find(|s| !s.is_empty())
        } else {
            None
        };
        let now_ns = instant_to_ns(now);
        let first_seg_absent_until = first_seg_opt.and_then(|seg| {
            self.absent_first_seg
                .get(&AbsentSegRef(docroot, seg))
                .filter(|exp| now_ns < **exp)
                .map(|exp| ns_to_instant(*exp))
        });
        if let Some(absent_until) = first_seg_absent_until {
            let (parsed, _, checked_until) = self.load_at(&mut cur, access_file_name, now);
            deadline = deadline.min(checked_until).min(absent_until);
            if let Some(h) = parsed {
                chain.push((cur.clone(), h));
            }
        } else {
            let segs = rel.split('/').filter(|s| !s.is_empty()).take(dir_count);
            for (depth_idx, seg) in std::iter::once(None).chain(segs.map(Some)).enumerate() {
                if let Some(seg) = seg {
                    cur.push(seg);
                }
                let (parsed, dir_missing, checked_until) =
                    self.load_at(&mut cur, access_file_name, now);
                deadline = deadline.min(checked_until);
                if let Some(h) = parsed {
                    chain.push((cur.clone(), h));
                }
                if dir_missing {
                    if depth_idx == 1
                        && !self.revalidate_ttl.is_zero()
                        && let Some(seg) = seg
                        && seg.len() <= 256
                    {
                        if self.absent_first_seg_len.load(Ordering::Relaxed) >= 4096 {
                            let mut kept = 0usize;
                            self.absent_first_seg.retain(|_, exp| {
                                let live = now_ns < *exp;
                                kept += usize::from(live);
                                live
                            });
                            if kept >= 4096 {
                                let mut seen = 0usize;
                                let mut half_kept = 0usize;
                                self.absent_first_seg.retain(|_, _| {
                                    let keep = (seen & 1) == 1;
                                    seen = seen.wrapping_add(1);
                                    half_kept += usize::from(keep);
                                    keep
                                });
                                kept = half_kept;
                            }
                            self.absent_first_seg_len.store(kept, Ordering::Relaxed);
                        }
                        let exp_ns = instant_to_ns(checked_until);
                        if self
                            .absent_first_seg
                            .insert((docroot.to_path_buf(), Box::<str>::from(seg)), exp_ns)
                            .is_none()
                        {
                            self.absent_first_seg_len.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    break;
                }
            }
        }
        if cur.capacity() <= 4096 {
            WALK_SCRATCH.with(|cell| {
                if let Ok(mut b) = cell.try_borrow_mut() {
                    *b = cur;
                }
            });
        }
        let chain = HtaccessChain::new(chain);
        if use_chain_tls && now < deadline {
            let slot = tls_chain_slot(self.id, docroot, dir_prefix, access_file_name);
            HTACCESS_CHAIN_TLS_CACHE.with(|cell| {
                if let Ok(mut table) = cell.try_borrow_mut()
                    && let Some(dst) = table.get_mut(slot)
                {
                    *dst = Some(TlsChainEntry {
                        cache_id: self.id,
                        epoch: cur_epoch,
                        docroot: docroot.to_path_buf(),
                        dir_prefix: dir_prefix.to_owned(),
                        access_file_name: access_file_name.to_owned(),
                        chain: chain.clone(),
                        deadline,
                    });
                }
            });
        }
        (chain, deadline)
    }

    /// Load a single directory's `.htaccess`, reparsing on mtime change.
    /// Returns `None` if there is no `.htaccess` there.
    pub fn get_or_load(&self, dir: &Path) -> Option<Arc<Htaccess>> {
        self.get_or_load_named(dir, ".htaccess")
    }

    /// Load a single directory's access file (named `access_file_name`),
    /// reparsing on mtime change. Returns `None` if the file is absent.
    ///
    /// The cache is keyed by the full access-file path (`dir/access_file_name`),
    /// so two vhosts that share a directory but use different access file names
    /// do not collide.
    pub fn get_or_load_named(&self, dir: &Path, access_file_name: &str) -> Option<Arc<Htaccess>> {
        self.load(dir, access_file_name).0
    }

    /// Zero-allocation fast path for chain walks: temporarily pushes
    /// `access_file_name` onto `cur` to probe `self.inner` by `&Path` before
    /// popping it back, avoiding a fresh `PathBuf` allocation per directory level.
    fn load_at(
        &self,
        cur: &mut PathBuf,
        access_file_name: &str,
        now: Instant,
    ) -> (Option<Arc<Htaccess>>, bool, Instant) {
        cur.push(access_file_name);
        let cur_epoch = self.epoch.load(Ordering::Acquire);
        if !self.revalidate_ttl.is_zero() {
            let slot = tls_htaccess_slot(self.id, cur.as_path());
            let tls_hit = HTACCESS_TLS_CACHE.with(|cell| {
                let table = cell.borrow();
                let entry = table.get(slot)?.as_ref()?;
                if entry.cache_id == self.id
                    && entry.epoch == cur_epoch
                    && now < entry.valid_until
                    && entry.path.as_path() == cur.as_path()
                {
                    Some((entry.parsed.clone(), entry.dir_missing, entry.valid_until))
                } else {
                    None
                }
            });
            if let Some(res) = tls_hit {
                cur.pop();
                return res;
            }
        }
        if let Some(entry) = self.inner.get(cur.as_path()) {
            let checked_ns = entry.checked_at_ns.load(Ordering::Acquire);
            let ttl_ns = self.revalidate_ttl.as_nanos().min(u64::MAX as u128) as u64;
            let now_ns = instant_to_ns(now);
            if !self.revalidate_ttl.is_zero()
                && checked_ns != 0
                && now_ns.saturating_sub(checked_ns) < ttl_ns
            {
                let valid_until = ns_to_instant(checked_ns) + self.revalidate_ttl;
                let parsed = entry.parsed.clone();
                let dir_missing = entry.dir_missing;
                drop(entry);
                let slot = tls_htaccess_slot(self.id, cur.as_path());
                HTACCESS_TLS_CACHE.with(|cell| {
                    let mut table = cell.borrow_mut();
                    if let Some(dst) = table.get_mut(slot) {
                        *dst = Some(TlsHtaccessEntry {
                            cache_id: self.id,
                            epoch: cur_epoch,
                            path: cur.clone(),
                            parsed: parsed.clone(),
                            dir_missing,
                            valid_until,
                        });
                    }
                });
                cur.pop();
                return (parsed, dir_missing, valid_until);
            }
        }
        cur.pop();
        self.load(cur, access_file_name)
    }

    /// [`get_or_load_named`](Self::get_or_load_named) plus whether `dir` itself is
    /// missing (the chain walk stops there).
    fn load(&self, dir: &Path, access_file_name: &str) -> (Option<Arc<Htaccess>>, bool, Instant) {
        let file = dir.join(access_file_name);

        // Fast path: within the revalidation window, trust the cache — no stat.
        // Also coalesce concurrent 1 s revalidation ticks so only one thread runs
        // `stat(2)` while siblings keep serving the cached entry briefly.
        let mut claimed_reval = false;
        if let Some(entry) = self.inner.get(&file) {
            if !self.revalidate_ttl.is_zero() {
                let checked_ns = entry.checked_at_ns.load(Ordering::Acquire);
                let ttl_ns = self.revalidate_ttl.as_nanos().min(u64::MAX as u128) as u64;
                let now = Instant::now();
                let now_ns = instant_to_ns(now);
                if checked_ns != 0 && now_ns.saturating_sub(checked_ns) < ttl_ns {
                    return (
                        entry.parsed.clone(),
                        entry.dir_missing,
                        ns_to_instant(checked_ns) + self.revalidate_ttl,
                    );
                }
                if !entry.read_failed {
                    if entry
                        .revalidating
                        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Relaxed)
                        .is_ok()
                    {
                        claimed_reval = true;
                    } else if checked_ns != 0
                        && now_ns.saturating_sub(checked_ns) <= ttl_ns.saturating_add(50_000_000)
                    {
                        // Return `now` as the deadline so TLS and response memos
                        // never re-cache an unverified stale entry for +50ms.
                        return (entry.parsed.clone(), entry.dir_missing, now);
                    }
                }
            }
        }
        struct RevalReset<'a> {
            cache: &'a HtaccessCache,
            file: &'a Path,
            armed: bool,
        }
        impl Drop for RevalReset<'_> {
            fn drop(&mut self) {
                if self.armed
                    && let Some(entry) = self.cache.inner.get(self.file)
                {
                    entry.revalidating.store(false, Ordering::Release);
                }
            }
        }
        let mut reval_guard = RevalReset {
            cache: self,
            file: &file,
            armed: claimed_reval,
        };

        let cur_stamp = match FileStamp::of(&file) {
            Ok(stamp) => stamp,
            // As for an unreadable file below, but not remembered: the next request
            // looks again, and `now` keeps every memo from holding the denial.
            Err(e) => {
                tracing::warn!(path = %file.display(), error = %e, "unreadable .htaccess; failing closed");
                return (Some(deny_all_sentinel()), false, Instant::now());
            }
        };

        // Revalidate: if the file is unchanged, refresh the check timestamp and reuse.
        if let Some(hit) = self.revalidated(&file, dir, cur_stamp) {
            return hit;
        }

        // Cache miss or stale. An existing file is read and parsed by one thread at a
        // time; the others wait and then find its entry, instead of every request that
        // arrives after a restart or an edit parsing the same file on its own thread.
        let parse_guard = cur_stamp.is_some().then(|| {
            use std::hash::{Hash, Hasher};
            let mut hasher = std::collections::hash_map::DefaultHasher::new();
            file.hash(&mut hasher);
            self.parse_locks[hasher.finish() as usize % PARSE_LOCK_STRIPES]
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
        });
        if parse_guard.is_some()
            && let Some(hit) = self.revalidated(&file, dir, cur_stamp)
        {
            return hit;
        }

        // (Re)parse, with no map guard held during the read/parse.
        // Bytes, not read_to_string: a non-UTF-8 byte (any comment in a legacy
        // encoding) must not downgrade a protected directory to "no rules".
        // Skip `open()` when `stat` already proved `.htaccess` does not exist.
        let read_result = if cur_stamp.is_some() {
            read_htaccess_capped(&file).map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
        } else {
            Err(std::io::Error::from(std::io::ErrorKind::NotFound))
        };
        let read_failed = cur_stamp.is_some() && read_result.is_err();
        let dir_missing = cur_stamp.is_none() && !is_dir(dir);
        if cur_stamp.is_some() && read_result.is_ok() {
            self.parses.fetch_add(1, Ordering::Relaxed);
        }
        let parsed = match (cur_stamp, read_result) {
            // The rewrite prefilter is built afterwards, off this thread: it is most
            // of the cost of a long rule chain, and the rules give the same result
            // without it.
            (Some(_), Ok(text)) => match Htaccess::parse_deferred(&text) {
                Ok(h) => {
                    if let Some(line) = h.rewrite_in_section {
                        tracing::warn!(path = %file.display(), line, "RewriteRule inside <Files> or <If> runs for the whole folder");
                    }
                    Some(Arc::new(h))
                }
                Err(e) => {
                    tracing::warn!(path = %file.display(), error = %e, "failed to parse .htaccess");
                    // Fail CLOSED like Apache (which 500s the request): `parse`
                    // is all-or-nothing, so memoizing a failure as "no access
                    // file" would silently strip the directory's deny rules for
                    // as long as the typo stands. The sentinel is cached like a
                    // real parse and self-heals when the fixed file's mtime
                    // changes.
                    Some(deny_all_sentinel())
                }
            },
            // A present-but-unreadable file (EACCES, EISDIR, a raced unlink) is
            // NOT "absent": absent means no rules exist, while unreadable means
            // rules exist and we cannot know them — deny until it is readable
            // again (`read_failed` makes every revalidation retry the read).
            (Some(_), Err(e)) => {
                tracing::warn!(path = %file.display(), error = %e, "unreadable .htaccess; failing closed");
                Some(deny_all_sentinel())
            }
            _ => None,
        };

        // Cap growth: an entry is memoized when its class (present access file vs
        // absent) is under the soft cap or it refreshes a key already present.
        // Past the cap a path still resolves correctly, it just is not cached.
        let checked_at = Instant::now();
        let negative = parsed.is_none();
        let class = if negative {
            &self.negative_count
        } else {
            &self.count
        };
        let admit = self.inner.contains_key(&file)
            || if negative {
                file.as_os_str().len() <= MAX_NEGATIVE_KEY_BYTES
                    && (class.load(Ordering::Relaxed) < MAX_HTACCESS_ENTRIES
                        || self.sweep_negative())
            } else {
                class.load(Ordering::Relaxed) < MAX_HTACCESS_ENTRIES
            };
        if admit {
            if let Some(parsed) = &parsed {
                queue_prefilter_build(parsed);
            }
            // Disarm before replacing the entry so `RevalReset::drop` cannot
            // clobber the newly inserted entry's `revalidating` flag.
            reval_guard.armed = false;
            let prev = self.inner.insert(
                file.clone(),
                Entry {
                    parsed: parsed.clone(),
                    stamp: cur_stamp,
                    checked_at_ns: AtomicU64::new(instant_to_ns(checked_at).max(1)),
                    revalidating: AtomicBool::new(false),
                    read_failed,
                    dir_missing,
                },
            );
            match prev {
                Some(p) if p.parsed.is_none() == negative => {}
                Some(_) => {
                    class.fetch_add(1, Ordering::Relaxed);
                    let other = if negative {
                        &self.count
                    } else {
                        &self.negative_count
                    };
                    saturating_dec(other, 1);
                }
                None => {
                    class.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
        (parsed, dir_missing, checked_at + self.revalidate_ttl)
    }

    /// Drop every absent-file entry (rate-limited). Returns whether room was made.
    fn sweep_negative(&self) -> bool {
        let now_ms = self.created.elapsed().as_millis() as u64 + 1;
        let last = self.last_sweep_ms.load(Ordering::Relaxed);
        if last != 0 && now_ms.saturating_sub(last) < NEGATIVE_SWEEP_INTERVAL.as_millis() as u64 {
            return false;
        }
        if self
            .last_sweep_ms
            .compare_exchange(last, now_ms, Ordering::Relaxed, Ordering::Relaxed)
            .is_err()
        {
            return false;
        }
        let mut removed = 0;
        self.inner.retain(|_, e| {
            let keep = e.parsed.is_some();
            removed += usize::from(!keep);
            keep
        });
        saturating_dec(&self.negative_count, removed);
        self.negative_count.load(Ordering::Relaxed) < MAX_HTACCESS_ENTRIES
    }

    /// Number of cached directory entries (for diagnostics/tests).
    pub fn len(&self) -> usize {
        self.inner.len()
    }

    /// Whether the cache holds no entries.
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    /// Drop all cached entries (e.g. on a config reload). Resets the soft-cap
    /// counter too: forgetting this leaves `count` pinned at the cap while the
    /// map is empty, so the insert guard (`count < MAX || contains_key`) blocks
    /// ALL re-caching and every access file re-parses per request — recompiling
    /// its regex DFAs into a multi-core CPU storm (seen live 2026-06-13 after a
    /// SIGHUP config reload).
    pub fn clear(&self) {
        self.inner.clear();
        self.absent_first_seg.clear();
        self.absent_first_seg_len.store(0, Ordering::Relaxed);
        self.count.store(0, Ordering::Relaxed);
        self.negative_count.store(0, Ordering::Relaxed);
        self.epoch.fetch_add(1, Ordering::Release);
    }

    /// (test) Entries counted against the soft cap. Diverges from [`len`](Self::len)
    /// only when `clear` fails to reset the counter — the regression hook.
    #[cfg(test)]
    pub(crate) fn cap_count(&self) -> usize {
        self.count.load(Ordering::Relaxed) + self.negative_count.load(Ordering::Relaxed)
    }
}

fn saturating_dec(counter: &AtomicUsize, n: usize) {
    let _ = counter.try_update(Ordering::Relaxed, Ordering::Relaxed, |c| {
        Some(c.saturating_sub(n))
    });
}

#[cfg(test)]
mod deadline_tests {
    use super::*;

    /// Regression (#604): a docroot `.htaccess` whose access-section regex does not
    /// compile denies everything under it until the file is fixed.
    #[test]
    fn uncompilable_section_regex_installs_the_deny_all_sentinel() {
        let root = std::env::temp_dir().join(format!("hj-bad-section-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(
            root.join(".htaccess"),
            "<FilesMatch \"[unterminated\">\n  Require all denied\n</FilesMatch>\n",
        )
        .unwrap();
        let cache = HtaccessCache::new();
        let (chain, _) =
            cache.load_chain_with_dirs_and_deadline(&root, "/anything.txt", ".htaccess");
        assert_eq!(chain.len(), 1);
        assert_eq!(
            chain[0].1.access_decision("/anything.txt", "GET"),
            crate::directives::AccessDecision::Denied
        );
        std::fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn absence_and_nested_entries_keep_original_freshness_deadlines() {
        let root = std::env::temp_dir().join(format!("hj-policy-deadline-{}", std::process::id()));
        std::fs::create_dir_all(root.join("child")).unwrap();
        let cache = HtaccessCache::new();
        cache.get_or_load(&root);
        let checked_at = Instant::now() - Duration::from_millis(800);
        cache
            .inner
            .get(&root.join(".htaccess"))
            .unwrap()
            .checked_at_ns
            .store(instant_to_ns(checked_at), Ordering::Release);
        let (chain, deadline) =
            cache.load_chain_with_dirs_and_deadline(&root, "/child/file", ".htaccess");
        assert!(chain.is_empty());
        assert_eq!(deadline, checked_at + REVALIDATE_TTL);
        std::fs::write(root.join(".htaccess"), "Require all denied").unwrap();
        let ttl_ns = REVALIDATE_TTL.as_nanos() as u64;
        cache
            .inner
            .get(&root.join(".htaccess"))
            .unwrap()
            .checked_at_ns
            .try_update(Ordering::AcqRel, Ordering::Relaxed, |v| {
                Some(v.saturating_sub(ttl_ns))
            })
            .unwrap();
        HTACCESS_TLS_CACHE.with(|cell| {
            for slot in cell.borrow_mut().iter_mut() {
                *slot = None;
            }
        });
        HTACCESS_CHAIN_TLS_CACHE.with(|cell| {
            for slot in cell.borrow_mut().iter_mut() {
                *slot = None;
            }
        });
        let (chain, _) = cache.load_chain_with_dirs_and_deadline(&root, "/child/file", ".htaccess");
        assert!(
            chain[0].1.access_decision("/child/file", "GET")
                == crate::directives::AccessDecision::Denied
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    /// An access file whose `stat` fails for another reason than absence may hold rules:
    /// deny, and apply them as soon as it can be read.
    #[test]
    fn an_access_file_that_cannot_be_looked_at_is_not_absent() {
        let root = std::env::temp_dir().join(format!("hj-stat-fails-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let file = root.join(".htaccess");
        std::os::unix::fs::symlink(&file, &file).unwrap();
        let cache = HtaccessCache::new();
        let decision = || {
            let now = Instant::now();
            let (chain, until) = cache.load_shared_chain_at(&root, "/a.txt", ".htaccess", now);
            let decision = chain
                .files
                .first()
                .map(|h| h.access_decision("/a.txt", "GET"));
            (decision, until > now)
        };
        let denied = Some(crate::directives::AccessDecision::Denied);
        assert_eq!(decision().0, denied);
        std::fs::remove_file(&file).unwrap();
        std::fs::write(&file, "Header set X-Rules seen\n").unwrap();
        let (decision, memoized) = decision();
        assert!(decision.is_some() && decision != denied, "{decision:?}");
        assert!(memoized);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn htaccess_read_rejects_non_regular_files() {
        // #620: a directory (or FIFO/device) named .htaccess must fail, not block/OOM.
        let root = std::env::temp_dir().join(format!("hj-htcap-{}", std::process::id()));
        std::fs::create_dir_all(root.join(".htaccess")).unwrap();
        assert!(read_htaccess_capped(&root.join(".htaccess")).is_err());
        std::fs::remove_dir_all(&root).unwrap();
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join(".htaccess"), "Require all denied").unwrap();
        assert_eq!(
            read_htaccess_capped(&root.join(".htaccess")).unwrap(),
            b"Require all denied"
        );
        // Past the byte or line cap a file fails closed instead of being parsed.
        let rules = "RewriteRule ^a$ - [F]\n".repeat(MAX_HTACCESS_LINES + 1);
        std::fs::write(root.join(".htaccess"), &rules).unwrap();
        assert!(read_htaccess_capped(&root.join(".htaccess")).is_err());
        let rules = "RewriteRule ^a$ - [F]\n".repeat(MAX_HTACCESS_LINES - 1);
        std::fs::write(root.join(".htaccess"), &rules).unwrap();
        assert!(read_htaccess_capped(&root.join(".htaccess")).is_ok());
        let big = format!("# {}\n", "x".repeat(MAX_HTACCESS_BYTES as usize));
        std::fs::write(root.join(".htaccess"), big).unwrap();
        assert!(read_htaccess_capped(&root.join(".htaccess")).is_err());
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn shared_chain_views_follow_the_same_directory_deadline_and_clear() {
        let root = std::env::temp_dir().join(format!("hj-shared-chain-{}", std::process::id()));
        std::fs::create_dir_all(root.join("child")).unwrap();
        std::fs::write(root.join(".htaccess"), "Require all granted").unwrap();
        let cache = HtaccessCache::new();
        let load = |path, at| cache.load_shared_chain_at(&root, path, ".htaccess", at);
        let now = Instant::now();
        let (first, expiry) = load("/child/a", now);
        let (second, other_expiry) = load("/child/b", now);
        assert_eq!(expiry, other_expiry);
        assert!(Arc::ptr_eq(&first.files, &second.files));
        assert!(Arc::ptr_eq(&first.with_dirs, &second.with_dirs));
        assert_eq!(first.files.len(), 1);
        std::fs::write(root.join("child/.htaccess"), "Require all denied").unwrap();
        // Age the backing entry too, without waiting for the wall clock.
        let ttl_ns = REVALIDATE_TTL.as_nanos() as u64;
        cache
            .inner
            .get(&root.join("child/.htaccess"))
            .unwrap()
            .checked_at_ns
            .try_update(Ordering::AcqRel, Ordering::Relaxed, |v| {
                Some(v.saturating_sub(ttl_ns))
            })
            .unwrap();
        let (changed, _) = load("/child/b", expiry);
        assert_eq!(changed.files.len(), 2);
        assert_eq!(changed.with_dirs[0].0, root);
        assert_eq!(changed.with_dirs[1].0, root.join("child"));
        for ((_, rule), flat) in changed.with_dirs.iter().zip(changed.files.iter()) {
            assert!(Arc::ptr_eq(rule, flat));
        }
        assert_eq!(first.files.len(), 1, "the earlier snapshot stays intact");
        std::fs::remove_file(root.join(".htaccess")).unwrap();
        cache.clear();
        let (last, _) = load("/child/b", expiry);
        assert_eq!(last.files.len(), 1);
        assert_eq!(last.with_dirs[0].0, root.join("child"));
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn clear_invalidates_tls_micro_cache_immediately() {
        // #1289: `HtaccessCache::clear()` must bump the epoch so worker TLS
        // micro-caches immediately observe updated `.htaccess` files without
        // waiting for `REVALIDATE_TTL`.
        let root = std::env::temp_dir().join(format!("hj-tls-clear-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let cache = HtaccessCache::new();
        let (chain, _) = cache.load_chain_with_dirs_and_deadline(&root, "/a.txt", ".htaccess");
        assert!(chain.is_empty());
        // Warm TLS micro-cache with a second call.
        let (chain, _) = cache.load_chain_with_dirs_and_deadline(&root, "/a.txt", ".htaccess");
        assert!(chain.is_empty());
        // Write deny rule and clear the cache.
        std::fs::write(root.join(".htaccess"), "Require all denied").unwrap();
        cache.clear();
        let (chain, _) = cache.load_chain_with_dirs_and_deadline(&root, "/a.txt", ".htaccess");
        assert_eq!(chain.len(), 1);
        assert_eq!(
            chain[0].1.access_decision("/a.txt", "GET"),
            crate::directives::AccessDecision::Denied
        );
        std::fs::remove_dir_all(&root).unwrap();
    }
}
