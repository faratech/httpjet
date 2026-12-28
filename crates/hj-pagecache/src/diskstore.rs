//! tmpfs-file persistence for the page store (`--page-cache-store-path`, e.g.
//! `/dev/shm/jetcache`) — the same method LiteSpeed Enterprise uses for
//! `/dev/shm/lscache`, clean-room.
//!
//! One **immutable file per body version**: a re-store writes a NEW file (unique
//! `-<seq>` suffix) and the predecessor is unlinked, so a published file's bytes
//! can never change under a reader — an in-flight hit either reads exactly the
//! bytes its resident metadata describes or gets a clean `Err` (fail-closed
//! miss). The temporary file gets a final name with a no-replace rename
//! or a hard link. There is no fsync because the cache is
//! disposable on a host reboot anyway.
//!
//! Each file is fully self-describing (versioned header + the complete key +
//! tags + response headers + body), so a boot-time scan can rebuild the in-RAM
//! index from nothing — that is what makes the cache survive
//! `systemctl restart httpjet`.
//!
//! Layout: `root/<h0>/<h1>/<h2>/<16-hex-fnv64>-<seq>.pc` — three single-hex-char
//! levels (4096 leaf dirs, ~35 files/dir at prod's ~140K entries), LSWS-style.
//! Correctness never depends on the filename: the real key is parsed from the
//! meta block (the index is exact-Eq) and the filename is only a locator.

use std::collections::{HashMap, HashSet};
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http::{HeaderName, HeaderValue};
use parking_lot::{Mutex, RwLock};

use crate::key::PageCacheKey;
use crate::store::{CachedResponse, FileId, PageScope};

const MAGIC: [u8; 4] = *b"HJPC";

const READ_SCRATCH_MAX: usize = 256 * 1024;
const READ_SCRATCH_SLOTS: usize = 4;

thread_local! {
    static READ_SCRATCH_POOL: std::cell::RefCell<Vec<Vec<u8>>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

fn take_read_scratch(need: usize) -> Vec<u8> {
    let mut buf = READ_SCRATCH_POOL
        .with(|pool| pool.borrow_mut().pop())
        .unwrap_or_default();
    buf.clear();
    if buf.capacity() < need {
        buf.reserve(need - buf.len());
    }
    buf
}

fn return_read_scratch(mut buf: Vec<u8>) {
    if buf.capacity() == 0 || buf.capacity() > READ_SCRATCH_MAX {
        return;
    }
    buf.clear();
    let _ = READ_SCRATCH_POOL.try_with(|pool| {
        if let Ok(mut guard) = pool.try_borrow_mut()
            && guard.len() < READ_SCRATCH_SLOTS
        {
            guard.push(buf);
        }
    });
}

struct PooledReadBuf(Vec<u8>);

impl AsRef<[u8]> for PooledReadBuf {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl Drop for PooledReadBuf {
    fn drop(&mut self) {
        let buf = std::mem::take(&mut self.0);
        return_read_scratch(buf);
    }
}
// Version 3 is a security-policy epoch as well as a wire-format version. Older
// files may contain static script-source responses admitted before exact opened
// target classification. Boot scan must reject and unlink them on the first
// fixed-binary restart; new entries cannot cross that guard.
const VERSION: u16 = 3;
/// Boot-scan walker thread cap: tmpfs metadata reads parallelize well but the
/// win flattens past a few cores, and prod boxes share cores with live serving.
const SCAN_MAX_THREADS: usize = 8;
/// Fixed header: magic, version, flags, meta_len, body_len, status, reserved,
/// dict_gen, stored_unix_ms, ttl_ms, swr_ms, sie_ms, private_owner.
/// ALL containers (page AND static) carry an 80-byte header: the historical 64
/// bytes PLUS a 16-byte integrity tag (security #260): HMAC-SHA256(key,
/// header-fields || meta), truncated. The tag authenticates the identity-bearing
/// metadata so a same-uid writer cannot forge or relocate entries; body bytes are
/// bound by the authenticated lengths plus the serve-time identity guard. A
/// UNIFORM layout keeps every reader/writer/streaming-offset on one constant.
const HEADER_LEN: u64 = 80;

/// Above this size read only the header and the body, skipping the metadata.
const SINGLE_READ_BODY_LIMIT: u64 = 512 * 1024;
const TAG_LEN: usize = 16;
const FLAG_PRIVATE: u16 = 1 << 0;
const FLAG_STATIC: u16 = 1 << 1;
/// Parse-time sanity bounds (the real caps are the store's max_obj_bytes; these
/// only stop a corrupt length prefix from driving a huge allocation).
const MAX_META_LEN: u32 = 4 << 20;
const MAX_BODY_LEN: u32 = 256 << 20;
const STAMP_NAME: &str = ".purge_all_stamp";
const TAG_STAMP_NAME: &str = ".tag_purge_stamps";
const OPENAT2_UNKNOWN: u8 = 0;
const OPENAT2_SUPPORTED: u8 = 1;
const OPENAT2_UNSUPPORTED: u8 = 2;
#[cfg(unix)]
const PRIVATE_DIR_MODE: u32 = 0o700;
#[cfg(unix)]
const PRIVATE_FILE_MODE: u32 = 0o600;
pub(crate) const TAG_PURGE_FLOOR_RECORD_BYTES: u64 = 19;
pub(crate) const TAG_PURGE_STAMP_RECORD_BYTES: u64 = 36;

/// Why a file was rejected.
#[derive(Debug)]
pub enum ReadError {
    Io(io::Error),
    /// Failed validation (bad magic/version/lengths/encoding) — unlink it.
    Corrupt(&'static str),
}

impl From<io::Error> for ReadError {
    fn from(e: io::Error) -> Self {
        ReadError::Io(e)
    }
}

/// Everything `read_meta` recovers from a file — the caller (the store's boot
/// scan) decides keep-vs-unlink and rebuilds `PageCacheKey`/`CachedResponse`.
/// `variants` are deliberately not persisted: they exist only for hit-proven
/// entries and the PC2-lazy fill recreates them on the first post-restart hit.
pub struct ScannedEntry {
    pub key: PageCacheKey,
    pub status: u16,
    pub identity: String,
    pub headers: Vec<(HeaderName, HeaderValue)>,
    pub dict_gen: u32,
    pub tags: Vec<Arc<str>>,
    pub vary_cookie_name: String,
    pub vary_value: String,
    pub scope: PageScope,
    pub stored_unix_ms: u64,
    pub ttl: Duration,
    pub swr: Duration,
    pub sie: Duration,
    pub body_len: u32,
    pub meta_len: u32,
    pub disk_total: u32,
    pub version_seq: u64,
    pub path: PathBuf,
}

pub struct ScannedStaticEntry {
    pub vhost_id: u32,
    pub cache_path: String,
    pub source_path: PathBuf,
    pub file_id: FileId,
    pub content_type: Arc<str>,
    pub etag: String,
    pub last_modified: String,
    pub body_len: u32,
    pub meta_len: u32,
    pub disk_total: u32,
    pub path: PathBuf,
}

#[derive(Default)]
pub(crate) struct TagPurgeState {
    pub floor_ms: u64,
    pub stamps: HashMap<u64, u64>,
    pub record_count: u64,
    pub stamp_record_count: u64,
    pub byte_len: u64,
    pub corrupt: bool,
    /// One floor record plus one record per retained exact stamp, with no
    /// duplicates or already-subsumed stamps. Record order is immaterial.
    pub canonical: bool,
}

#[derive(Debug)]
pub struct StoredBodyFile {
    pub path: PathBuf,
    pub file: fs::File,
    pub file_len: u64,
    pub body_start: u64,
    pub body_len: u32,
}

pub(crate) struct PreparedEntry {
    leaf: Arc<fs::File>,
    tmp_name: String,
    boot_registration: Option<TempRegistration>,
    tmp_unlinked: bool,
    dir: PathBuf,
    hex: String,
    final_ext: &'static str,
    disk_total: u32,
}

struct TempRegistration {
    files: Arc<Mutex<HashSet<PathBuf>>>,
    path: PathBuf,
}

enum Publication {
    Moved,
    Linked,
}

impl PreparedEntry {
    fn publish_name(&self, name: &str, try_rename: bool) -> rustix::io::Result<Publication> {
        use rustix::fs;
        #[cfg(target_os = "linux")]
        if try_rename {
            use rustix::io::Errno;
            match fs::renameat_with(
                &self.leaf,
                self.tmp_name.as_str(),
                &self.leaf,
                name,
                fs::RenameFlags::NOREPLACE,
            ) {
                Ok(()) => return Ok(Publication::Moved),
                // A filesystem or syscall filter may lack no-replace renames.
                Err(Errno::NOSYS | Errno::OPNOTSUPP | Errno::INVAL | Errno::PERM) => {}
                Err(error) => return Err(error),
            }
        }
        fs::linkat(
            &self.leaf,
            self.tmp_name.as_str(),
            &self.leaf,
            name,
            fs::AtFlags::empty(),
        )?;
        Ok(Publication::Linked)
    }
}

impl Drop for PreparedEntry {
    fn drop(&mut self) {
        if let Some(registration) = &self.boot_registration {
            registration.files.lock().remove(&registration.path);
        }
        if !self.tmp_unlinked {
            let _ = rustix::fs::unlinkat(
                &self.leaf,
                self.tmp_name.as_str(),
                rustix::fs::AtFlags::empty(),
            );
        }
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct ScanSummary {
    pub loaded: u64,
    pub rejected: u64,
    pub corrupt_removed: u64,
    pub tmp_removed: u64,
    /// Fan-out directory opens and listings that failed. Whatever such a directory holds
    /// stays on tmpfs unindexed and uncharged until the next restart.
    pub dir_errors: u64,
}

/// Count and log a fan-out directory the boot scan cannot read. A directory that is not
/// there is skipped silently: it holds nothing to strand.
fn scan_dir<T>(result: io::Result<T>, dir: &Path, sum: &mut ScanSummary) -> Option<T> {
    match result {
        Ok(value) => Some(value),
        Err(error) => {
            if error.kind() != io::ErrorKind::NotFound {
                sum.dir_errors += 1;
                tracing::warn!(
                    path = %dir.display(),
                    %error,
                    "jetcache: boot scan skipped an unreadable directory"
                );
            }
            None
        }
    }
}

pub struct DiskStore {
    /// Operator-facing configured path. Filesystem authority is `root_fd`; no
    /// cache operation re-resolves this pathname after startup.
    root: PathBuf,
    root_fd: Arc<fs::File>,
    /// Capability cache for the one-syscall rooted reader. A seccomp policy or
    /// old filesystem that rejects openat2 pays the probe once, then stays on
    /// the descriptor-walk fallback.
    openat2_state: AtomicU8,
    /// Final files published by this process while its boot scan is pending. Publication
    /// and scan membership checks share this mutex, so the scanner can never mistake a
    /// just-linked live file for inherited state and reject/unlink it.
    live_files: Mutex<HashSet<PathBuf>>,
    live_tmp_files: Arc<Mutex<HashSet<PathBuf>>>,
    boot_scan_pending: AtomicBool,
    /// Uniquifies the per-version filename. Re-seeded to max(seen)+1 by `scan`
    /// so a restart can never reuse a live file's name.
    seq: AtomicU64,
    /// Leaf fanout chains a persist found removed (externally) and recreated.
    fanout_recreations: AtomicU64,
    /// Leaf directories opened so far, by the first three hash digits: a store and a removal
    /// would otherwise open and close one each. Empty when the process may open few files.
    leaves: Box<[RwLock<Option<Arc<fs::File>>>]>,
}

const LEAVES: usize = 16 * 16 * 16;

fn leaf_slots() -> Box<[RwLock<Option<Arc<fs::File>>>]> {
    let files = rustix::process::getrlimit(rustix::process::Resource::Nofile).current;
    let slots = if files.is_none_or(|n| n >= 8 * LEAVES as u64) {
        LEAVES
    } else {
        0
    };
    (0..slots).map(|_| RwLock::new(None)).collect()
}

fn rustix_io(error: rustix::io::Errno) -> io::Error {
    io::Error::from_raw_os_error(error.raw_os_error())
}

fn write_all_vectored3(f: &mut fs::File, a: &[u8], b: &[u8], c: &[u8]) -> io::Result<()> {
    let mut bufs = [
        io::IoSlice::new(a),
        io::IoSlice::new(b),
        io::IoSlice::new(c),
    ];
    let mut slices: &mut [io::IoSlice<'_>] = &mut bufs;
    while !slices.is_empty() {
        match f.write_vectored(slices) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "failed to write whole buffer",
                ));
            }
            Ok(n) => io::IoSlice::advance_slices(&mut slices, n),
            Err(ref e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn openat2_unavailable(error: rustix::io::Errno) -> bool {
    error == rustix::io::Errno::NOSYS
        || error == rustix::io::Errno::OPNOTSUPP
        || error == rustix::io::Errno::INVAL
        || error == rustix::io::Errno::PERM
}

fn validate_owned_dir(file: &fs::File, display: &Path) -> io::Result<fs::Metadata> {
    let metadata = file.metadata()?;
    if !metadata.is_dir() || metadata.uid() != rustix::process::geteuid().as_raw() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "page-cache directory {} is not an owner-controlled directory",
                display.display()
            ),
        ));
    }
    Ok(metadata)
}

fn current_euid() -> u32 {
    static EUID: std::sync::OnceLock<u32> = std::sync::OnceLock::new();
    *EUID.get_or_init(|| rustix::process::geteuid().as_raw())
}

fn validate_owned_file(file: &fs::File, display: &Path, harden: bool) -> io::Result<fs::Metadata> {
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.uid() != current_euid() || metadata.nlink() != 1 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "page-cache file {} must be an owner-controlled regular file with one link",
                display.display()
            ),
        ));
    }
    if harden && metadata.mode() & 0o7777 != PRIVATE_FILE_MODE {
        file.set_permissions(fs::Permissions::from_mode(PRIVATE_FILE_MODE))?;
    }
    Ok(metadata)
}

fn open_secure_root(root: &Path) -> io::Result<fs::File> {
    match fs::symlink_metadata(root) {
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let mut builder = fs::DirBuilder::new();
            builder.mode(PRIVATE_DIR_MODE).create(root)?;
        }
        Err(error) => return Err(error),
    }
    let fd = rustix::fs::openat(
        rustix::fs::CWD,
        root,
        rustix::fs::OFlags::RDONLY
            | rustix::fs::OFlags::DIRECTORY
            | rustix::fs::OFlags::NOFOLLOW
            | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .map_err(rustix_io)?;
    let file = fs::File::from(fd);
    let metadata = validate_owned_dir(&file, root)?;
    if metadata.mode() & 0o7777 != PRIVATE_DIR_MODE {
        #[cfg(test)]
        PRIVATE_DIR_CHMOD_CALLS.with(|calls| calls.set(calls.get() + 1));
        file.set_permissions(fs::Permissions::from_mode(PRIVATE_DIR_MODE))?;
    }
    Ok(file)
}

fn open_dir_at(parent: &fs::File, name: &str) -> io::Result<fs::File> {
    #[cfg(test)]
    OPEN_DIR_AT_CALLS.with(|calls| calls.set(calls.get() + 1));
    rustix::fs::openat(
        parent,
        name,
        rustix::fs::OFlags::RDONLY
            | rustix::fs::OFlags::DIRECTORY
            | rustix::fs::OFlags::NOFOLLOW
            | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .map(fs::File::from)
    .map_err(rustix_io)
}

#[cfg(test)]
thread_local! {
    /// Test-only request-path syscall counter. Thread-local storage keeps the
    /// parallel test runner from making focused open-path assertions flaky.
    static OPEN_DIR_AT_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// Counts final-component file opens on the calling request/test thread.
    static OPEN_FILE_AT_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// Counts actual openat2 attempts on the calling request/test thread.
    static OPENAT2_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// Counts actual directory mode repairs, excluding already-private dirs.
    static PRIVATE_DIR_CHMOD_CALLS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// A path-scoped test probe sees rewinds from boot-scan worker threads without
/// counting unrelated parallel tests that parse a different temporary store.
#[cfg(test)]
static META_REWIND_PROBE_ROOT: Mutex<Option<PathBuf>> = Mutex::new(None);
#[cfg(test)]
static META_REWIND_PROBE_LOCK: Mutex<()> = Mutex::new(());
#[cfg(test)]
static META_REWIND_CALLS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Create-or-open one private fanout directory; `true` when this call created it.
fn prepare_dir_at(parent: &fs::File, name: &str, display: &Path) -> io::Result<(fs::File, bool)> {
    let created = match rustix::fs::mkdirat(parent, name, rustix::fs::Mode::RWXU) {
        Ok(()) => true,
        Err(rustix::io::Errno::EXIST) => false,
        Err(error) => return Err(rustix_io(error)),
    };
    let file = open_dir_at(parent, name)?;
    let metadata = validate_owned_dir(&file, display)?;
    if metadata.mode() & 0o7777 != PRIVATE_DIR_MODE {
        #[cfg(test)]
        PRIVATE_DIR_CHMOD_CALLS.with(|calls| calls.set(calls.get() + 1));
        file.set_permissions(fs::Permissions::from_mode(PRIVATE_DIR_MODE))?;
    }
    Ok((file, created))
}

fn prepare_fanout(root: &Path, root_fd: &fs::File) -> io::Result<()> {
    for h0 in 0..16 {
        let c0 = format!("{h0:x}");
        let p0 = root.join(&c0);
        let (d0, _) = prepare_dir_at(root_fd, &c0, &p0)?;
        for h1 in 0..16 {
            let c1 = format!("{h1:x}");
            let p1 = p0.join(&c1);
            let (d1, _) = prepare_dir_at(&d0, &c1, &p1)?;
            for h2 in 0..16 {
                let c2 = format!("{h2:x}");
                prepare_dir_at(&d1, &c2, &p1.join(&c2))?;
            }
        }
    }
    Ok(())
}

fn create_private_file_at(parent: &fs::File, name: &str) -> io::Result<fs::File> {
    rustix::fs::openat(
        parent,
        name,
        rustix::fs::OFlags::WRONLY
            | rustix::fs::OFlags::CREATE
            | rustix::fs::OFlags::EXCL
            | rustix::fs::OFlags::NOFOLLOW
            | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
    )
    .map(fs::File::from)
    .map_err(rustix_io)
}

fn open_owned_file_at_with_metadata(
    parent: &fs::File,
    name: &OsStr,
    display: &Path,
    harden: bool,
) -> io::Result<(fs::File, fs::Metadata)> {
    #[cfg(test)]
    OPEN_FILE_AT_CALLS.with(|calls| calls.set(calls.get() + 1));
    let fd = rustix::fs::openat(
        parent,
        name,
        rustix::fs::OFlags::RDONLY
            | rustix::fs::OFlags::NOFOLLOW
            | rustix::fs::OFlags::NONBLOCK
            | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .map_err(rustix_io)?;
    let file = fs::File::from(fd);
    let metadata = validate_owned_file(&file, display, harden)?;
    Ok((file, metadata))
}

fn read_dir_names(dir: &fs::File) -> io::Result<Vec<OsString>> {
    let mut names = Vec::new();
    let entries = rustix::fs::Dir::read_from(dir).map_err(rustix_io)?;
    for entry in entries {
        let entry = entry.map_err(rustix_io)?;
        let bytes = entry.file_name().to_bytes();
        if bytes != b"." && bytes != b".." {
            names.push(OsString::from_vec(bytes.to_vec()));
        }
    }
    names.sort_unstable();
    Ok(names)
}

impl DiskStore {
    /// Open (creating if needed) the store root. Cheap — the leaf fanout is
    /// prepared once here and the boot scan handles `.tmp` cleanup. Every later
    /// filesystem operation is rooted at the pinned directory descriptor.
    pub fn open(root: &Path) -> io::Result<DiskStore> {
        let root_fd = Arc::new(open_secure_root(root)?);
        prepare_fanout(root, &root_fd)?;
        // Seed the per-version filename counter PAST any prior run's ids, so a store that races
        // the concurrent boot warm-scan window can't reuse — and `rename`-clobber — a persisted
        // file left by a previous process (the counter used to restart at 1 each boot and was
        // only reseeded at the END of the seconds-long scan, while serving begins immediately).
        // A wall-clock nanosecond base is monotonic across restarts (a process cannot emit >1e9
        // versions/sec), so a new run's `-<seq>` suffixes never alias an old run's; the scan still
        // fetch_max()es past the on-disk max as a backstop, and `write_entry` additionally refuses
        // to overwrite an existing file. Falls back to 1 only if the clock predates the epoch.
        let seed = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(1)
            .max(1);
        Ok(DiskStore {
            root: root.to_path_buf(),
            root_fd,
            openat2_state: AtomicU8::new(OPENAT2_UNKNOWN),
            live_files: Mutex::new(HashSet::new()),
            live_tmp_files: Arc::new(Mutex::new(HashSet::new())),
            boot_scan_pending: AtomicBool::new(true),
            seq: AtomicU64::new(seed),
            fanout_recreations: AtomicU64::new(0),
            leaves: leaf_slots(),
        })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn fanout_recreations(&self) -> u64 {
        self.fanout_recreations.load(Ordering::Relaxed)
    }

    fn display_dir(&self, hex: &str) -> PathBuf {
        // Keep room for three directories and a versioned container name.
        let mut path = PathBuf::with_capacity(self.root.as_os_str().len() + 48);
        path.push(&self.root);
        path.push(&hex[0..1]);
        path.push(&hex[1..2]);
        path.push(&hex[2..3]);
        path
    }

    /// Attempt one no-symlink open from the pinned root. `None` means this
    /// kernel/filesystem cannot provide openat2; the caller then uses the
    /// descriptor walk.
    fn open_rooted_fast(
        &self,
        relative: &Path,
        flags: rustix::fs::OFlags,
    ) -> io::Result<Option<fs::File>> {
        if self.openat2_state.load(Ordering::Relaxed) == OPENAT2_UNSUPPORTED {
            return Ok(None);
        }
        #[cfg(test)]
        OPENAT2_CALLS.with(|calls| calls.set(calls.get() + 1));
        let resolve = rustix::fs::ResolveFlags::BENEATH | rustix::fs::ResolveFlags::NO_SYMLINKS;
        match rustix::fs::openat2(
            &self.root_fd,
            relative,
            flags,
            rustix::fs::Mode::empty(),
            resolve,
        ) {
            Ok(fd) => {
                self.openat2_state
                    .store(OPENAT2_SUPPORTED, Ordering::Relaxed);
                Ok(Some(fs::File::from(fd)))
            }
            Err(error) if openat2_unavailable(error) => {
                self.openat2_state
                    .store(OPENAT2_UNSUPPORTED, Ordering::Relaxed);
                Ok(None)
            }
            Err(error) => Err(rustix_io(error)),
        }
    }

    /// Open a validated three-component fanout directory below the pinned root.
    /// Modern Linux resolves the complete parent in one syscall; the fallback
    /// retains the same no-symlink boundary one component at a time.
    fn open_leaf_relative(&self, relative: &Path) -> io::Result<fs::File> {
        let mut components = relative.components();
        let mut names = [""; 3];
        for name in &mut names {
            let Some(std::path::Component::Normal(value)) = components.next() else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid page-cache leaf locator",
                ));
            };
            let bytes = value.as_encoded_bytes();
            if bytes.len() != 1 || !bytes[0].is_ascii_hexdigit() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid page-cache leaf locator",
                ));
            }
            *name = value.to_str().expect("validated hex component is UTF-8");
        }
        if components.next().is_some() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid page-cache leaf locator",
            ));
        }

        let flags = rustix::fs::OFlags::RDONLY
            | rustix::fs::OFlags::DIRECTORY
            | rustix::fs::OFlags::CLOEXEC;
        if let Some(leaf) = self.open_rooted_fast(relative, flags)? {
            return Ok(leaf);
        }
        let d0 = open_dir_at(&self.root_fd, names[0])?;
        let d1 = open_dir_at(&d0, names[1])?;
        open_dir_at(&d1, names[2])
    }

    fn open_leaf(&self, hex: &str) -> io::Result<Arc<fs::File>> {
        let bytes = hex.as_bytes();
        let digits = hex
            .get(..3)
            .filter(|d| d.bytes().all(|b| b.is_ascii_hexdigit()));
        let Some(at) = digits.and_then(|d| usize::from_str_radix(d, 16).ok()) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid page-cache hash locator",
            ));
        };
        let slot = self.leaves.get(at);
        if let Some(leaf) = slot.and_then(|slot| slot.read().clone()) {
            return Ok(leaf);
        }
        let relative = [bytes[0], b'/', bytes[1], b'/', bytes[2]];
        let leaf = Arc::new(self.open_leaf_relative(Path::new(OsStr::from_bytes(&relative)))?);
        if let Some(slot) = slot {
            *slot.write() = Some(leaf.clone());
        }
        Ok(leaf)
    }

    /// Open the directory by its name again next time.
    fn forget_leaf(&self, hex: &str) {
        let at = hex.get(..3).and_then(|d| usize::from_str_radix(d, 16).ok());
        if let Some(slot) = at.and_then(|at| self.leaves.get(at)) {
            slot.write().take();
        }
    }

    /// The first three hash digits of a validated locator.
    fn leaf_digits(relative: &Path) -> String {
        relative
            .components()
            .take(3)
            .map(|digit| digit.as_os_str().to_string_lossy())
            .collect()
    }

    /// Create a temporary file in `leaf`. A directory removed since it was opened refuses new
    /// files: open its successor.
    fn create_tmp(&self, hex: &str, leaf: &mut Arc<fs::File>, name: &str) -> io::Result<fs::File> {
        match create_private_file_at(leaf, name) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                self.forget_leaf(hex);
                *leaf = self.open_leaf_for_write(hex)?;
                create_private_file_at(leaf, name)
            }
            result => result,
        }
    }

    /// [`Self::open_leaf`] for a persist. The fanout is otherwise only built at
    /// open, so a chain an external `/dev/shm` cleaner removed would fail every
    /// later persist to it until restart: recreate it once, component by
    /// component from the pinned root with the same no-follow walk, owner check
    /// and private mode as [`prepare_fanout`]. A removed root stays fatal (the
    /// pinned descriptor is never re-resolved by name).
    fn open_leaf_for_write(&self, hex: &str) -> io::Result<Arc<fs::File>> {
        let error = match self.open_leaf(hex) {
            Ok(leaf) => return Ok(leaf),
            Err(error) if error.kind() == io::ErrorKind::NotFound => error,
            Err(error) => return Err(error),
        };
        let (Some(c0), Some(c1), Some(c2)) = (hex.get(0..1), hex.get(1..2), hex.get(2..3)) else {
            return Err(error);
        };
        let p0 = self.root.join(c0);
        let p1 = p0.join(c1);
        let (d0, created0) = prepare_dir_at(&self.root_fd, c0, &p0)?;
        let (d1, created1) = prepare_dir_at(&d0, c1, &p1)?;
        let (leaf, created2) = prepare_dir_at(&d1, c2, &p1.join(c2))?;
        if created0 || created1 || created2 {
            self.fanout_recreations.fetch_add(1, Ordering::Relaxed);
            tracing::warn!(dir = %self.display_dir(hex).display(),
                "jetcache: fanout directory was removed externally — recreated");
        }
        Ok(Arc::new(leaf))
    }

    fn prepare_container(
        &self,
        hex: String,
        final_ext: &'static str,
        logical_total: u64,
        write: impl FnOnce(&mut fs::File) -> io::Result<()>,
    ) -> io::Result<PreparedEntry> {
        let mut leaf = self.open_leaf_for_write(&hex)?;
        let dir = self.display_dir(&hex);
        let first_seq = self.seq.fetch_add(1, Ordering::Relaxed);
        let tmp_name = format!("{hex}-{first_seq}{final_ext}.tmp");
        let (mut tmp_file, boot_registration) = if self.boot_scan_pending.load(Ordering::Acquire) {
            let mut live_tmp_files = self.live_tmp_files.lock();
            let tmp_file = self.create_tmp(&hex, &mut leaf, &tmp_name)?;
            if self.boot_scan_pending.load(Ordering::Acquire) {
                let path = dir.join(&tmp_name);
                live_tmp_files.insert(path.clone());
                (
                    tmp_file,
                    Some(TempRegistration {
                        files: self.live_tmp_files.clone(),
                        path,
                    }),
                )
            } else {
                (tmp_file, None)
            }
        } else {
            let tmp_file = self.create_tmp(&hex, &mut leaf, &tmp_name)?;
            (tmp_file, None)
        };
        let mut prepared = PreparedEntry {
            leaf,
            tmp_name,
            boot_registration,
            tmp_unlinked: false,
            dir,
            hex,
            final_ext,
            disk_total: 0,
        };
        write(&mut tmp_file)?;
        // Compute allocated disk bytes (`fstat`) and close the temp fd off-lock
        // so only publication itself runs under the shard write lock.
        let metadata = tmp_file.metadata()?;
        prepared.disk_total = allocated_bytes_from_metadata(&metadata, logical_total);
        drop(tmp_file);
        Ok(prepared)
    }

    fn relative_locator<'a>(&self, path: &'a Path) -> io::Result<&'a Path> {
        let relative = path.strip_prefix(&self.root).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "page-cache file is outside the pinned store root",
            )
        })?;
        let mut components = relative.components();
        for _ in 0..3 {
            let Some(std::path::Component::Normal(value)) = components.next() else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid page-cache file locator",
                ));
            };
            let bytes = value.as_encoded_bytes();
            if bytes.len() != 1 || !bytes[0].is_ascii_hexdigit() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid page-cache file locator",
                ));
            }
        }
        if !matches!(components.next(), Some(std::path::Component::Normal(_)))
            || components.next().is_some()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid page-cache file locator",
            ));
        }
        Ok(relative)
    }

    /// Open a cache locator from the pinned, owner-validated root. Linux uses
    /// one `openat2(2)` with `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS`; the
    /// portable fallback opens each owner-controlled fanout directory with
    /// `O_NOFOLLOW`. Both paths validate the final file's type, owner and link
    /// count after opening it.
    fn open_path_with_metadata(
        &self,
        path: &Path,
        harden: bool,
    ) -> io::Result<(fs::File, fs::Metadata)> {
        let relative = self.relative_locator(path)?;
        let opened = self.open_locator(relative, path, harden);
        if opened.is_err() {
            // Entries go where readers look for them: the kept handle may be of a directory
            // that has been moved away.
            self.forget_leaf(&Self::leaf_digits(relative));
        }
        opened
    }

    fn open_locator(
        &self,
        relative: &Path,
        path: &Path,
        harden: bool,
    ) -> io::Result<(fs::File, fs::Metadata)> {
        let flags =
            rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::NONBLOCK | rustix::fs::OFlags::CLOEXEC;
        if let Some(file) = self.open_rooted_fast(relative, flags)? {
            let metadata = validate_owned_file(&file, path, harden)?;
            return Ok((file, metadata));
        }
        let (Some(leaf_relative), Some(name)) = (relative.parent(), relative.file_name()) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid page-cache file locator",
            ));
        };
        let leaf = self.open_leaf_relative(leaf_relative)?;
        open_owned_file_at_with_metadata(&leaf, name, path, harden)
    }

    #[cfg(test)]
    fn open_path(&self, path: &Path, harden: bool) -> io::Result<fs::File> {
        self.open_path_with_metadata(path, harden)
            .map(|(file, _)| file)
    }

    fn unlink_at(parent: &fs::File, name: &OsStr) -> io::Result<()> {
        rustix::fs::unlinkat(parent, name, rustix::fs::AtFlags::empty()).map_err(rustix_io)
    }

    /// Persist one entry (metadata from `entry`/`key`, the stored-form body and
    /// its `dict_gen` passed explicitly — the caller may have just compressed
    /// it). Returns the published path. `.tmp` is cleaned up on any error.
    pub fn write_entry(
        &self,
        key: &PageCacheKey,
        entry: &CachedResponse,
        dict_gen: u32,
        body: &[u8],
        stored_unix_ms: u64,
    ) -> io::Result<(PathBuf, u32)> {
        let prepared = self.prepare_entry(key, entry, dict_gen, body, stored_unix_ms)?;
        self.publish_entry(prepared)
    }

    /// Write an entry's complete container under a temporary name without
    /// publishing a boot-scannable final file. The page store uses this split
    /// form so its final purge check and tag membership are established before
    /// publication.
    pub(crate) fn prepare_entry(
        &self,
        key: &PageCacheKey,
        entry: &CachedResponse,
        dict_gen: u32,
        body: &[u8],
        stored_unix_ms: u64,
    ) -> io::Result<PreparedEntry> {
        self.prepare_entry_with_meta(
            key,
            entry.scope,
            entry.status,
            entry.ttl,
            entry.swr,
            entry.sie,
            dict_gen,
            body,
            stored_unix_ms,
            |buf| {
                encode_meta_fields_into(
                    buf,
                    key,
                    &entry.identity,
                    &entry.vary_cookie_name,
                    &entry.vary_value,
                    &entry.tags,
                    entry.headers.len(),
                    entry
                        .headers
                        .iter()
                        .map(|(n, v)| (n.as_str(), v.as_bytes())),
                )
            },
        )
    }

    /// Variant of [`Self::prepare_entry`] that encodes straight from a
    /// [`crate::metablob::DecodedMeta`] without constructing an intermediate
    /// `CachedResponse` / 45-slot `http::HeaderMap`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn prepare_decoded_entry(
        &self,
        key: &PageCacheKey,
        decoded: &crate::metablob::DecodedMeta,
        ttl: Duration,
        swr: Duration,
        sie: Duration,
        dict_gen: u32,
        body: &[u8],
        stored_unix_ms: u64,
    ) -> io::Result<PreparedEntry> {
        self.prepare_entry_with_meta(
            key,
            decoded.scope,
            decoded.status,
            ttl,
            swr,
            sie,
            dict_gen,
            body,
            stored_unix_ms,
            |buf| {
                encode_meta_fields_into(
                    buf,
                    key,
                    &decoded.identity,
                    &decoded.vary_cookie_name,
                    &decoded.vary_value,
                    &decoded.tags,
                    decoded.headers.len(),
                    decoded
                        .headers
                        .iter()
                        .map(|(n, v)| (n.as_str(), v.as_bytes())),
                )
            },
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn prepare_entry_with_meta(
        &self,
        key: &PageCacheKey,
        scope: PageScope,
        status: u16,
        ttl: Duration,
        swr: Duration,
        sie: Duration,
        dict_gen: u32,
        body: &[u8],
        stored_unix_ms: u64,
        encode: impl FnOnce(&mut Vec<u8>) -> io::Result<()>,
    ) -> io::Result<PreparedEntry> {
        if body.len() as u64 > MAX_BODY_LEN as u64 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "body over format bound",
            ));
        }
        with_meta_scratch(|meta| {
            encode(meta)?;

            let hash = key_hash(key);
            let hex = format!("{hash:016x}");

            let mut header = [0u8; HEADER_LEN as usize];
            header[0..4].copy_from_slice(&MAGIC);
            header[4..6].copy_from_slice(&VERSION.to_le_bytes());
            let flags = match scope {
                PageScope::Public => 0u16,
                PageScope::Private { .. } => FLAG_PRIVATE,
            };
            header[6..8].copy_from_slice(&flags.to_le_bytes());
            header[8..12].copy_from_slice(&(meta.len() as u32).to_le_bytes());
            header[12..16].copy_from_slice(&(body.len() as u32).to_le_bytes());
            header[16..18].copy_from_slice(&status.to_le_bytes());
            // 18..20 reserved = 0
            header[20..24].copy_from_slice(&dict_gen.to_le_bytes());
            header[24..32].copy_from_slice(&stored_unix_ms.to_le_bytes());
            header[32..40].copy_from_slice(&ms_u64(ttl).to_le_bytes());
            header[40..48].copy_from_slice(&ms_u64(swr).to_le_bytes());
            header[48..56].copy_from_slice(&ms_u64(sie).to_le_bytes());
            header[56..64].copy_from_slice(&key.private_owner.to_le_bytes());
            // (security #260) Integrity tag over the identity-bearing fields + meta.
            let tag = integrity_tag(&header[..64], meta);
            header[64..80].copy_from_slice(&tag);

            let logical_total = HEADER_LEN + meta.len() as u64 + body.len() as u64;
            self.prepare_container(hex, ".pc", logical_total, |f| {
                write_all_vectored3(f, &header, meta, body)
            })
        })
    }

    /// Atomically publish a prepared entry. A dropped/unpublished preparation
    /// removes only its private temp file.
    pub(crate) fn publish_entry(&self, prepared: PreparedEntry) -> io::Result<(PathBuf, u32)> {
        self.publish_using(prepared, cfg!(target_os = "linux"))
    }

    fn publish_using(
        &self,
        mut prepared: PreparedEntry,
        try_rename: bool,
    ) -> io::Result<(PathBuf, u32)> {
        // The first candidate name is already present in the temporary name. Allocate a
        // different one only on a collision. Never replace another published version.
        let mut path = std::mem::take(&mut prepared.dir);
        let mut name = std::borrow::Cow::Borrowed(
            prepared
                .tmp_name
                .strip_suffix(".tmp")
                .ok_or_else(|| io::Error::other("invalid temporary cache filename"))?,
        );
        loop {
            path.push(name.as_ref());
            let result = if self.boot_scan_pending.load(Ordering::Acquire) {
                let mut live_files = self.live_files.lock();
                let result = prepared.publish_name(&name, try_rename);
                if result.is_ok() && self.boot_scan_pending.load(Ordering::Acquire) {
                    live_files.insert(path.clone());
                }
                result
            } else {
                prepared.publish_name(&name, try_rename)
            };
            match result {
                Ok(method) => {
                    prepared.tmp_unlinked = matches!(method, Publication::Moved)
                        || Self::unlink_at(&prepared.leaf, OsStr::new(&prepared.tmp_name)).is_ok();
                    return Ok((path, prepared.disk_total));
                }
                Err(rustix::io::Errno::EXIST) => {
                    path.pop();
                    let seq = self.seq.fetch_add(1, Ordering::Relaxed);
                    name = std::borrow::Cow::Owned(format!(
                        "{}-{seq}{}",
                        prepared.hex, prepared.final_ext
                    ));
                }
                Err(e) => return Err(rustix_io(e)),
            }
        }
    }

    /// Persist already-encoded HJPC bytes verbatim under a filename derived from
    /// `key_hash`. Test-only: the injection path for `PageStore::adopt_entry`.
    #[cfg(test)]
    pub(crate) fn prepare_raw(&self, key_hash: u64, bytes: &[u8]) -> io::Result<PreparedEntry> {
        let corrupt = |m: &'static str| io::Error::new(io::ErrorKind::InvalidData, m);
        if (bytes.len() as u64) < HEADER_LEN {
            return Err(corrupt("short HJPC blob"));
        }
        if bytes[0..4] != MAGIC {
            return Err(corrupt("bad HJPC magic"));
        }
        if u16::from_le_bytes([bytes[4], bytes[5]]) != VERSION {
            return Err(corrupt("HJPC version mismatch"));
        }
        let flags = u16::from_le_bytes([bytes[6], bytes[7]]);
        if flags & FLAG_STATIC != 0 {
            return Err(corrupt("static record is not page-adoptable"));
        }
        let meta_len = u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]);
        let body_len = u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]);
        if meta_len > MAX_META_LEN || body_len > MAX_BODY_LEN {
            return Err(corrupt("HJPC length over bound"));
        }
        if HEADER_LEN + meta_len as u64 + body_len as u64 != bytes.len() as u64 {
            return Err(corrupt("HJPC length mismatch"));
        }
        // (security #260) Adopted blobs must carry a valid integrity tag over their
        // identity-bearing header fields + meta.
        if !verify_integrity(
            &bytes[64..80],
            &bytes[..64],
            &bytes[HEADER_LEN as usize..HEADER_LEN as usize + meta_len as usize],
        ) {
            return Err(corrupt("HJPC integrity tag mismatch"));
        }

        let hex = format!("{key_hash:016x}");
        self.prepare_container(hex, ".pc", bytes.len() as u64, |f| {
            f.write_all(bytes)?;
            Ok(())
        })
    }

    #[cfg(test)]
    pub(crate) fn read_prepared_entry(
        &self,
        prepared: &PreparedEntry,
    ) -> Result<ScannedEntry, ReadError> {
        let display = prepared.dir.join(&prepared.tmp_name);
        let (mut file, _) = open_owned_file_at_with_metadata(
            &prepared.leaf,
            OsStr::new(&prepared.tmp_name),
            &display,
            false,
        )?;
        // Reproduce a non-zero shared open-file-description offset without
        // making production temp files read/write solely for this test hook.
        file.seek(SeekFrom::End(0))?;
        let clone = file.try_clone()?;
        read_meta_file(clone, &display)
    }

    /// Persist one static-file cache entry. Static records use the same immutable
    /// HJPC container and body reader, but carry static metadata and a `.sc`
    /// extension so the page boot scan never treats them as LSCache pages.
    pub fn write_static_entry(
        &self,
        vhost_id: u32,
        cache_path: &str,
        source_path: &Path,
        file_id: FileId,
        content_type: &str,
        etag: &str,
        last_modified: &str,
        body: &[u8],
    ) -> io::Result<(PathBuf, u32)> {
        if body.len() as u64 > MAX_BODY_LEN as u64 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "body over format bound",
            ));
        }
        let meta = encode_static_meta(
            vhost_id,
            cache_path,
            source_path,
            file_id,
            content_type,
            etag,
            last_modified,
        )?;

        let hash = static_key_hash(vhost_id, cache_path);
        let hex = format!("{hash:016x}");

        let mut header = [0u8; HEADER_LEN as usize];
        header[0..4].copy_from_slice(&MAGIC);
        header[4..6].copy_from_slice(&VERSION.to_le_bytes());
        header[6..8].copy_from_slice(&FLAG_STATIC.to_le_bytes());
        header[8..12].copy_from_slice(&(meta.len() as u32).to_le_bytes());
        header[12..16].copy_from_slice(&(body.len() as u32).to_le_bytes());
        // Static records have no expiry fields. Keep the extra identity in
        // that authenticated space so existing readers retain their layout.
        if let Some(change) = file_id.change {
            header[16..20].copy_from_slice(b"FID1");
            header[20..28].copy_from_slice(&change.device.to_le_bytes());
            header[28..36].copy_from_slice(&change.seconds.to_le_bytes());
            header[36..40].copy_from_slice(&change.nanos.to_le_bytes());
        }
        // (security #260) Same integrity treatment + uniform tag slot as pages.
        let tag = integrity_tag(&header[..64], &meta);
        header[64..80].copy_from_slice(&tag);

        let logical_total = HEADER_LEN + meta.len() as u64 + body.len() as u64;
        let prepared = self.prepare_container(hex, ".sc", logical_total, |f| {
            write_all_vectored3(f, &header, &meta, body)
        })?;
        self.publish_entry(prepared)
    }

    /// Read the body bytes back. Re-validates the header (magic/version/length
    /// invariant) so a truncated, replaced, or foreign file yields an error —
    /// never partial bytes. `expected_len` is the length the index recorded at
    /// persist time; any disagreement is corruption.
    ///
    /// The returned storage must survive changes to the underlying file. A
    /// private mapping could still fault on access if the file is truncated.
    pub fn read_body(&self, path: &Path, expected_len: u32) -> Result<Bytes, ReadError> {
        Ok(self.read_body_slice(path, expected_len)?.0)
    }

    /// [`Self::read_body`], and the size of the buffer that the body is a slice of: a small
    /// container is read in one call and keeps its metadata alive with the body.
    pub fn read_body_slice(
        &self,
        path: &Path,
        expected_len: u32,
    ) -> Result<(Bytes, usize), ReadError> {
        self.read_body_inner(path, expected_len, false)
    }

    /// Read a body intended for transient consumption (such as dictionary
    /// decompression or background compression) using a thread-local pooled
    /// buffer when small, avoiding per-read heap allocation and page faults.
    pub fn read_body_pooled(&self, path: &Path, expected_len: u32) -> Result<Bytes, ReadError> {
        Ok(self.read_body_inner(path, expected_len, true)?.0)
    }

    fn read_body_inner(
        &self,
        path: &Path,
        expected_len: u32,
        pooled: bool,
    ) -> Result<(Bytes, usize), ReadError> {
        let (mut f, metadata) = self.open_path_with_metadata(path, false)?;
        let file_len = metadata.len();
        const SMALL_SINGLE_READ_MAX: u64 = SINGLE_READ_BODY_LIMIT + 4096;
        if (expected_len as u64) < SINGLE_READ_BODY_LIMIT
            && file_len >= HEADER_LEN
            && file_len <= SMALL_SINGLE_READ_MAX
        {
            // Single read(2) syscall for small containers: validates header in memory
            // and slices the body out with zero `lseek` or second `read`.
            let total = file_len as usize;
            let need = total.saturating_add(1);
            // +1 spare byte prevents std::io::default_read_to_end's post-fill EOF probe
            // from hitting len == capacity and doubling the allocation via reserve(32).
            let mut buf = if pooled && need <= READ_SCRATCH_MAX {
                take_read_scratch(need)
            } else {
                Vec::with_capacity(need)
            };
            let read = match f.take(file_len).read_to_end(&mut buf) {
                Ok(n) => n,
                Err(e) => {
                    if pooled {
                        return_read_scratch(buf);
                    }
                    return Err(e.into());
                }
            };
            if read != total {
                if pooled {
                    return_read_scratch(buf);
                }
                return Err(ReadError::Corrupt(
                    "container shorter than metadata declared",
                ));
            }
            let Some(header) = buf.get(..HEADER_LEN as usize) else {
                if pooled {
                    return_read_scratch(buf);
                }
                return Err(ReadError::Corrupt("container header truncated"));
            };
            let (meta_len, body_len) = match validate_header(header, HEADER_LEN, file_len) {
                Ok(v) => v,
                Err(e) => {
                    if pooled {
                        return_read_scratch(buf);
                    }
                    return Err(e);
                }
            };
            if body_len != expected_len {
                if pooled {
                    return_read_scratch(buf);
                }
                return Err(ReadError::Corrupt("body length disagrees with index"));
            }
            let start = (HEADER_LEN + meta_len as u64) as usize;
            let end = start.saturating_add(body_len as usize);
            if end > buf.len() {
                if pooled {
                    return_read_scratch(buf);
                }
                return Err(ReadError::Corrupt("body shorter than header declared"));
            }
            let held_bytes = buf.capacity();
            let bytes = if pooled && buf.capacity() <= READ_SCRATCH_MAX {
                Bytes::from_owner(PooledReadBuf(buf))
            } else {
                Bytes::from(buf)
            };
            return Ok((bytes.slice(start..end), held_bytes));
        }
        let mut header = [0u8; HEADER_LEN as usize];
        f.read_exact(&mut header)?;
        let (meta_len, body_len) = validate_header(&header, HEADER_LEN, file_len)?;
        if body_len != expected_len {
            return Err(ReadError::Corrupt("body length disagrees with index"));
        }
        f.seek(SeekFrom::Start(HEADER_LEN + u64::from(meta_len)))?;
        let mut body = Vec::new();
        body.try_reserve_exact((body_len as usize).saturating_add(1))
            .map_err(io::Error::other)?;
        if f.take(u64::from(body_len)).read_to_end(&mut body)? != body_len as usize {
            return Err(ReadError::Corrupt("container body truncated"));
        }
        let held_bytes = body.capacity();
        Ok((Bytes::from(body), held_bytes))
    }

    /// Resolve the immutable cache file and byte range that contains the body
    /// without allocating or reading the body itself. The transport can stream
    /// this range directly from tmpfs, matching the same header validation used
    /// by [`read_body`].
    pub fn body_file(&self, path: &Path, expected_len: u32) -> Result<StoredBodyFile, ReadError> {
        let (mut f, metadata) = self.open_path_with_metadata(path, false)?;
        let file_len = metadata.len();
        let mut header = [0u8; HEADER_LEN as usize];
        f.read_exact(&mut header)?;
        let (meta_len, body_len) = validate_header(&header, HEADER_LEN, file_len)?;
        if body_len != expected_len {
            return Err(ReadError::Corrupt("body length disagrees with index"));
        }
        Ok(StoredBodyFile {
            path: path.to_path_buf(),
            file: f,
            file_len,
            body_start: HEADER_LEN + meta_len as u64,
            body_len,
        })
    }

    /// Walk the fanout and yield every parseable entry to `keep`; a `false`
    /// return (or any validation failure) unlinks the file. Also removes stray
    /// `.tmp` files and re-seeds the filename sequence past everything seen.
    /// The walk fans out across scoped threads (one work unit per second-level
    /// fanout dir), so `keep` runs concurrently and observes entries in no
    /// particular order — safe because same-key duplicate resolution in the
    /// index compares stored version stamps, never arrival order.
    pub fn scan(&self, keep: impl Fn(ScannedEntry) -> bool + Send + Sync) -> ScanSummary {
        let scan_start = SystemTime::now();
        self.walk_parallel(|leaf, name_os, file, sum, max_seq| {
            let name = name_os.to_str().unwrap_or("");
            if name.ends_with(".tmp") {
                let live_tmp_files = self.live_tmp_files.lock();
                if live_tmp_files.contains(file) {
                    return;
                }
                // Only reap crash debris (mtime before this scan began); a
                // newer `.tmp` may be an in-flight `write_entry` whose hard_link
                // hasn't landed yet — unlinking it would ENOENT that write.
                let stale = open_owned_file_at_with_metadata(leaf, name_os, file, true)
                    .ok()
                    .map(|(_, metadata)| metadata)
                    .and_then(|metadata| metadata.modified().ok())
                    .is_none_or(|modified| modified < scan_start);
                if stale {
                    let _ = Self::unlink_at(leaf, name_os);
                    sum.tmp_removed += 1;
                }
                return;
            }
            if !name.ends_with(".pc") {
                return;
            }
            if self.live_files.lock().contains(file) {
                return;
            }
            if let Some(seq) = parse_seq(name) {
                *max_seq = (*max_seq).max(seq.saturating_add(1));
            }
            let opened = open_owned_file_at_with_metadata(leaf, name_os, file, true)
                .map_err(ReadError::Io)
                .and_then(|(opened, metadata)| {
                    read_meta_file_with_metadata(opened, file, metadata)
                });
            match opened {
                Ok(entry) => {
                    if keep(entry) {
                        sum.loaded += 1;
                    } else {
                        let _ = Self::unlink_at(leaf, name_os);
                        sum.rejected += 1;
                    }
                }
                Err(_) => {
                    let _ = Self::unlink_at(leaf, name_os);
                    sum.corrupt_removed += 1;
                }
            }
        })
    }

    pub fn scan_static(
        &self,
        keep: impl Fn(ScannedStaticEntry) -> bool + Send + Sync,
    ) -> ScanSummary {
        let scan_start = SystemTime::now();
        self.walk_parallel(|leaf, name_os, file, sum, max_seq| {
            let name = name_os.to_str().unwrap_or("");
            if name.ends_with(".sc.tmp") {
                let live_tmp_files = self.live_tmp_files.lock();
                if live_tmp_files.contains(file) {
                    return;
                }
                // See `scan`: spare in-flight writes, reap only crash debris.
                let stale = open_owned_file_at_with_metadata(leaf, name_os, file, true)
                    .ok()
                    .map(|(_, metadata)| metadata)
                    .and_then(|metadata| metadata.modified().ok())
                    .is_none_or(|modified| modified < scan_start);
                if stale {
                    let _ = Self::unlink_at(leaf, name_os);
                    sum.tmp_removed += 1;
                }
                return;
            }
            if !name.ends_with(".sc") {
                return;
            }
            if self.live_files.lock().contains(file) {
                return;
            }
            if let Some(seq) = parse_seq_ext(name, ".sc") {
                *max_seq = (*max_seq).max(seq.saturating_add(1));
            }
            let opened = open_owned_file_at_with_metadata(leaf, name_os, file, true)
                .map_err(ReadError::Io)
                .and_then(|(opened, metadata)| {
                    read_static_meta_file_with_metadata(opened, file, metadata)
                });
            match opened {
                Ok(entry) => {
                    if keep(entry) {
                        sum.loaded += 1;
                    } else {
                        let _ = Self::unlink_at(leaf, name_os);
                        sum.rejected += 1;
                    }
                }
                Err(_) => {
                    let _ = Self::unlink_at(leaf, name_os);
                    sum.corrupt_removed += 1;
                }
            }
        })
    }

    /// Shared boot-scan driver: enumerate the (up to 256) second-level fanout
    /// dirs as work units and drain them from a shared cursor across scoped
    /// threads. Each thread accumulates a private `ScanSummary` + max-seq
    /// (merged at the end), so `per_file` needs no shared mutable state.
    fn walk_parallel(
        &self,
        per_file: impl Fn(&fs::File, &OsStr, &Path, &mut ScanSummary, &mut u64) + Send + Sync,
    ) -> ScanSummary {
        let units: Vec<(u8, u8)> = (0..16)
            .flat_map(|h0| (0..16).map(move |h1| (h0, h1)))
            .collect();
        let walk_unit = |&(h0, h1): &(u8, u8), sum: &mut ScanSummary, max_seq: &mut u64| {
            let c0 = format!("{h0:x}");
            let c1 = format!("{h1:x}");
            let p0 = self.root.join(&c0);
            let Some(d0) = scan_dir(open_dir_at(&self.root_fd, &c0), &p0, sum) else {
                return;
            };
            let p1 = p0.join(&c1);
            let Some(d1) = scan_dir(open_dir_at(&d0, &c1), &p1, sum) else {
                return;
            };
            for h2 in 0..16 {
                let c2 = format!("{h2:x}");
                let dir = p1.join(&c2);
                let Some(leaf) = scan_dir(open_dir_at(&d1, &c2), &dir, sum) else {
                    continue;
                };
                let Some(names) = scan_dir(read_dir_names(&leaf), &dir, sum) else {
                    continue;
                };
                for name in names {
                    let file = dir.join(&name);
                    per_file(&leaf, &name, &file, sum, max_seq);
                }
            }
        };
        let mut sum = ScanSummary::default();
        let mut max_seq = self.seq.load(Ordering::Relaxed);
        let threads = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1)
            .min(SCAN_MAX_THREADS)
            .min(units.len().max(1));
        if threads <= 1 {
            for unit in units.iter() {
                walk_unit(unit, &mut sum, &mut max_seq);
            }
        } else {
            let next = std::sync::atomic::AtomicUsize::new(0);
            std::thread::scope(|s| {
                let workers: Vec<_> = (0..threads)
                    .map(|_| {
                        s.spawn(|| {
                            let mut sum = ScanSummary::default();
                            let mut max_seq = 0u64;
                            loop {
                                let i = next.fetch_add(1, Ordering::Relaxed);
                                let Some(unit) = units.get(i) else { break };
                                walk_unit(unit, &mut sum, &mut max_seq);
                            }
                            (sum, max_seq)
                        })
                    })
                    .collect();
                for w in workers {
                    // A panicked walker propagates: the boot scan has no partial-result
                    // semantics (failing loudly beats silently under-loading the index).
                    let (s, m) = w.join().expect("boot-scan walker panicked");
                    sum.loaded += s.loaded;
                    sum.rejected += s.rejected;
                    sum.corrupt_removed += s.corrupt_removed;
                    sum.tmp_removed += s.tmp_removed;
                    sum.dir_errors += s.dir_errors;
                    max_seq = max_seq.max(m);
                }
            });
        }
        self.seq.fetch_max(max_seq, Ordering::Relaxed);
        sum
    }

    /// Drop the transient current-process publication set after both boot scans finish.
    /// No scanner runs again in this process, so later writes need no tracking.
    pub fn finish_boot_scan(&self) {
        let mut live_files = self.live_files.lock();
        self.boot_scan_pending.store(false, Ordering::Release);
        live_files.clear();
    }

    /// The newest version sequence handed out so far: every file that exists was
    /// written with this sequence or an older one.
    pub(crate) fn newest_version_seq(&self) -> u64 {
        self.seq.load(Ordering::Relaxed).saturating_sub(1)
    }

    /// Unlink published versions of `key` through `max_version_seq`. A newer
    /// final file may belong to a render that started after the purge epoch and
    /// has not acquired the index shard yet, so it must survive. In-flight temp
    /// files are likewise owned by their writers; rejected writers clean them,
    /// while a crash leaves debris for the next boot scan.
    pub fn remove_key_versions_through(&self, key: &PageCacheKey, max_version_seq: u64) {
        self.remove_key_versions_through_except(key, max_version_seq, None);
    }

    /// Like [`Self::remove_key_versions_through`], but never unlinks
    /// `except_version_seq` — the version a live index entry currently
    /// resolves to (#592).
    pub fn remove_key_versions_through_except(
        &self,
        key: &PageCacheKey,
        max_version_seq: u64,
        except_version_seq: Option<u64>,
    ) {
        self.sweep_leaf(&[(key_hash(key), key, max_version_seq)], &|_| {
            except_version_seq
        });
    }

    /// Visit a leaf only once even when a tag spans thousands of keys. The
    /// data being sorted consists of locators and references, never copies of
    /// the (often long) URLs or cookie values. Caller holds the commit gate.
    /// Return the number of leaf scans requested, including missing leaves.
    pub(crate) fn sweep_tag_versions(
        &self,
        keys: &[(PageCacheKey, u64)],
        live: impl Fn(&PageCacheKey) -> Option<u64>,
    ) -> u64 {
        if let [(key, through)] = keys {
            self.sweep_leaf(&[(key_hash(key), key, *through)], &live);
            return 1;
        }
        let mut sorted: Vec<_> = keys
            .iter()
            .map(|(key, through)| (key_hash(key), key, *through))
            .collect();
        sorted.sort_unstable_by_key(|s| s.0);
        // The first three hex digits select the same leaf as open_leaf.
        let mut scans = 0;
        for group in sorted.chunk_by(|a, b| a.0 >> 52 == b.0 >> 52) {
            self.sweep_leaf(group, &live);
            scans += 1;
        }
        scans
    }

    fn sweep_leaf(
        &self,
        group: &[(u64, &PageCacheKey, u64)],
        live: &impl Fn(&PageCacheKey) -> Option<u64>,
    ) {
        let Some((first, ..)) = group.first() else {
            return;
        };
        let hex = format!("{first:016x}");
        let Ok(leaf) = self.open_leaf(&hex) else {
            return;
        };
        let dir = self.display_dir(&hex);
        // Dir::read_from opens an independent "." descriptor internally, so
        // enumeration never changes the caller's directory offset.
        for name_os in read_dir_names(&leaf).unwrap_or_default() {
            let Some((locator, suffix)) = name_os.to_str().and_then(|s| s.split_once('-')) else {
                continue;
            };
            if !suffix.ends_with(".pc") || locator.len() != 16 {
                continue;
            }
            let (hash, matches) = if locator == hex {
                (*first, group)
            } else {
                // Small purges usually have just one key per directory.
                if group.len() == 1
                    || !locator
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                {
                    continue;
                }
                let Ok(hash) = u64::from_str_radix(locator, 16) else {
                    continue;
                };
                let pos = group.partition_point(|s| s.0 < hash);
                let Some(matches) = group
                    .get(pos..)
                    .filter(|g| g.first().is_some_and(|s| s.0 == hash))
                else {
                    continue;
                };
                (hash, matches)
            };
            let file = dir.join(&name_os);
            // The file locator isn't an identity. Keep every colliding target
            // until the container's complete key and per-key cutoff agree.
            let Ok((opened, metadata)) =
                open_owned_file_at_with_metadata(&leaf, &name_os, &file, false)
            else {
                continue;
            };
            let Ok(entry) = read_meta_file_with_metadata(opened, &file, metadata) else {
                continue;
            };
            if matches
                .iter()
                .take_while(|s| s.0 == hash)
                .any(|(_, key, through)| *key == &entry.key && entry.version_seq <= *through)
                && live(&entry.key) != Some(entry.version_seq)
            {
                let _ = Self::unlink_at(&leaf, &name_os);
            }
        }
    }

    fn write_root_atomic(
        &self,
        name: &str,
        write: impl FnOnce(&mut fs::File) -> io::Result<()>,
    ) -> io::Result<()> {
        let seq = self.seq.fetch_add(1, Ordering::Relaxed);
        let tmp_name = format!(".{name}.{seq}.tmp");
        let mut file = create_private_file_at(&self.root_fd, &tmp_name)?;
        if let Err(error) = write(&mut file) {
            let _ = Self::unlink_at(&self.root_fd, OsStr::new(&tmp_name));
            return Err(error);
        }
        drop(file);
        let renamed =
            rustix::fs::renameat(&self.root_fd, &tmp_name, &self.root_fd, name).map_err(rustix_io);
        if renamed.is_err() {
            let _ = Self::unlink_at(&self.root_fd, OsStr::new(&tmp_name));
        }
        renamed
    }

    fn open_root_file(&self, name: &str, append: bool, harden: bool) -> io::Result<fs::File> {
        let mut flags = rustix::fs::OFlags::NOFOLLOW
            | rustix::fs::OFlags::NONBLOCK
            | rustix::fs::OFlags::CLOEXEC;
        flags |= if append {
            rustix::fs::OFlags::WRONLY | rustix::fs::OFlags::APPEND | rustix::fs::OFlags::CREATE
        } else {
            rustix::fs::OFlags::RDONLY
        };
        let fd = rustix::fs::openat(
            &self.root_fd,
            name,
            flags,
            rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
        )
        .map_err(rustix_io)?;
        let file = fs::File::from(fd);
        validate_owned_file(&file, &self.root.join(name), harden)?;
        Ok(file)
    }

    /// Record a durable `purge_all` watermark: entries stored at-or-before this
    /// wall time must never be loaded by a later boot scan.
    pub fn write_purge_stamp(&self, wall_ms: u64) -> io::Result<()> {
        self.write_root_atomic(STAMP_NAME, |file| {
            file.write_all(wall_ms.to_string().as_bytes())
        })
    }

    pub fn read_purge_stamp(&self) -> Option<u64> {
        let mut file = self.open_root_file(STAMP_NAME, false, true).ok()?;
        let mut s = String::new();
        file.read_to_string(&mut s).ok()?;
        s.trim().parse().ok()
    }

    /// Append one tag-purge watermark. Fixed-size fields make a torn record detectable; boot
    /// recovery converts any malformed/truncated journal into a conservative restart-time floor.
    pub fn append_tag_purge_stamp(&self, tag_hash: u64, wall_ms: u64) -> io::Result<()> {
        let mut file = self.open_root_file(TAG_STAMP_NAME, true, true)?;
        // One write(2) per record: `writeln!` on a `File` writes each formatted piece
        // separately, and a record torn between them costs the whole cache at the next
        // boot (a malformed journal becomes a restart-time floor).
        file.write_all(format!("T {tag_hash:016x} {wall_ms:016x}\n").as_bytes())
    }

    /// Atomically compact the tag-purge journal. `floor_ms` safely subsumes every removed
    /// exact tag stamp: entries at-or-before it are rejected regardless of tag.
    pub fn write_tag_purge_state(
        &self,
        floor_ms: u64,
        stamps: impl IntoIterator<Item = (u64, u64)>,
    ) -> io::Result<()> {
        // Up to 262,144 stamps: 9 MB, so they never exist as one buffer.
        self.write_root_atomic(TAG_STAMP_NAME, |file| {
            let mut out = io::BufWriter::with_capacity(32 * 1024, file);
            writeln!(out, "F {floor_ms:016x}")?;
            for (tag_hash, wall_ms) in stamps {
                writeln!(out, "T {tag_hash:016x} {wall_ms:016x}")?;
            }
            out.flush()
        })
    }

    /// Recover the compact floor and latest wall stamp for each stable tag hash. Hash
    /// collisions can only cause a conservative miss, never stale adoption.
    pub(crate) fn read_tag_purge_state(&self) -> TagPurgeState {
        let Ok(file) = self.open_root_file(TAG_STAMP_NAME, false, true) else {
            return TagPurgeState::default();
        };
        let byte_len = file.metadata().map(|metadata| metadata.len()).unwrap_or(0);
        let empty_file = byte_len == 0;
        let mut floor_ms = 0u64;
        let mut stamps = HashMap::<u64, u64>::new();
        let mut corrupt = empty_file;
        let mut record_count = 0u64;
        let mut stamp_record_count = 0u64;
        let mut floor_record_count = 0u64;
        for line in BufReader::new(file).lines() {
            let line = match line {
                Ok(line) => line,
                Err(_) => {
                    corrupt = true;
                    break;
                }
            };
            record_count = record_count.saturating_add(1);
            let mut fields = line.split_whitespace();
            match (fields.next(), fields.next(), fields.next(), fields.next()) {
                (Some("F"), Some(wall), None, None) if wall.len() == 16 => {
                    if let Ok(wall) = u64::from_str_radix(wall, 16) {
                        floor_record_count = floor_record_count.saturating_add(1);
                        floor_ms = floor_ms.max(wall);
                    } else {
                        corrupt = true;
                    }
                }
                (Some("T"), Some(hash), Some(wall), None)
                    if hash.len() == 16 && wall.len() == 16 =>
                {
                    if let (Ok(hash), Ok(wall)) =
                        (u64::from_str_radix(hash, 16), u64::from_str_radix(wall, 16))
                    {
                        stamp_record_count = stamp_record_count.saturating_add(1);
                        stamps
                            .entry(hash)
                            .and_modify(|old| *old = (*old).max(wall))
                            .or_insert(wall);
                    } else {
                        corrupt = true;
                    }
                }
                _ => corrupt = true,
            }
        }
        if corrupt {
            floor_ms = floor_ms.max(
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_millis() as u64,
            );
        }
        stamps.retain(|_, wall| *wall > floor_ms);
        let canonical =
            !corrupt && floor_record_count == 1 && stamp_record_count == stamps.len() as u64;
        TagPurgeState {
            floor_ms,
            stamps,
            record_count,
            stamp_record_count,
            byte_len,
            corrupt,
            canonical,
        }
    }

    /// Unlink a published entry file; ENOENT is fine (purge and eviction may
    /// both reach the same file).
    pub fn remove(&self, path: &Path) {
        let result = self.relative_locator(path).and_then(|relative| {
            let name = relative
                .file_name()
                .expect("validated locator has a file name");
            let leaf = self.open_leaf(&Self::leaf_digits(relative))?;
            Self::unlink_at(&leaf, name)
        });
        if let Err(e) = result {
            if e.kind() != io::ErrorKind::NotFound {
                tracing::warn!(path = %path.display(), error = %e, "jetcache: unlink failed");
            }
        }
    }

    pub fn read_meta(&self, path: &Path) -> Result<ScannedEntry, ReadError> {
        let (file, metadata) = self.open_path_with_metadata(path, false)?;
        read_meta_file_with_metadata(file, path, metadata)
    }

    #[cfg(test)]
    pub(crate) fn read_container(&self, path: &Path) -> io::Result<Vec<u8>> {
        let mut file = self.open_path(path, false)?;
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)?;
        Ok(bytes)
    }
}

/// Header-only load: parse + validate everything except the body bytes (the
/// body stays cold in tmpfs — the whole point of the boot scan being cheap).
pub fn read_meta(path: &Path) -> Result<ScannedEntry, ReadError> {
    let fd = rustix::fs::openat(
        rustix::fs::CWD,
        path,
        rustix::fs::OFlags::RDONLY
            | rustix::fs::OFlags::NOFOLLOW
            | rustix::fs::OFlags::NONBLOCK
            | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .map_err(rustix_io)?;
    let file = fs::File::from(fd);
    let metadata = validate_owned_file(&file, path, false)?;
    read_meta_file_with_metadata(file, path, metadata)
}

#[cfg(test)]
fn read_meta_file(mut f: fs::File, path: &Path) -> Result<ScannedEntry, ReadError> {
    let md = f.metadata()?;
    // Prepared-entry clones share the writer's open-file-description offset.
    // Fresh scan/read descriptors use the helper below directly at offset zero.
    #[cfg(test)]
    if META_REWIND_PROBE_ROOT
        .lock()
        .as_ref()
        .is_some_and(|root| path.starts_with(root))
    {
        META_REWIND_CALLS.fetch_add(1, Ordering::Relaxed);
    }
    f.seek(SeekFrom::Start(0))?;
    read_meta_file_with_metadata(f, path, md)
}

fn read_meta_file_with_metadata(
    mut f: fs::File,
    path: &Path,
    md: fs::Metadata,
) -> Result<ScannedEntry, ReadError> {
    // Every direct caller has just opened this descriptor, so it is already at
    // offset zero. Avoid one lseek per file in the boot scan.
    let file_len = md.len();
    let mut header = [0u8; HEADER_LEN as usize];
    f.read_exact(&mut header)?;
    let (meta_len, body_len) = validate_header(&header, HEADER_LEN, file_len)?;
    let disk_total = allocated_bytes_from_metadata(&md, file_len);
    let mut meta = vec![0u8; meta_len as usize];
    f.read_exact(&mut meta)?;
    let decoded = decode_container(&header, &meta)?;
    Ok(ScannedEntry {
        key: decoded.key,
        status: decoded.status,
        identity: decoded.identity,
        headers: decoded.headers,
        dict_gen: decoded.dict_gen,
        tags: decoded.tags,
        vary_cookie_name: decoded.vary_cookie_name,
        vary_value: decoded.vary_value,
        scope: decoded.scope,
        stored_unix_ms: decoded.stored_unix_ms,
        ttl: decoded.ttl,
        swr: decoded.swr,
        sie: decoded.sie,
        body_len,
        meta_len,
        disk_total,
        version_seq: page_file_seq(path).unwrap_or(0),
        path: path.to_path_buf(),
    })
}

/// A page container's header fields and metadata block, decoded. A [`ScannedEntry`]
/// adds the two lengths [`validate_header`] returns and what only the file knows: its
/// path, version and allocated size.
#[derive(Debug, PartialEq)]
struct DecodedContainer {
    key: PageCacheKey,
    status: u16,
    identity: String,
    headers: Vec<(HeaderName, HeaderValue)>,
    dict_gen: u32,
    tags: Vec<Arc<str>>,
    vary_cookie_name: String,
    vary_value: String,
    scope: PageScope,
    stored_unix_ms: u64,
    ttl: Duration,
    swr: Duration,
    sie: Duration,
}

/// Decode a header that [`validate_header`] accepted and the metadata block it
/// announces. No I/O: the caller has read both.
fn decode_container(
    header: &[u8; HEADER_LEN as usize],
    meta: &[u8],
) -> Result<DecodedContainer, ReadError> {
    let flags = u16::from_le_bytes([header[6], header[7]]);
    let status = u16::from_le_bytes([header[16], header[17]]);
    let dict_gen = u32::from_le_bytes(header[20..24].try_into().unwrap());
    let stored_unix_ms = u64::from_le_bytes(header[24..32].try_into().unwrap());
    let ttl = Duration::from_millis(u64::from_le_bytes(header[32..40].try_into().unwrap()));
    let swr = Duration::from_millis(u64::from_le_bytes(header[40..48].try_into().unwrap()));
    let sie = Duration::from_millis(u64::from_le_bytes(header[48..56].try_into().unwrap()));
    let private_owner = u64::from_le_bytes(header[56..64].try_into().unwrap());

    // (security #260) The identity-bearing meta block must carry a valid integrity
    // tag; an adopted/forged container without one is corrupt and gets removed.
    if !verify_integrity(&header[64..80], &header[..64], meta) {
        return Err(ReadError::Corrupt("integrity tag mismatch"));
    }
    let mut c = Cursor { buf: meta, pos: 0 };

    let vhost_id = c.u32()?;
    let secure = c.u8()? != 0;
    let host = c.string()?;
    let path_field = c.string()?;
    let normalized_query = c.string()?;
    let key_vary_value = c.string()?;
    let identity = c.string()?;
    let vary_cookie_name = c.string()?;
    let vary_value = c.string()?;
    let tag_count = c.u16()?;
    let mut tags = Vec::with_capacity(tag_count as usize);
    for _ in 0..tag_count {
        tags.push(Arc::<str>::from(c.string()?));
    }
    let header_count = c.u16()?;
    let mut headers = Vec::with_capacity(header_count as usize);
    for _ in 0..header_count {
        let name =
            HeaderName::from_bytes(c.lp()?).map_err(|_| ReadError::Corrupt("bad header name"))?;
        let value =
            HeaderValue::from_bytes(c.lp()?).map_err(|_| ReadError::Corrupt("bad header value"))?;
        headers.push((name, value));
    }
    if c.pos != meta.len() {
        return Err(ReadError::Corrupt("trailing bytes in meta block"));
    }

    let scope = if flags & FLAG_PRIVATE != 0 {
        PageScope::Private {
            owner_hash: private_owner,
        }
    } else {
        PageScope::Public
    };
    let key = PageCacheKey {
        vhost_id,
        secure,
        host,
        path: path_field,
        normalized_query,
        vary_value: key_vary_value,
        private_owner,
    };
    Ok(DecodedContainer {
        key,
        status,
        identity,
        headers,
        dict_gen,
        tags,
        vary_cookie_name,
        vary_value,
        scope,
        stored_unix_ms,
        ttl,
        swr,
        sie,
    })
}

/// The bytes of a whole container file, decoded with the calls and in the order
/// [`read_meta_file_with_metadata`] makes them. A short input fails like the short read.
#[cfg(any(test, fuzzing))]
fn decode_container_file(file: &[u8]) -> Result<(DecodedContainer, u32, u32), ReadError> {
    let short = || ReadError::Io(io::ErrorKind::UnexpectedEof.into());
    let (header, rest) = file
        .split_first_chunk::<{ HEADER_LEN as usize }>()
        .ok_or_else(short)?;
    let (meta_len, body_len) = validate_header(header, HEADER_LEN, file.len() as u64)?;
    let meta = rest.get(..meta_len as usize).ok_or_else(short)?;
    Ok((decode_container(header, meta)?, meta_len, body_len))
}

#[cfg(any(test, fuzzing))]
impl DecodedContainer {
    /// The metadata block the store writes for an entry with this key and these fields.
    fn encode_meta(&self) -> io::Result<Vec<u8>> {
        let entry = CachedResponse {
            status: self.status,
            identity: self.identity.clone(),
            headers: self.headers.clone(),
            prebuilt_headers: None,
            body: crate::store::PageBody::InMem(Bytes::new()),
            variants: Vec::new(),
            variants_filled: false,
            dict_gen: self.dict_gen,
            tags: self.tags.clone(),
            vary_cookie_name: self.vary_cookie_name.clone(),
            vary_value: self.vary_value.clone(),
            scope: self.scope,
            stored_at: std::time::Instant::now(),
            ttl: self.ttl,
            swr: self.swr,
            sie: self.sie,
        };
        encode_meta(&self.key, &entry)
    }
}

/// Fuzzing seam (cargo-fuzz compiles with `--cfg fuzzing`): the boot scan's container
/// decode over bytes instead of a file, and the metadata block the store would write
/// for what it decoded.
#[cfg(fuzzing)]
#[doc(hidden)]
pub mod fuzzing {
    use super::{DecodedContainer, ReadError, decode_container_file};

    #[derive(Debug, PartialEq)]
    pub struct Container {
        decoded: DecodedContainer,
        meta_len: u32,
        body_len: u32,
    }

    impl Container {
        pub fn decode(file: &[u8]) -> Result<Self, ReadError> {
            let (decoded, meta_len, body_len) = decode_container_file(file)?;
            Ok(Container {
                decoded,
                meta_len,
                body_len,
            })
        }

        pub fn meta_len(&self) -> u32 {
            self.meta_len
        }

        pub fn body_len(&self) -> u32 {
            self.body_len
        }

        pub fn encode_meta(&self) -> std::io::Result<Vec<u8>> {
            self.decoded.encode_meta()
        }
    }
}

fn read_static_meta_file_with_metadata(
    mut f: fs::File,
    path: &Path,
    md: fs::Metadata,
) -> Result<ScannedStaticEntry, ReadError> {
    // Static metadata is only parsed from freshly opened descriptors.
    let file_len = md.len();
    let mut header = [0u8; HEADER_LEN as usize];
    f.read_exact(&mut header)?;
    let (meta_len, body_len) = validate_header(&header, HEADER_LEN, file_len)?;
    let disk_total = allocated_bytes_from_metadata(&md, file_len);
    let flags = u16::from_le_bytes([header[6], header[7]]);
    if flags & FLAG_STATIC == 0 {
        return Err(ReadError::Corrupt("not a static entry"));
    }

    let mut meta = vec![0u8; meta_len as usize];
    f.read_exact(&mut meta)?;
    // (security #260) Uniform tag location: header[64..80] over [0..64] || meta.
    if !verify_integrity(&header[64..80], &header[..64], &meta) {
        return Err(ReadError::Corrupt("integrity tag mismatch"));
    }
    let mut c = Cursor { buf: &meta, pos: 0 };

    let vhost_id = c.u32()?;
    let cache_path = c.string()?;
    let source_path = PathBuf::from(c.string()?);
    let file_id = FileId {
        size: c.u64()?,
        mtime_secs: c.u64()?,
        mtime_nanos: c.u32()?,
        inode: c.u64()?,
        change: if &header[16..20] == b"FID1" {
            let mut stamp = Cursor {
                buf: &header[20..40],
                pos: 0,
            };
            Some(crate::store::FileChange {
                device: stamp.u64()?,
                seconds: stamp.u64()? as i64,
                nanos: stamp.u32()?,
            })
        } else {
            None
        },
    };
    let content_type = Arc::<str>::from(c.string()?);
    let etag = c.string()?;
    let last_modified = c.string()?;
    if c.pos != meta.len() {
        return Err(ReadError::Corrupt("trailing bytes in static meta block"));
    }

    Ok(ScannedStaticEntry {
        vhost_id,
        cache_path,
        source_path,
        file_id,
        content_type,
        etag,
        last_modified,
        body_len,
        meta_len,
        disk_total,
        path: path.to_path_buf(),
    })
}

/// FNV-1a-64 over the canonical key fields (house style — same family as
/// `vhost_id_hash` and the private-owner hashes). Only a storage locator; the
/// exact key in the meta block is what the index trusts.
pub fn key_hash(key: &PageCacheKey) -> u64 {
    key_hash_ref(&key.as_ref())
}

/// Borrowed-key equivalent of [`key_hash`], guaranteed to produce identical output.
pub fn key_hash_ref(key: &crate::key::PageCacheKeyRef<'_>) -> u64 {
    key_hash_ref_with_prefix(key, key_hash_prefix(key.vhost_id, key.secure, key.host))
}

const KEY_FNV_PRIME: u64 = 0x0000_0100_0000_01B3;

#[inline]
fn hash_key_field(mut hash: u64, bytes: &[u8]) -> u64 {
    for &byte in bytes {
        hash = (hash ^ u64::from(byte)).wrapping_mul(KEY_FNV_PRIME);
    }
    // Delimit the fields so ("ab","c") hashes differently from ("a","bc").
    (hash ^ 0xff).wrapping_mul(KEY_FNV_PRIME)
}

/// Intermediate FNV state for the namespace shared by page-cache keys.
#[inline]
pub fn key_hash_prefix(vhost_id: u32, secure: bool, host: &str) -> u64 {
    key_hash_host_prefix(key_hash_vhost_prefix(vhost_id, secure), host)
}

/// Intermediate FNV state through the vhost ID and scheme.
#[inline]
pub fn key_hash_vhost_prefix(vhost_id: u32, secure: bool) -> u64 {
    let hash = hash_key_field(0xcbf2_9ce4_8422_2325, &vhost_id.to_le_bytes());
    hash_key_field(hash, &[u8::from(secure)])
}

/// Extend a prepared vhost and scheme state with the key's normalized host.
#[inline]
pub fn key_hash_host_prefix(vhost_prefix: u64, host: &str) -> u64 {
    hash_key_field(vhost_prefix, host.as_bytes())
}

/// Complete the stored hash. The prefix must describe the key's exact vhost ID,
/// scheme and host. Call [`key_hash_ref`] when those fields were not prepared.
#[inline]
pub fn key_hash_ref_with_prefix(key: &crate::key::PageCacheKeyRef<'_>, prefix: u64) -> u64 {
    let h = hash_key_field(prefix, key.path.as_bytes());
    let h = hash_key_field(h, key.normalized_query.as_bytes());
    let h = hash_key_field(h, key.vary_value.as_bytes());
    let h = if key.private_owner == 0 {
        // Each zero byte multiplies by the prime. Finish with the field separator.
        (h.wrapping_mul(KEY_FNV_PRIME.wrapping_pow(8)) ^ 0xff).wrapping_mul(KEY_FNV_PRIME)
    } else {
        hash_key_field(h, &key.private_owner.to_le_bytes())
    };
    // NIL-sentinel guard: the store uses `CacheKeyId(u64::MAX)` as its intrusive-LRU list
    // terminator, so a real key must never hash to that bit pattern. Collapse the one
    // colliding value into bucket 0 (a one-in-2⁶⁴ reassignment; the identity guard makes any
    // resulting collision a clean miss, never wrong content).
    if h == u64::MAX { 0 } else { h }
}

pub fn static_key_hash(vhost_id: u32, path: &str) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    let mut eat = |bytes: &[u8]| {
        for &b in bytes {
            h ^= b as u64;
            h = h.wrapping_mul(0x0000_0100_0000_01B3);
        }
        h ^= 0xFF;
        h = h.wrapping_mul(0x0000_0100_0000_01B3);
    };
    eat(&vhost_id.to_le_bytes());
    eat(path.as_bytes());
    if h == u64::MAX {
        h = 0;
    }
    h
}

fn with_meta_scratch<R>(f: impl FnOnce(&mut Vec<u8>) -> R) -> R {
    const MAX_DISK_META_SCRATCH: usize = 64 * 1024;
    thread_local! {
        static DISK_META_SCRATCH: std::cell::RefCell<Vec<u8>> =
            std::cell::RefCell::new(Vec::with_capacity(4096));
    }
    DISK_META_SCRATCH.with(|cell| match cell.try_borrow_mut() {
        Ok(mut buf) => {
            buf.clear();
            let res = f(&mut buf);
            if buf.capacity() > MAX_DISK_META_SCRATCH {
                *buf = Vec::new();
            }
            res
        }
        Err(_) => {
            let mut buf = Vec::with_capacity(4096);
            f(&mut buf)
        }
    })
}

#[allow(clippy::too_many_arguments)]
fn encode_meta_fields_into<'a>(
    m: &mut Vec<u8>,
    key: &PageCacheKey,
    identity: &str,
    vary_cookie_name: &str,
    vary_value: &str,
    tags: &[Arc<str>],
    header_count: usize,
    headers: impl Iterator<Item = (&'a str, &'a [u8])> + Clone,
) -> io::Result<()> {
    if tags.len() > u16::MAX as usize || header_count > u16::MAX as usize {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "tag/header count over format bound",
        ));
    }
    // Compute the exact encoded length before copying. This also rejects an
    // oversized entry without growing a multi-megabyte scratch allocation.
    let fixed = 4 + 1 + 2 + 2;
    let fields = [
        key.host.len(),
        key.path.len(),
        key.normalized_query.len(),
        key.vary_value.len(),
        identity.len(),
        vary_cookie_name.len(),
        vary_value.len(),
    ];
    let length = fields
        .into_iter()
        .chain(tags.iter().map(|s| s.len()))
        .chain(headers.clone().flat_map(|(n, v)| [n.len(), v.len()]))
        .fold(fixed as usize, |sum, n| {
            sum.saturating_add(4).saturating_add(n)
        });
    if length > MAX_META_LEN as usize {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "meta block over format bound",
        ));
    }
    m.clear();
    if m.capacity() < length {
        m.reserve(length - m.len());
    }
    m.extend_from_slice(&key.vhost_id.to_le_bytes());
    m.push(key.secure as u8);
    push_lp(m, key.host.as_bytes());
    push_lp(m, key.path.as_bytes());
    push_lp(m, key.normalized_query.as_bytes());
    push_lp(m, key.vary_value.as_bytes());
    push_lp(m, identity.as_bytes());
    push_lp(m, vary_cookie_name.as_bytes());
    push_lp(m, vary_value.as_bytes());
    m.extend_from_slice(&(tags.len() as u16).to_le_bytes());
    for t in tags {
        push_lp(m, t.as_bytes());
    }
    m.extend_from_slice(&(header_count as u16).to_le_bytes());
    for (n, v) in headers {
        push_lp(m, n.as_bytes());
        push_lp(m, v);
    }
    debug_assert_eq!(m.len(), length);
    Ok(())
}

#[cfg(test)]
fn encode_meta(key: &PageCacheKey, entry: &CachedResponse) -> io::Result<Vec<u8>> {
    let mut m = Vec::new();
    encode_meta_fields_into(
        &mut m,
        key,
        &entry.identity,
        &entry.vary_cookie_name,
        &entry.vary_value,
        &entry.tags,
        entry.headers.len(),
        entry
            .headers
            .iter()
            .map(|(n, v)| (n.as_str(), v.as_bytes())),
    )?;
    Ok(m)
}

fn encode_static_meta(
    vhost_id: u32,
    cache_path: &str,
    source_path: &Path,
    file_id: FileId,
    content_type: &str,
    etag: &str,
    last_modified: &str,
) -> io::Result<Vec<u8>> {
    let mut m = Vec::with_capacity(256);
    m.extend_from_slice(&vhost_id.to_le_bytes());
    push_lp(&mut m, cache_path.as_bytes());
    push_lp(&mut m, source_path.to_string_lossy().as_bytes());
    m.extend_from_slice(&file_id.size.to_le_bytes());
    m.extend_from_slice(&file_id.mtime_secs.to_le_bytes());
    m.extend_from_slice(&file_id.mtime_nanos.to_le_bytes());
    m.extend_from_slice(&file_id.inode.to_le_bytes());
    push_lp(&mut m, content_type.as_bytes());
    push_lp(&mut m, etag.as_bytes());
    push_lp(&mut m, last_modified.as_bytes());
    if m.len() as u64 > MAX_META_LEN as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "static meta block over format bound",
        ));
    }
    Ok(m)
}

/// The validation invariant: magic + version + `file size == 64 + meta + body`.
fn validate_header(header: &[u8], hlen: u64, file_len: u64) -> Result<(u32, u32), ReadError> {
    let &[
        m0,
        m1,
        m2,
        m3,
        v0,
        v1,
        _,
        _,
        ml0,
        ml1,
        ml2,
        ml3,
        bl0,
        bl1,
        bl2,
        bl3,
        ..,
    ] = header
    else {
        return Err(ReadError::Corrupt("short header"));
    };
    if [m0, m1, m2, m3] != MAGIC {
        return Err(ReadError::Corrupt("bad magic"));
    }
    if u16::from_le_bytes([v0, v1]) != VERSION {
        return Err(ReadError::Corrupt("unknown version"));
    }
    let meta_len = u32::from_le_bytes([ml0, ml1, ml2, ml3]);
    let body_len = u32::from_le_bytes([bl0, bl1, bl2, bl3]);
    if meta_len > MAX_META_LEN || body_len > MAX_BODY_LEN {
        return Err(ReadError::Corrupt("length over format bound"));
    }
    if file_len != hlen + meta_len as u64 + body_len as u64 {
        return Err(ReadError::Corrupt("file size disagrees with header"));
    }
    Ok((meta_len, body_len))
}

/// Process-lifetime integrity key (security #260). Installed once at startup from
/// a 0600 keyfile; when absent (tests / opt-out) tags are written as ZEROS and
/// verification is skipped, preserving the old behavior for ephemeral test stores.
type IntegrityMac = aws_lc_rs::hmac::Key;
static INTEGRITY_KEY: std::sync::OnceLock<IntegrityMac> = std::sync::OnceLock::new();

fn keyed_mac(key: &[u8; 32]) -> IntegrityMac {
    IntegrityMac::new(aws_lc_rs::hmac::HMAC_SHA256, key)
}

/// Install the 32-byte jetcache integrity key from an already-validated reader.
/// Until a key is installed, containers carry zero tags and verification accepts
/// anything; `integrity_key_active` reports which mode the store runs in.
pub fn install_integrity_key(mut reader: impl std::io::Read) -> std::io::Result<()> {
    let mut key = [0u8; 32];
    reader.read_exact(&mut key)?;
    let _ = INTEGRITY_KEY.set(keyed_mac(&key));
    Ok(())
}

pub fn integrity_key_active() -> bool {
    INTEGRITY_KEY.get().is_some()
}

/// Create a new 32-byte key at `path` (0600 from /dev/urandom) and install it.
pub fn create_integrity_key(path: &std::path::Path) -> std::io::Result<()> {
    use std::io::{Read, Write};
    use std::os::unix::fs::OpenOptionsExt;
    let mut key = [0u8; 32];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut key)?;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    // O_CREAT|O_EXCL with the final mode (no umask window); O_EXCL also refuses an
    // existing path INCLUDING a planted symlink, so the write cannot be redirected.
    // A racing creator is an error, not a clobber.
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    f.write_all(&key)?;
    let _ = f.sync_all();
    let _ = INTEGRITY_KEY.set(keyed_mac(&key));
    Ok(())
}

/// Truncated HMAC-SHA256 over (header_fields || meta). Zeros when no key installed.
fn integrity_tag(prefix: &[u8], meta: &[u8]) -> [u8; TAG_LEN] {
    let Some(template) = INTEGRITY_KEY.get() else {
        return [0u8; TAG_LEN];
    };
    sign_metadata(template, prefix, meta)
}

fn sign_metadata(template: &IntegrityMac, prefix: &[u8], meta: &[u8]) -> [u8; TAG_LEN] {
    // Keep the exact persisted input and tag format. Each container gets
    // its own context from the process key, including during a boot scan.
    let mut mac = aws_lc_rs::hmac::Context::with_key(template);
    mac.update(prefix);
    mac.update(meta);
    let out = mac.sign();
    let mut tag = [0u8; TAG_LEN];
    tag.copy_from_slice(&out.as_ref()[..TAG_LEN]);
    tag
}

fn verify_integrity(tag: &[u8], prefix: &[u8], meta: &[u8]) -> bool {
    // No key installed: accept anything (test / ephemeral stores).
    if INTEGRITY_KEY.get().is_none() {
        return true;
    }
    let expect = integrity_tag(prefix, meta);
    tag.len() == TAG_LEN
        && tag
            .iter()
            .zip(expect.iter())
            .fold(0u8, |acc, (x, y)| acc | (x ^ y))
            == 0
}

fn push_lp(buf: &mut Vec<u8>, bytes: &[u8]) {
    buf.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
    buf.extend_from_slice(bytes);
}

fn ms_u64(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

fn parse_seq(name: &str) -> Option<u64> {
    parse_seq_ext(name, ".pc")
}

pub fn page_file_seq(path: &Path) -> Option<u64> {
    parse_seq(path.file_name()?.to_str()?)
}

fn parse_seq_ext(name: &str, suffix: &str) -> Option<u64> {
    name.strip_suffix(suffix)?.split_once('-')?.1.parse().ok()
}

#[cfg(test)]
fn read_dir_sorted(dir: &Path) -> Vec<PathBuf> {
    let Ok(rd) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut paths: Vec<PathBuf> = rd.filter_map(|e| e.ok().map(|e| e.path())).collect();
    paths.sort_unstable();
    paths
}

fn allocated_bytes_from_metadata(md: &fs::Metadata, fallback: u64) -> u32 {
    let bytes = allocated_blocks_bytes(md).max(fallback);
    bytes.min(u32::MAX as u64) as u32
}

#[cfg(unix)]
fn allocated_blocks_bytes(md: &fs::Metadata) -> u64 {
    use std::os::unix::fs::MetadataExt;
    md.blocks().saturating_mul(512)
}

#[cfg(not(unix))]
fn allocated_blocks_bytes(_md: &fs::Metadata) -> u64 {
    0
}

struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], ReadError> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or(ReadError::Corrupt("length overflow"))?;
        if end > self.buf.len() {
            return Err(ReadError::Corrupt("field past end of meta block"));
        }
        let s = &self.buf[self.pos..end];
        self.pos = end;
        Ok(s)
    }
    fn u8(&mut self) -> Result<u8, ReadError> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16, ReadError> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into().unwrap()))
    }
    fn u32(&mut self) -> Result<u32, ReadError> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn u64(&mut self) -> Result<u64, ReadError> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }
    fn lp(&mut self) -> Result<&'a [u8], ReadError> {
        let len = self.u32()? as usize;
        self.take(len)
    }
    fn string(&mut self) -> Result<String, ReadError> {
        std::str::from_utf8(self.lp()?)
            .map(str::to_owned)
            .map_err(|_| ReadError::Corrupt("non-utf8 string field"))
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn cached_integrity_context_matches_fresh_tags_across_containers() {
        use hmac::{KeyInit, Mac};
        let key = [17u8; 32];
        let template = super::keyed_mac(&key);
        for n in [0usize, 1, 127, 8192, 1024, 0] {
            let header = [n as u8; 64];
            let meta = vec![n as u8; n];
            let mut fresh = hmac::SimpleHmac::<sha2::Sha256>::new_from_slice(&key).unwrap();
            fresh.update(&header);
            fresh.update(&meta);
            let expected = fresh.finalize().into_bytes();
            assert_eq!(
                super::sign_metadata(&template, &header, &meta).as_slice(),
                &expected[..super::TAG_LEN]
            );
        }
    }

    use super::*;
    use std::time::Instant;

    fn key() -> PageCacheKey {
        PageCacheKey {
            vhost_id: 7,
            secure: true,
            host: "forum.example".into(),
            path: "/threads/example.1/".into(),
            normalized_query: "page=2".into(),
            vary_value: "xf_style_id=3".into(),
            private_owner: 0,
        }
    }

    fn entry(scope: PageScope) -> CachedResponse {
        CachedResponse {
            status: 200,
            identity: "https\nforum.example\n/threads/example.1/".into(),
            headers: vec![
                (
                    http::header::CONTENT_TYPE,
                    HeaderValue::from_static("text/html; charset=utf-8"),
                ),
                (
                    HeaderName::from_static("x-frame-options"),
                    HeaderValue::from_static("SAMEORIGIN"),
                ),
            ],
            prebuilt_headers: None,
            body: crate::store::PageBody::InMem(Bytes::new()),
            variants: vec![("br".into(), Bytes::from_static(b"ignored-not-persisted"))],
            variants_filled: true,
            dict_gen: 0,
            tags: vec![Arc::from("T123"), Arc::from("forum")],
            vary_cookie_name: "xf_style_id".into(),
            vary_value: "xf_style_id=3".into(),
            scope,
            stored_at: Instant::now(),
            ttl: Duration::from_secs(900),
            swr: Duration::from_secs(60),
            sie: Duration::from_secs(3600),
        }
    }

    fn store() -> (tempfile::TempDir, DiskStore) {
        let td = tempfile::tempdir().unwrap();
        let ds = DiskStore::open(td.path()).unwrap();
        (td, ds)
    }

    // These tests exercise specific descriptor lifetimes independently of
    // the runner's RLIMIT_NOFILE. No process limits change in the test.
    fn store_with_leaf_cache(cached: bool) -> (tempfile::TempDir, DiskStore) {
        let (td, mut ds) = store();
        let count = if cached { LEAVES } else { 0 };
        ds.leaves = (0..count).map(|_| RwLock::new(None)).collect();
        (td, ds)
    }

    #[test]
    fn boot_scans_preserve_old_but_live_prepared_files() {
        let (_td, store) = store();
        for ext in [".pc", ".sc"] {
            let prepared = store
                .prepare_container(format!("{:016x}", key_hash(&key())), ext, 4, |file| {
                    file.write_all(b"live")
                })
                .unwrap();
            fs::OpenOptions::new()
                .write(true)
                .open(&prepared.boot_registration.as_ref().unwrap().path)
                .unwrap()
                .set_modified(SystemTime::UNIX_EPOCH)
                .unwrap();
            assert_eq!(store.scan(|_| true).tmp_removed, 0);
            assert_eq!(store.scan_static(|_| true).tmp_removed, 0);
            let temporary = prepared.boot_registration.as_ref().unwrap().path.clone();
            assert!(temporary.exists());
            let (published, _) = store.publish_entry(prepared).unwrap();
            assert!(published.exists());
            assert!(!temporary.exists());
            assert!(store.live_tmp_files.lock().is_empty());
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn store_uses_rooted_openat2_or_descriptor_fallback() {
        let td = tempfile::tempdir().unwrap();
        let ds = DiskStore::open(td.path()).unwrap();
        let body = b"rooted fallback body";
        let (path, _) = ds
            .write_entry(
                &key(),
                &entry(PageScope::Public),
                0,
                body,
                1_750_000_000_123,
            )
            .unwrap();

        OPEN_DIR_AT_CALLS.with(|calls| calls.set(0));
        OPEN_FILE_AT_CALLS.with(|calls| calls.set(0));
        OPENAT2_CALLS.with(|calls| calls.set(0));
        assert_eq!(&ds.read_body(&path, body.len() as u32).unwrap()[..], body);
        let directory_opens = OPEN_DIR_AT_CALLS.with(std::cell::Cell::get);
        let file_opens = OPEN_FILE_AT_CALLS.with(std::cell::Cell::get);
        let rooted_opens = OPENAT2_CALLS.with(std::cell::Cell::get);
        match ds.openat2_state.load(Ordering::Relaxed) {
            OPENAT2_SUPPORTED => assert_eq!((rooted_opens, directory_opens, file_opens), (1, 0, 0)),
            OPENAT2_UNSUPPORTED => {
                assert_eq!((rooted_opens, directory_opens, file_opens), (0, 3, 1))
            }
            state => panic!("unexpected openat2 capability state {state}"),
        }
        ds.remove(&path);
    }

    #[cfg(unix)]
    #[test]
    fn persistent_store_enforces_private_modes() {
        use std::os::unix::fs::PermissionsExt;

        let parent = tempfile::tempdir().unwrap();
        let root = parent.path().join("jetcache");
        let ds = DiskStore::open(&root).unwrap();
        assert_eq!(
            fs::metadata(&root).unwrap().permissions().mode() & 0o7777,
            0o700
        );

        let mut private_key = key();
        private_key.private_owner = 0x1234;
        let private = entry(PageScope::Private { owner_hash: 0x1234 });
        let (page_path, _) = ds
            .write_entry(&private_key, &private, 0, b"private response", 1)
            .unwrap();
        assert_eq!(
            fs::metadata(&page_path).unwrap().permissions().mode() & 0o7777,
            0o600
        );
        let mut directory = page_path.parent();
        while let Some(path) = directory {
            assert_eq!(
                fs::metadata(path).unwrap().permissions().mode() & 0o7777,
                0o700,
                "insecure cache directory {}",
                path.display()
            );
            if path == root {
                break;
            }
            directory = path.parent();
        }

        let source = root.join("source.css");
        fs::write(&source, b"body").unwrap();
        fs::set_permissions(&source, fs::Permissions::from_mode(0o600)).unwrap();
        let (static_path, _) = ds
            .write_static_entry(
                1,
                "/style.css",
                &source,
                FileId::stat(&source).unwrap(),
                "text/css",
                "etag",
                "date",
                b"body",
            )
            .unwrap();
        assert_eq!(
            fs::metadata(static_path).unwrap().permissions().mode() & 0o7777,
            0o600
        );

        ds.write_purge_stamp(2).unwrap();
        ds.append_tag_purge_stamp(3, 4).unwrap();
        assert_eq!(
            fs::metadata(root.join(STAMP_NAME))
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o600
        );
        assert_eq!(
            fs::metadata(root.join(TAG_STAMP_NAME))
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o600
        );
    }

    #[cfg(unix)]
    #[test]
    fn persistent_store_hardens_legacy_existing_root() {
        use std::os::unix::fs::PermissionsExt;

        let parent = tempfile::tempdir().unwrap();
        let root = parent.path().join("jetcache");
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o755)).unwrap();
        PRIVATE_DIR_CHMOD_CALLS.with(|calls| calls.set(0));
        let _store = DiskStore::open(&root).unwrap();
        assert_eq!(
            fs::metadata(&root).unwrap().permissions().mode() & 0o7777,
            0o700
        );
        assert_eq!(
            PRIVATE_DIR_CHMOD_CALLS.with(std::cell::Cell::get),
            1,
            "only the insecure root should need a mode repair"
        );
    }

    #[cfg(unix)]
    #[test]
    fn persist_recreates_an_externally_removed_fanout_chain() {
        use std::os::unix::fs::PermissionsExt;

        let parent = tempfile::tempdir().unwrap();
        let root = parent.path().join("jetcache");
        let ds = DiskStore::open(&root).unwrap();
        let hex = format!("{:016x}", key_hash(&key()));
        let top = root.join(&hex[0..1]);
        fs::remove_dir_all(&top).unwrap();

        let (path, _) = ds
            .write_entry(&key(), &entry(PageScope::Public), 0, b"after wipe", 1)
            .expect("persist recreates the removed fanout");
        assert!(path.exists(), "persisted file published after the wipe");
        assert_eq!(ds.fanout_recreations(), 1);
        let mut directory = path.parent();
        while let Some(dir) = directory {
            if dir == root {
                break;
            }
            assert_eq!(
                fs::metadata(dir).unwrap().permissions().mode() & 0o7777,
                PRIVATE_DIR_MODE,
                "recreated {} keeps the private mode",
                dir.display()
            );
            directory = dir.parent();
        }

        ds.write_entry(&key(), &entry(PageScope::Public), 0, b"again", 1)
            .unwrap();
        assert_eq!(
            ds.fanout_recreations(),
            1,
            "an intact chain is not recounted"
        );
    }

    #[cfg(unix)]
    #[test]
    fn persist_never_recreates_through_a_planted_leaf_symlink() {
        let parent = tempfile::tempdir().unwrap();
        let root = parent.path().join("jetcache");
        let outside = parent.path().join("outside");
        fs::create_dir(&outside).unwrap();
        let ds = DiskStore::open(&root).unwrap();
        let hex = format!("{:016x}", key_hash(&key()));
        let leaf = root.join(&hex[0..1]).join(&hex[1..2]).join(&hex[2..3]);
        fs::remove_dir(&leaf).unwrap();
        std::os::unix::fs::symlink(&outside, &leaf).unwrap();

        assert!(
            ds.write_entry(&key(), &entry(PageScope::Public), 0, b"x", 1)
                .is_err()
        );
        assert_eq!(ds.fanout_recreations(), 0);
        assert_eq!(fs::read_dir(&outside).unwrap().count(), 0);
    }

    #[cfg(unix)]
    #[test]
    fn reopening_private_fanout_does_not_rechmod_directories() {
        let parent = tempfile::tempdir().unwrap();
        let root = parent.path().join("jetcache");
        drop(DiskStore::open(&root).unwrap());

        PRIVATE_DIR_CHMOD_CALLS.with(|calls| calls.set(0));
        let _reopened = DiskStore::open(&root).unwrap();
        assert_eq!(
            PRIVATE_DIR_CHMOD_CALLS.with(std::cell::Cell::get),
            0,
            "an already-private root and fanout must not issue fchmod"
        );
    }

    #[cfg(unix)]
    #[test]
    fn boot_scan_hardens_legacy_fanout_and_files_before_loading() {
        use std::os::unix::fs::PermissionsExt;

        let (td, store) = store();
        let (path, _) = store
            .write_entry(&key(), &entry(PageScope::Public), 0, b"legacy", 1)
            .unwrap();
        for directory in path.ancestors().skip(1).take(3) {
            fs::set_permissions(directory, fs::Permissions::from_mode(0o755)).unwrap();
        }
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        fs::set_permissions(td.path(), fs::Permissions::from_mode(0o755)).unwrap();
        drop(store);

        let restarted = DiskStore::open(td.path()).unwrap();
        let summary = restarted.scan(|_| true);
        assert_eq!(summary.loaded, 1);
        assert_eq!(
            fs::metadata(td.path()).unwrap().permissions().mode() & 0o7777,
            0o700
        );
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o7777,
            0o600
        );
        for directory in path.ancestors().skip(1).take(3) {
            assert_eq!(
                fs::metadata(directory).unwrap().permissions().mode() & 0o7777,
                0o700
            );
        }
    }

    #[test]
    fn boot_scan_reads_fresh_descriptors_without_rewind_syscalls() {
        let _probe_guard = META_REWIND_PROBE_LOCK.lock();
        let td = tempfile::tempdir().unwrap();
        {
            let store = DiskStore::open(td.path()).unwrap();
            store
                .write_entry(
                    &key(),
                    &entry(PageScope::Public),
                    0,
                    b"persisted body",
                    1_750_000_000_123,
                )
                .unwrap();
        }

        let restarted = DiskStore::open(td.path()).unwrap();
        *META_REWIND_PROBE_ROOT.lock() = Some(td.path().to_path_buf());
        META_REWIND_CALLS.store(0, Ordering::Relaxed);
        let summary = restarted.scan(|_| true);
        assert_eq!(summary.loaded, 1);
        assert_eq!(
            META_REWIND_CALLS.load(Ordering::Relaxed),
            0,
            "freshly opened scan files must already be positioned at offset zero"
        );
        *META_REWIND_PROBE_ROOT.lock() = None;
    }

    #[test]
    fn page_and_static_scans_repeat_without_shared_directory_offsets() {
        let td = tempfile::tempdir().unwrap();
        {
            let store = DiskStore::open(td.path()).unwrap();
            store
                .write_entry(
                    &key(),
                    &entry(PageScope::Public),
                    0,
                    b"persisted page",
                    1_750_000_000_123,
                )
                .unwrap();
            let source = td.path().join("source.css");
            fs::write(&source, b"persisted static").unwrap();
            store
                .write_static_entry(
                    1,
                    "/style.css",
                    &source,
                    FileId::stat(&source).unwrap(),
                    "text/css",
                    "etag",
                    "date",
                    b"persisted static",
                )
                .unwrap();
        }

        let restarted = DiskStore::open(td.path()).unwrap();
        for _ in 0..2 {
            assert_eq!(restarted.scan(|_| true).loaded, 1);
            assert_eq!(
                restarted
                    .scan_static(|e| {
                        assert_eq!(e.file_id, FileId::stat(&e.source_path).unwrap());
                        true
                    })
                    .loaded,
                1
            );
        }
    }

    #[test]
    fn legacy_static_record_without_change_time_is_stale_on_scan() {
        let (td, disk) = store();
        let source = td.path().join("legacy.css");
        fs::write(&source, b"current").unwrap();
        let mut old = FileId::stat(&source).unwrap();
        old.change = None;
        disk.write_static_entry(
            1,
            "/legacy.css",
            &source,
            old,
            "text/css",
            "etag",
            "date",
            b"earlier",
        )
        .unwrap();
        drop(disk);
        let restarted = DiskStore::open(td.path()).unwrap();
        let scanned = restarted.scan_static(|entry| {
            assert!(entry.file_id.change.is_none());
            entry.file_id == FileId::stat(&entry.source_path).unwrap()
        });
        assert_eq!(scanned.loaded, 0);
        assert_eq!(scanned.rejected, 1);
        assert_eq!(scanned.corrupt_removed, 0);
    }

    #[test]
    fn prepared_entry_clone_is_rewound_before_metadata_parse() {
        let _probe_guard = META_REWIND_PROBE_LOCK.lock();
        let (td, store) = store();
        let prepared = store
            .prepare_entry(
                &key(),
                &entry(PageScope::Public),
                0,
                b"prepared body",
                1_750_000_000_123,
            )
            .unwrap();

        *META_REWIND_PROBE_ROOT.lock() = Some(td.path().to_path_buf());
        META_REWIND_CALLS.store(0, Ordering::Relaxed);
        let scanned = store.read_prepared_entry(&prepared).unwrap();
        assert_eq!(scanned.body_len, b"prepared body".len() as u32);
        assert_eq!(
            META_REWIND_CALLS.load(Ordering::Relaxed),
            1,
            "a clone of the written temp file must rewind its shared offset"
        );
        *META_REWIND_PROBE_ROOT.lock() = None;
    }

    #[cfg(unix)]
    #[test]
    fn purge_files_never_follow_links() {
        use std::os::unix::fs::symlink;

        let parent = tempfile::tempdir().unwrap();
        let root = parent.path().join("jetcache");
        let victim = parent.path().join("victim");
        fs::write(&victim, b"unchanged").unwrap();
        let store = DiskStore::open(&root).unwrap();

        symlink(&victim, root.join(STAMP_NAME)).unwrap();
        store.write_purge_stamp(42).unwrap();
        assert_eq!(fs::read(&victim).unwrap(), b"unchanged");
        assert_eq!(store.read_purge_stamp(), Some(42));

        symlink(&victim, root.join(TAG_STAMP_NAME)).unwrap();
        assert!(store.append_tag_purge_stamp(1, 2).is_err());
        assert_eq!(fs::read(&victim).unwrap(), b"unchanged");
        fs::remove_file(root.join(TAG_STAMP_NAME)).unwrap();

        fs::hard_link(&victim, root.join(TAG_STAMP_NAME)).unwrap();
        assert!(store.append_tag_purge_stamp(1, 2).is_err());
        assert_eq!(fs::read(&victim).unwrap(), b"unchanged");
    }

    #[cfg(unix)]
    #[test]
    fn fanout_symlink_is_rejected_and_root_replacement_cannot_redirect_io() {
        use std::os::unix::fs::symlink;

        let parent = tempfile::tempdir().unwrap();
        let poisoned = parent.path().join("poisoned");
        let outside = parent.path().join("outside");
        fs::create_dir(&poisoned).unwrap();
        fs::create_dir(&outside).unwrap();
        symlink(&outside, poisoned.join("0")).unwrap();
        assert!(DiskStore::open(&poisoned).is_err());

        let root = parent.path().join("jetcache");
        let moved = parent.path().join("jetcache-moved");
        let store = DiskStore::open(&root).unwrap();
        fs::rename(&root, &moved).unwrap();
        fs::create_dir(&root).unwrap();
        let (locator, _) = store
            .write_entry(&key(), &entry(PageScope::Public), 0, b"rooted", 1)
            .unwrap();
        assert!(
            !locator.exists(),
            "replacement root receives no cache write"
        );
        assert_eq!(&store.read_body(&locator, 6).unwrap()[..], b"rooted");
        let relative = locator.strip_prefix(&root).unwrap();
        assert!(moved.join(relative).is_file());
        store.finish_boot_scan();
        assert_eq!(
            store.scan(|_| true).loaded,
            1,
            "boot scan must enumerate the pinned root after pathname replacement"
        );
        store.remove(&locator);
        assert!(!moved.join(relative).exists());
    }

    fn store_with_seq(root: &Path, _runtime_seq_floor: u64, next_seq: u64) -> DiskStore {
        let store = DiskStore::open(root).unwrap();
        store.seq.store(next_seq, Ordering::Relaxed);
        store
    }

    #[test]
    fn read_dir_sorted_returns_lexical_paths() {
        let td = tempfile::tempdir().unwrap();
        for name in ["c.pc", "a.pc", "b.pc"] {
            fs::write(td.path().join(name), b"x").unwrap();
        }
        let names: Vec<String> = read_dir_sorted(td.path())
            .into_iter()
            .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, vec!["a.pc", "b.pc", "c.pc"]);
    }

    #[test]
    fn scan_tolerates_max_seq_filename() {
        // A crafted filename with seq == u64::MAX must not overflow `seq + 1` (a debug-build
        // panic in the boot scan) — saturating_add keeps it safe. tmpfs is shared, so a stray
        // filename is conceivable.
        let (_td, ds) = store();
        let dir = ds.root.join("0").join("0").join("0");
        fs::create_dir_all(&dir).unwrap();
        let name = format!("0000000000000000-{}.pc", u64::MAX);
        fs::write(dir.join(name), b"not valid meta").unwrap();
        // Must return without panicking; the unreadable file is reaped as corrupt.
        let sum = ds.scan(|_| true);
        assert_eq!(sum.corrupt_removed, 1);
    }

    #[test]
    fn round_trips_public_entry() {
        let (_td, ds) = store();
        let k = key();
        let e = entry(PageScope::Public);
        let body = b"dict-compressed page bytes";
        let (path, _disk_total) = ds.write_entry(&k, &e, 42, body, 1_750_000_000_123).unwrap();

        let got = read_meta(&path).expect("read_meta");
        assert_eq!(got.key, k);
        assert_eq!(got.status, 200);
        assert_eq!(got.identity, e.identity);
        assert_eq!(got.headers, e.headers);
        assert_eq!(got.dict_gen, 42);
        assert_eq!(got.tags, e.tags);
        assert_eq!(got.vary_cookie_name, "xf_style_id");
        assert_eq!(got.scope, PageScope::Public);
        assert_eq!(got.stored_unix_ms, 1_750_000_000_123);
        assert_eq!(got.ttl, Duration::from_secs(900));
        assert_eq!(got.swr, Duration::from_secs(60));
        assert_eq!(got.sie, Duration::from_secs(3600));
        assert_eq!(got.body_len as usize, body.len());

        let bytes = ds.read_body(&path, body.len() as u32).expect("read_body");
        assert_eq!(&bytes[..], body);
    }

    #[test]
    fn large_body_is_owned_and_survives_truncation_and_unlink() {
        let (_td, ds) = store();
        let k = key();
        let e = entry(PageScope::Public);
        let body: Vec<u8> = (0..(SINGLE_READ_BODY_LIMIT as usize + 4096))
            .map(|i| (i * 31 % 251) as u8)
            .collect();
        let (path, _disk_total) = ds.write_entry(&k, &e, 0, &body, 1_750_000_000_123).unwrap();

        assert!(matches!(
            ds.read_body(&path, body.len() as u32 + 1),
            Err(ReadError::Corrupt(_))
        ));
        let bytes = ds.read_body(&path, body.len() as u32).expect("read_body");
        assert_eq!(&bytes[..], &body[..]);

        let pooled = ds.read_body_pooled(&path, body.len() as u32).unwrap();
        assert!(bytes.is_unique() && pooled.is_unique());
        fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .unwrap()
            .set_len(0)
            .unwrap();
        assert!(ds.read_body(&path, body.len() as u32).is_err());
        fs::remove_file(&path).unwrap();
        assert_eq!(&bytes[..], &body[..]);
        assert_eq!(&pooled[..], &body[..]);
    }

    #[test]
    fn body_file_returns_validated_payload_range_without_reading_body() {
        let (_td, ds) = store();
        let k = key();
        let e = entry(PageScope::Public);
        let body = b"plain identity page bytes";
        let (path, _disk_total) = ds.write_entry(&k, &e, 0, body, 1_750_000_000_123).unwrap();

        let f = ds.body_file(&path, body.len() as u32).expect("body_file");
        assert_eq!(f.path, path);
        assert_eq!(f.body_len as usize, body.len());
        assert_eq!(f.file_len, fs::metadata(&f.path).unwrap().len());

        let raw = fs::read(&f.path).unwrap();
        let start = f.body_start as usize;
        let end = start + f.body_len as usize;
        assert_eq!(&raw[start..end], body);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn body_file_uses_rooted_openat2_or_descriptor_fallback() {
        let (_td, ds) = store();
        let body = b"single open page bytes";
        let (path, _) = ds
            .write_entry(
                &key(),
                &entry(PageScope::Public),
                0,
                body,
                1_750_000_000_123,
            )
            .unwrap();

        OPEN_DIR_AT_CALLS.with(|calls| calls.set(0));
        OPEN_FILE_AT_CALLS.with(|calls| calls.set(0));
        OPENAT2_CALLS.with(|calls| calls.set(0));
        let file = ds.body_file(&path, body.len() as u32).unwrap();
        let directory_opens = OPEN_DIR_AT_CALLS.with(std::cell::Cell::get);
        let file_opens = OPEN_FILE_AT_CALLS.with(std::cell::Cell::get);
        let rooted_opens = OPENAT2_CALLS.with(std::cell::Cell::get);

        assert_eq!(file.body_len as usize, body.len());
        match ds.openat2_state.load(Ordering::Relaxed) {
            OPENAT2_SUPPORTED => assert_eq!((rooted_opens, directory_opens, file_opens), (1, 0, 0)),
            OPENAT2_UNSUPPORTED => {
                assert_eq!((rooted_opens, directory_opens, file_opens), (0, 3, 1))
            }
            state => panic!("unexpected openat2 capability state {state}"),
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn remove_opens_leaf_from_pinned_root() {
        let (_td, ds) = store_with_leaf_cache(true);
        let (path, _) = ds
            .write_entry(
                &key(),
                &entry(PageScope::Public),
                0,
                b"unlink through rooted parent",
                1_750_000_000_123,
            )
            .unwrap();

        OPEN_DIR_AT_CALLS.with(|calls| calls.set(0));
        OPEN_FILE_AT_CALLS.with(|calls| calls.set(0));
        OPENAT2_CALLS.with(|calls| calls.set(0));
        let opens = || {
            (
                OPENAT2_CALLS.with(std::cell::Cell::get),
                OPEN_DIR_AT_CALLS.with(std::cell::Cell::get),
            )
        };
        ds.remove(&path);
        assert!(!path.exists());
        assert_eq!(opens(), (0, 0), "the write kept its directory open");
        ds.forget_leaf(&DiskStore::leaf_digits(
            path.strip_prefix(ds.root()).unwrap(),
        ));
        ds.remove(&path);
        match ds.openat2_state.load(Ordering::Relaxed) {
            OPENAT2_SUPPORTED => assert_eq!(opens(), (1, 0)),
            OPENAT2_UNSUPPORTED => assert_eq!(opens(), (0, 3)),
            state => panic!("unexpected openat2 capability state {state}"),
        }
        let file_opens = OPEN_FILE_AT_CALLS.with(std::cell::Cell::get);
        assert_eq!(file_opens, 0, "unlink must not open the entry file");
    }

    /// A leaf that was moved away takes writes only until a read has missed it.
    #[test]
    fn a_failed_read_reopens_the_leaf_by_name() {
        let (td, ds) = store_with_leaf_cache(true);
        let write = |body: &[u8]| {
            let written = ds.write_entry(&key(), &entry(PageScope::Public), 0, body, 1);
            written.unwrap().0
        };
        let first = write(b"first");
        let leaf = first.parent().unwrap();
        fs::rename(leaf, td.path().join("moved")).unwrap();
        let lost = write(b"lost");
        assert!(!lost.exists());
        assert!(ds.read_body(&lost, 4).is_err());
        let found = write(b"found");
        assert_eq!(&ds.read_body(&found, 5).unwrap()[..], b"found");
        assert_eq!(ds.fanout_recreations(), 1);
    }

    #[test]
    fn uncached_leaf_is_reopened_immediately_after_a_move() {
        let (td, ds) = store_with_leaf_cache(false);
        let write = |body: &[u8]| {
            ds.write_entry(&key(), &entry(PageScope::Public), 0, body, 1)
                .unwrap()
                .0
        };
        let first = write(b"first");
        fs::rename(first.parent().unwrap(), td.path().join("moved")).unwrap();
        let fresh = write(b"fresh");
        assert_eq!(&ds.read_body(&fresh, 5).unwrap()[..], b"fresh");
        assert_eq!(ds.fanout_recreations(), 1);
        ds.remove(&fresh);
        assert!(!fresh.exists());
    }

    #[cfg(unix)]
    #[test]
    fn rooted_operations_reject_replacement_fanout_symlink() {
        use std::os::unix::fs::symlink;

        let (td, ds) = store();
        let body = b"do not read through a replacement leaf";
        let cache_key = key();
        let (path, _) = ds
            .write_entry(
                &cache_key,
                &entry(PageScope::Public),
                0,
                body,
                1_750_000_000_123,
            )
            .unwrap();
        let leaf = path.parent().unwrap().to_path_buf();
        let original = td.path().join("original-leaf");
        let replacement = td.path().join("replacement-leaf");
        fs::rename(&leaf, &original).unwrap();
        fs::create_dir(&replacement).unwrap();
        let replacement_file = replacement.join(path.file_name().unwrap());
        fs::write(&replacement_file, b"attacker-controlled replacement").unwrap();
        symlink(&replacement, &leaf).unwrap();

        assert!(matches!(
            ds.read_body(&path, body.len() as u32),
            Err(ReadError::Io(_))
        ));
        assert!(
            ds.write_entry(
                &cache_key,
                &entry(PageScope::Public),
                0,
                b"do not write through a replacement leaf",
                1_750_000_000_124,
            )
            .is_err()
        );

        ds.remove(&path);

        assert!(
            original.join(path.file_name().unwrap()).exists(),
            "a rejected replacement must not unlink from the detached original leaf"
        );
        assert_eq!(
            fs::read(&replacement_file).unwrap(),
            b"attacker-controlled replacement",
            "read, write and remove must not follow the replacement fanout symlink"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn descriptor_fallback_rejects_replacement_fanout_symlink() {
        use std::os::unix::fs::symlink;

        let td = tempfile::tempdir().unwrap();
        let ds = DiskStore::open(td.path()).unwrap();
        let body = b"fallback must not follow the replacement leaf";
        let (read_path, _) = ds
            .write_entry(
                &key(),
                &entry(PageScope::Public),
                0,
                body,
                1_750_000_000_123,
            )
            .unwrap();
        let (remove_path, _) = ds
            .write_entry(
                &key(),
                &entry(PageScope::Public),
                0,
                b"fallback must not unlink outside",
                1_750_000_000_124,
            )
            .unwrap();
        let leaf = read_path.parent().unwrap().to_path_buf();
        let original = td.path().join("fallback-original-leaf");
        fs::rename(&leaf, &original).unwrap();
        let replacement = td.path().join("fallback-replacement-leaf");
        fs::create_dir(&replacement).unwrap();
        symlink(&replacement, &leaf).unwrap();
        let original_remove = original.join(remove_path.file_name().unwrap());

        ds.openat2_state
            .store(OPENAT2_UNSUPPORTED, Ordering::Relaxed);
        OPEN_DIR_AT_CALLS.with(|calls| calls.set(0));
        assert!(matches!(
            ds.read_body(&read_path, body.len() as u32),
            Err(ReadError::Io(_))
        ));
        ds.remove(&remove_path);

        assert!(original_remove.exists());
        assert_eq!(
            OPEN_DIR_AT_CALLS.with(std::cell::Cell::get),
            6,
            "each fallback operation must reject the symlink on its third component open"
        );
    }

    #[test]
    fn never_overwrites_a_published_version_file() {
        // Regression (#2): a write whose filename seq aliases an already-published file — the
        // warm-scan-window race where a fresh boot's counter restarts low — must NOT clobber the
        // existing bytes. A collision routes the write to a fresh path.
        let (_td, ds) = store();
        let k = key();
        let e = entry(PageScope::Public);

        ds.seq.store(100, Ordering::Relaxed);
        let (p1, _) = ds.write_entry(&k, &e, 0, b"OLD", 1).unwrap();
        assert!(
            p1.to_string_lossy().ends_with("-100.pc"),
            "first write uses the pinned seq"
        );

        // Rewind the counter so the next write WOULD reuse `-100.pc`.
        ds.seq.store(100, Ordering::Relaxed);
        let (p2, _) = ds.write_entry(&k, &e, 0, b"NEW", 2).unwrap();
        assert_ne!(
            p1, p2,
            "the colliding write must land on a fresh path, not overwrite"
        );

        // Both files exist with their own bytes — the published version was never clobbered.
        assert_eq!(&ds.read_body(&p1, 3).unwrap()[..], b"OLD");
        assert_eq!(&ds.read_body(&p2, 3).unwrap()[..], b"NEW");
    }

    #[test]
    fn hard_link_fallback_preserves_a_collision_after_the_boot_scan() {
        let (_td, ds) = store();
        ds.finish_boot_scan();
        let write = |bytes: &[u8]| {
            ds.seq.store(100, Ordering::Relaxed);
            let prepared = ds
                .prepare_entry(&key(), &entry(PageScope::Public), 0, bytes, 10)
                .unwrap();
            assert!(prepared.boot_registration.is_none());
            let tmp = prepared.dir.join(&prepared.tmp_name);
            let (path, _) = ds.publish_using(prepared, false).unwrap();
            assert!(!tmp.exists());
            path
        };
        let first = write(b"old");
        let second = write(b"new");
        assert_ne!(first, second);
        assert_eq!(&ds.read_body(&first, 3).unwrap()[..], b"old");
        assert_eq!(&ds.read_body(&second, 3).unwrap()[..], b"new");
    }

    #[test]
    fn uncommitted_prepared_entry_cannot_resurrect_after_restart() {
        let (td, ds) = store();
        let prepared = ds
            .prepare_entry(
                &key(),
                &entry(PageScope::Public),
                0,
                b"pre-purge-render",
                100,
            )
            .unwrap();
        let tmp = prepared.dir.join(&prepared.tmp_name);
        assert!(tmp.exists());
        assert_eq!(
            read_dir_sorted(tmp.parent().unwrap())
                .iter()
                .filter(|p| p.extension().is_some_and(|e| e == "pc"))
                .count(),
            0,
            "prepare must not expose a boot-scannable final file"
        );

        // Model a process crash before the store reaches its final purge veto: Drop does not run,
        // so only the private temp file remains. The next process treats it as crash debris.
        std::mem::forget(prepared);
        drop(ds);
        let restarted = DiskStore::open(td.path()).unwrap();
        let sum = restarted.scan(|_| true);
        assert_eq!(sum.loaded, 0);
        assert_eq!(sum.tmp_removed, 1);
        assert!(!tmp.exists());
    }

    #[test]
    fn round_trips_private_scope_and_owner() {
        let (_td, ds) = store();
        let mut k = key();
        k.private_owner = 0xDEAD_BEEF_CAFE_F00D;
        k.vary_value = "s=ab12".into();
        let e = entry(PageScope::Private {
            owner_hash: 0xDEAD_BEEF_CAFE_F00D,
        });
        let (path, _) = ds.write_entry(&k, &e, 0, b"private body", 1).unwrap();
        let got = read_meta(&path).unwrap();
        assert_eq!(
            got.scope,
            PageScope::Private {
                owner_hash: 0xDEAD_BEEF_CAFE_F00D
            }
        );
        assert_eq!(got.key.private_owner, 0xDEAD_BEEF_CAFE_F00D);
    }

    #[test]
    fn rejects_every_corruption_class() {
        let (_td, ds) = store();
        let (path, _) = ds
            .write_entry(&key(), &entry(PageScope::Public), 0, b"abcdef", 5)
            .unwrap();
        let pristine = fs::read(&path).unwrap();

        // bad magic
        let mut bad = pristine.clone();
        bad[0] = b'X';
        fs::write(&path, &bad).unwrap();
        assert!(matches!(read_meta(&path), Err(ReadError::Corrupt(_))));

        // unknown version
        let mut bad = pristine.clone();
        bad[4] = 99;
        fs::write(&path, &bad).unwrap();
        assert!(matches!(read_meta(&path), Err(ReadError::Corrupt(_))));

        // truncated body (size invariant)
        let mut bad = pristine.clone();
        bad.truncate(bad.len() - 3);
        fs::write(&path, &bad).unwrap();
        assert!(matches!(read_meta(&path), Err(ReadError::Corrupt(_))));
        assert!(matches!(ds.read_body(&path, 6), Err(ReadError::Corrupt(_))));

        // appended garbage (size invariant, the other direction)
        let mut bad = pristine.clone();
        bad.extend_from_slice(b"zz");
        fs::write(&path, &bad).unwrap();
        assert!(matches!(read_meta(&path), Err(ReadError::Corrupt(_))));

        // length prefix pointing past the meta block
        let mut bad = pristine.clone();
        // first lp is host at meta offset 5 (after vhost_id + secure); blow up its length
        let off = HEADER_LEN as usize + 5;
        bad[off..off + 4].copy_from_slice(&u32::MAX.to_le_bytes());
        fs::write(&path, &bad).unwrap();
        assert!(matches!(read_meta(&path), Err(ReadError::Corrupt(_))));

        // body length disagreeing with the index's expectation
        fs::write(&path, &pristine).unwrap();
        assert!(matches!(ds.read_body(&path, 7), Err(ReadError::Corrupt(_))));

        // missing file is Io, not Corrupt (fail-closed miss either way)
        fs::remove_file(&path).unwrap();
        assert!(matches!(ds.read_body(&path, 6), Err(ReadError::Io(_))));
    }

    #[test]
    fn boot_scan_unlinks_prior_security_policy_epoch() {
        let (td, ds) = store();
        let (path, _) = ds
            .write_entry(&key(), &entry(PageScope::Public), 0, b"legacy source", 5)
            .unwrap();
        let mut legacy = fs::read(&path).unwrap();
        legacy[4..6].copy_from_slice(&(VERSION - 1).to_le_bytes());
        fs::write(&path, legacy).unwrap();
        drop(ds);

        let restarted = DiskStore::open(td.path()).unwrap();
        let summary = restarted.scan(|_| true);
        assert_eq!(summary.loaded, 0);
        assert_eq!(summary.corrupt_removed, 1);
        assert!(
            !path.exists(),
            "a pre-policy-epoch response must not survive restart"
        );
    }

    #[test]
    fn scan_yields_keeps_unlinks_rejects_and_reseeds_seq() {
        let (td, ds) = store();
        let k1 = key();
        let mut k2 = key();
        k2.path = "/whats-new/".into();
        let (p1, _) = ds
            .write_entry(&k1, &entry(PageScope::Public), 0, b"one", 100)
            .unwrap();
        let (p2, _) = ds
            .write_entry(&k2, &entry(PageScope::Public), 0, b"two", 200)
            .unwrap();
        // a stray tmp + a corrupt file
        let tmp = p1.with_extension("pc.tmp");
        fs::write(&tmp, b"partial").unwrap();
        let corrupt = p1.parent().unwrap().join("ffffffffffffffff-9.pc");
        fs::write(&corrupt, b"not a cache file").unwrap();

        // a fresh DiskStore (simulated restart) must reseed seq past existing files
        let ds2 = DiskStore::open(td.path()).unwrap();
        let seen = Mutex::new(Vec::new());
        let sum = ds2.scan(|e| {
            let keep = e.key == k1;
            seen.lock().push((e.key.clone(), e.stored_unix_ms));
            keep
        });
        assert_eq!(sum.loaded, 1);
        assert_eq!(sum.rejected, 1);
        assert_eq!(sum.corrupt_removed, 1);
        assert_eq!(sum.tmp_removed, 1);
        assert_eq!(seen.lock().len(), 2);
        assert!(p1.exists(), "kept entry file must remain");
        assert!(!p2.exists(), "rejected entry file must be unlinked");
        assert!(!tmp.exists());
        assert!(!corrupt.exists());

        // next write must not collide with the surviving file's name
        let (p3, _) = ds2
            .write_entry(&k1, &entry(PageScope::Public), 0, b"three", 300)
            .unwrap();
        assert_ne!(p3, p1);
        assert!(p3.exists() && p1.exists());
    }

    /// (#1227) A fan-out directory the scan cannot open is counted. One that is missing
    /// holds nothing and is not, and the rest of the tree still loads.
    #[test]
    fn scan_counts_fanout_directories_it_cannot_open() {
        let (td, ds) = store();
        let (kept, _) = ds
            .write_entry(&key(), &entry(PageScope::Public), 0, b"one", 100)
            .unwrap();
        let leaf = kept.parent().unwrap();
        let siblings: Vec<PathBuf> = (0..16)
            .map(|h| leaf.with_file_name(format!("{h:x}")))
            .filter(|dir| dir != leaf)
            .collect();

        // Break the tree after the open, which would otherwise repair or refuse it.
        let restarted = DiskStore::open(td.path()).unwrap();
        fs::remove_dir(&siblings[0]).unwrap();
        fs::write(&siblings[0], b"").unwrap();
        fs::remove_dir(&siblings[1]).unwrap();

        let sum = restarted.scan(|_| true);
        assert_eq!(
            sum.dir_errors, 1,
            "the entry that is not a directory is counted, the missing one is not"
        );
        assert_eq!(sum.loaded, 1, "the walk carries on past it");
        assert_eq!(restarted.scan_static(|_| true).dir_errors, 1);
    }

    #[test]
    fn boot_scans_ignore_final_files_published_by_the_current_process() {
        let td = tempfile::tempdir().unwrap();
        let inherited = store_with_seq(td.path(), 1, 10);
        let inherited_key = key();
        let (old_page, _) = inherited
            .write_entry(
                &inherited_key,
                &entry(PageScope::Public),
                0,
                b"old-page",
                100,
            )
            .unwrap();
        let old_source = td.path().join("old-static-source");
        fs::write(&old_source, b"old-static").unwrap();
        let (old_static, _) = inherited
            .write_static_entry(
                1,
                "/old.css",
                &old_source,
                FileId::stat(&old_source).unwrap(),
                "text/css",
                "old-etag",
                "old-date",
                b"old-static",
            )
            .unwrap();

        let current = store_with_seq(td.path(), 100, 100);
        let mut live_key = key();
        live_key.path = "/live/".into();
        let (live_page, _) = current
            .write_entry(&live_key, &entry(PageScope::Public), 0, b"live-page", 200)
            .unwrap();
        let live_source = td.path().join("live-static-source");
        fs::write(&live_source, b"live-static").unwrap();
        let (live_static, _) = current
            .write_static_entry(
                1,
                "/live.css",
                &live_source,
                FileId::stat(&live_source).unwrap(),
                "text/css",
                "live-etag",
                "live-date",
                b"live-static",
            )
            .unwrap();

        let page_keys = Mutex::new(Vec::new());
        let page_sum = current.scan(|e| {
            page_keys.lock().push(e.key.clone());
            true
        });
        assert_eq!(page_sum.loaded, 1);
        assert_eq!(*page_keys.lock(), vec![inherited_key]);

        let static_paths = Mutex::new(Vec::new());
        let static_sum = current.scan_static(|e| {
            static_paths.lock().push(e.cache_path.clone());
            true
        });
        assert_eq!(static_sum.loaded, 1);
        assert_eq!(*static_paths.lock(), vec!["/old.css"]);

        assert!(old_page.exists() && old_static.exists());
        assert!(live_page.exists() && live_static.exists());
    }

    #[test]
    fn purge_stamp_round_trip_and_absence() {
        let (_td, ds) = store();
        assert_eq!(ds.read_purge_stamp(), None);
        ds.write_purge_stamp(1_750_000_999_000).unwrap();
        assert_eq!(ds.read_purge_stamp(), Some(1_750_000_999_000));
        // the stamp at the root must not confuse the scan
        let sum = ds.scan(|_| true);
        assert_eq!(sum.loaded + sum.rejected + sum.corrupt_removed, 0);
    }

    #[test]
    fn tag_purge_journal_round_trip_and_compaction() {
        let (_td, ds) = store();
        let state = ds.read_tag_purge_state();
        assert_eq!(state.floor_ms, 0);
        assert!(state.stamps.is_empty());
        assert_eq!(state.record_count, 0);
        assert_eq!(state.stamp_record_count, 0);
        assert_eq!(state.byte_len, 0);
        assert!(!state.corrupt);
        assert!(!state.canonical);
        ds.append_tag_purge_stamp(0x11, 100).unwrap();
        ds.append_tag_purge_stamp(0x11, 120).unwrap();
        ds.append_tag_purge_stamp(0x22, 110).unwrap();
        let state = ds.read_tag_purge_state();
        assert_eq!(state.floor_ms, 0);
        assert_eq!(state.stamps.get(&0x11), Some(&120));
        assert_eq!(state.stamps.get(&0x22), Some(&110));
        assert_eq!(state.record_count, 3);
        assert_eq!(state.stamp_record_count, 3);
        assert_eq!(state.byte_len, 3 * TAG_PURGE_STAMP_RECORD_BYTES);
        assert!(!state.canonical, "append-only state has no floor record");

        ds.write_tag_purge_state(115, [(0x11, 120)]).unwrap();
        let state = ds.read_tag_purge_state();
        assert_eq!(state.floor_ms, 115);
        assert_eq!(state.stamps, HashMap::from([(0x11, 120)]));
        assert_eq!(state.record_count, 2);
        assert_eq!(state.stamp_record_count, 1);
        assert_eq!(
            state.byte_len,
            TAG_PURGE_FLOOR_RECORD_BYTES + TAG_PURGE_STAMP_RECORD_BYTES
        );
        assert!(state.canonical);

        let record = format!("T {:016x} {:016x}\n", 0x33u64, 175_000u64);
        let complete_without_newline = record.len() - 1;
        for cut in 0..complete_without_newline {
            fs::write(ds.root.join(TAG_STAMP_NAME), &record.as_bytes()[..cut]).unwrap();
            let state = ds.read_tag_purge_state();
            assert!(state.floor_ms > 0, "truncated record prefix {cut}");
            assert!(state.stamps.is_empty(), "truncated record prefix {cut}");
            assert!(state.corrupt, "truncated record prefix {cut}");
        }
        fs::write(
            ds.root.join(TAG_STAMP_NAME),
            &record.as_bytes()[..complete_without_newline],
        )
        .unwrap();
        let state = ds.read_tag_purge_state();
        assert_eq!(state.stamps, HashMap::from([(0x33, 175_000)]));
        assert_eq!(state.stamp_record_count, 1);
        assert!(!state.corrupt);
    }

    // ---- property tests over what the file tier reads back at boot (#1234) ----

    fn wall_ms() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64
    }

    /// What a journal of one floor record and these stamp records reads back as: the
    /// latest wall per tag hash, without the stamps the floor already covers.
    fn journal_model(floor: u64, stamps: &[(u64, u64)]) -> HashMap<u64, u64> {
        let mut latest = HashMap::new();
        for &(hash, wall) in stamps {
            let seen = latest.entry(hash).or_insert(wall);
            *seen = (*seen).max(wall);
        }
        latest.retain(|_, wall| *wall > floor);
        latest
    }

    /// Small values come up often, so that tag hashes repeat and stamps land on, just
    /// under and just over the floor.
    fn journal_number() -> impl proptest::strategy::Strategy<Value = u64> {
        use proptest::prelude::*;
        prop_oneof![0u64..6, any::<u64>()]
    }

    fn journal_stamps(max: usize) -> impl proptest::strategy::Strategy<Value = Vec<(u64, u64)>> {
        proptest::collection::vec((journal_number(), journal_number()), 0..max)
    }

    /// The reader never panics, and whatever the bytes are its answer is conservative:
    /// no retained stamp at or below the floor, and a journal it calls corrupt gets a
    /// floor no older than this read.
    #[test]
    fn tag_purge_journal_reader_is_conservative_on_arbitrary_bytes() {
        use proptest::prelude::*;
        let (_td, ds) = store();
        let field = prop_oneof![
            4 => any::<u64>().prop_map(|n| format!("{n:016x}")),
            1 => any::<u64>().prop_map(|n| format!("{n:x}")),
            1 => "[0-9a-fA-FxX+ -]{0,17}",
        ];
        let line = prop_oneof![
            3 => field.clone().prop_map(|wall| format!("F {wall}")),
            3 => (field.clone(), field).prop_map(|(hash, wall)| format!("T {hash} {wall}")),
            1 => ".{0,20}",
        ];
        let text =
            (proptest::collection::vec(line, 0..8), any::<bool>()).prop_map(|(lines, newline)| {
                let mut text = lines.join("\n");
                if newline {
                    text.push('\n');
                }
                text.into_bytes()
            });
        let journal = prop_oneof![text, proptest::collection::vec(any::<u8>(), 0..200)];
        proptest!(|(bytes in journal)| {
            fs::write(ds.root.join(TAG_STAMP_NAME), &bytes).unwrap();
            let before = wall_ms();
            let state = ds.read_tag_purge_state();
            prop_assert_eq!(state.byte_len, bytes.len() as u64);
            prop_assert!(state.stamp_record_count <= state.record_count);
            prop_assert!(state.stamps.len() as u64 <= state.stamp_record_count);
            prop_assert!(state.stamps.values().all(|&wall| wall > state.floor_ms));
            prop_assert!(!(state.corrupt && state.canonical));
            if state.corrupt {
                prop_assert!(state.floor_ms >= before);
            }
            prop_assert!(!bytes.is_empty() || state.corrupt);
        });
    }

    /// A compacted state, with or without stamps appended after it, reads back as written:
    /// the floor, and per tag the latest stamp the floor does not already cover.
    #[test]
    fn tag_purge_journal_reads_back_what_was_written() {
        use proptest::prelude::*;
        let (_td, ds) = store();
        proptest!(|(
            floor in journal_number(),
            written in journal_stamps(12),
            appended in journal_stamps(6),
        )| {
            ds.write_tag_purge_state(floor, written.iter().copied()).unwrap();
            for &(hash, wall) in &appended {
                ds.append_tag_purge_stamp(hash, wall).unwrap();
            }
            let all: Vec<(u64, u64)> = written.iter().chain(&appended).copied().collect();
            let expected = journal_model(floor, &all);
            let state = ds.read_tag_purge_state();
            prop_assert!(!state.corrupt);
            prop_assert_eq!(state.floor_ms, floor);
            prop_assert_eq!(&state.stamps, &expected);
            prop_assert_eq!(state.record_count, 1 + all.len() as u64);
            prop_assert_eq!(state.stamp_record_count, all.len() as u64);
            prop_assert_eq!(
                state.byte_len,
                TAG_PURGE_FLOOR_RECORD_BYTES + TAG_PURGE_STAMP_RECORD_BYTES * all.len() as u64
            );
            // Canonical means nothing a rewrite would drop: no duplicate, no covered stamp.
            prop_assert_eq!(state.canonical, expected.len() == all.len());
        });
    }

    /// A journal cut anywhere reads back as the records that are whole, or as corrupt
    /// with a floor no older than this read. It never reads back as anything else.
    #[test]
    fn a_torn_tag_purge_journal_is_a_record_prefix_or_corrupt() {
        use proptest::prelude::*;
        let (_td, ds) = store();
        let journal = ds.root.join(TAG_STAMP_NAME);
        proptest!(|(
            floor in journal_number(),
            stamps in journal_stamps(8),
            cut in any::<prop::sample::Index>(),
        )| {
            ds.write_tag_purge_state(floor, stamps.iter().copied()).unwrap();
            let whole = fs::read(&journal).unwrap();
            let cut = cut.index(whole.len());
            fs::write(&journal, &whole[..cut]).unwrap();
            let before = wall_ms();
            let state = ds.read_tag_purge_state();

            let floor_len = TAG_PURGE_FLOOR_RECORD_BYTES as usize;
            let stamp_len = TAG_PURGE_STAMP_RECORD_BYTES as usize;
            // A record is whole once all of it but its newline is there.
            let whole_stamps = if cut + 1 < floor_len {
                None
            } else {
                let past_floor = cut.saturating_sub(floor_len);
                let (complete, partial) = (past_floor / stamp_len, past_floor % stamp_len);
                match partial {
                    0 => Some(complete),
                    p if p + 1 == stamp_len => Some(complete + 1),
                    _ => None,
                }
            };
            match whole_stamps {
                Some(count) => {
                    prop_assert!(!state.corrupt);
                    prop_assert_eq!(state.floor_ms, floor);
                    prop_assert_eq!(&state.stamps, &journal_model(floor, &stamps[..count]));
                }
                None => {
                    prop_assert!(state.corrupt);
                    prop_assert!(state.floor_ms >= before);
                    prop_assert!(state.stamps.values().all(|&wall| wall > state.floor_ms));
                }
            }
        });
    }

    #[derive(Debug, Clone)]
    enum ContainerEdit {
        Set(proptest::sample::Index, u8),
        Truncate(proptest::sample::Index),
        Append(Vec<u8>),
    }

    /// The byte decoder the fuzz target drives is the file reader's decode: a damaged
    /// container is accepted by both with the same metadata or rejected by both for the
    /// same reason. What they accept re-encodes to a metadata block of the same length
    /// that decodes back to the same metadata.
    #[test]
    fn damaged_containers_decode_the_same_from_bytes_and_from_a_file() {
        use proptest::prelude::*;
        let (_td, ds) = store();
        let mut private_key = key();
        private_key.private_owner = 7;
        let mut bare = entry(PageScope::Public);
        bare.tags.clear();
        bare.headers.clear();
        let pristine: Vec<(PathBuf, Vec<u8>)> = [
            (key(), entry(PageScope::Public)),
            (private_key, entry(PageScope::Private { owner_hash: 7 })),
            (key(), bare),
        ]
        .iter()
        .map(|(k, e)| {
            let (path, _) = ds.write_entry(k, e, 3, b"body", 1_750_000_000_000).unwrap();
            let bytes = fs::read(&path).unwrap();
            (path, bytes)
        })
        .collect();

        let reason = |error: ReadError| match error {
            ReadError::Corrupt(why) => why.to_owned(),
            ReadError::Io(error) => format!("{:?}", error.kind()),
        };
        let edit = prop_oneof![
            6 => (any::<prop::sample::Index>(), any::<u8>())
                .prop_map(|(at, byte)| ContainerEdit::Set(at, byte)),
            1 => any::<prop::sample::Index>().prop_map(ContainerEdit::Truncate),
            1 => proptest::collection::vec(any::<u8>(), 1..8).prop_map(ContainerEdit::Append),
        ];
        proptest!(|(
            base in 0..pristine.len(),
            edits in proptest::collection::vec(edit, 0..4),
        )| {
            let (path, bytes) = &pristine[base];
            let mut bytes = bytes.clone();
            for edit in edits {
                match edit {
                    ContainerEdit::Set(at, byte) if !bytes.is_empty() => {
                        let at = at.index(bytes.len());
                        bytes[at] = byte;
                    }
                    ContainerEdit::Set(..) => {}
                    ContainerEdit::Truncate(at) => bytes.truncate(at.index(bytes.len() + 1)),
                    ContainerEdit::Append(more) => bytes.extend_from_slice(&more),
                }
            }
            fs::write(path, &bytes).unwrap();
            match (read_meta(path), decode_container_file(&bytes)) {
                (Ok(scanned), Ok((decoded, meta_len, body_len))) => {
                    prop_assert_eq!((scanned.meta_len, scanned.body_len), (meta_len, body_len));
                    prop_assert_eq!(
                        HEADER_LEN + u64::from(meta_len) + u64::from(body_len),
                        bytes.len() as u64
                    );
                    let from_file = DecodedContainer {
                        key: scanned.key,
                        status: scanned.status,
                        identity: scanned.identity,
                        headers: scanned.headers,
                        dict_gen: scanned.dict_gen,
                        tags: scanned.tags,
                        vary_cookie_name: scanned.vary_cookie_name,
                        vary_value: scanned.vary_value,
                        scope: scanned.scope,
                        stored_unix_ms: scanned.stored_unix_ms,
                        ttl: scanned.ttl,
                        swr: scanned.swr,
                        sie: scanned.sie,
                    };
                    prop_assert_eq!(&from_file, &decoded);

                    let meta = decoded.encode_meta().unwrap();
                    prop_assert_eq!(meta.len(), meta_len as usize);
                    let start = HEADER_LEN as usize;
                    bytes[start..start + meta.len()].copy_from_slice(&meta);
                    let (again, ..) = decode_container_file(&bytes).map_err(reason).unwrap();
                    prop_assert_eq!(&again, &decoded);
                    prop_assert_eq!(again.encode_meta().unwrap(), meta);
                }
                (Err(file), Err(bytes)) => prop_assert_eq!(reason(file), reason(bytes)),
                (file, bytes) => prop_assert!(
                    false,
                    "the file reader said {:?}, the byte decoder {:?}",
                    file.map(|_| ()).map_err(reason),
                    bytes.map(|_| ()).map_err(reason)
                ),
            }
        });
    }

    #[test]
    fn same_key_distinct_versions_coexist_until_resolved() {
        let (td, ds) = store();
        let k = key();
        let (pa, _) = ds
            .write_entry(&k, &entry(PageScope::Public), 0, b"old", 100)
            .unwrap();
        let (pb, _) = ds
            .write_entry(&k, &entry(PageScope::Public), 0, b"new", 200)
            .unwrap();
        assert_ne!(pa, pb);
        assert_eq!(
            pa.parent(),
            pb.parent(),
            "same key hashes to the same leaf dir"
        );
        // the scan callback sees both; the store's loader keeps the newest
        drop(ds);
        let restarted = DiskStore::open(td.path()).unwrap();
        let stamps = Mutex::new(Vec::new());
        restarted.scan(|e| {
            stamps.lock().push(e.stored_unix_ms);
            true
        });
        let mut stamps = stamps.into_inner();
        stamps.sort_unstable();
        assert_eq!(stamps, vec![100, 200]);
    }

    #[test]
    fn purge_version_sweep_spares_newer_final_and_inflight_tmp_files() {
        let (_td, ds) = store();
        let k = key();
        ds.seq.store(10, Ordering::Relaxed);
        let (old, _) = ds
            .write_entry(&k, &entry(PageScope::Public), 0, b"old", 100)
            .unwrap();
        let (fresh, _) = ds
            .write_entry(&k, &entry(PageScope::Public), 0, b"fresh", 200)
            .unwrap();
        let inflight = fresh.with_extension("pc.tmp");
        fs::write(&inflight, b"in-flight").unwrap();
        let old_seq = read_meta(&old).unwrap().version_seq;

        ds.remove_key_versions_through(&k, old_seq);

        assert!(!old.exists(), "the purged indexed version is removed");
        assert!(fresh.exists(), "a newer published version must survive");
        assert!(
            inflight.exists(),
            "purge never owns another writer's tmp file"
        );
    }

    /// Regression (#592): the sweep must never unlink the version a live
    /// index entry currently resolves to, even when it is <= the sweep bound.
    #[test]
    fn purge_version_sweep_spares_live_excepted_version() {
        let (_td, ds) = store();
        let k = key();
        ds.seq.store(10, Ordering::Relaxed);
        let (old, _) = ds
            .write_entry(&k, &entry(PageScope::Public), 0, b"old", 100)
            .unwrap();
        let (live, _) = ds
            .write_entry(&k, &entry(PageScope::Public), 0, b"live", 200)
            .unwrap();
        let live_seq = read_meta(&live).unwrap().version_seq;

        ds.remove_key_versions_through_except(&k, live_seq, Some(live_seq));

        assert!(!old.exists(), "superseded version is removed");
        assert!(live.exists(), "live excepted version must survive");
    }

    #[test]
    fn tag_sweep_visits_each_leaf_once_and_applies_each_keys_own_cutoff() {
        let (_td, ds) = store();
        // Three different keys in one directory and another in a different
        // directory. Find them from the actual disk layout, not index hashes.
        let mut leaves = HashMap::new();
        let mut shared_leaf = None;
        for n in 0..=8192 {
            let k = PageCacheKey::public(7, true, "forum.example", format!("/item/{n}"), "");
            let leaf = key_hash(&k) >> 52;
            let keys = leaves.entry(leaf).or_insert_with(Vec::new);
            keys.push(k);
            if keys.len() == 3 {
                shared_leaf = Some(leaf);
                break;
            }
        }
        let same = leaves.remove(&shared_leaf.unwrap()).unwrap();
        let [a, b, untouched] = same.as_slice() else {
            panic!("three keys in one leaf")
        };
        let other = leaves.values().flatten().next().unwrap();
        let write = |k: &PageCacheKey| {
            ds.write_entry(k, &entry(PageScope::Public), 0, b"body", 100)
                .unwrap()
                .0
        };
        let a_old = write(a);
        let b_old = write(b);
        let b_live = write(b);
        let a_newer = write(a);
        let other_old = write(other);
        let unrelated = write(untouched);
        let tmp = a_old.with_extension("pc.tmp");
        fs::write(&tmp, b"pending").unwrap();
        let seq = |path: &Path| read_meta(path).unwrap().version_seq;
        let bound = seq(&a_old);
        let live = seq(&b_live);
        let targets = [
            (b.clone(), live),
            (other.clone(), seq(&other_old)),
            (a.clone(), bound),
        ];
        assert_eq!(
            ds.sweep_tag_versions(&targets, |key| (key == b).then_some(live)),
            2
        );
        assert!(!a_old.exists() && !b_old.exists() && !other_old.exists());
        assert!(a_newer.exists() && b_live.exists() && unrelated.exists() && tmp.exists());
        assert_eq!(ds.sweep_tag_versions(&[], |_| None), 0);
    }

    #[test]
    fn sweep_uses_full_metadata_key_even_for_equal_locators() {
        let (_td, ds) = store();
        let actual = key();
        let mut other = actual.clone();
        other.private_owner = 11;
        let (file, _) = ds
            .write_entry(&actual, &entry(PageScope::Public), 0, b"body", 100)
            .unwrap();
        let hash = key_hash(&actual);
        let seq = read_meta(&file).unwrap().version_seq;
        // Give a different key the same locator and a permissive cutoff.
        let queried = std::cell::Cell::new(false);
        ds.sweep_leaf(
            &[(hash, &other, u64::MAX), (hash, &actual, seq - 1)],
            &|_| {
                queried.set(true);
                None
            },
        );
        assert!(!queried.get(), "neither cutoff matched the exact key");
        assert!(file.exists());
        ds.sweep_leaf(&[(hash, &other, u64::MAX), (hash, &actual, seq)], &|_| None);
        assert!(!file.exists());
    }

    #[test]
    fn remove_is_idempotent() {
        let (_td, ds) = store();
        let (p, _) = ds
            .write_entry(&key(), &entry(PageScope::Public), 0, b"x", 1)
            .unwrap();
        ds.remove(&p);
        assert!(!p.exists());
        ds.remove(&p); // ENOENT swallowed
    }

    #[test]
    fn key_hash_is_field_separated_and_stable() {
        let a = key();
        let mut b = key();
        b.host = "forum.invalid".into();
        b.path = format!("m{}", b.path);
        assert_ne!(key_hash(&a), key_hash(&b), "field boundaries must matter");
        assert_eq!(
            key_hash(&a),
            key_hash(&key()),
            "stable across constructions"
        );
    }
}
