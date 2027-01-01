//! A tiny TTL-coalesced cache of filesystem `-f`/`-d`/`-l`/`-s` tests.
//!
//! Apache-style front-controller `.htaccess` rules (`RewriteCond %{REQUEST_FILENAME}
//! !-f` / `!-d`) `statx` the request path on *every* request. For a hot path that
//! result barely changes, so we cache the cheap [`FileTests`] booleans — a
//! `Metadata` is not storable — behind a short revalidation TTL: inside the
//! window we return the cached result and skip the syscall; after it we re-stat
//! and refresh. Both existence *and* non-existence are cached so a repeatedly
//! missing path (e.g. a SPA route falling through to the front controller) also
//! coalesces.
//!
//! Mirrors the same TTL-coalescing already used by `HtaccessCache`; this closes
//! the last redundant per-request `statx` on the rewrite hot path.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use dashmap::DashMap;
use hj_core::HandlerError;
use hj_rewrite::FileTests;

/// Re-`statx` a given path at most once per this window.
pub const DEFAULT_STAT_TTL: Duration = Duration::from_secs(1);

/// Soft cap on distinct cached paths, so a high-cardinality URL space can't grow
/// the map without bound. Refreshing an existing key is always allowed; only
/// inserting a brand-new key is gated once the cap is reached (cold paths then
/// just `statx` through, exactly as before).
const DEFAULT_CAP: usize = 32_768;

/// Paths longer than this are never memoized: real hot paths are short, and an
/// attacker-chosen 8 KiB key would otherwise pin its bytes for the process life.
const MAX_KEY_BYTES: usize = 1024;

/// How far above a missing path to look for the missing directory.
const MAX_ABSENT_LEVELS: usize = 4;

/// Values by path that count as fresh for one TTL.
struct TtlMap<V> {
    /// Keyed by the raw path bytes: `PathBuf` equality ignores a trailing `/`, but
    /// `file/` fails with ENOTDIR where `file` exists, so they must not share an
    /// entry (#899).
    map: DashMap<OsString, (Instant, V), rustc_hash::FxBuildHasher>,
    ttl: Duration,
    cap: usize,
    /// Approximate entry count for the cap gate: `DashMap::len()` sweeps (and
    /// briefly locks) every shard, and once the map is full that sweep ran on
    /// EVERY uncached request. Bumped on new-key insert and lowered by
    /// `sweep_expired`, exact up to insert races.
    count: AtomicUsize,
    created: Instant,
    /// Milliseconds after `created` of the last expired-entry sweep (+1; 0 = never).
    last_sweep_ms: AtomicU64,
}

impl<V: Copy> TtlMap<V> {
    fn new(ttl: Duration) -> Self {
        Self {
            map: DashMap::with_hasher(rustc_hash::FxBuildHasher),
            ttl,
            cap: DEFAULT_CAP,
            count: AtomicUsize::new(0),
            created: Instant::now(),
            last_sweep_ms: AtomicU64::new(0),
        }
    }

    /// The fresh value for `path`, or whether an expired one is there.
    fn get(&self, path: &Path) -> Result<V, bool> {
        match self.map.get(path.as_os_str()) {
            Some(e) if e.0.elapsed() < self.ttl => Ok(e.1),
            e => Err(e.is_some()),
        }
    }

    fn insert(&self, path: &Path, value: V, present: bool) {
        let now = Instant::now();
        if present && let Some(mut existing) = self.map.get_mut(path.as_os_str()) {
            *existing = (now, value);
            return;
        }
        if (present
            || (path.as_os_str().len() <= MAX_KEY_BYTES
                && (self.count.load(Ordering::Relaxed) < self.cap || self.sweep_expired())))
            && self
                .map
                .insert(path.as_os_str().to_owned(), (now, value))
                .is_none()
        {
            self.count.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Once the map is full, drop entries past their TTL (they would be re-stat'd
    /// on next use anyway), at most once per TTL. Returns whether room was made.
    fn sweep_expired(&self) -> bool {
        let now = Instant::now();
        let now_ms = now.saturating_duration_since(self.created).as_millis() as u64 + 1;
        let last = self.last_sweep_ms.load(Ordering::Relaxed);
        if last != 0 && now_ms.saturating_sub(last) < self.ttl.as_millis() as u64 {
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
        self.map.retain(|_, e| {
            let keep = now.saturating_duration_since(e.0) < self.ttl;
            removed += usize::from(!keep);
            keep
        });
        let _ = self
            .count
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |c| {
                Some(c.saturating_sub(removed))
            });
        self.count.load(Ordering::Relaxed) < self.cap
    }
}

/// TTL-coalesced cache of `-f`/`-d`/`-l`/`-s` file tests, keyed by absolute path.
pub struct StatCache {
    tests: TtlMap<Option<FileTests>>,
    /// Regular files last opened without crossing a symlink.
    plain: TtlMap<()>,
    /// `(doc_root_hash, verdict)` for `!allow_symbol_link` PHP script checks,
    /// eliminating per-request `openat`/`fstat`/`close` walks on hot scripts.
    no_symlink: TtlMap<(u64, bool)>,
    /// [`Self::look`], except in tests of a path that cannot be looked at.
    pub(crate) look: fn(&Path) -> std::io::Result<Option<FileTests>>,
    /// Optional test hook overriding the symlink check in [`Self::no_symlink_under_root`].
    #[cfg(test)]
    pub(crate) no_symlink_check: Option<fn(&Path, &Path) -> Option<std::io::Result<bool>>>,
}

/// What a look at a path `found`, `None` when the path names nothing usable. An error says
/// nothing about the path: no memory, a failing disk, a file system that went away.
pub(crate) fn unless_absent<T>(found: std::io::Result<T>) -> std::io::Result<Option<T>> {
    match found.map_err(HandlerError::from_open) {
        Ok(found) => Ok(Some(found)),
        Err(HandlerError::Io(error)) => Err(error),
        Err(_) => Ok(None),
    }
}

impl StatCache {
    /// Create a cache that revalidates each path at most once per `ttl`.
    /// `ttl == 0` disables caching (every call `statx`es) — useful in tests.
    pub fn new(ttl: Duration) -> Self {
        Self {
            tests: TtlMap::new(ttl),
            plain: TtlMap::new(ttl),
            no_symlink: TtlMap::new(ttl),
            look: Self::look,
            #[cfg(test)]
            no_symlink_check: None,
        }
    }

    /// Memoize a `!allow_symbol_link` verdict for `(doc_root, candidate)` for
    /// one TTL, keyed by `candidate` plus a 64-bit hash of `doc_root`. A candidate
    /// that could not be looked at returns the error and is asked about again next time.
    pub fn no_symlink_under_root(
        &self,
        doc_root: &Path,
        candidate: &Path,
        check: impl FnOnce(&Path, &Path) -> std::io::Result<bool>,
    ) -> std::io::Result<bool> {
        let run_check = |root: &Path, cand: &Path| {
            #[cfg(test)]
            if let Some(hook) = self.no_symlink_check
                && let Some(result) = hook(root, cand)
            {
                return result;
            }
            check(root, cand)
        };
        if self.no_symlink.ttl.is_zero() {
            return run_check(doc_root, candidate);
        }
        use std::hash::{Hash, Hasher};
        let mut hasher = rustc_hash::FxHasher::default();
        doc_root.hash(&mut hasher);
        let root_hash = hasher.finish();
        let present = match self.no_symlink.get(candidate) {
            Ok((cached_root, verdict)) if cached_root == root_hash => return Ok(verdict),
            Ok(_) => true,
            Err(present) => present,
        };
        let verdict = run_check(doc_root, candidate)?;
        self.no_symlink
            .insert(candidate, (root_hash, verdict), present);
        Ok(verdict)
    }

    /// File tests for `path`, re-`statx`-ing at most once per TTL. `None` means the path
    /// does not exist (cached as such within the window). A path that could not be looked
    /// at is an error, and asked about again next time.
    pub fn tests(&self, path: &Path) -> std::io::Result<Option<FileTests>> {
        if self.tests.ttl.is_zero() {
            return (self.look)(path);
        }
        Ok(match self.tests.get(path) {
            Ok(tests) => tests,
            Err(_) if self.below_absent(path) => None,
            Err(present) => {
                let tests = (self.look)(path)?;
                if tests.is_none() {
                    let covered_by_ancestor = self.note_absent_directory(path);
                    if present || !covered_by_ancestor {
                        self.tests.insert(path, tests, present);
                    }
                } else {
                    self.tests.insert(path, tests, present);
                }
                tests
            }
        })
    }

    /// Whether a regular file is at `path`. One that could not be looked at counts as a
    /// file: opening it then says what is wrong. "Absent" would pick the next index file,
    /// or take a script for a static file.
    pub fn may_be_file(&self, path: &Path) -> bool {
        self.tests(path)
            .map_or(true, |found| found.is_some_and(|tests| tests.is_file))
    }

    /// Whether a directory above `path` was missing within the TTL. An application's routes
    /// (`/threads/a-title.1/`) name directories that do not exist: one look at `/threads`
    /// answers for every one of them.
    fn below_absent(&self, path: &Path) -> bool {
        path.ancestors()
            .skip(1)
            .take(MAX_ABSENT_LEVELS)
            .any(|above| matches!(self.tests.get(above), Ok(None)))
    }

    /// Remember the topmost missing directory above `path`, which is missing itself.
    /// Returns `true` when an absent ancestor directory was recorded (so the caller
    /// can skip inserting a leaf virtual-URL entry under it).
    fn note_absent_directory(&self, path: &Path) -> bool {
        let mut topmost = None;
        for above in path.ancestors().skip(1).take(MAX_ABSENT_LEVELS) {
            let known = self.tests.get(above);
            let found = match known {
                Ok(tests) => tests,
                Err(_) => match (self.look)(above) {
                    Ok(tests) => tests,
                    Err(_) => break,
                },
            };
            if found.is_some() {
                if let Err(present) = known {
                    self.tests.insert(above, found, present);
                }
                break;
            }
            topmost = Some((above, known.err().unwrap_or(true)));
        }
        if let Some((above, present)) = topmost {
            self.tests.insert(above, None, present);
            true
        } else {
            false
        }
    }

    /// The path that `open` finds behind `path`. A regular file reached without a symlink is
    /// its own answer, kept for one TTL; every other path is opened each time.
    pub fn opened(
        &self,
        path: &Path,
        open: impl FnOnce(&Path) -> std::io::Result<PathBuf>,
    ) -> std::io::Result<PathBuf> {
        let Some(lexical) = hj_static::symlink_free_candidate(path) else {
            return open(path);
        };
        let Err(present) = self.plain.get(path) else {
            return Ok(lexical);
        };
        let target = open(path)?;
        if target == lexical && !self.plain.ttl.is_zero() {
            self.plain.insert(path, (), present);
        }
        Ok(target)
    }

    /// `-f`/`-d`/`-s` follow a symlink; `-l` must see the link itself (lstat), or it
    /// could never be true and a dangling link would read as absent. An error says nothing
    /// about the path ([`HandlerError::from_open`]).
    pub(crate) fn look(path: &Path) -> std::io::Result<Option<FileTests>> {
        let Some(lmd) = unless_absent(std::fs::symlink_metadata(path))? else {
            return Ok(None);
        };
        if !lmd.file_type().is_symlink() {
            return Ok(Some(FileTests::from_metadata(&lmd)));
        }
        let mut tests = unless_absent(std::fs::metadata(path))?
            .map(|md| FileTests::from_metadata(&md))
            .unwrap_or_default();
        tests.is_link = true;
        Ok(Some(tests))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TestDir(PathBuf);

    impl TestDir {
        fn new() -> Self {
            let path =
                std::env::temp_dir().join(format!("hj-statcache-{}", hj_core::reqid::next()));
            std::fs::create_dir(&path).unwrap();
            Self(path)
        }
    }

    fn found(cache: &StatCache, path: &Path) -> Option<FileTests> {
        cache.tests(path).unwrap()
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn caches_existence_and_nonexistence() {
        let dir = TestDir::new();
        let file = dir.0.join("present.txt");
        std::fs::write(&file, b"hi").unwrap();
        let missing = dir.0.join("missing.txt");

        let c = StatCache::new(Duration::from_secs(60));
        let t = found(&c, &file).expect("file exists");
        assert!(t.is_file && t.is_nonempty);
        assert!(found(&c, &missing).is_none());

        // Second lookups are served from cache (still correct).
        assert!(found(&c, &file).unwrap().is_file);
        assert!(found(&c, &missing).is_none());
    }

    #[test]
    fn symlinks_report_is_link_and_follow_for_other_tests() {
        let dir =
            std::env::temp_dir().join(format!("httpjet_statcache_link_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("target.txt"), b"hi").unwrap();
        std::os::unix::fs::symlink(dir.join("target.txt"), dir.join("link")).unwrap();
        std::os::unix::fs::symlink(dir.join("gone"), dir.join("dangling")).unwrap();

        let c = StatCache::new(Duration::ZERO);
        let t = found(&c, &dir.join("link")).expect("link exists");
        assert!(t.is_link && t.is_file && t.is_nonempty);
        let t = found(&c, &dir.join("dangling")).expect("dangling link exists");
        assert!(t.is_link && !t.is_file && !t.is_dir);
        assert!(!found(&c, &dir.join("target.txt")).unwrap().is_link);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn full_map_reclaims_expired_entries_and_skips_long_keys() {
        let mut c = StatCache::new(Duration::from_millis(20));
        c.tests.cap = 3;
        found(&c, Path::new("/nonexistent-statcache-a"));
        found(&c, Path::new("/nonexistent-statcache-b"));
        // The two paths and the directory above them.
        assert_eq!(c.tests.map.len(), 3);
        std::thread::sleep(Duration::from_millis(40));
        found(&c, Path::new("/nonexistent-statcache-c"));
        assert!(
            c.tests
                .map
                .contains_key(Path::new("/nonexistent-statcache-c").as_os_str())
        );
        assert_eq!(c.tests.map.len(), 2);

        let long = std::path::PathBuf::from(format!("/{}", "x".repeat(2048)));
        assert!(found(&c, &long).is_none());
        assert!(!c.tests.map.contains_key(long.as_os_str()));
    }

    #[test]
    fn a_missing_directory_answers_for_everything_below_it() {
        let dir =
            std::env::temp_dir().join(format!("httpjet_statcache_absent_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let c = StatCache::new(Duration::from_millis(400));
        assert!(found(&c, &dir.join("threads/a.1/page-2")).is_none());
        assert!(matches!(c.tests.get(&dir.join("threads")), Ok(None)));
        assert!(c.tests.get(&dir.join("threads/a.1")).is_err());
        assert!(found(&c, &dir).unwrap().is_dir);

        std::fs::create_dir_all(dir.join("threads")).unwrap();
        std::fs::write(dir.join("threads/b.2"), b"x").unwrap();
        std::fs::write(dir.join("beside"), b"x").unwrap();
        assert!(found(&c, &dir.join("beside")).unwrap().is_file);
        assert!(
            found(&c, &dir.join("threads/b.2")).is_none(),
            "within the TTL"
        );
        std::thread::sleep(Duration::from_millis(450));
        assert!(found(&c, &dir.join("threads/b.2")).unwrap().is_file);
        assert!(found(&c, &dir.join("threads/c.3")).is_none());
        assert!(found(&c, &dir.join("threads")).unwrap().is_dir);

        // A long path of missing directories costs a few looks, not one per level.
        assert!(found(&c, &dir.join("x/".repeat(50))).is_none());
        assert!(c.tests.map.len() < 12);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn only_a_path_without_symlinks_is_remembered_as_opened() {
        let dir =
            std::env::temp_dir().join(format!("httpjet_statcache_opened_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let dir = dir.canonicalize().unwrap();
        let (file, link) = (dir.join("a.php"), dir.join("link.php"));
        std::fs::write(&file, b"x").unwrap();
        std::os::unix::fs::symlink(&file, &link).unwrap();
        let opens = std::cell::Cell::new(0);
        let c = StatCache::new(Duration::from_secs(60));
        let open = |path: &Path| {
            let target = c.opened(path, |p| {
                opens.set(opens.get() + 1);
                p.canonicalize()
            });
            (target.ok(), opens.replace(0))
        };
        assert_eq!(open(&file), (Some(file.clone()), 1));
        assert_eq!(open(&file), (Some(file.clone()), 0));
        for _ in 0..2 {
            assert_eq!(open(&link), (Some(file.clone()), 1));
            assert_eq!(open(&dir.join("gone.php")), (None, 1));
            assert_eq!(open(&dir.join("x/../a.php")).1, 1);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Regression (#899): `file/` (ENOTDIR) must not poison the entry for `file`.
    #[test]
    fn trailing_slash_does_not_share_an_entry() {
        let dir =
            std::env::temp_dir().join(format!("httpjet_statcache_slash_{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let file = dir.join("robots.txt");
        std::fs::write(&file, b"x").unwrap();
        let c = StatCache::new(Duration::from_secs(60));
        let slashed = std::path::PathBuf::from(format!("{}/", file.display()));
        assert!(found(&c, &slashed).is_none());
        assert!(found(&c, &file).unwrap().is_file);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn zero_ttl_always_stats() {
        let dir = TestDir::new();
        let file = dir.0.join("toggle.txt");

        let c = StatCache::new(Duration::ZERO);
        assert!(found(&c, &file).is_none());
        std::fs::write(&file, b"x").unwrap();
        // No TTL window → the very next call sees the new state.
        assert!(found(&c, &file).unwrap().is_file);
    }

    #[test]
    fn a_failure_to_look_is_not_remembered_as_an_answer() {
        let (dir, file) = (Path::new("/srv/site"), Path::new("/srv/site/a/page.php"));
        let disk_error = || std::io::Error::from_raw_os_error(5);
        let a_file = |_: &Path| {
            Ok(Some(FileTests {
                is_file: true,
                ..Default::default()
            }))
        };
        let mut c = StatCache::new(Duration::from_secs(60));
        c.look = |_| Err(std::io::Error::from_raw_os_error(5));
        assert!(c.tests(file).is_err() && c.may_be_file(file));
        c.look = a_file;
        assert!(found(&c, file).unwrap().is_file);

        // The name is missing and the directory above it cannot be looked at.
        c.look = |p| match p.ends_with("page.php") {
            true => Ok(None),
            false => Err(std::io::Error::from_raw_os_error(5)),
        };
        let missing = Path::new("/srv/other/b/page.php");
        assert!(found(&c, missing).is_none() && !c.may_be_file(missing));
        c.look = a_file;
        assert!(found(&c, &missing.with_file_name("sibling")).is_some());

        assert!(
            c.no_symlink_under_root(dir, file, |_, _| Err(disk_error()))
                .is_err()
        );
        assert!(c.no_symlink_under_root(dir, file, |_, _| Ok(true)).unwrap());
        assert!(
            c.no_symlink_under_root(dir, file, |_, _| Err(disk_error()))
                .unwrap()
        );
    }

    #[test]
    fn no_symlink_under_root_memoizes_and_catches_symlink_swap_after_ttl() {
        let dir =
            std::env::temp_dir().join(format!("httpjet_statcache_nosym_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("index.php");
        let outside = dir.join("secret.php");
        std::fs::write(&file, b"<?php echo 1;").unwrap();
        std::fs::write(&outside, b"<?php echo 2;").unwrap();

        let static_handler = hj_static::StaticFiles::new();
        let cache = StatCache::new(Duration::from_millis(25));
        let calls = std::cell::Cell::new(0usize);
        let check = |root: &Path, cand: &Path| {
            calls.set(calls.get() + 1);
            static_handler.verify_regular_file_no_symlinks(root, cand)
        };

        assert!(cache.no_symlink_under_root(&dir, &file, check).unwrap());
        assert_eq!(calls.get(), 1);
        // Warm hit within TTL does not invoke `check` (0 syscalls).
        assert!(cache.no_symlink_under_root(&dir, &file, check).unwrap());
        assert_eq!(calls.get(), 1);

        // Replace regular file with a symlink and wait past TTL.
        std::fs::remove_file(&file).unwrap();
        std::os::unix::fs::symlink(&outside, &file).unwrap();
        std::thread::sleep(Duration::from_millis(35));

        assert!(!cache.no_symlink_under_root(&dir, &file, check).unwrap());
        assert_eq!(calls.get(), 2);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
