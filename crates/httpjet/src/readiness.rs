//! A process-owned readiness marker for foreground service supervisors.

use std::{
    fs::{File, OpenOptions},
    io::{self, Read, Write},
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    },
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
};

static SEQUENCE: AtomicU64 = AtomicU64::new(0);

pub(crate) struct ReadyFile {
    _directory: File,
    // Keep the inode allocated until cleanup, including after pathname removal.
    _file: File,
    destination: PathBuf,
    staged: PathBuf,
    device: u64,
    inode: u64,
}

impl ReadyFile {
    pub(crate) fn prepare(path: &Path) -> io::Result<Self> {
        if !path.is_absolute() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "--ready-file requires an absolute path",
            ));
        }
        let name = path.file_name().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "--ready-file requires a filename",
            )
        })?;
        let parent = path.parent().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "--ready-file requires a parent directory",
            )
        })?;
        let directory = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(parent)?;
        let metadata = directory.metadata()?;
        // SAFETY: geteuid has no preconditions and does not change identity.
        let uid = unsafe { libc::geteuid() };
        if ![0, uid].contains(&metadata.uid()) || metadata.mode() & 0o022 != 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "readiness directory must be operator-owned and not writable by group or others",
            ));
        }
        let pinned = PathBuf::from(format!("/proc/self/fd/{}", directory.as_raw_fd()));
        let destination = pinned.join(name);
        if std::fs::symlink_metadata(&destination).is_ok()
            && !remove_abandoned(&destination, uid).unwrap_or(false)
        {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "refusing to replace an existing readiness marker",
            ));
        }
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let staged = pinned.join(format!(
            ".httpjet-ready-{}-{nonce}-{}",
            std::process::id(),
            SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ));
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&staged)?;
        // Held for as long as this server runs: see `remove_abandoned`. On a filesystem
        // without locks a marker left behind is simply never replaced.
        let _ = file.try_lock();
        let metadata = file.metadata()?;
        let mut marker = Self {
            _directory: directory,
            _file: file,
            destination,
            staged,
            device: metadata.dev(),
            inode: metadata.ino(),
        };
        marker
            ._file
            .set_permissions(std::fs::Permissions::from_mode(0o600))?;
        writeln!(marker._file, "{}", std::process::id())?;
        Ok(marker)
    }

    pub(crate) fn publish(&mut self) -> io::Result<()> {
        // link creates the complete marker atomically and never replaces a path.
        std::fs::hard_link(&self.staged, &self.destination)?;
        std::fs::remove_file(&self.staged)
    }

    fn unlink_owned(&self, path: &Path) {
        if std::fs::symlink_metadata(path).is_ok_and(|metadata| {
            metadata.is_file() && metadata.dev() == self.device && metadata.ino() == self.inode
        }) {
            let _ = std::fs::remove_file(path);
        }
    }
}

/// Remove the marker of a server that was killed before it could, as after a container
/// that keeps its `/run` is killed and started again. The file must be one this server
/// writes, no process may hold its lock, and the PID in it must be ours (container PIDs
/// repeat) or gone: releases before 0.4.1 took no lock.
fn remove_abandoned(marker: &Path, uid: u32) -> io::Result<bool> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(marker)?;
    let metadata = file.metadata()?;
    if !metadata.is_file()
        || metadata.uid() != uid
        || metadata.mode() & 0o7777 != 0o600
        || metadata.len() > 16
        || file.try_lock().is_err()
    {
        return Ok(false);
    }
    let mut body = String::new();
    file.read_to_string(&mut body)?;
    let Some(pid) = body
        .strip_suffix('\n')
        .and_then(|pid| pid.parse::<libc::pid_t>().ok())
        .filter(|pid| *pid > 0)
    else {
        return Ok(false);
    };
    let gone = || {
        // SAFETY: signal 0 only asks whether the process exists.
        let answer = unsafe { libc::kill(pid, 0) };
        answer == -1 && io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
    };
    if u32::try_from(pid) != Ok(std::process::id()) && !gone() {
        return Ok(false);
    }
    // Another server may have replaced the marker before this one took the lock.
    let current = std::fs::symlink_metadata(marker)?;
    if (current.dev(), current.ino()) != (metadata.dev(), metadata.ino()) {
        return Ok(false);
    }
    std::fs::remove_file(marker)?;
    tracing::info!(
        pid,
        "removed the readiness marker of a server that was killed"
    );
    Ok(true)
}

impl Drop for ReadyFile {
    fn drop(&mut self) {
        self.unlink_owned(&self.destination);
        self.unlink_owned(&self.staged);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fixture(PathBuf);
    impl Fixture {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "httpjet-ready-test-{}-{}",
                std::process::id(),
                SEQUENCE.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir(&path).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
            Self(path)
        }
        fn marker(&self) -> PathBuf {
            self.0.join("ready")
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn marker_is_private_and_visible_only_after_publication() {
        let fixture = Fixture::new();
        let mut marker = ReadyFile::prepare(&fixture.marker()).unwrap();
        assert!(!fixture.marker().exists());
        marker.publish().unwrap();
        assert_eq!(
            std::fs::read_to_string(fixture.marker()).unwrap(),
            format!("{}\n", std::process::id())
        );
        assert_eq!(
            std::fs::metadata(fixture.marker()).unwrap().mode() & 0o777,
            0o600
        );
        drop(marker);
        assert!(!fixture.marker().exists());
        assert_eq!(std::fs::read_dir(&fixture.0).unwrap().count(), 0);
    }

    #[test]
    fn existing_files_and_symlinks_are_preserved() {
        let fixture = Fixture::new();
        std::fs::write(fixture.marker(), "keep").unwrap();
        assert!(ReadyFile::prepare(&fixture.marker()).is_err());
        assert_eq!(std::fs::read_to_string(fixture.marker()).unwrap(), "keep");
        std::fs::remove_file(fixture.marker()).unwrap();
        let target = fixture.0.join("target");
        std::fs::write(&target, "target").unwrap();
        std::os::unix::fs::symlink(&target, fixture.marker()).unwrap();
        assert!(ReadyFile::prepare(&fixture.marker()).is_err());
        assert_eq!(std::fs::read_to_string(target).unwrap(), "target");
    }

    fn leave_marker(fixture: &Fixture, pid: u32, mode: u32) {
        let _ = std::fs::remove_file(fixture.marker());
        std::fs::write(fixture.marker(), format!("{pid}\n")).unwrap();
        std::fs::set_permissions(fixture.marker(), std::fs::Permissions::from_mode(mode)).unwrap();
    }

    /// A killed container starts again with the same marker path, and often the same PID.
    #[test]
    fn a_marker_left_by_a_killed_server_is_replaced() {
        let fixture = Fixture::new();
        // Above every PID the kernel hands out (at most 2^22).
        let ended = i32::MAX as u32;
        for pid in [std::process::id(), ended] {
            leave_marker(&fixture, pid, 0o600);
            let mut marker = ReadyFile::prepare(&fixture.marker()).unwrap();
            assert!(!fixture.marker().exists(), "not ready before publication");
            marker.publish().unwrap();
            drop(marker);
            assert!(!fixture.marker().exists());
        }
    }

    #[test]
    fn a_marker_that_may_belong_to_a_live_server_is_kept() {
        let fixture = Fixture::new();
        // Another live process, as an older release (which holds no lock) would leave it.
        leave_marker(&fixture, std::os::unix::process::parent_id(), 0o600);
        assert!(ReadyFile::prepare(&fixture.marker()).is_err());
        assert!(fixture.marker().exists());
        // Not a file this server writes.
        leave_marker(&fixture, std::process::id(), 0o644);
        assert!(ReadyFile::prepare(&fixture.marker()).is_err());
        assert!(fixture.marker().exists());
        std::fs::remove_file(fixture.marker()).unwrap();
        // Two containers sharing the directory both run as the same PID.
        let mut live = ReadyFile::prepare(&fixture.marker()).unwrap();
        live.publish().unwrap();
        assert!(ReadyFile::prepare(&fixture.marker()).is_err());
        assert!(fixture.marker().exists());
    }

    #[test]
    fn raced_destination_and_replacement_are_never_unlinked() {
        let fixture = Fixture::new();
        let mut marker = ReadyFile::prepare(&fixture.marker()).unwrap();
        std::fs::write(fixture.marker(), "raced").unwrap();
        assert!(marker.publish().is_err());
        drop(marker);
        assert_eq!(std::fs::read_to_string(fixture.marker()).unwrap(), "raced");
        std::fs::remove_file(fixture.marker()).unwrap();
        let mut marker = ReadyFile::prepare(&fixture.marker()).unwrap();
        marker.publish().unwrap();
        std::fs::remove_file(fixture.marker()).unwrap();
        std::fs::write(fixture.marker(), "replacement").unwrap();
        drop(marker);
        assert_eq!(
            std::fs::read_to_string(fixture.marker()).unwrap(),
            "replacement"
        );
    }

    #[test]
    fn cleanup_uses_the_pinned_directory_after_rename() {
        let fixture = Fixture::new();
        let directory = fixture.0.join("original");
        std::fs::create_dir(&directory).unwrap();
        let mut marker = ReadyFile::prepare(&directory.join("ready")).unwrap();
        marker.publish().unwrap();
        let moved = fixture.0.join("moved");
        std::fs::rename(&directory, &moved).unwrap();
        std::fs::create_dir(&directory).unwrap();
        std::fs::write(directory.join("ready"), "keep").unwrap();
        drop(marker);
        assert!(!moved.join("ready").exists());
        assert_eq!(
            std::fs::read_to_string(directory.join("ready")).unwrap(),
            "keep"
        );
    }

    #[test]
    fn unsafe_parents_and_relative_paths_are_rejected() {
        let fixture = Fixture::new();
        std::fs::set_permissions(&fixture.0, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(ReadyFile::prepare(&fixture.marker()).is_err());
        assert!(ReadyFile::prepare(Path::new("ready")).is_err());
        std::fs::set_permissions(&fixture.0, std::fs::Permissions::from_mode(0o700)).unwrap();
        let alias = fixture.0.join("alias");
        std::os::unix::fs::symlink(&fixture.0, &alias).unwrap();
        assert!(ReadyFile::prepare(&alias.join("ready")).is_err());
    }
}
