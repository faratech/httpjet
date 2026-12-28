//! The background writer thread: owns the open file, appends lines, and performs
//! size-based rolling with optional gzip archiving and age-based pruning.
//!
//! All disk work happens here on a dedicated OS thread, off the request path and
//! off Tokio's `spawn_blocking` pool (so `tokio-rt-worker` never preempts pinned
//! `io_uring` serving cores). The thread drains a lock-free unbounded `flume`
//! channel; the senders ([`crate::AccessLogger`] / [`crate::ErrorLogger`]) only
//! ever do a non-blocking `send`.

use std::borrow::Cow;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant, SystemTime};

use crate::Msg;
use crate::fmt;

mod archive;

const WRITER_BUF_CAPACITY: usize = 256 * 1024;
const GZIP_READ_BUF_CAPACITY: usize = 128 * 1024;
const MAX_ARCHIVE_JOBS: usize = 4;
/// A record waits at most this long for company before its flush. Bridged requests log one record
/// each, so at tens of requests a second a shorter window never batches and costs a flush per line.
const ACCESS_COALESCE: Duration = Duration::from_millis(250);
/// A chunk this large comes from a core that is filling them (64 KiB each): the next one is close.
const BURST_CHUNK_MIN: usize = 32 * 1024;
const MAX_RETAINED_RECORD_BYTES: usize = 16 * 1024;

pub(crate) struct ArchiveSlots {
    available: AtomicUsize,
}

struct ArchivePermit(Arc<ArchiveSlots>);

impl ArchiveSlots {
    fn new(cap: usize) -> Arc<Self> {
        Arc::new(Self {
            available: AtomicUsize::new(cap),
        })
    }

    fn try_acquire(self: &Arc<Self>) -> Option<ArchivePermit> {
        let mut cur = self.available.load(Ordering::Relaxed);
        loop {
            if cur == 0 {
                return None;
            }
            match self.available.compare_exchange_weak(
                cur,
                cur - 1,
                Ordering::Acquire,
                Ordering::Relaxed,
            ) {
                Ok(_) => return Some(ArchivePermit(Arc::clone(self))),
                Err(actual) => cur = actual,
            }
        }
    }
}

impl Drop for ArchivePermit {
    fn drop(&mut self) {
        self.0.available.fetch_add(1, Ordering::Release);
    }
}

static ARCHIVE_JOB_SLOTS: LazyLock<Arc<ArchiveSlots>> =
    LazyLock::new(|| ArchiveSlots::new(MAX_ARCHIVE_JOBS));

#[cfg(target_os = "linux")]
fn lower_archive_thread_priority() {
    // SAFETY: `sched_param` is zeroed (`sched_priority = 0` as required by `SCHED_IDLE`),
    // and `pid = 0` applies exclusively to this background archive thread so log rolls
    // never preempt active `SCHED_OTHER` `io_uring` packet-serving threads.
    unsafe {
        let param: libc::sched_param = std::mem::zeroed();
        if libc::sched_setscheduler(0, libc::SCHED_IDLE, &param) != 0 {
            let _ = libc::setpriority(libc::PRIO_PROCESS, 0, 19);
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn lower_archive_thread_priority() {}

type Archiver = Arc<dyn Fn(&Path) -> io::Result<()> + Send + Sync>;

struct ArchiveOutcome {
    path: PathBuf,
    result: io::Result<()>,
}

/// Rolling/pruning policy for one log file.
#[derive(Debug, Clone)]
pub struct RollConfig {
    /// Live log file path.
    pub path: PathBuf,
    /// Roll once the file exceeds this size in bytes. `0` disables rolling.
    pub rolling_size: u64,
    /// Prune rolled files older than this many days. `0` disables pruning.
    pub keep_days: u64,
    /// gzip rolled files (`.gz` suffix) instead of leaving them plain.
    pub compress_archive: bool,
}

struct ArchiveTask {
    _permit: ArchivePermit,
    archiver: Archiver,
    rolled: PathBuf,
    done: Arc<AtomicBool>,
    tx: flume::Sender<std::thread::Result<ArchiveOutcome>>,
}

const ARCHIVE_POOL_THREADS: usize = 2;

static ARCHIVE_POOL: LazyLock<flume::Sender<ArchiveTask>> = LazyLock::new(|| {
    let (tx, rx) = flume::unbounded::<ArchiveTask>();
    for idx in 0..ARCHIVE_POOL_THREADS {
        let rx = rx.clone();
        let _ = std::thread::Builder::new()
            .name(format!("hj-log-gzip-{idx}"))
            .spawn(move || {
                lower_archive_thread_priority();
                while let Ok(task) = rx.recv() {
                    let ArchiveTask {
                        _permit,
                        archiver,
                        rolled,
                        done,
                        tx,
                    } = task;
                    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        let result = archiver(&rolled);
                        ArchiveOutcome {
                            path: rolled,
                            result,
                        }
                    }));
                    done.store(true, Ordering::Release);
                    let _ = tx.send(outcome);
                }
            });
    }
    tx
});

struct Writer {
    cfg: RollConfig,
    file: BufWriter<File>,
    /// Bytes written to the current file (tracked to avoid stat per line).
    size: u64,
    archiver: Archiver,
    archive_jobs: Vec<(
        Arc<AtomicBool>,
        flume::Receiver<std::thread::Result<ArchiveOutcome>>,
    )>,
}

enum WriteError {
    Write(io::Error),
    Roll(io::Error),
}

impl Writer {
    #[cfg(test)]
    fn open(cfg: RollConfig) -> io::Result<Self> {
        Self::open_with_archiver(cfg, Arc::new(gzip_file))
    }

    fn open_with_archiver(cfg: RollConfig, archiver: Archiver) -> io::Result<Self> {
        if let Some(parent) = cfg.path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let file = open_live(&cfg.path)?;
        let size = file.metadata().map(|m| m.len()).unwrap_or(0);
        Ok(Writer {
            cfg,
            file: BufWriter::with_capacity(WRITER_BUF_CAPACITY, file),
            size,
            archiver,
            archive_jobs: Vec::new(),
        })
    }

    fn write_line(&mut self, line: &str) -> Result<(), WriteError> {
        self.file
            .write_all(line.as_bytes())
            .map_err(WriteError::Write)?;
        self.file.write_all(b"\n").map_err(WriteError::Write)?;
        self.size += line.len() as u64 + 1;
        if self.cfg.rolling_size > 0
            && self.size >= self.cfg.rolling_size
            && let Err(e) = self.roll()
        {
            // (#7) The roll's rename failed (logrotate moved the live path, a
            // cross-device or read-only log dir, ...). roll() leaves self.size
            // >= rolling_size on failure, so WITHOUT this every subsequent line
            // would re-attempt the failing roll — a per-line flush+stat+rename
            // syscall storm for the process lifetime. Recover by reopening the
            // live path (recreates it after a logrotate move), and reset size so
            // the threshold isn't re-tripped until another full rolling_size of
            // output accumulates regardless of why the roll failed.
            let _ = self.reopen();
            self.size = 0;
            return Err(WriteError::Roll(e));
        }
        Ok(())
    }

    /// (#349) Append a pre-rendered block of newline-terminated lines verbatim.
    fn write_raw(&mut self, bytes: &[u8]) -> Result<(), WriteError> {
        self.file.write_all(bytes).map_err(WriteError::Write)?;
        self.size += bytes.len() as u64;
        if self.cfg.rolling_size > 0
            && self.size >= self.cfg.rolling_size
            && let Err(e) = self.roll()
        {
            let _ = self.reopen();
            self.size = 0;
            return Err(WriteError::Roll(e));
        }
        Ok(())
    }

    /// Re-open the live path (used after the file was renamed away, e.g. by
    /// `logrotate`, or on an explicit [`Msg::Reopen`]).
    fn reopen(&mut self) -> io::Result<()> {
        let flush_err = self.file.flush().err();
        let next = Writer::open_with_archiver(self.cfg.clone(), self.archiver.clone())?;
        self.file = next.file;
        self.size = next.size;
        if let Some(err) = flush_err {
            return Err(err);
        }
        Ok(())
    }

    /// Rename the live file to a timestamped sibling, optionally gzip it, then
    /// open a fresh empty live file and prune old archives.
    fn roll(&mut self) -> io::Result<()> {
        self.file.flush()?;

        let rolled = unique_rolled_path(&self.cfg.path, SystemTime::now());
        // Move the current file aside, then immediately reopen a fresh live file
        // so concurrent appenders (and our next line) hit the new file.
        fs::rename(&self.cfg.path, &rolled)?;

        let fresh = open_live(&self.cfg.path)?;
        *self.file.get_mut() = fresh;
        self.size = 0;

        if self.cfg.compress_archive
            && !self.schedule_archive(rolled.clone(), ARCHIVE_JOB_SLOTS.clone())
        {
            // Preserve the archive bytes as the already-renamed plain file.
            // Dropping log lines to wait for gzip would be worse than leaving
            // one archive uncompressed during a compression backlog.
            tracing::warn!(
                target: "hj_log",
                path = %rolled.display(),
                "archive compression saturated; leaving rolled log uncompressed"
            );
        }

        if self.cfg.keep_days > 0 {
            let cfg = self.cfg.clone();
            // Pruning is best-effort; failures are logged, not fatal.
            if let Err(e) = prune_old(&cfg) {
                tracing::warn!(target: "hj_log", error = %e, "log prune failed");
            }
        }
        Ok(())
    }

    fn schedule_archive(&mut self, rolled: PathBuf, slots: Arc<ArchiveSlots>) -> bool {
        self.reap_archive_jobs();
        let Some(permit) = slots.try_acquire() else {
            return false;
        };
        let archiver = self.archiver.clone();
        let done = Arc::new(AtomicBool::new(false));
        let (tx, rx) = flume::bounded(1);
        let task = ArchiveTask {
            _permit: permit,
            archiver,
            rolled,
            done: Arc::clone(&done),
            tx,
        };
        if ARCHIVE_POOL.send(task).is_ok() {
            self.archive_jobs.push((done, rx));
            true
        } else {
            tracing::warn!(target: "hj_log", "log archive pool disconnected");
            false
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }

    fn report_archive(result: std::thread::Result<ArchiveOutcome>) {
        match result {
            Ok(ArchiveOutcome { result: Ok(()), .. }) => {}
            Ok(ArchiveOutcome {
                path,
                result: Err(error),
            }) => {
                tracing::warn!(
                    target: "hj_log",
                    %error,
                    path = %path.display(),
                    "log archive compression failed; plain archive retained"
                );
            }
            Err(_) => {
                tracing::warn!(
                    target: "hj_log",
                    "log archive compression task panicked"
                );
            }
        }
    }

    fn reap_archive_jobs(&mut self) {
        let mut idx = 0;
        while idx < self.archive_jobs.len() {
            let finished = self
                .archive_jobs
                .get(idx)
                .is_some_and(|(done, _)| done.load(Ordering::Acquire));
            if finished {
                let (_, rx) = self.archive_jobs.swap_remove(idx);
                if let Ok(outcome) = rx.recv() {
                    Self::report_archive(outcome);
                }
            } else {
                idx += 1;
            }
        }
    }

    fn finish_archive_jobs(&mut self) {
        for (_, rx) in self.archive_jobs.drain(..) {
            if let Ok(outcome) = rx.recv() {
                Self::report_archive(outcome);
            }
        }
    }
}

/// Open (or create) the live log for appending without following a link at its
/// name: a log directory can be group-writable by the unprivileged web account
/// while a root-run instance writes to it.
///
/// That account can also plant a FIFO there. Opening one for writing blocks until
/// a reader appears, so the open is non-blocking and a FIFO is refused.
fn open_live(path: &Path) -> io::Result<File> {
    let file = OpenOptions::new()
        .create(true)
        .append(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    if std::os::unix::fs::FileTypeExt::is_fifo(&file.metadata()?.file_type()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "log path is a FIFO",
        ));
    }
    Ok(file)
}

/// Build a rolled-file path `<stem>.<stamp><ext>` that does not yet exist,
/// disambiguating with a counter when several rolls land in the same second.
fn unique_rolled_path(path: &Path, ts: SystemTime) -> PathBuf {
    let stamp = fmt::roll_stamp(ts);
    let base = format!("{}.{}", path.display(), stamp);
    let mut candidate = PathBuf::from(&base);
    let mut n = 0u32;
    loop {
        let plain = candidate.clone();
        let gz = with_gz(&candidate);
        // A dangling link is an occupied name, not a free one.
        let plain_exists = fs::symlink_metadata(&plain).is_ok();
        let gz_exists = fs::symlink_metadata(&gz).is_ok();
        if !plain_exists && !gz_exists {
            return candidate;
        }
        n += 1;
        candidate = PathBuf::from(format!("{}.{}", base, n));
    }
}

fn with_gz(path: &Path) -> PathBuf {
    let mut s = path.as_os_str().to_os_string();
    s.push(".gz");
    PathBuf::from(s)
}

/// gzip `src` to `src.gz` and remove the original. Synchronous (run on a
/// `SCHED_IDLE` background thread by the caller). The archive name must be free:
/// an occupant, including a dangling link, fails the roll and leaves `src` in place.
fn gzip_file(src: &Path) -> io::Result<()> {
    // Serialize background log-archive compression across vhosts so bursty
    // log rolls never gang-schedule multiple deflate encoders onto serving cores.
    static GZIP_SERIALIZE: std::sync::Mutex<Option<archive::Scratch>> = std::sync::Mutex::new(None);
    let mut guard = GZIP_SERIALIZE.lock().unwrap_or_else(|e| e.into_inner());

    let dst = with_gz(src);
    let mut input = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(src)?;
    let mut out = OpenOptions::new().write(true).create_new(true).open(&dst)?;
    // On an interrupted roll discard the partial encoder state. Return it
    // to the next job only after finishing and flushing the entire member.
    // `Scratch.output` already buffers 128 KiB compressed blocks, so write
    // directly to `out` without allocating a redundant 128 KiB `BufWriter`.
    let mut scratch = guard.take().unwrap_or_default();
    scratch.archive(&mut input, &mut out)?;
    out.flush()?;
    *guard = Some(scratch);
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        // SAFETY: `out` owns the open archive fd; advising DONTNEED keeps
        // bursty rolled log archives from evicting hot static/tmpfs pages.
        unsafe {
            let _ = libc::posix_fadvise(out.as_raw_fd(), 0, 0, libc::POSIX_FADV_DONTNEED);
        }
    }
    std::fs::remove_file(src)?;
    Ok(())
}

/// Remove rolled files (siblings of the live path that start with
/// `<filename>.`) whose mtime is older than `keep_days`.
fn prune_old(cfg: &RollConfig) -> io::Result<()> {
    let dir = match cfg.path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => PathBuf::from("."),
    };
    let live_name = match cfg.path.file_name().and_then(|n| n.to_str()) {
        Some(n) => n.to_string(),
        None => return Ok(()),
    };
    let prefix = format!("{}.", live_name);
    // An operator can supply the unified logger's retention as any u64. If the
    // duration cannot be represented, it means "older than the clock can
    // express"; keep every archive rather than panic the writer task or invent
    // a cutoff that could delete files.
    let Some(retention_secs) = cfg.keep_days.checked_mul(86_400) else {
        return Ok(());
    };
    let Some(cutoff) = SystemTime::now().checked_sub(Duration::from_secs(retention_secs)) else {
        return Ok(());
    };

    let entries = fs::read_dir(&dir)?;
    for entry in entries {
        let Ok(entry) = entry else {
            continue;
        };
        let name = entry.file_name();
        let name = match name.to_str() {
            Some(n) => n,
            None => continue,
        };
        // Only touch our own rolled archives, never the live file itself.
        if name == live_name || !name.starts_with(&prefix) {
            continue;
        }
        let meta = match entry.metadata() {
            Ok(m) => m,
            Err(_) => continue,
        };
        if !meta.is_file() {
            continue;
        }
        let modified = meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
        if modified < cutoff {
            let _ = fs::remove_file(entry.path());
        }
    }
    Ok(())
}

/// Sleep until `deadline` without waiting on the channel, then take the first message queued
/// meanwhile. A receiver blocked on `rx` costs every sender a futex wake, on the request path, and
/// this thread a wake-up per line. [`crate::LoggerStateInner::wake_writer`] ends the nap early for
/// a message that cannot wait.
fn nap(rx: &flume::Receiver<Msg>, deadline: Instant) -> Option<Msg> {
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if !left.is_zero() {
            std::thread::park_timeout(left);
        }
        match rx.try_recv() {
            Ok(next) => return Some(next),
            Err(flume::TryRecvError::Empty) if !left.is_zero() => {}
            Err(_) => return None,
        }
    }
}

/// `HJ_LOG_NAP=0` waits on the channel inside the coalescing window instead.
fn naps() -> bool {
    std::env::var_os("HJ_LOG_NAP").is_none_or(|v| v != "0")
}

/// Drain `rx` until all senders drop or a [`Msg::Shutdown`] arrives.
///
/// If the file cannot be opened initially we still consume the channel (logging
/// must never wedge the request path); lines are dropped and the failure is
/// reported via `tracing`.
pub fn run(
    cfg: RollConfig,
    rx: flume::Receiver<Msg>,
    state: crate::LoggerState,
    syslog: Option<crate::SyslogTap>,
) {
    run_with_archiver(cfg, rx, state, syslog, Arc::new(gzip_file), false);
}

pub(super) fn run_access(
    cfg: RollConfig,
    rx: flume::Receiver<Msg>,
    state: crate::LoggerState,
    syslog: Option<crate::SyslogTap>,
    coalesce: bool,
) {
    run_with_archiver(cfg, rx, state, syslog, Arc::new(gzip_file), coalesce);
}

fn run_with_archiver(
    cfg: RollConfig,
    rx: flume::Receiver<Msg>,
    state: crate::LoggerState,
    syslog: Option<crate::SyslogTap>,
    archiver: Archiver,
    coalesce_access: bool,
) {
    let mut writer = match Writer::open_with_archiver(cfg.clone(), archiver.clone()) {
        Ok(w) => Some(w),
        Err(e) => {
            tracing::error!(target: "hj_log", path = %cfg.path.display(), error = %e, "failed to open log file");
            None
        }
    };
    // Rate-limit the write-failure log: a full/erroring disk would otherwise emit
    // one `tracing::error!` per dropped line. Those are `target:"hj_log"`, so the
    // ErrorLogLayer drops them from the error file (recursion guard) — but they
    // still reach stdout via the fmt layer, which would flood. Cap to 1 per 5 s.
    let mut last_write_err: Option<Instant> = None;
    let mut rendered = Vec::new();
    let mut spent: Vec<Vec<u8>> = Vec::with_capacity(crate::LINE_BUF_BATCH);
    let _ = state.writer.set(std::thread::current());
    // A syslog sink gets each line as it arrives, not a batch at the end of the window.
    let naps = coalesce_access && syslog.is_none() && naps();

    while let Ok(first) = rx.recv() {
        // Drain queued records as one burst. Access logging can keep a partial
        // buffer open briefly between arrivals so sparse completions don't
        // flush a syscall per line.
        let mut coalesce_until = None;
        let mut saw_chunk = false;
        let mut wrote_line = false;
        let mut msg = Some(first);
        loop {
            // Resolve the message to an optional line to write. Both line-bearing
            // variants ((pre-rendered) `Line` and `Record`, rendered here on the
            // writer thread so the request path never pays for it) uncount the queue
            // depth (#8) and then share the single write path below.
            let mut raw_chunk: Option<Vec<u8>> = None;
            if let Some(queued) = msg.as_ref() {
                let lines = match queued {
                    Msg::Chunk(_, n) => u64::from(*n),
                    Msg::Line(_) | Msg::Record(..) => 1,
                    Msg::Reopen | Msg::Shutdown => 0,
                };
                if lines != 0 {
                    state.release(lines, queued.queued_bytes());
                }
            }
            let to_write: Option<Cow<'_, str>> = match msg.take() {
                Some(Msg::Line(line)) => {
                    coalesce_until = None;
                    saw_chunk = false;
                    Some(Cow::Owned(line))
                }
                Some(Msg::Chunk(bytes, _)) => {
                    let filled = writer
                        .as_ref()
                        .is_some_and(|w| w.file.buffer().len() >= 64 * 1024);
                    if !coalesce_access || filled || bytes.len() >= BURST_CHUNK_MIN {
                        saw_chunk = true;
                    } else if coalesce_until.is_none() {
                        // A few lines from an idle core, not a burst: they wait for
                        // company as single records do.
                        coalesce_until = Some(Instant::now() + ACCESS_COALESCE);
                    }
                    raw_chunk = Some(bytes);
                    None
                }
                Some(Msg::Record(record, format, extra)) => {
                    if coalesce_access && coalesce_until.is_none() {
                        coalesce_until = Some(Instant::now() + ACCESS_COALESCE);
                    }
                    rendered.clear();
                    record.render_into(&mut rendered, format);
                    // Keep a continuation adjacent to its record across file rolls.
                    if let Some(line) = extra {
                        rendered.push(b'\n');
                        rendered.extend_from_slice(line.as_bytes());
                    }
                    Some(String::from_utf8_lossy(&rendered))
                }
                Some(Msg::Reopen) => {
                    coalesce_until = None;
                    if let Some(w) = writer.as_mut() {
                        if let Err(e) = w.reopen() {
                            tracing::error!(target: "hj_log", error = %e, "log reopen failed");
                        }
                    } else if let Ok(w) = Writer::open_with_archiver(cfg.clone(), archiver.clone())
                    {
                        writer = Some(w);
                    }
                    None
                }
                Some(Msg::Shutdown) => {
                    state.close();
                    state.give_line_bufs(&mut spent);
                    if let Some(w) = writer.as_mut() {
                        let _ = w.flush();
                        w.finish_archive_jobs();
                    }
                    return;
                }
                None => None,
            };
            // (Tier 2) The syslog tap fires BEFORE the file write so a file
            // failure never suppresses the sink; both paths carry the same lines.
            if let Some(tap) = syslog.as_ref() {
                if let Some(lines) = to_write.as_deref() {
                    for line in lines.split('\n') {
                        tap.send_line(line);
                    }
                }
                if let Some(bytes) = raw_chunk.as_deref() {
                    tap.send_chunk(bytes);
                }
            }
            if let Some(mut bytes) = raw_chunk {
                if let Some(w) = writer.as_mut() {
                    match w.write_raw(&bytes) {
                        Ok(()) => wrote_line = true,
                        Err(WriteError::Roll(e)) => {
                            // Bytes were written and `write_raw` already reopened and
                            // reset `w.size = 0`; do not overwrite `w.size` with the
                            // on-disk length (`>= rolling_size`).
                            wrote_line = true;
                            let now = Instant::now();
                            if last_write_err
                                .is_none_or(|t| now.duration_since(t) >= Duration::from_secs(5))
                            {
                                tracing::error!(target: "hj_log", error = %e, "log roll failed after chunk write (rate-limited to 1/5s)");
                                last_write_err = Some(now);
                            }
                        }
                        Err(WriteError::Write(e)) => {
                            let now = Instant::now();
                            if last_write_err
                                .is_none_or(|t| now.duration_since(t) >= Duration::from_secs(5))
                            {
                                tracing::error!(target: "hj_log", error = %e, "log chunk write failed (rate-limited to 1/5s)");
                                last_write_err = Some(now);
                            }
                            let reopen_cfg = w.cfg.clone();
                            if let Ok(fresh) =
                                Writer::open_with_archiver(reopen_cfg, w.archiver.clone())
                            {
                                w.file = fresh.file;
                                w.size = fresh.size;
                            }
                        }
                    }
                }
                // Return pre-faulted 64.5 KiB chunk buffers to the logger's pool
                // so serving threads reuse warm pages instead of faulting fresh ones.
                if bytes.capacity() >= crate::RECYCLED_CHUNK_MIN_CAP
                    && bytes.capacity() <= crate::RECYCLED_CHUNK_MAX_CAP
                {
                    bytes.clear();
                    let _ = state.chunk_tx.try_send(bytes);
                } else if crate::LoggerStateInner::is_line_buf(&bytes) {
                    bytes.clear();
                    spent.push(bytes);
                    if spent.len() == crate::LINE_BUF_BATCH {
                        state.give_line_bufs(&mut spent);
                    }
                }
            }
            if let Some(line) = to_write
                && let Some(w) = writer.as_mut()
            {
                match w.write_line(&line) {
                    Ok(()) => wrote_line = true,
                    Err(WriteError::Roll(e)) => {
                        wrote_line = true;
                        let now = Instant::now();
                        if last_write_err
                            .is_none_or(|t| now.duration_since(t) >= Duration::from_secs(5))
                        {
                            tracing::error!(target: "hj_log", error = %e, "log roll failed after write (rate-limited to 1/5s)");
                            last_write_err = Some(now);
                        }
                    }
                    Err(WriteError::Write(e)) => {
                        let now = Instant::now();
                        if last_write_err
                            .is_none_or(|t| now.duration_since(t) >= Duration::from_secs(5))
                        {
                            tracing::error!(target: "hj_log", error = %e, "log write failed (rate-limited to 1/5s)");
                            last_write_err = Some(now);
                        }
                        // A write error may leave a partial line buffered in
                        // the BufWriter; reopen so the next write starts on a
                        // clean line and does not append after corrupt output.
                        let reopen_cfg = w.cfg.clone();
                        if let Ok(fresh) =
                            Writer::open_with_archiver(reopen_cfg, w.archiver.clone())
                        {
                            w.file = fresh.file;
                            w.size = fresh.size;
                        }
                    }
                }
            }
            if rendered.capacity() > MAX_RETAINED_RECORD_BYTES {
                rendered = Vec::new();
            }
            match rx.try_recv() {
                Ok(next) => msg = Some(next),
                Err(flume::TryRecvError::Empty) if saw_chunk => {
                    // During active chunked traffic, wait briefly without registering a
                    // futex waiter on `rx` so serving cores enqueue the next 64 KiB chunks
                    // with zero `futex_wake` syscalls and zero cross-core IPIs, while
                    // coalescing multiple chunks into one 256 KiB `write(2)` syscall.
                    saw_chunk = false;
                    std::thread::sleep(Duration::from_millis(2));
                    match rx.try_recv() {
                        Ok(next) => msg = Some(next),
                        Err(_) => break,
                    }
                }
                Err(flume::TryRecvError::Empty)
                    if let Some(deadline) = coalesce_until
                        && writer.as_ref().is_some_and(|w| !w.file.buffer().is_empty())
                        && deadline > Instant::now() =>
                {
                    // Reopen and shutdown are still consumed in FIFO order,
                    // with their existing flush before changing the file.
                    let next = if naps {
                        nap(&rx, deadline)
                    } else {
                        rx.recv_deadline(deadline).ok()
                    };
                    match next {
                        Some(next) => msg = Some(next),
                        None => break,
                    }
                }
                Err(_) => break,
            }
        }
        if wrote_line && let Some(w) = writer.as_mut() {
            let _ = w.flush();
        }
        state.give_line_bufs(&mut spent);
        if let Some(w) = writer.as_mut() {
            w.reap_archive_jobs();
        }
    }

    // All senders dropped: flush whatever is buffered before exiting.
    if let Some(w) = writer.as_mut() {
        let _ = w.flush();
        w.finish_archive_jobs();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU64;
    use std::sync::{Arc, Mutex as StdMutex};
    use tokio::sync::oneshot;

    /// Build a temp dir under the OS temp root (no extra deps), unique per test.
    fn temp_dir(tag: &str) -> PathBuf {
        let mut p = std::env::temp_dir();
        let uniq = format!(
            "hj-log-{}-{}-{}",
            tag,
            std::process::id(),
            SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        p.push(uniq);
        std::fs::create_dir_all(&p).unwrap();
        p
    }

    /// A FIFO at the log's name, with or without a reader, is refused at once.
    #[tokio::test]
    async fn a_fifo_at_the_log_path_is_refused_without_blocking() {
        let dir = temp_dir("fifo");
        let path = dir.join("access.log");
        let c_path = std::ffi::CString::new(path.to_str().unwrap()).unwrap();
        // SAFETY: `c_path` is a valid NUL-terminated path for the duration of the call.
        assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);
        let p2 = path.clone();
        let opened = tokio::time::timeout(
            Duration::from_secs(2),
            tokio::task::spawn_blocking(move || open_live(&p2)),
        )
        .await
        .expect("the open did not wait for a reader")
        .unwrap();
        assert!(opened.is_err());
        let _reader = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK)
            .open(&path)
            .unwrap();
        let err = open_live(&path).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    async fn send_line(tx: &flume::Sender<Msg>, s: &str) {
        tx.send(Msg::Line(s.to_string())).unwrap();
    }

    fn logger_state() -> crate::LoggerState {
        Arc::new(crate::LoggerStateInner::new())
    }

    fn spawn_run(
        cfg: RollConfig,
        rx: flume::Receiver<Msg>,
        state: crate::LoggerState,
        syslog: Option<crate::SyslogTap>,
    ) -> tokio::task::JoinHandle<()> {
        tokio::task::spawn_blocking(move || run(cfg, rx, state, syslog))
    }

    #[tokio::test]
    async fn writes_lines() {
        let dir = temp_dir("write");
        let path = dir.join("access.log");
        let cfg = RollConfig {
            path: path.clone(),
            rolling_size: 0,
            keep_days: 0,
            compress_archive: false,
        };
        let (tx, rx) = flume::unbounded();
        let h = spawn_run(cfg, rx, logger_state(), None);

        send_line(&tx, "line one").await;
        send_line(&tx, "line two").await;
        tx.send(Msg::Shutdown).unwrap();
        h.await.unwrap();

        let body = std::fs::read_to_string(&path).unwrap();
        assert_eq!(body, "line one\nline two\n");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn renders_record_on_writer_task() {
        use crate::{AccessRecord, LogFormat};
        use std::time::{Duration, UNIX_EPOCH};

        let dir = temp_dir("record");
        let path = dir.join("access.log");
        let cfg = RollConfig {
            path: path.clone(),
            rolling_size: 0,
            keep_days: 0,
            compress_archive: false,
        };
        let (tx, rx) = flume::unbounded();
        let h = spawn_run(cfg, rx, logger_state(), None);

        let record = AccessRecord {
            client_ip: "203.0.113.7".parse().unwrap(),
            ts: UNIX_EPOCH + Duration::from_secs(971_186_136), // 2000-10-10T13:55:36Z
            method: "GET".into(),
            uri: "/index.html?x=1".into(),
            protocol: "HTTP/2".into(),
            status: 200,
            bytes: 2326,
            referer: Some("https://example.com/start".into()),
            user_agent: Some("Mozilla/5.0".into()),
            host: Some("example.com".into()),
            remote_user: None,
            request_id: None,
            peer_unix: false,
        };
        // The line is rendered by the writer task from the structured record.
        tx.send(Msg::Record(Box::new(record), LogFormat::Combined, None))
            .unwrap();
        tx.send(Msg::Shutdown).unwrap();
        h.await.unwrap();

        let body = std::fs::read_to_string(&path).unwrap();
        assert_eq!(
            body,
            "203.0.113.7 - - [10/Oct/2000:13:55:36 +0000] \"GET /index.html?x=1 HTTP/2\" 200 2326 \"https://example.com/start\" \"Mozilla/5.0\"\n"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn rolls_and_gzips_when_size_exceeded() {
        let dir = temp_dir("roll");
        let path = dir.join("access.log");
        let cfg = RollConfig {
            path: path.clone(),
            rolling_size: 32, // tiny: roll quickly
            keep_days: 0,
            compress_archive: true,
        };
        let (tx, rx) = flume::unbounded();
        let h = spawn_run(cfg, rx, logger_state(), None);

        // Each line is ~20 bytes; a few lines blow past 32 and force a roll.
        for i in 0..10 {
            send_line(&tx, &format!("event number {:04}", i)).await;
        }
        tx.send(Msg::Shutdown).unwrap();
        h.await.unwrap();

        // A rolled .gz archive must exist alongside the live file.
        let mut gz_count = 0;
        let mut live_exists = false;
        for entry in std::fs::read_dir(&dir).unwrap() {
            let entry = entry.unwrap();
            let name = entry.file_name().into_string().unwrap();
            if name == "access.log" {
                live_exists = true;
            } else if name.starts_with("access.log.") && name.ends_with(".gz") {
                gz_count += 1;
            }
        }
        assert!(live_exists, "live log should be reopened after roll");
        assert!(
            gz_count >= 1,
            "expected at least one rolled .gz, found {gz_count}"
        );

        // Verify the gz decompresses to readable content.
        let gz_path = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .find(|p| p.extension().map(|x| x == "gz").unwrap_or(false))
            .unwrap();
        let raw = std::fs::read(&gz_path).unwrap();
        let mut dec = flate2::read::GzDecoder::new(&raw[..]);
        let mut text = String::new();
        std::io::Read::read_to_string(&mut dec, &mut text).unwrap();
        assert!(text.contains("event number"));

        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn delayed_archive_keeps_writer_responsive_and_shutdown_waits() {
        let dir = temp_dir("async-archive");
        let path = dir.join("access.log");
        let cfg = RollConfig {
            path: path.clone(),
            rolling_size: 64,
            keep_days: 0,
            compress_archive: true,
        };
        let (started_tx, started_rx) = oneshot::channel();
        let started_tx = Arc::new(StdMutex::new(Some(started_tx)));
        let (release_tx, release_rx) = std::sync::mpsc::sync_channel(0);
        let release_rx = Arc::new(StdMutex::new(release_rx));
        let archiver: Archiver = Arc::new({
            let started_tx = started_tx.clone();
            let release_rx = release_rx.clone();
            move |src| {
                if let Some(started) = started_tx.lock().unwrap().take() {
                    let _ = started.send(());
                }
                release_rx
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(2))
                    .expect("test releases delayed archive job");
                gzip_file(src)
            }
        });
        let (state, lifetime) = crate::LoggerStateInner::with_writer();
        let state = Arc::new(state);
        let (tx, rx) = flume::unbounded();
        let state_run = state.clone();
        let h = tokio::task::spawn_blocking(move || {
            let _lifetime = lifetime;
            run_with_archiver(cfg, rx, state_run, None, archiver, false)
        });

        let queue = |line: &str| {
            crate::send_or_warn(&tx, &state, Msg::Line(line.to_string()), "test");
        };
        queue(&"trigger".repeat(12));
        tokio::time::timeout(Duration::from_secs(1), started_rx)
            .await
            .expect("archive job starts")
            .unwrap();

        // The compressor is blocked, but the writer must keep draining and flush
        // these lines to the freshly-opened live file.
        queue("after one");
        queue("after two");
        tokio::time::timeout(Duration::from_secs(1), async {
            loop {
                let live = std::fs::read_to_string(&path).unwrap_or_default();
                if state.usage() == (0, 0) && live.contains("after one\nafter two\n") {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .expect("writer stays responsive while archive compression is delayed");
        assert_eq!(state.dropped.load(std::sync::atomic::Ordering::Relaxed), 0);

        // The first waiter can be cancelled while the writer waits for
        // compression. A second handle must still wait for that same archive.
        for _ in 0..2 {
            assert!(
                tokio::time::timeout(Duration::from_millis(25), state.shutdown(&tx))
                    .await
                    .is_err(),
                "each waiter must wait for the admitted archive job"
            );
        }
        release_tx.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(1), state.shutdown(&tx))
            .await
            .expect("shutdown completes after archive job");
        h.await.unwrap();

        assert!(
            std::fs::read_dir(&dir)
                .unwrap()
                .filter_map(Result::ok)
                .any(|entry| entry.path().extension().is_some_and(|ext| ext == "gz")),
            "the admitted delayed archive is compressed before shutdown returns"
        );
        assert_eq!(state.usage(), (0, 0));
        assert_eq!(state.dropped.load(std::sync::atomic::Ordering::Relaxed), 0);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn saturated_archive_slots_leave_the_plain_roll_intact() {
        let dir = temp_dir("archive-saturated");
        let live = dir.join("access.log");
        let rolled = dir.join("access.log.2026_10_23_000000");
        std::fs::write(&rolled, b"plain archive bytes\n").unwrap();
        let calls = Arc::new(AtomicU64::new(0));
        let archiver: Archiver = Arc::new({
            let calls = calls.clone();
            move |_| {
                calls.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                Ok(())
            }
        });
        let mut writer = Writer::open_with_archiver(
            RollConfig {
                path: live,
                rolling_size: 0,
                keep_days: 0,
                compress_archive: true,
            },
            archiver,
        )
        .unwrap();

        assert!(!writer.schedule_archive(rolled.clone(), ArchiveSlots::new(0)));
        writer.finish_archive_jobs();

        assert_eq!(calls.load(std::sync::atomic::Ordering::Relaxed), 0);
        assert_eq!(std::fs::read(&rolled).unwrap(), b"plain archive bytes\n");
        assert!(!with_gz(&rolled).exists());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn prunes_old_archives() {
        let dir = temp_dir("prune");
        let path = dir.join("access.log");

        // Plant an "old" archive and a "fresh" one.
        let old = dir.join("access.log.1999_01_01_000000");
        let fresh = dir.join("access.log.2999_01_01_000000");
        std::fs::write(&old, b"old").unwrap();
        std::fs::write(&fresh, b"fresh").unwrap();
        // Backdate the old file's mtime to ~100 days ago.
        let hundred_days_ago = SystemTime::now() - Duration::from_secs(100 * 86_400);
        filetime_set(&old, hundred_days_ago);

        let cfg = RollConfig {
            path: path.clone(),
            rolling_size: 0,
            keep_days: 30,
            compress_archive: false,
        };
        prune_old(&cfg).unwrap();

        assert!(!old.exists(), "old archive should be pruned");
        assert!(fresh.exists(), "recent archive should be kept");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn unrepresentable_retention_keeps_archives_and_writer_survives_rotation() {
        let dir = temp_dir("retention-overflow");
        let path = dir.join("access.log");
        let planted = dir.join("access.log.1970_01_01_000000");
        std::fs::write(&planted, b"old archive").unwrap();
        filetime_set(&planted, SystemTime::UNIX_EPOCH);

        let cfg = RollConfig {
            path: path.clone(),
            rolling_size: 8,
            keep_days: u64::MAX,
            compress_archive: false,
        };
        let (tx, rx) = flume::unbounded();
        let h = spawn_run(cfg, rx, logger_state(), None);

        // Eight bytes including the newline force a real roll and prune. The
        // next line proves the same writer task remains alive afterward.
        send_line(&tx, "trigger").await;
        send_line(&tx, "after").await;
        tx.send(Msg::Shutdown).unwrap();
        h.await.unwrap();

        assert!(
            planted.exists(),
            "unrepresentable retention must keep archives"
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "after\n");
        assert!(
            std::fs::read_dir(&dir)
                .unwrap()
                .filter_map(Result::ok)
                .any(|entry| {
                    let name = entry.file_name();
                    let name = name.to_string_lossy();
                    name.starts_with("access.log.") && entry.path() != planted
                }),
            "the trigger line must have produced a rolled archive"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn reopen_creates_new_file_after_external_rename() {
        let dir = temp_dir("reopen");
        let path = dir.join("error.log");
        let cfg = RollConfig {
            path: path.clone(),
            rolling_size: 0,
            keep_days: 0,
            compress_archive: false,
        };
        let (tx, rx) = flume::unbounded();
        let h = spawn_run(cfg, rx, logger_state(), None);

        send_line(&tx, "before").await;
        // Simulate logrotate moving the live file aside.
        // Give the writer a moment to actually create+write the file.
        for _ in 0..50 {
            if path.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        let moved = dir.join("error.log.rotated");
        std::fs::rename(&path, &moved).unwrap();

        tx.send(Msg::Reopen).unwrap();
        send_line(&tx, "after").await;
        tx.send(Msg::Shutdown).unwrap();
        h.await.unwrap();

        let live = std::fs::read_to_string(&path).unwrap();
        assert!(
            live.contains("after"),
            "post-reopen line should be in new file"
        );
        let rotated = std::fs::read_to_string(&moved).unwrap();
        assert!(
            rotated.contains("before"),
            "pre-reopen line stays in rotated file"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    fn live_cfg(path: &Path) -> RollConfig {
        RollConfig {
            path: path.to_path_buf(),
            rolling_size: 0,
            keep_days: 0,
            compress_archive: false,
        }
    }

    #[tokio::test]
    async fn symlinked_live_log_is_refused_and_target_untouched() {
        let dir = temp_dir("live-link");
        let path = dir.join("access.log");
        let target = dir.join("victim");
        std::fs::write(&target, b"victim\n").unwrap();
        std::os::unix::fs::symlink(&target, &path).unwrap();

        let err = match Writer::open(live_cfg(&path)) {
            Err(e) => e,
            Ok(_) => panic!("a symlinked live log must not open"),
        };
        assert_eq!(err.raw_os_error(), Some(libc::ELOOP));

        let (tx, rx) = flume::unbounded();
        let h = spawn_run(live_cfg(&path), rx, logger_state(), None);
        send_line(&tx, "attacker-influenced line").await;
        tx.send(Msg::Reopen).unwrap();
        send_line(&tx, "second line").await;
        tx.send(Msg::Shutdown).unwrap();
        h.await.unwrap();

        assert_eq!(std::fs::read(&target).unwrap(), b"victim\n");
        assert!(std::fs::symlink_metadata(&path).unwrap().is_symlink());

        let dangling = dir.join("error.log");
        let missing = dir.join("missing");
        std::os::unix::fs::symlink(&missing, &dangling).unwrap();
        assert!(Writer::open(live_cfg(&dangling)).is_err());
        assert!(!missing.exists(), "O_CREAT must not create a link's target");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn reopen_refuses_a_link_planted_at_the_live_path() {
        let dir = temp_dir("reopen-link");
        let path = dir.join("error.log");
        let target = dir.join("victim");
        std::fs::write(&target, b"victim\n").unwrap();
        let (tx, rx) = flume::unbounded();
        let h = spawn_run(live_cfg(&path), rx, logger_state(), None);

        send_line(&tx, "before").await;
        for _ in 0..50 {
            if path.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
        let moved = dir.join("error.log.rotated");
        std::fs::rename(&path, &moved).unwrap();
        std::os::unix::fs::symlink(&target, &path).unwrap();

        tx.send(Msg::Reopen).unwrap();
        send_line(&tx, "after").await;
        tx.send(Msg::Shutdown).unwrap();
        h.await.unwrap();

        assert_eq!(std::fs::read(&target).unwrap(), b"victim\n");
        assert_eq!(
            std::fs::read_to_string(&moved).unwrap(),
            "before\nafter\n",
            "a refused reopen keeps the current handle"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn rolled_name_treats_a_dangling_link_as_occupied() {
        let dir = temp_dir("roll-name-link");
        let path = dir.join("access.log");
        let ts = SystemTime::UNIX_EPOCH + Duration::from_secs(1_760_000_000);
        let base = unique_rolled_path(&path, ts);
        std::os::unix::fs::symlink(dir.join("missing"), with_gz(&base)).unwrap();

        let chosen = unique_rolled_path(&path, ts);
        assert_eq!(chosen, PathBuf::from(format!("{}.1", base.display())));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn gzip_never_writes_through_a_planted_archive_link() {
        let dir = temp_dir("gz-link");
        let rolled = dir.join("access.log.2026_10_18_000000");
        std::fs::write(&rolled, b"rolled line\n").unwrap();
        let target = dir.join("victim");
        std::os::unix::fs::symlink(&target, with_gz(&rolled)).unwrap();

        let err = gzip_file(&rolled).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        assert!(
            !target.exists(),
            "the dangling link's target is never created"
        );
        assert_eq!(std::fs::read(&rolled).unwrap(), b"rolled line\n");
        assert!(
            std::fs::symlink_metadata(with_gz(&rolled))
                .unwrap()
                .is_symlink()
        );

        std::fs::write(&target, b"victim\n").unwrap();
        let err = gzip_file(&rolled).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read(&target).unwrap(), b"victim\n");
        assert_eq!(std::fs::read(&rolled).unwrap(), b"rolled line\n");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn gzip_refuses_a_rolled_name_swapped_for_a_link() {
        let dir = temp_dir("gz-src-link");
        let secret = dir.join("secret");
        std::fs::write(&secret, b"secret\n").unwrap();
        let rolled = dir.join("access.log.2026_10_18_000000");
        std::os::unix::fs::symlink(&secret, &rolled).unwrap();

        let err = gzip_file(&rolled).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::ELOOP));
        assert!(std::fs::symlink_metadata(with_gz(&rolled)).is_err());
        assert!(std::fs::symlink_metadata(&rolled).unwrap().is_symlink());
        assert_eq!(std::fs::read(&secret).unwrap(), b"secret\n");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn gzip_archives_a_regular_rolled_file() {
        let dir = temp_dir("gz-regular");
        let rolled = dir.join("access.log.2026_10_18_000000");
        std::fs::write(&rolled, b"one\ntwo\n").unwrap();

        gzip_file(&rolled).unwrap();
        assert!(!rolled.exists());
        let raw = std::fs::read(with_gz(&rolled)).unwrap();
        let mut text = String::new();
        std::io::Read::read_to_string(&mut flate2::read::GzDecoder::new(&raw[..]), &mut text)
            .unwrap();
        assert_eq!(text, "one\ntwo\n");
        std::fs::remove_dir_all(&dir).ok();
    }

    /// Set a file's mtime using libc's `utimensat` via std — but std has no such
    /// API, so use a tiny portable shim through `filetime`-free approach: open,
    /// then use SystemTime through `set_modified` (stable since Rust 1.75).
    fn filetime_set(path: &Path, t: SystemTime) {
        let f = std::fs::OpenOptions::new().write(true).open(path).unwrap();
        f.set_modified(t).unwrap();
    }
}
