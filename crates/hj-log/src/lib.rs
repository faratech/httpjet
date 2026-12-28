//! httpjet logging: non-blocking **access** and **error** logging.
//!
//! Each logger sends records to a dedicated writer thread. A single atomic
//! reservation limits both pending lines and owned bytes before the send.
//! Serving threads never wait for the log file.
//!
//! # Access logging
//!
//! [`AccessLogger::spawn`] starts the writer task and returns a cheap, clonable
//! handle. Call [`AccessLogger::log`] from the request path (synchronous, never
//! blocks). Records carry an **injectable timestamp** ([`AccessRecord::ts`]) so
//! rendering is fully deterministic and unit-testable.
//!
//! Lines are rendered in the Apache/LiteSpeed **combined** or **common** log
//! format. LiteSpeed `logHeaders` is a bitmask (1 Referer, 2 User-Agent, 4 Host):
//! the default 3 is [`LogFormat::Combined`], 7 is [`LogFormat::CombinedHost`].
//!
//! # Rolling
//!
//! When the live file grows past `rolling_size`, it is renamed to a timestamped
//! sibling, optionally gzip-compressed (via `flate2`), and files older than
//! `keep_days` are pruned. [`AccessLogger::reopen`] re-opens the path for
//! `logrotate`/`SIGUSR1` compatibility.
//!
//! # Error logging
//!
//! [`ErrorLogger`] is a thin async appender over the same rolling writer,
//! emitting LiteSpeed-style `YYYY-MM-DD HH:MM:SS.uuuuuu [LEVEL] msg` lines. It is
//! handy for funnelling captured backend `stderr` into the server error log.
//!
//! ## Orchestrator usage
//!
//! ```no_run
//! # async fn demo() {
//! use hj_log::{AccessLogger, AccessRecord, LogFormat, ErrorLogger, LogLevel};
//! use std::time::SystemTime;
//!
//! let access = AccessLogger::spawn(
//!     "/usr/local/httpjet/logs/access.log",
//!     LogFormat::Combined,
//!     10 * 1024 * 1024, // roll at 10 MiB
//!     30,               // keep 30 days
//!     true,             // gzip archives
//! );
//!
//! access.log(AccessRecord {
//!     client_ip: "203.0.113.7".parse().unwrap(),
//!     ts: SystemTime::now(),
//!     method: "GET".into(),
//!     uri: "/index.html".into(),
//!     protocol: "HTTP/2".into(),
//!     status: 200,
//!     bytes: 1234,
//!     referer: Some("https://example.com/".into()),
//!     user_agent: Some("curl/8.0".into()),
//!     host: Some("example.com".into()),
//!     remote_user: None,
//!     request_id: None,
//!     peer_unix: false,
//! });
//!
//! let errlog = ErrorLogger::spawn(
//!     "/usr/local/httpjet/logs/error.log",
//!     20 * 1024 * 1024,
//!     30,
//!     true,
//! );
//! errlog.log(LogLevel::Notice, "server started");
//!
//! access.shutdown().await;
//! errlog.shutdown().await;
//! # }
//! ```

mod error_json;
mod fmt;
mod syslog;
mod tracing_layer;
mod writer;

use std::borrow::Cow;
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::SystemTime;

use tokio::sync::watch;

pub use fmt::{clf_time, clf_time_bytes};
pub use syslog::{SyslogConfig, SyslogFacility, SyslogSeverity, SyslogTap, SyslogTarget};
pub use tracing_layer::ErrorLogLayer;
pub use writer::RollConfig;

/// The ordinary line budget bounds per-message bookkeeping even for empty
/// records. Reopen and Shutdown are always delivered independently of it.
const MAX_QUEUED_LINES: u64 = 65_536;

/// The hard byte cap charges owned capacity including spare buffer space.
const MAX_QUEUED_BYTES: u64 = 64 * 1024 * 1024;

/// Rendered batches have one queue node for hundreds of short records.
/// Charge them separately so a burst cannot displace the last partial
/// batch, or ordinary records from unrelated connections. At full depth
/// this adds at most 3,072 messages. Keep 16 MiB of the byte budget in
/// reserve when extending the queue with dense batches.
const BURST_LINES: u64 = 6 * MAX_QUEUED_LINES;
const BURST_BYTES: u64 = 3 * (MAX_QUEUED_BYTES / 4);
const DENSE_SHIFT: u32 = 17;
const BYTE_SHIFT: u32 = 37;
const WRITER_GONE: u64 = u64::MAX;
/// A backlog that reaches either of these ends the writer's nap early (`writer::nap`), long before
/// the limits above would shed lines.
const WAKE_LINES: u64 = MAX_QUEUED_LINES / 8;
const WAKE_BYTES: u64 = MAX_QUEUED_BYTES / 8;
const _: () = {
    assert!(MAX_QUEUED_LINES < 1 << DENSE_SHIFT);
    assert!(BURST_LINES < 1 << (BYTE_SHIFT - DENSE_SHIFT));
    assert!(MAX_QUEUED_BYTES < 1 << (64 - BYTE_SHIFT));
};

pub(crate) const RECYCLED_CHUNK_MIN_CAP: usize = 64 * 1024;
pub(crate) const RECYCLED_CHUNK_MAX_CAP: usize = 256 * 1024;
const CHUNK_POOL_SLOTS: usize = 128;

/// What one access line usually needs.
const LINE_BUF_CAP: usize = 256;
/// A buffer that a long line grew past this is freed, not kept.
const LINE_BUF_MAX_CAP: usize = 1024;
/// Line buffers a logger keeps: as many as can wait while the writer naps.
const LINE_POOL_SLOTS: usize = WAKE_LINES as usize;
/// Line buffers moved per lock, by a thread that logs and by the writer.
pub(crate) const LINE_BUF_BATCH: usize = 32;

thread_local! {
    /// Line buffers this thread took from a logger's pool and has not used yet.
    static LINE_BUFS: std::cell::RefCell<Vec<Vec<u8>>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// Keep frequently updated counters on separate cache lines.
#[repr(align(64))]
pub(crate) struct CachePadded<T>(pub(crate) T);

impl<T> std::ops::Deref for CachePadded<T> {
    type Target = T;
    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

/// Each writer owns an independent budget, liveness state and buffer pool.
pub(crate) struct LoggerStateInner {
    // One atomic reservation covers ordinary lines, dense lines and the
    // combined buffer capacity. Saturating either line class still leaves
    // the other class available, subject to the shared byte bound.
    backlog: CachePadded<AtomicU64>,
    pub dropped: CachePadded<AtomicU64>,
    burst: AtomicU64,
    compact_bursts: bool,
    /// The writer thread, once it runs: see [`Self::wake_writer`].
    pub(crate) writer: std::sync::OnceLock<std::thread::Thread>,
    pub chunk_tx: flume::Sender<Vec<u8>>,
    pub chunk_rx: flume::Receiver<Vec<u8>>,
    /// Buffers of single lines the writer is done with. It frees up to a quarter second of
    /// lines in one go, which would hand their pages back to the kernel each time.
    line_bufs: std::sync::Mutex<Vec<Vec<u8>>>,
    shutdown: std::sync::Once,
    /// Only the writer thread owns the sender. Its exit releases every
    /// waiter, including on unwind or if thread creation failed.
    stopped: watch::Receiver<()>,
}

impl LoggerStateInner {
    #[cfg(test)]
    fn new() -> Self {
        Self::with_writer().0
    }

    fn with_writer() -> (Self, watch::Sender<()>) {
        let (chunk_tx, chunk_rx) = flume::bounded(CHUNK_POOL_SLOTS);
        let (lifetime, stopped) = watch::channel(());
        let state = LoggerStateInner {
            backlog: CachePadded(AtomicU64::new(0)),
            dropped: CachePadded(AtomicU64::new(0)),
            burst: AtomicU64::new(0),
            compact_bursts: std::env::var_os("HJ_LOG_COMPACT_BURSTS").is_none_or(|v| v != "0"),
            writer: std::sync::OnceLock::new(),
            chunk_tx,
            chunk_rx,
            line_bufs: std::sync::Mutex::new(Vec::new()),
            shutdown: std::sync::Once::new(),
            stopped,
        };
        (state, lifetime)
    }

    async fn shutdown(&self, tx: &flume::Sender<Msg>) {
        // The writer exits at its first marker. A second acknowledgement
        // queued behind it can stay in flume as long as any handle lives.
        // Cancellation of the first waiter must not cancel the drain.
        self.shutdown.call_once(|| {
            let _ = tx.send(Msg::Shutdown);
            self.wake_writer();
        });
        let _ = self.stopped.clone().changed().await;
    }

    pub(crate) fn is_line_buf(buf: &Vec<u8>) -> bool {
        (LINE_BUF_CAP..=LINE_BUF_MAX_CAP).contains(&buf.capacity())
    }

    /// Keep the writer's used line buffers; those past the pool's limit are freed.
    pub(crate) fn give_line_bufs(&self, spent: &mut Vec<Vec<u8>>) {
        if spent.is_empty() {
            return;
        }
        {
            let mut pool = self
                .line_bufs
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let room = LINE_POOL_SLOTS.saturating_sub(pool.len());
            pool.extend(spent.drain(..room.min(spent.len())));
        }
        spent.clear();
    }

    fn take_line_buf(&self) -> Vec<u8> {
        LINE_BUFS
            .try_with(|own| {
                let mut own = own.try_borrow_mut().ok()?;
                if own.is_empty() {
                    let mut pool = self
                        .line_bufs
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    let at = pool.len().saturating_sub(LINE_BUF_BATCH);
                    own.extend(pool.drain(at..));
                }
                own.pop()
            })
            .ok()
            .flatten()
            .unwrap_or_else(|| Vec::with_capacity(LINE_BUF_CAP))
    }

    #[inline]
    fn counts(usage: u64) -> (u64, u64, u64) {
        let ordinary = usage & ((1 << DENSE_SHIFT) - 1);
        let dense = (usage >> DENSE_SHIFT) & ((1 << (BYTE_SHIFT - DENSE_SHIFT)) - 1);
        (ordinary, dense, usage >> BYTE_SHIFT)
    }

    #[inline]
    fn totals(usage: u64) -> (u64, u64) {
        let (ordinary, dense, bytes) = Self::counts(usage);
        (ordinary + dense, bytes)
    }

    /// Classification must depend only on the message and the immutable
    /// writer setting, so the consumer can release the exact reservation.
    #[inline]
    fn line_charge(&self, lines: u64, bytes: u64) -> (u64, u64) {
        if self.compact_bursts
            && (128..=MAX_QUEUED_LINES).contains(&lines)
            && (lines..=256 * lines).contains(&bytes)
        {
            (0, lines)
        } else {
            (lines, 0)
        }
    }

    #[cfg(test)]
    fn usage(&self) -> (u64, u64) {
        match self.backlog.load(Ordering::Relaxed) {
            WRITER_GONE => (0, 0),
            v => Self::totals(v),
        }
    }

    /// Flume publishes the message. The counter needs only atomic arithmetic.
    #[inline]
    fn admit(&self, lines: u64, bytes: u64) -> bool {
        let (single, batch) = self.line_charge(lines, bytes);
        let reservation = self
            .backlog
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |used| {
                let (ordinary, dense, size) = Self::counts(used);
                let ordinary = ordinary.checked_add(single)?;
                let dense = dense.checked_add(batch)?;
                let charge = size.checked_add(bytes)?;
                if ordinary > MAX_QUEUED_LINES || dense > BURST_LINES || charge > MAX_QUEUED_BYTES {
                    return None;
                }
                if batch != 0 && ordinary + dense > MAX_QUEUED_LINES && charge > BURST_BYTES {
                    return None;
                }
                Some((charge << BYTE_SHIFT) | (dense << DENSE_SHIFT) | ordinary)
            });
        match reservation {
            Ok(previous) => {
                let (count, size) = Self::totals(previous);
                if (count < WAKE_LINES && count + lines >= WAKE_LINES)
                    || (size < WAKE_BYTES && size + bytes >= WAKE_BYTES)
                {
                    self.wake_writer();
                }
                if batch != 0 && count + lines > MAX_QUEUED_LINES {
                    self.burst.fetch_add(lines, Ordering::Relaxed);
                }
                true
            }
            Err(_) => {
                self.dropped.fetch_add(lines, Ordering::Relaxed);
                false
            }
        }
    }

    /// Return exactly the charge held by a dequeued message. Check the three
    /// fields separately so an invalid release cannot borrow across words.
    #[inline]
    fn release(&self, lines: u64, bytes: u64) {
        let (single, batch) = self.line_charge(lines, bytes);
        let _ = self
            .backlog
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |used| {
                if used == WRITER_GONE {
                    return None;
                }
                let (ordinary, dense, size) = Self::counts(used);
                Some(
                    (size.checked_sub(bytes)? << BYTE_SHIFT)
                        | (dense.checked_sub(batch)? << DENSE_SHIFT)
                        | ordinary.checked_sub(single)?,
                )
            });
    }

    /// End the writer's nap between two batches of lines. A queued message alone does not.
    pub(crate) fn wake_writer(&self) {
        if let Some(writer) = self.writer.get() {
            writer.unpark();
        }
    }

    /// Return a pre-faulted chunk buffer to the logger's pool when its capacity
    /// is within the reusable chunk window.
    pub(crate) fn recycle_chunk_buf(&self, mut buf: Vec<u8>) {
        if buf.capacity() >= RECYCLED_CHUNK_MIN_CAP && buf.capacity() <= RECYCLED_CHUNK_MAX_CAP {
            buf.clear();
            let _ = self.chunk_tx.try_send(buf);
        }
    }

    /// No record behind a shutdown marker or disconnected receiver can be
    /// drained. Count each pending send once, including concurrent senders.
    fn close(&self) -> bool {
        let previous = self.backlog.swap(WRITER_GONE, Ordering::Relaxed);
        if previous != WRITER_GONE {
            self.dropped
                .fetch_add(Self::totals(previous).0, Ordering::Relaxed);
            return true;
        }
        false
    }

    fn writer_gone(&self, what: &str) {
        if self.close() {
            eprintln!("hj-log: {what} writer task gone; subsequent {what} lines are dropped");
        }
    }
}

pub(crate) type LoggerState = Arc<LoggerStateInner>;

/// Send a record to the writer. Report a disconnected writer on stderr once.
/// (Logging must not take the request path down — so this only warns; it does not
/// retry or error out.)
///
/// The backlog is charged BEFORE sending (so the writer's release can never
/// underflow it). Individual records use the ordinary line limit and
/// share the hard byte cap with rendered batches.
fn send_or_warn(tx: &flume::Sender<Msg>, state: &LoggerState, msg: Msg, what: &str) {
    let bytes = msg.queued_bytes();
    if !state.admit(1, bytes) {
        return; // shed: writer backlogged at a cap — drop rather than risk OOM
    }
    if tx.send(msg).is_err() {
        state.writer_gone(what);
    }
}

/// Spawn a dedicated OS writer thread and catch panics so a fatal bug in logging
/// shouts to stderr with the logger name instead of silently vanishing. Running
/// file I/O on a dedicated OS thread avoids Tokio's per-flush `spawn_blocking`
/// cross-thread hop and keeps `tokio-rt-worker` from preempting pinned serving cores.
fn spawn_writer_thread(
    f: impl FnOnce(LoggerState) + Send + 'static,
    what: &'static str,
) -> LoggerState {
    let (state, lifetime) = LoggerStateInner::with_writer();
    let state = Arc::new(state);
    let writer_state = state.clone();
    let res = std::thread::Builder::new()
        .name(format!("hj-{what}"))
        .spawn(move || {
            let _lifetime = lifetime;
            #[cfg(target_os = "linux")]
            // SAFETY: `pid = 0` lowers only this background writer thread's nice value
            // so log flushing never preempts active io_uring serving cores.
            unsafe {
                let _ = libc::setpriority(libc::PRIO_PROCESS, 0, 10);
            }
            if let Err(payload) =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(writer_state)))
            {
                let msg = payload
                    .downcast_ref::<&str>()
                    .copied()
                    .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
                    .unwrap_or("panic");
                eprintln!(
                    "hj-log: {what} writer task PANICKED ({msg}); this log has STOPPED writing"
                );
            }
        });
    if let Err(e) = res {
        eprintln!("hj-log: {what} writer thread failed to spawn ({e})");
    }
    state
}

/// Access-log line format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogFormat {
    /// `%h %l %u %t "%r" %>s %b` — the NCSA Common Log Format.
    Common,
    /// Common + `"%{Referer}i" "%{User-Agent}i"` — the Combined Log Format
    /// (LiteSpeed `logHeaders=3`, its default).
    Combined,
    /// Combined + `"%{Host}i"`: LiteSpeed `logHeaders` with bit 4 (`LOG_VHOST`)
    /// set, e.g. `logHeaders=7` (OLS `AccessLog::log`).
    CombinedHost,
    /// (Tier 2) One JSON object per line — structured logging for log shippers.
    /// Field order is fixed; absent optionals render as `null`.
    Json,
    /// Common + any other `logHeaders` selection (bits [`LOG_REFERER`],
    /// [`LOG_USERAGENT`], [`LOG_VHOST`]); see [`LogFormat::from_log_headers`].
    Headers(u8),
}

/// LiteSpeed `logHeaders` bit: append the quoted `Referer`.
pub const LOG_REFERER: u8 = 1;
/// LiteSpeed `logHeaders` bit: append the quoted `User-Agent`.
pub const LOG_USERAGENT: u8 = 2;
/// LiteSpeed `logHeaders` bit: append the quoted `Host`.
pub const LOG_VHOST: u8 = 4;

impl LogFormat {
    /// The text format for a LiteSpeed `logHeaders` bitmask (OLS
    /// `AccessLog::log`): 0 is Common, 3 Combined, 7 CombinedHost, anything else
    /// selects exactly the fields whose bits are set, in Referer/UA/Host order.
    pub fn from_log_headers(mask: u8) -> LogFormat {
        match mask & (LOG_REFERER | LOG_USERAGENT | LOG_VHOST) {
            0 => LogFormat::Common,
            3 => LogFormat::Combined,
            7 => LogFormat::CombinedHost,
            m => LogFormat::Headers(m),
        }
    }

    #[inline]
    pub fn header_mask(self) -> u8 {
        match self {
            LogFormat::Common | LogFormat::Json => 0,
            LogFormat::Combined => LOG_REFERER | LOG_USERAGENT,
            LogFormat::CombinedHost => LOG_REFERER | LOG_USERAGENT | LOG_VHOST,
            LogFormat::Headers(m) => m,
        }
    }
}

/// JSON string escape: quotes, backslashes and control characters. `<`/`>` and
/// U+2028/9 are left as-is (the logs are UTF-8 text consumed line-wise).
fn json_escape(v: &str) -> String {
    let mut out = String::with_capacity(v.len() + 2);
    for ch in v.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

/// One access-log event. Construct on the request path and hand to
/// [`AccessLogger::log`].
///
/// The [`ts`](AccessRecord::ts) field is injectable so callers (and tests) fully
/// control the rendered timestamp; nothing reads the wall clock during
/// formatting.
#[derive(Debug, Clone)]
pub struct AccessRecord {
    /// Client IP (already resolved, honoring trusted proxies). Formatted at render
    /// time on the writer task, so the request path stores the value, not a String.
    pub client_ip: IpAddr,
    /// Event time. Use `SystemTime::now()` in production.
    pub ts: SystemTime,
    /// Request method, e.g. `GET`. `Cow::Borrowed(&'static str)` for the standard verbs
    /// (every CF-fronted request) — no allocation; owned only for a custom method.
    pub method: Cow<'static, str>,
    /// Request target (path + query) exactly as it should appear in the log.
    pub uri: String,
    /// Protocol token, e.g. `HTTP/1.1`, `HTTP/2`, `HTTP/3` — a `&'static str` (no allocation).
    pub protocol: &'static str,
    /// Final response status code.
    pub status: u16,
    /// Response body bytes sent (the `%b` field).
    pub bytes: u64,
    /// Raw `Referer` header bytes, if present (escaped `\xNN` at render time, so
    /// a non-ASCII value is logged rather than dropped).
    pub referer: Option<Vec<u8>>,
    /// Raw `User-Agent` header bytes, if present.
    pub user_agent: Option<Vec<u8>>,
    /// Raw `Host` header bytes (`logHeaders` bit 4).
    pub host: Option<Vec<u8>>,
    /// The Basic-auth user the server VERIFIED (the `%u` field), if any — never a
    /// client-asserted value.
    pub remote_user: Option<String>,
    /// Per-request correlation id, rendered as a trailing ` reqid=<id>` token so a
    /// line is joinable with the error/php-slow logs. `None` (e.g. tests / records
    /// built without a `ReqCtx`) renders no token, keeping the legacy CLF/combined
    /// layout byte-identical.
    pub request_id: Option<String>,
    /// (Tier 2) The connection arrived over a unix domain socket: there is no
    /// client address, so the `%h` field renders as the literal `unix:` (nginx's
    /// exact behavior) instead of the fabricated loopback address.
    pub peer_unix: bool,
}

impl AccessRecord {
    /// Render this record into a single CLF/combined log line (no trailing
    /// newline). Quotes and backslashes inside header values are escaped so a
    /// crafted `User-Agent` cannot break the line structure.
    pub fn render(&self, format: LogFormat) -> String {
        let mut out = Vec::with_capacity(192);
        self.render_into(&mut out, format);
        // The renderer emits escaped ASCII or copied UTF-8.
        match String::from_utf8(out) {
            Ok(s) => s,
            Err(e) => String::from_utf8_lossy(e.as_bytes()).into_owned(),
        }
    }

    fn render_into(&self, out: &mut Vec<u8>, format: LogFormat) {
        let reqid_disp: Option<&dyn std::fmt::Display> = self
            .request_id
            .as_ref()
            .map(|r| r as &dyn std::fmt::Display);
        render_line(
            out,
            format,
            &LineFields {
                client_ip: self.client_ip,
                ts: self.ts,
                method: &self.method,
                path: &self.uri,
                query: None,
                protocol: self.protocol,
                status: self.status,
                bytes: self.bytes,
                referer: self.referer.as_deref(),
                user_agent: self.user_agent.as_deref(),
                host: self.host.as_deref(),
                remote_user: self.remote_user.as_deref(),
                request_id: reqid_disp,
                request_id_u64: None,
                peer_unix: self.peer_unix,
            },
        );
    }
}

/// (#349) Render one access line straight from BORROWED request data into a
/// reusable buffer, byte-identical to [`AccessRecord::render`] plus the
/// trailing newline. This is the serving-thread half of chunked logging: no
/// per-line Strings, no per-line channel send.
#[allow(clippy::too_many_arguments)]
pub fn render_access_line_into(
    out: &mut Vec<u8>,
    format: LogFormat,
    client_ip: std::net::IpAddr,
    ts: SystemTime,
    method: &str,
    path: &str,
    query: Option<&str>,
    protocol: &str,
    status: u16,
    bytes: u64,
    referer: Option<&[u8]>,
    user_agent: Option<&[u8]>,
    request_id: Option<&dyn std::fmt::Display>,
    peer_unix: bool,
) {
    render_access_line_with_host_into(
        out, format, client_ip, ts, method, path, query, protocol, status, bytes, referer,
        user_agent, None, None, request_id, peer_unix,
    );
}

/// [`render_access_line_into`] with the `Host` header (`logHeaders` bit 4) and the
/// verified Basic-auth user (`%u`).
#[allow(clippy::too_many_arguments)]
pub fn render_access_line_with_host_into(
    out: &mut Vec<u8>,
    format: LogFormat,
    client_ip: std::net::IpAddr,
    ts: SystemTime,
    method: &str,
    path: &str,
    query: Option<&str>,
    protocol: &str,
    status: u16,
    bytes: u64,
    referer: Option<&[u8]>,
    user_agent: Option<&[u8]>,
    host: Option<&[u8]>,
    remote_user: Option<&str>,
    request_id: Option<&dyn std::fmt::Display>,
    peer_unix: bool,
) {
    render_line(
        out,
        format,
        &LineFields {
            client_ip,
            ts,
            method,
            path,
            query,
            protocol,
            status,
            bytes,
            referer,
            user_agent,
            host,
            remote_user,
            request_id,
            request_id_u64: None,
            peer_unix,
        },
    );
    out.push(b'\n');
}

/// Fast path for [`render_access_line_with_host_into`] when the request ID is a raw
/// 64-bit [`hj_core::ReqId`] integer: formats ` reqid=<16-hex>` directly into `out`
/// without `dyn fmt::Display` vtable dispatch or `core::fmt` overhead.
#[allow(clippy::too_many_arguments)]
pub fn render_access_line_with_host_reqid_u64_into(
    out: &mut Vec<u8>,
    format: LogFormat,
    client_ip: std::net::IpAddr,
    ts: SystemTime,
    method: &str,
    path: &str,
    query: Option<&str>,
    protocol: &str,
    status: u16,
    bytes: u64,
    referer: Option<&[u8]>,
    user_agent: Option<&[u8]>,
    host: Option<&[u8]>,
    remote_user: Option<&str>,
    request_id_u64: u64,
    peer_unix: bool,
) {
    render_line(
        out,
        format,
        &LineFields {
            client_ip,
            ts,
            method,
            path,
            query,
            protocol,
            status,
            bytes,
            referer,
            user_agent,
            host,
            remote_user,
            request_id: None,
            request_id_u64: Some(request_id_u64),
            peer_unix,
        },
    );
    out.push(b'\n');
}

struct LineFields<'a> {
    client_ip: IpAddr,
    ts: SystemTime,
    method: &'a str,
    path: &'a str,
    query: Option<&'a str>,
    protocol: &'a str,
    status: u16,
    bytes: u64,
    referer: Option<&'a [u8]>,
    user_agent: Option<&'a [u8]>,
    host: Option<&'a [u8]>,
    remote_user: Option<&'a str>,
    request_id: Option<&'a dyn std::fmt::Display>,
    request_id_u64: Option<u64>,
    peer_unix: bool,
}

/// The one line renderer behind [`AccessRecord::render`] and the borrowed chunk
/// path, so the two can never drift. No trailing newline.
fn render_line(out: &mut Vec<u8>, format: LogFormat, f: &LineFields<'_>) {
    use std::io::Write;
    if format == LogFormat::Json {
        fn push_json_str(out: &mut Vec<u8>, s: &str) {
            let bytes = s.as_bytes();
            if !needs_log_escape(bytes) {
                out.extend_from_slice(bytes);
                return;
            }
            let mut start = 0;
            for (i, &b) in bytes.iter().enumerate() {
                if b >= 0x20 && b != b'"' && b != b'\\' {
                    continue;
                }
                out.extend_from_slice(&bytes[start..i]);
                match b {
                    b'"' => out.extend_from_slice(b"\\\""),
                    b'\\' => out.extend_from_slice(b"\\\\"),
                    b'\n' => out.extend_from_slice(b"\\n"),
                    b'\r' => out.extend_from_slice(b"\\r"),
                    b'\t' => out.extend_from_slice(b"\\t"),
                    _ => {
                        let _ = write!(out, "\\u{b:04x}");
                    }
                }
                start = i + 1;
            }
            out.extend_from_slice(&bytes[start..]);
        }
        fn push_json_bytes_opt(out: &mut Vec<u8>, v: Option<&[u8]>) {
            let Some(bytes) = v else {
                out.extend_from_slice(b"null");
                return;
            };
            out.push(b'"');
            for chunk in bytes.utf8_chunks() {
                push_json_str(out, chunk.valid());
                for &b in chunk.invalid() {
                    let _ = write!(out, "\\\\x{b:02x}");
                }
            }
            out.push(b'"');
        }
        out.reserve(192);
        out.extend_from_slice(b"{\"ts\":\"");
        fmt::clf_time_into(f.ts, out);
        out.extend_from_slice(b"\",\"client_ip\":\"");
        if f.peer_unix {
            out.extend_from_slice(b"unix:");
        } else {
            push_ip(out, f.client_ip);
        }
        out.extend_from_slice(b"\",\"remote_user\":");
        push_json_bytes_opt(out, f.remote_user.map(str::as_bytes));
        out.extend_from_slice(b",\"method\":\"");
        push_json_str(out, f.method);
        out.extend_from_slice(b"\",\"uri\":\"");
        push_json_str(out, f.path);
        if let Some(q) = f.query {
            out.push(b'?');
            push_json_str(out, q);
        }
        out.extend_from_slice(b"\",\"protocol\":\"");
        push_json_str(out, f.protocol);
        out.extend_from_slice(b"\",\"status\":");
        push_decimal(out, u64::from(f.status));
        out.extend_from_slice(b",\"bytes\":");
        push_decimal(out, f.bytes);
        out.extend_from_slice(b",\"referer\":");
        push_json_bytes_opt(out, f.referer);
        out.extend_from_slice(b",\"user_agent\":");
        push_json_bytes_opt(out, f.user_agent);
        out.extend_from_slice(b",\"reqid\":");
        if let Some(id_u64) = f.request_id_u64 {
            out.push(b'"');
            let mut hex = [0u8; 16];
            format_hex_u64(id_u64, &mut hex);
            out.extend_from_slice(&hex);
            out.push(b'"');
        } else if let Some(id) = f.request_id {
            struct JsonEsc<'a>(&'a mut Vec<u8>);
            impl std::fmt::Write for JsonEsc<'_> {
                fn write_str(&mut self, s: &str) -> std::fmt::Result {
                    push_json_str(self.0, s);
                    Ok(())
                }
            }
            out.push(b'"');
            let _ = std::fmt::write(&mut JsonEsc(out), format_args!("{id}"));
            out.push(b'"');
        } else {
            out.extend_from_slice(b"null");
        }
        out.push(b'}');
        return;
    }
    // Fields are appended as bytes rather than through core::fmt, which runs
    // for every logged response.
    if f.peer_unix {
        out.extend_from_slice(b"unix:");
    } else {
        push_ip(out, f.client_ip);
    }
    // OLS `AccessLog::log`: the verified auth user is quoted, ` - "alice" `.
    match f.remote_user {
        Some(user) if !user.is_empty() => {
            let _ = write!(out, " - \"{}\" ", escape_bytes(user.as_bytes()));
        }
        _ => out.extend_from_slice(b" - - "),
    }
    out.push(b'[');
    fmt::clf_time_into(f.ts, out);
    out.extend_from_slice(b"] \"");
    if matches!(
        f.method,
        "GET" | "HEAD" | "POST" | "PUT" | "DELETE" | "OPTIONS"
    ) {
        out.extend_from_slice(f.method.as_bytes());
    } else {
        out.extend_from_slice(escape(f.method).as_bytes());
    }
    out.push(b' ');
    out.extend_from_slice(escape(f.path).as_bytes());
    if let Some(q) = f.query {
        out.push(b'?');
        out.extend_from_slice(escape(q).as_bytes());
    }
    out.push(b' ');
    if matches!(f.protocol, "HTTP/2" | "HTTP/1.1" | "HTTP/3" | "HTTP/1.0") {
        out.extend_from_slice(f.protocol.as_bytes());
    } else {
        out.extend_from_slice(escape(f.protocol).as_bytes());
    }
    if f.status == 200 {
        out.extend_from_slice(b"\" 200 ");
    } else {
        out.extend_from_slice(b"\" ");
        push_decimal(out, u64::from(f.status));
        out.push(b' ');
    }
    // `%b`: OLS writes `-` when no body byte was sent (`contentWritten == 0`).
    if f.bytes == 0 {
        out.push(b'-');
    } else {
        push_decimal(out, f.bytes);
    }
    let mask = format.header_mask();
    for (bit, value) in [
        (LOG_REFERER, f.referer),
        (LOG_USERAGENT, f.user_agent),
        (LOG_VHOST, f.host),
    ] {
        if mask & bit != 0 {
            out.extend_from_slice(b" \"");
            push_quoted_bytes(out, value);
            out.push(b'"');
        }
    }
    if let Some(id_u64) = f.request_id_u64 {
        let mut buf = [0u8; 23];
        buf[..7].copy_from_slice(b" reqid=");
        format_hex_u64(id_u64, &mut buf[7..]);
        out.extend_from_slice(&buf);
    } else if let Some(id) = f.request_id {
        // Trailing token in every text format so the line is joinable with the
        // error/php-slow logs; absent ⇒ nothing appended (legacy layout).
        struct Esc<'a>(&'a mut Vec<u8>);
        impl std::fmt::Write for Esc<'_> {
            fn write_str(&mut self, s: &str) -> std::fmt::Result {
                self.0.extend_from_slice(escape(s).as_bytes());
                Ok(())
            }
        }
        out.extend_from_slice(b" reqid=");
        let _ = std::fmt::write(&mut Esc(out), format_args!("{id}"));
    }
}

#[inline]
fn format_hex_u64(val: u64, dst: &mut [u8]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for (i, slot) in dst.iter_mut().take(16).enumerate() {
        let shift = (15 - i) * 4;
        *slot = HEX[((val >> shift) & 0x0f) as usize];
    }
}

fn push_decimal(out: &mut Vec<u8>, mut value: u64) {
    let mut digits = [0u8; 20];
    let mut start = digits.len();
    loop {
        start -= 1;
        if let Some(slot) = digits.get_mut(start) {
            *slot = b'0' + (value % 10) as u8;
        }
        value /= 10;
        if value == 0 {
            break;
        }
    }
    out.extend_from_slice(digits.get(start..).unwrap_or_default());
}

fn push_ip(out: &mut Vec<u8>, ip: IpAddr) {
    match ip {
        IpAddr::V4(v4) => {
            if v4 == std::net::Ipv4Addr::LOCALHOST {
                out.extend_from_slice(b"127.0.0.1");
                return;
            }
            // Store three digits and a dot; skip the leading zeroes at render time.
            const OCTETS: [[u8; 4]; 256] = {
                let mut table = [[0; 4]; 256];
                let mut i = 0;
                while i < table.len() {
                    table[i] = [
                        b'0' + (i / 100) as u8,
                        b'0' + (i / 10 % 10) as u8,
                        b'0' + (i % 10) as u8,
                        b'.',
                    ];
                    i += 1;
                }
                table
            };
            for (index, octet) in v4.octets().into_iter().enumerate() {
                let start = usize::from(octet < 100) + usize::from(octet < 10);
                let end = if index == 3 { 3 } else { 4 };
                out.extend_from_slice(&OCTETS[usize::from(octet)][start..end]);
            }
        }
        IpAddr::V6(_) => {
            use std::io::Write;
            let _ = write!(out, "{ip}");
        }
    }
}

#[inline]
fn push_quoted_bytes(out: &mut Vec<u8>, v: Option<&[u8]>) {
    match v {
        Some(s) if !s.is_empty() => {
            if !needs_log_escape(s) {
                out.extend_from_slice(s);
            } else {
                out.extend_from_slice(escape_bytes(s).as_bytes());
            }
        }
        _ => out.push(b'-'),
    }
}

/// Check printable ASCII runs eight bytes at a time, including the two
/// printable characters that must be escaped inside quoted log fields.
#[inline]
fn needs_log_escape(bytes: &[u8]) -> bool {
    const LOW_BITS: u64 = u64::from_ne_bytes([1; 8]);
    const HIGH_BITS: u64 = u64::from_ne_bytes([0x80; 8]);
    const PRINTABLE_OFFSET: u64 = u64::from_ne_bytes([0x60; 8]);

    #[inline]
    fn has_byte(word: u64, byte: u8) -> bool {
        let lanes = word ^ u64::from_ne_bytes([byte; 8]);
        // A zero lane makes its high bit survive both the subtract and mask.
        (lanes.wrapping_sub(LOW_BITS) & !lanes & HIGH_BITS) != 0
    }

    let (words, remainder) = bytes.as_chunks::<8>();
    for &word in words {
        let word = u64::from_ne_bytes(word);
        // With non-ASCII rejected first, adding 96 cannot carry into another
        // byte. It sets each lane's high bit exactly when the input is >= 32.
        if word & HIGH_BITS != 0
            || (word + PRINTABLE_OFFSET) & HIGH_BITS != HIGH_BITS
            || has_byte(word, b'"')
            || has_byte(word, b'\\')
            || has_byte(word, 0x7f)
        {
            return true;
        }
    }
    remainder
        .iter()
        .any(|&b| b == b'"' || b == b'\\' || !(0x20..0x7f).contains(&b))
}

/// Escape control chars, `"` and `\` so log lines stay one-per-event and
/// unambiguous (Apache uses the same `\xNN` / `\"` style escaping). Returns a
/// borrow when nothing needs escaping (the common case for method/uri/protocol and
/// well-behaved headers), allocating only when a special char is present. `render`
/// now runs on the writer task (see [`AccessLogger::log`]), so this saves work on
/// the writer rather than the request path, but the borrow-on-clean-input win stands.
#[inline]
fn push_hex_escape(out: &mut String, byte: u8) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let hi = HEX.get((byte >> 4) as usize).copied().unwrap_or(b'0');
    let lo = HEX.get((byte & 0x0f) as usize).copied().unwrap_or(b'0');
    let buf = [b'\\', b'x', hi, lo];
    if let Ok(s) = std::str::from_utf8(&buf) {
        out.push_str(s);
    }
}

fn escape(s: &str) -> Cow<'_, str> {
    if !needs_log_escape(s.as_bytes()) {
        return Cow::Borrowed(s);
    }
    let mut out = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => push_hex_escape(&mut out, c as u8),
            c if (c as u32) == 0x7f || (0x80..=0x9f).contains(&(c as u32)) => {
                push_hex_escape(&mut out, c as u8)
            }
            c => out.push(c),
        }
    }
    Cow::Owned(out)
}

/// [`escape`] for raw header bytes (Apache `ap_escape_logitem`): ASCII renders
/// exactly as [`escape`] does, and every byte >= 0x80 becomes `\xNN`, so a
/// non-ASCII `User-Agent` is logged instead of collapsing to `-`.
fn escape_bytes(s: &[u8]) -> Cow<'_, str> {
    if !needs_log_escape(s)
        && let Ok(clean) = std::str::from_utf8(s)
    {
        return Cow::Borrowed(clean);
    }
    let mut out = String::with_capacity(s.len() + 8);
    for &b in s {
        match b {
            b'"' => out.push_str("\\\""),
            b'\\' => out.push_str("\\\\"),
            b'\n' => out.push_str("\\n"),
            b'\r' => out.push_str("\\r"),
            b'\t' => out.push_str("\\t"),
            b if !(0x20..0x7f).contains(&b) => push_hex_escape(&mut out, b),
            b => out.push(char::from(b)),
        }
    }
    Cow::Owned(out)
}

/// Messages on the writer control channel.
enum Msg {
    /// A rendered log line (newline appended by the writer). Used by
    /// [`ErrorLogger`] and [`AccessLogger::log_line`], which render up front.
    Line(String),
    /// An access record rendered by the **writer task** (off the request path).
    /// Boxed so this variant doesn't bloat every `Line`/error-log node to the
    /// record's ~220 bytes (and trip clippy's `large_enum_variant`).
    /// The optional third element is a continuation line emitted IMMEDIATELY after
    /// the record (#248 logHeaders): same channel message, so it can never mis-align
    /// with its record under load.
    Record(Box<AccessRecord>, LogFormat, Option<String>),
    /// (#349) A block of PRE-RENDERED, newline-terminated access lines from a
    /// serving thread's chunk buffer (one message per ~hundreds of lines).
    /// The count keeps the shared depth/shed accounting line-accurate.
    Chunk(Vec<u8>, u32),
    /// Close and re-open the underlying file (logrotate / SIGUSR1).
    Reopen,
    /// Flush and shut down. All handles observe the same writer exit.
    Shutdown,
}

impl Msg {
    /// Heap bytes the message owns while queued; the writer releases the same
    /// amount when it takes the message.
    fn queued_bytes(&self) -> u64 {
        let owned = |bytes: &Option<Vec<u8>>| bytes.as_ref().map_or(0, Vec::capacity);
        let text = |text: &Option<String>| text.as_ref().map_or(0, String::capacity);
        let bytes = match self {
            Msg::Line(line) => line.capacity(),
            Msg::Chunk(chunk, _) => chunk.capacity(),
            Msg::Record(record, _, extra) => {
                let method = match &record.method {
                    Cow::Owned(method) => method.capacity(),
                    Cow::Borrowed(_) => 0,
                };
                std::mem::size_of::<AccessRecord>()
                    + method
                    + record.uri.capacity()
                    + owned(&record.referer)
                    + owned(&record.user_agent)
                    + owned(&record.host)
                    + text(&record.remote_user)
                    + text(&record.request_id)
                    + text(extra)
            }
            Msg::Reopen | Msg::Shutdown => 0,
        };
        bytes as u64
    }
}

/// Non-blocking access logger handle. Cheap to [`Clone`]; all clones feed the
/// same writer task.
#[derive(Clone)]
pub struct AccessLogger {
    tx: flume::Sender<Msg>,
    format: LogFormat,
    /// The shared backlog accounting and the recycled buffer pool.
    state: LoggerState,
}

impl AccessLogger {
    /// Spawn the writer task and return a handle.
    ///
    /// * `path` — the live log file (created if missing, appended otherwise).
    /// * `format` — [`LogFormat::Combined`] or [`LogFormat::Common`].
    /// * `rolling_size` — roll when the file exceeds this many bytes (`0`
    ///   disables size-based rolling).
    /// * `keep_days` — prune rolled files older than this many days (`0`
    ///   disables pruning).
    /// * `compress_archive` — gzip rolled files with `flate2`.
    ///
    /// Must be called from within a tokio runtime.
    pub fn spawn(
        path: impl AsRef<Path>,
        format: LogFormat,
        rolling_size: u64,
        keep_days: u64,
        compress_archive: bool,
    ) -> Self {
        Self::spawn_with_syslog(
            path,
            format,
            rolling_size,
            keep_days,
            compress_archive,
            None,
        )
    }

    /// [`AccessLogger::spawn`] plus a (Tier 2) syslog tap: every rendered line is
    /// ALSO framed as a syslog datagram and sent best-effort from the writer
    /// task. The request path is untouched either way.
    pub fn spawn_with_syslog(
        path: impl AsRef<Path>,
        format: LogFormat,
        rolling_size: u64,
        keep_days: u64,
        compress_archive: bool,
        syslog: Option<SyslogTap>,
    ) -> Self {
        Self::spawn_inner(
            path,
            format,
            rolling_size,
            keep_days,
            compress_archive,
            syslog,
            false,
        )
    }

    /// Spawn a writer which briefly coalesces partial file buffers between
    /// access records. Requires a Tokio runtime with its time driver enabled.
    pub fn spawn_coalesced(
        path: impl AsRef<Path>,
        format: LogFormat,
        rolling_size: u64,
        keep_days: u64,
        compress_archive: bool,
        syslog: Option<SyslogTap>,
    ) -> Self {
        Self::spawn_inner(
            path,
            format,
            rolling_size,
            keep_days,
            compress_archive,
            syslog,
            true,
        )
    }

    fn spawn_inner(
        path: impl AsRef<Path>,
        format: LogFormat,
        rolling_size: u64,
        keep_days: u64,
        compress_archive: bool,
        syslog: Option<SyslogTap>,
        coalesce: bool,
    ) -> Self {
        let cfg = RollConfig {
            path: path.as_ref().to_path_buf(),
            rolling_size,
            keep_days,
            compress_archive,
        };
        let (tx, rx) = flume::unbounded();
        let state = spawn_writer_thread(
            move |state| writer::run_access(cfg, rx, state, syslog, coalesce),
            "access-log",
        );
        AccessLogger { tx, format, state }
    }

    /// Queue a record for writing. Never blocks and never panics; if the writer
    /// task has stopped the record is silently dropped (logging must not take
    /// the request path down).
    ///
    /// The record is rendered to a line on the **writer task**, not here — the
    /// CLF-timestamp + `format!` + escape work stays off the request hot path; the
    /// caller only boxes the record and does a channel send.
    pub fn log(&self, record: AccessRecord) {
        self.log_with_extra(record, None);
    }

    /// Queue a record plus an optional continuation line emitted immediately after
    /// it (#248 logHeaders) — one channel message, so the pair can never mis-align.
    pub fn log_with_extra(&self, record: AccessRecord, extra: Option<String>) {
        send_or_warn(
            &self.tx,
            &self.state,
            Msg::Record(Box::new(record), self.format, extra),
            "access-log",
        );
    }

    /// Queue a pre-rendered line (escape/format already applied by the caller).
    pub fn log_line(&self, line: impl Into<String>) {
        send_or_warn(&self.tx, &self.state, Msg::Line(line.into()), "access-log");
    }

    /// Take a recycled pre-faulted chunk buffer from this logger's pool, or
    /// allocate a fresh `Vec::with_capacity(min_cap)` when empty. Eliminates
    /// cross-thread 64.5 KiB `mimalloc` allocations and minor page faults on
    /// serving cores.
    pub fn take_chunk_buf(&self, min_cap: usize) -> Vec<u8> {
        while let Ok(mut buf) = self.state.chunk_rx.try_recv() {
            buf.clear();
            if buf.capacity() >= min_cap {
                return buf;
            }
        }
        Vec::with_capacity(min_cap)
    }

    /// An empty buffer for one line, to be handed back with [`AccessLogger::log_chunk`].
    pub fn take_line_buf(&self) -> Vec<u8> {
        self.state.take_line_buf()
    }

    /// Admit a chunk before swapping the caller's warm buffer. Returns `false`
    /// (after incrementing `dropped`) when the writer queue is full, allowing the
    /// caller to clear its existing buffer in-place with zero allocation and zero
    /// minor page faults.
    pub fn try_admit_chunk(&self, lines: u32, chunk_cap: usize) -> bool {
        if lines == 0 {
            return false;
        }
        self.state.admit(u64::from(lines), chunk_cap as u64)
    }

    /// Queue a chunk already admitted via [`AccessLogger::try_admit_chunk`].
    /// `chunk.capacity()` MUST equal the `chunk_cap` passed to `try_admit_chunk`.
    pub fn log_admitted_chunk(&self, chunk: Vec<u8>, lines: u32) {
        if let Err(flume::SendError(Msg::Chunk(returned, _))) =
            self.tx.send(Msg::Chunk(chunk, lines))
        {
            self.state.writer_gone("access-log");
            self.state.recycle_chunk_buf(returned);
        }
    }

    /// (#349) Queue a block of pre-rendered newline-terminated lines (built
    /// with [`render_access_line_into`]) as ONE message. Sheds the whole
    /// chunk, line-accurately, when the writer queue is at its bound.
    pub fn log_chunk(&self, chunk: Vec<u8>, lines: u32) {
        if lines == 0 || chunk.is_empty() {
            self.state.recycle_chunk_buf(chunk);
            return;
        }
        let lines64 = u64::from(lines);
        let bytes = chunk.capacity() as u64;
        if !self.state.admit(lines64, bytes) {
            self.state.recycle_chunk_buf(chunk);
            return;
        }
        self.log_admitted_chunk(chunk, lines);
    }

    /// Request that the writer re-open the log file. Use from a SIGUSR1 handler
    /// or after `logrotate` moves the file. Non-blocking.
    pub fn reopen(&self) {
        let _ = self.tx.send(Msg::Reopen);
        self.state.wake_writer();
    }

    /// The active line format.
    pub fn format(&self) -> LogFormat {
        self.format
    }

    /// Another handle on this writer, for records rendered as `format`.
    pub fn with_format(&self, format: LogFormat) -> Self {
        Self {
            format,
            ..self.clone()
        }
    }

    /// Whether both handles feed one writer.
    pub fn same_writer(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.state, &other.state)
    }

    /// Number of records shed because the writer queue was full or gone.
    pub fn dropped_lines(&self) -> u64 {
        self.state.dropped.load(Ordering::Relaxed)
    }

    /// Lines in compact chunks admitted past the ordinary queue depth.
    pub fn burst_lines(&self) -> u64 {
        self.state.burst.load(Ordering::Relaxed)
    }

    /// Flush all queued records and stop the writer task. Awaiting this returns
    /// once everything queued before the call has hit disk.
    pub async fn shutdown(self) {
        self.state.shutdown(&self.tx).await;
    }
}

/// Severity tag for error-log lines, matching LiteSpeed's level names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogLevel {
    Debug,
    Info,
    Notice,
    Warn,
    Error,
}

impl LogLevel {
    /// The bracketed tag written to the log, e.g. `NOTICE`.
    pub fn as_str(&self) -> &'static str {
        match self {
            LogLevel::Debug => "DEBUG",
            LogLevel::Info => "INFO",
            LogLevel::Notice => "NOTICE",
            LogLevel::Warn => "WARN",
            LogLevel::Error => "ERROR",
        }
    }
}

/// Async error/stderr appender, sharing the rolling writer used by the access
/// logger. Emits `2026-05-31 13:55:36.000000 [LEVEL] message` lines.
#[derive(Clone)]
pub struct ErrorLogger {
    format: ErrorLogFormat,
    tx: flume::Sender<Msg>,
    /// The shared backlog accounting (see [`AccessLogger`]).
    state: LoggerState,
}

/// Error-file format. Text preserves the historical output byte for byte.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ErrorLogFormat {
    #[default]
    Text,
    Json,
}

impl ErrorLogger {
    /// Spawn an error-log writer task. Parameters mirror
    /// [`AccessLogger::spawn`] (minus the line format).
    pub fn spawn(
        path: impl AsRef<Path>,
        rolling_size: u64,
        keep_days: u64,
        compress_archive: bool,
    ) -> Self {
        let format = match std::env::var("HTTPJET_ERROR_LOG_FORMAT").as_deref() {
            Ok("json") => ErrorLogFormat::Json,
            Ok("text") | Err(_) => ErrorLogFormat::Text,
            Ok(_) => {
                eprintln!(
                    "httpjet: invalid HTTPJET_ERROR_LOG_FORMAT; expected text or json, using text"
                );
                ErrorLogFormat::Text
            }
        };
        Self::spawn_with_format(path, rolling_size, keep_days, compress_archive, format)
    }

    pub fn spawn_with_format(
        path: impl AsRef<Path>,
        rolling_size: u64,
        keep_days: u64,
        compress_archive: bool,
        format: ErrorLogFormat,
    ) -> Self {
        let cfg = RollConfig {
            path: path.as_ref().to_path_buf(),
            rolling_size,
            keep_days,
            compress_archive,
        };
        let (tx, rx) = flume::unbounded();
        let state =
            spawn_writer_thread(move |state| writer::run(cfg, rx, state, None), "error-log");
        ErrorLogger { tx, state, format }
    }

    /// Log a message at `level` using `SystemTime::now()` as the timestamp.
    pub fn log(&self, level: LogLevel, msg: impl AsRef<str>) {
        self.log_at(level, SystemTime::now(), msg);
    }

    /// Log a message with an explicit timestamp (deterministic; used in tests).
    pub fn log_at(&self, level: LogLevel, ts: SystemTime, msg: impl AsRef<str>) {
        if self.format == ErrorLogFormat::Json {
            self.structured_at(level, ts, None, msg.as_ref(), &[]);
            return;
        }
        let line = format!(
            "{} [{}] {}",
            fmt::error_time(ts),
            level.as_str(),
            sanitize_msg(msg.as_ref()),
        );
        send_or_warn(&self.tx, &self.state, Msg::Line(line), "error-log");
    }

    pub(crate) fn is_json(&self) -> bool {
        self.format == ErrorLogFormat::Json
    }

    pub(crate) fn structured_at(
        &self,
        level: LogLevel,
        ts: SystemTime,
        target: Option<&str>,
        message: &str,
        fields: &[(String, String)],
    ) {
        let line = error_json::render(level, ts, target, message, fields);
        send_or_warn(&self.tx, &self.state, Msg::Line(line), "error-log");
    }

    /// Re-open the underlying file (logrotate / SIGUSR1). Non-blocking.
    pub fn reopen(&self) {
        let _ = self.tx.send(Msg::Reopen);
        self.state.wake_writer();
    }

    /// Number of records shed because the writer queue was full or gone.
    pub fn dropped_lines(&self) -> u64 {
        self.state.dropped.load(Ordering::Relaxed)
    }

    /// Flush and stop the writer task.
    pub async fn shutdown(self) {
        self.state.shutdown(&self.tx).await;
    }
}

/// Keep an error message to one physical line with no terminal control characters.
/// lsphp stderr and request-derived field values reach the text error log, and a raw
/// ESC there is replayed by whatever terminal later views the file. `\r` is dropped,
/// `\n` becomes a space, tab stays, and every other C0, DEL or C1 character is written
/// as `\xNN` (the access log's notation).
fn sanitize_msg(s: &str) -> Cow<'_, str> {
    fn is_control(c: char) -> bool {
        let c = c as u32;
        (c < 0x20 && c != 0x09) || c == 0x7f || (0x80..=0x9f).contains(&c)
    }
    if !s.chars().any(is_control) {
        return Cow::Borrowed(s);
    }
    let mut out = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        match c {
            '\r' => {}
            '\n' => out.push(' '),
            c if is_control(c) => out.push_str(&format!("\\x{:02x}", c as u32)),
            c => out.push(c),
        }
    }
    Cow::Owned(out)
}

#[cfg(test)]
mod json_render_tests {
    use super::*;

    #[test]
    fn json_line_is_valid_shape_and_escapes_quotes() {
        let mut out = Vec::new();
        render_access_line_into(
            &mut out,
            LogFormat::Json,
            "203.0.113.9".parse().unwrap(),
            std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000),
            "GET",
            "/a?b=\"x\"",
            Some("c=d"),
            "HTTP/2",
            200,
            12,
            None,
            Some(b"Mozilla \"quoted\""),
            Some(&1u64),
            false,
        );
        let line = String::from_utf8(out).unwrap();
        assert!(line.starts_with("{\"ts\":\""));
        assert!(line.contains("\"method\":\"GET\""));
        assert!(line.contains("\"status\":200"));
        assert!(line.contains("\"bytes\":12"));
        assert!(line.contains("\"referer\":null"));
        let bslash = char::from(92);
        let expected_uri = [
            bslash.to_string(),
            String::from("\""),
            "x".to_string(),
            bslash.to_string(),
            String::from("\""),
        ]
        .join("");
        assert!(
            line.contains(&expected_uri),
            "quotes inside the query value are escaped: {line}"
        );
        assert!(line.ends_with("}\n"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_escape_scan_agrees_with_each_byte_and_alignment() {
        let mut input = [b'a'; 17];
        assert!(!needs_log_escape(&input));
        for position in 0..input.len() {
            for byte in 0..=u8::MAX {
                input[position] = byte;
                let expected = byte == b'"' || byte == b'\\' || !(0x20..0x7f).contains(&byte);
                assert_eq!(needs_log_escape(&input), expected, "{position}: {byte:#x}");
            }
            input[position] = b'a';
        }
    }
    use std::time::{Duration, UNIX_EPOCH};

    fn sample() -> AccessRecord {
        AccessRecord {
            client_ip: "203.0.113.7".parse().unwrap(),
            ts: UNIX_EPOCH + Duration::from_secs(971_186_136), // 2000-10-10T13:55:36Z
            method: "GET".into(),
            uri: "/index.html?x=1".into(),
            protocol: "HTTP/1.1".into(),
            status: 200,
            bytes: 2326,
            referer: Some("https://example.com/start".into()),
            user_agent: Some("Mozilla/5.0".into()),
            host: Some("example.com".into()),
            remote_user: None,
            request_id: None,
            peer_unix: false,
        }
    }

    #[test]
    fn combined_exact() {
        let r = sample();
        assert_eq!(
            r.render(LogFormat::Combined),
            "203.0.113.7 - - [10/Oct/2000:13:55:36 +0000] \"GET /index.html?x=1 HTTP/1.1\" 200 2326 \"https://example.com/start\" \"Mozilla/5.0\""
        );
    }

    #[test]
    fn common_exact() {
        let r = sample();
        assert_eq!(
            r.render(LogFormat::Common),
            "203.0.113.7 - - [10/Oct/2000:13:55:36 +0000] \"GET /index.html?x=1 HTTP/1.1\" 200 2326"
        );
    }

    #[test]
    fn request_id_appended_when_present() {
        let mut r = sample();
        r.request_id = Some("00000000deadbeef".into());
        // Trailing token in both formats; absent in the None case (the exact tests above).
        assert!(
            r.render(LogFormat::Common)
                .ends_with(" reqid=00000000deadbeef")
        );
        assert!(
            r.render(LogFormat::Combined)
                .ends_with(" reqid=00000000deadbeef")
        );
    }

    #[test]
    fn remote_user_rendered() {
        let mut r = sample();
        r.remote_user = Some("alice".into());
        // OLS `AccessLog::log` quotes the user: ` - "alice" [`.
        assert!(
            r.render(LogFormat::Common)
                .starts_with("203.0.113.7 - \"alice\" [")
        );
    }

    #[test]
    fn missing_headers_become_dash() {
        let mut r = sample();
        r.referer = None;
        r.user_agent = None;
        assert!(
            r.render(LogFormat::Combined)
                .ends_with("200 2326 \"-\" \"-\"")
        );
    }

    #[test]
    fn injection_is_escaped() {
        let mut r = sample();
        r.user_agent = Some("evil\" 500 0 \"\ninjected".into());
        let line = r.render(LogFormat::Combined);
        // exactly one line, quotes/newlines neutralized
        assert_eq!(line.lines().count(), 1);
        assert!(line.contains("\\\""));
        assert!(line.contains("\\n"));
        assert!(!line.contains("injected\n"));
    }

    #[test]
    fn error_line_format() {
        let ts = UNIX_EPOCH + Duration::new(971_186_136, 0);
        let line = format!(
            "{} [{}] {}",
            fmt::error_time(ts),
            LogLevel::Notice.as_str(),
            sanitize_msg("server\nstarted"),
        );
        assert_eq!(line, "2000-10-10 13:55:36.000000 [NOTICE] server started");
    }

    #[test]
    fn error_text_escapes_terminal_control_characters() {
        assert!(matches!(sanitize_msg("plain\ttext é"), Cow::Borrowed(_)));
        assert_eq!(sanitize_msg("a\r\nb"), "a b");
        assert_eq!(
            sanitize_msg("PHP Warning: \x1b[2J\x1b]0;owned\x07 \0 \x7f \u{9b}31m"),
            "PHP Warning: \\x1b[2J\\x1b]0;owned\\x07 \\x00 \\x7f \\x9b31m"
        );
    }

    #[tokio::test]
    async fn shared_shutdown_has_one_marker_even_if_the_first_waiter_is_cancelled() {
        use std::task::{Context, Waker};
        let (tx, rx) = flume::unbounded();
        let (state, lifetime) = LoggerStateInner::with_writer();
        let logger = AccessLogger {
            tx,
            state: Arc::new(state),
            format: LogFormat::Common,
        };
        let mut ctx = Context::from_waker(Waker::noop());
        let mut first = Box::pin(logger.clone().shutdown());
        let mut second = Box::pin(logger.clone().shutdown());
        assert!(first.as_mut().poll(&mut ctx).is_pending());
        assert!(matches!(rx.try_recv(), Ok(Msg::Shutdown)));
        assert!(second.as_mut().poll(&mut ctx).is_pending());
        drop(first);
        assert!(rx.is_empty());
        // Stop the writer while a logger is still alive. A second marker
        // would be stranded in the queue even after the receiver exits.
        drop(rx);
        drop(lifetime);
        tokio::time::timeout(Duration::from_secs(1), async {
            second.await;
            logger.shutdown().await;
        })
        .await
        .expect("all remaining and later waiters observe the writer exit");
    }

    #[test]
    fn stalled_writer_drains_compact_bursts_without_losing_records() {
        use std::io::Read;
        const COUNT: usize = 512;
        const WIDTH: usize = 116;
        const BATCHES: usize = 544;
        let dir = std::env::temp_dir().join(format!("hj-log-pause-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        for compact in [false, true] {
            let (tx, rx) = flume::unbounded();
            let state = Arc::new(LoggerStateInner {
                compact_bursts: compact,
                ..LoggerStateInner::new()
            });
            let logger = AccessLogger {
                tx,
                format: LogFormat::Common,
                state: state.clone(),
            };
            // Hold the receiver until all 278,528 numbered records have
            // arrived. Exercise both normal entry points and FIFO shutdown.
            for i in 0..BATCHES {
                let mut buf = Vec::with_capacity(72 * 1024);
                for j in 0..COUNT {
                    let start = buf.len();
                    buf.extend_from_slice((i * COUNT + j).to_string().as_bytes());
                    buf.resize(start + WIDTH - 1, b' ');
                    buf.push(b'\n');
                }
                if i % 2 == 0 {
                    logger.log_chunk(buf, COUNT as u32);
                } else if logger.try_admit_chunk(COUNT as u32, buf.capacity()) {
                    logger.log_admitted_chunk(buf, COUNT as u32);
                }
            }
            let total = BATCHES * COUNT;
            let expected = if compact {
                total
            } else {
                MAX_QUEUED_LINES as usize
            };
            assert_eq!(state.usage().0, expected as u64);
            assert_eq!(logger.dropped_lines(), (total - expected) as u64);
            assert_eq!(logger.burst_lines(), expected as u64 - MAX_QUEUED_LINES);
            logger.tx.send(Msg::Shutdown).unwrap();
            let path = dir.join(format!("{compact}.log"));
            let cfg = RollConfig {
                path: path.clone(),
                rolling_size: 0,
                keep_days: 0,
                compress_archive: false,
            };
            writer::run_access(cfg, rx, state.clone(), None, true);
            assert_eq!(logger.dropped_lines(), (total - expected) as u64);
            assert_eq!(state.usage(), (0, 0));
            let mut file = std::io::BufReader::new(std::fs::File::open(&path).unwrap());
            let mut line = [0; WIDTH];
            for i in 0..expected {
                file.read_exact(&mut line).unwrap();
                assert_eq!(line[WIDTH - 1], b'\n');
                assert_eq!(
                    std::str::from_utf8(&line)
                        .unwrap()
                        .trim_end()
                        .parse::<usize>()
                        .unwrap(),
                    i
                );
            }
            assert_eq!(file.read(&mut line).unwrap(), 0);
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn queued_sends_after_the_shutdown_marker_are_accounted_once() {
        let (tx, rx) = flume::unbounded();
        let state = Arc::new(LoggerStateInner::new());
        let logger = AccessLogger {
            tx,
            format: LogFormat::Common,
            state: state.clone(),
        };
        let dir = std::env::temp_dir().join(format!("hj-log-stop-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("access.log");
        logger.log_line("before shutdown");
        logger.tx.send(Msg::Shutdown).unwrap();
        logger.log_chunk(b"late 1\nlate 2\n".to_vec(), 2);
        assert!(logger.try_admit_chunk(1, 8));
        let cfg = RollConfig {
            path: path.clone(),
            rolling_size: 0,
            keep_days: 0,
            compress_archive: false,
        };
        writer::run_access(cfg, rx, state.clone(), None, true);
        assert_eq!(logger.dropped_lines(), 3);
        logger.log_admitted_chunk(b"inflight".to_vec(), 1);
        assert_eq!(logger.dropped_lines(), 3);
        logger.log_line("after shutdown");
        assert_eq!(logger.dropped_lines(), 4);
        assert_eq!(state.usage(), (0, 0));
        assert_eq!(std::fs::read(&path).unwrap(), b"before shutdown\n");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn compact_bursts_leave_room_for_the_last_partial_batch() {
        let state = LoggerStateInner {
            compact_bursts: true,
            ..LoggerStateInner::new()
        };
        // A static-file burst can outrun a paused writer for a full
        // 262,144 requests. The ticker can flush underfull chunks at
        // any point, and individual non-memo records must still fit.
        for _ in 0..512 {
            assert!(state.admit(512, 72 * 1024));
        }
        assert!(state.admit(76, 72 * 1024));
        assert!(state.admit(1, 256));
        assert!(state.admit(179, 72 * 1024));
        assert_eq!(state.usage(), (262_400, 514 * 72 * 1024 + 256));
        assert_eq!(
            state.burst.load(Ordering::Relaxed),
            262_144 - MAX_QUEUED_LINES
        );
        // Release the partial chunks first, then drain the rest.
        state.release(179, 72 * 1024);
        state.release(1, 256);
        state.release(76, 72 * 1024);
        for _ in 0..512 {
            state.release(512, 72 * 1024);
        }
        assert_eq!(state.usage(), (0, 0));
        assert_eq!(state.dropped.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn compact_bursts_and_ordinary_records_share_one_hard_byte_limit() {
        let state = LoggerStateInner {
            compact_bursts: true,
            ..LoggerStateInner::new()
        };
        for _ in 0..BURST_LINES / 512 {
            assert!(state.admit(512, 65536));
        }
        assert!(!state.admit(128, 16384));
        assert_eq!(state.usage(), (BURST_LINES, BURST_BYTES));
        let reserve = MAX_QUEUED_BYTES - BURST_BYTES;
        assert!(!state.admit(1, reserve + 1));
        assert!(state.admit(MAX_QUEUED_LINES - 1, reserve - 1));
        assert!(state.admit(1, 1));
        assert_eq!(
            state.usage(),
            (BURST_LINES + MAX_QUEUED_LINES, MAX_QUEUED_BYTES)
        );
        assert!(!state.admit(1, 0));
        assert!(state.close());
        state.release(512, 65536);
        assert!(!state.admit(512, 65536));
        assert_eq!(state.usage(), (0, 0));
        assert_eq!(
            state.dropped.load(Ordering::Relaxed),
            BURST_LINES + MAX_QUEUED_LINES + 128 + 1 + 1 + 512
        );
    }

    #[test]
    fn log_admission_reserves_both_limits_across_concurrent_producers() {
        // Hold all reservations until the producers have joined. One
        // overcommit in any of these cases must fail this test.
        for (lines, bytes, cap) in [
            (256, 16384, BURST_LINES),
            (256, 32768, BURST_LINES),
            (256, 65536, BURST_BYTES / 256),
            (64, 4096, MAX_QUEUED_LINES),
            (1, 32768, 2048),
        ] {
            let state = LoggerStateInner {
                compact_bursts: true,
                ..LoggerStateInner::new()
            };
            let start = std::sync::Barrier::new(8);
            let accepted = std::thread::scope(|s| {
                let workers: Vec<_> = (0..8)
                    .map(|_| {
                        s.spawn(|| {
                            start.wait();
                            (0..512).filter(|_| state.admit(lines, bytes)).count() as u64
                        })
                    })
                    .collect();
                workers.into_iter().map(|j| j.join().unwrap()).sum::<u64>()
            });
            assert_eq!(accepted * lines, cap);
            assert_eq!(state.usage(), (cap, accepted * bytes));
            assert_eq!(state.dropped.load(Ordering::Relaxed), 4096 * lines - cap);
            for _ in 0..accepted {
                state.release(lines, bytes);
            }
            assert_eq!(state.usage(), (0, 0));
        }
    }

    #[test]
    fn compact_allowance_obeys_byte_density_and_disconnection() {
        let state = LoggerStateInner {
            compact_bursts: true,
            ..LoggerStateInner::new()
        };
        assert!(state.admit(MAX_QUEUED_LINES, BURST_BYTES - 32768));
        assert!(!state.admit(1, 1));
        assert!(!state.admit(127, 127));
        assert!(!state.admit(128, 32769));
        assert!(state.admit(128, 32768));
        assert!(!state.admit(512, 65536));
        assert_eq!(state.usage(), (MAX_QUEUED_LINES + 128, BURST_BYTES));
        assert_eq!(state.burst.load(Ordering::Relaxed), 128);
        state.writer_gone("test");
        state.writer_gone("test");
        assert_eq!(state.usage(), (0, 0));
        assert!(!state.admit(1, 1));
        assert_eq!(
            state.dropped.load(Ordering::Relaxed),
            MAX_QUEUED_LINES + 128 + 1 + 127 + 128 + 512 + 1
        );
    }

    #[test]
    fn shed_lines_increment_drop_counter() {
        let (tx, rx) = flume::unbounded();
        let state = Arc::new(LoggerStateInner::new());
        assert!(state.admit(MAX_QUEUED_LINES, MAX_QUEUED_BYTES / 2));
        send_or_warn(&tx, &state, Msg::Line("dropped".into()), "access-log");
        assert_eq!(state.dropped.load(Ordering::Relaxed), 1);
        assert!(
            rx.try_recv().is_err(),
            "shed line must not enter the writer queue"
        );
    }

    /// Regression (#1142): the backlog is bounded in bytes as well as lines, so
    /// oversized records stop queueing at the byte budget long before the line
    /// cap, and every shed record is counted.
    #[test]
    fn byte_budget_sheds_oversized_backlog() {
        let (tx, rx) = flume::unbounded();
        let state = Arc::new(LoggerStateInner::new());
        // An 8 KiB URI and 16 KiB of logged headers, as a hostile request can send.
        let big = || {
            let mut record = sample();
            record.uri = String::with_capacity(8 * 1024);
            record.uri.push('/');
            record.user_agent = Some(Vec::with_capacity(16 * 1024));
            Msg::Record(Box::new(record), LogFormat::Combined, None)
        };
        let charge = big().queued_bytes();
        assert!(charge > 24 * 1024, "{charge}");
        let sent = 4096_u64;
        for _ in 0..sent {
            send_or_warn(&tx, &state, big(), "access-log");
        }
        let mut queued = 0_u64;
        while rx.try_recv().is_ok() {
            queued += 1;
        }
        assert_eq!(queued, MAX_QUEUED_BYTES / charge);
        assert_eq!(state.usage().0, queued);
        assert_eq!(state.usage().1, queued * charge);
        assert_eq!(state.dropped.load(Ordering::Relaxed), sent - queued);

        // A chunk is charged by its capacity and shed whole, line-accurately.
        let state = Arc::new(LoggerStateInner::new());
        let logger = AccessLogger {
            tx,
            format: LogFormat::Common,
            state: state.clone(),
        };
        let chunk = 4 * 1024 * 1024;
        for _ in 0..MAX_QUEUED_BYTES / chunk as u64 {
            logger.log_chunk(vec![0; chunk], 7);
        }
        assert_eq!(state.dropped.load(Ordering::Relaxed), 0);
        logger.log_chunk(vec![0; chunk], 7);
        assert_eq!(state.dropped.load(Ordering::Relaxed), 7);
        assert_eq!(state.usage().1, MAX_QUEUED_BYTES);
    }

    /// The writer releases exactly what was charged, so a drained backlog reads 0.
    #[tokio::test]
    async fn writer_releases_the_byte_charge() {
        let mut dir = std::env::temp_dir();
        dir.push(format!("hj-log-bytes-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let logger = AccessLogger::spawn(dir.join("access.log"), LogFormat::Combined, 0, 0, false);
        let state = logger.state.clone();
        for _ in 0..100 {
            logger.log(sample());
            logger.log_line("pre-rendered");
            logger.log_with_extra(sample(), Some("continuation".into()));
            logger.log_chunk(b"one\ntwo\n".to_vec(), 2);
        }
        tokio::time::timeout(Duration::from_secs(3), async {
            while state.usage() != (0, 0) {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .expect("writer releases both charges before shutdown");
        logger.shutdown().await;
        assert_eq!(state.usage(), (0, 0));
        assert_eq!(state.dropped.load(Ordering::Relaxed), 0);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn recycles_chunk_buffers_across_threads() {
        let dir = std::env::temp_dir().join(format!("hj-log-recycle-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let logger = AccessLogger::spawn(dir.join("access.log"), LogFormat::Common, 0, 0, false);
        let mut buf = Vec::with_capacity(64 * 1024 + 512);
        buf.extend_from_slice(
            b"127.0.0.1 - - [01/Jan/2026:00:00:00 +0000] \"GET / HTTP/2\" 200 1\n",
        );
        let orig_ptr = buf.as_ptr() as usize;
        logger.log_chunk(buf, 1);

        let reused = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                let candidate = logger.take_chunk_buf(64 * 1024 + 512);
                if candidate.as_ptr() as usize == orig_ptr {
                    break candidate;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .expect("writer thread must return the 64.5 KiB chunk buffer to the pool");
        assert!(reused.is_empty());
        assert!(reused.capacity() >= 64 * 1024 + 512);
        logger.shutdown().await;
        std::fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn line_buffers_come_back_from_the_writer() {
        let dir = std::env::temp_dir().join(format!("hj-log-linebuf-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("access.log");
        let logger = AccessLogger::spawn(&path, LogFormat::Common, 0, 0, false);
        // Once the writer has returned a batch, take_line_buf can move it
        // to this thread's stash. Acquire every buffer first, including
        // the oversized one, so shutdown leaves a deterministic pool.
        let lines: Vec<_> = (0..3 * LINE_BUF_BATCH)
            .map(|_| logger.take_line_buf())
            .collect();
        let mut long = logger.take_line_buf();
        long.resize(2 * LINE_BUF_MAX_CAP, b'x');
        let mut sent = std::collections::HashSet::new();
        for (n, mut buf) in lines.into_iter().enumerate() {
            assert!(buf.is_empty());
            buf.extend_from_slice(format!("line {n}\n").as_bytes());
            assert!(sent.insert(buf.as_ptr() as usize));
            logger.log_chunk(buf, 1);
        }
        logger.log_chunk(long, 1);
        let state = logger.state.clone();
        logger.shutdown().await;

        let pool = std::mem::take(&mut *state.line_bufs.lock().unwrap());
        assert_eq!(
            pool.len(),
            sent.len(),
            "every line's buffer, not the long one"
        );
        assert!(pool.iter().all(|buf| buf.is_empty()
            && buf.capacity() <= LINE_BUF_MAX_CAP
            && sent.contains(&(buf.as_ptr() as usize))));
        let written = std::fs::read_to_string(&path).unwrap();
        for n in 0..3 * LINE_BUF_BATCH {
            assert!(written.contains(&format!("line {n}\n")));
        }
        assert!(written.ends_with(&"x".repeat(2 * LINE_BUF_MAX_CAP)));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_full_line_pool_frees_what_is_left() {
        let state = LoggerStateInner::new();
        let mut spent: Vec<_> = (0..LINE_POOL_SLOTS + 5)
            .map(|_| Vec::with_capacity(LINE_BUF_CAP))
            .collect();
        state.give_line_bufs(&mut spent);
        assert!(spent.is_empty());
        assert_eq!(state.line_bufs.lock().unwrap().len(), LINE_POOL_SLOTS);
    }

    #[test]
    fn ordinary_access_logger_works_without_a_time_driver() {
        let dir = std::env::temp_dir().join(format!("hj-log-no-timer-{}", std::process::id()));
        let path = dir.join("access.log");
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let record = sample();
        let expected = format!("{}\n", record.render(LogFormat::Combined));
        runtime.block_on(async {
            let logger = AccessLogger::spawn(&path, LogFormat::Combined, 0, 0, false);
            logger.log(record);
            logger.shutdown().await;
        });
        assert_eq!(std::fs::read_to_string(&path).unwrap(), expected);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn sparse_access_record_flushes_while_logger_remains_open() {
        let dir = std::env::temp_dir().join(format!("hj-log-idle-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("access.log");
        let logger = AccessLogger::spawn_coalesced(&path, LogFormat::Combined, 0, 0, false, None);
        let record = sample();
        let expected = format!("{}\ncontinuation\n", record.render(LogFormat::Combined));
        logger.log_with_extra(record, Some("continuation".into()));

        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if tokio::fs::read_to_string(&path).await.ok().as_deref() == Some(expected.as_str())
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .expect("a sparse record must flush without another message");
        logger.shutdown().await;
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn coalesced_records_follow_reopen_and_keep_exact_line_boundaries() {
        let dir = std::env::temp_dir().join(format!("hj-log-reopen-{}", std::process::id()));
        let live = dir.join("access.log");
        let rolled = dir.join("prior.log");
        let logger = AccessLogger::spawn_coalesced(&live, LogFormat::Combined, 0, 0, false, None);
        tokio::time::timeout(Duration::from_secs(2), async {
            while !live.exists() {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await
        .unwrap();

        let mut long = sample();
        long.uri = format!("/{}", "a".repeat(24 * 1024));
        let expected_rolled = format!("{}\ncontinuation\n", long.render(LogFormat::Combined));
        logger.log_with_extra(long, Some("continuation".into()));
        std::fs::rename(&live, &rolled).unwrap();
        logger.reopen();
        let short = sample();
        let expected_live = format!("{}\n", short.render(LogFormat::Combined));
        logger.log(short);
        logger.shutdown().await;

        assert_eq!(std::fs::read_to_string(rolled).unwrap(), expected_rolled);
        assert_eq!(std::fs::read_to_string(live).unwrap(), expected_live);
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn spaced_records_reach_the_file_within_the_coalesce_window() {
        let dir = std::env::temp_dir().join(format!("hj-log-window-{}", std::process::id()));
        let live = dir.join("access.log");
        let logger = AccessLogger::spawn_coalesced(&live, LogFormat::Combined, 0, 0, false, None);
        let line = format!("{}\n", sample().render(LogFormat::Combined));
        for _ in 0..3 {
            logger.log(sample());
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        tokio::time::timeout(Duration::from_secs(2), async {
            while std::fs::read_to_string(&live).unwrap_or_default().len() < 3 * line.len() {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("all three records are on disk without a shutdown");
        assert_eq!(std::fs::read_to_string(&live).unwrap(), line.repeat(3));
        logger.shutdown().await;
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Serving cores hand over their lines as chunks. At a few requests a second each one
    /// holds a line or two and used to be flushed on its own, 2 ms after it arrived.
    #[tokio::test]
    async fn small_chunks_share_the_coalesce_window() {
        let dir = std::env::temp_dir().join(format!("hj-log-chunks-{}", std::process::id()));
        let live = dir.join("access.log");
        let logger = AccessLogger::spawn_coalesced(&live, LogFormat::Combined, 0, 0, false, None);
        let started = std::time::Instant::now();
        for n in 0..3 {
            logger.log_chunk(format!("line {n}\n").into_bytes(), 1);
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let early = std::fs::read_to_string(&live).unwrap_or_default();
        if started.elapsed() < Duration::from_millis(200) {
            assert_eq!(early, "", "written before the window closed");
        }
        tokio::time::timeout(Duration::from_secs(2), async {
            while std::fs::read_to_string(&live).unwrap_or_default() != "line 0\nline 1\nline 2\n" {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("all three lines are on disk without a shutdown");
        logger.shutdown().await;
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A line that arrives while the writer waits out its window must not wake it; a reopen, a
    /// shutdown and a filling queue must.
    #[test]
    fn only_what_cannot_wait_ends_the_writers_nap() {
        let switches = |tid: i32| {
            std::fs::read_to_string(format!("/proc/self/task/{tid}/status"))
                .unwrap()
                .lines()
                .find_map(|l| l.strip_prefix("voluntary_ctxt_switches:"))
                .and_then(|n| n.trim().parse::<u64>().ok())
                .unwrap()
        };
        let dir = std::env::temp_dir().join(format!("hj-log-nap-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let live = dir.join("access.log");
        let (tx, rx) = flume::unbounded();
        let (state, lifetime) = LoggerStateInner::with_writer();
        let state = Arc::new(state);
        let logger = AccessLogger {
            tx,
            format: LogFormat::Common,
            state: state.clone(),
        };
        let cfg = RollConfig {
            path: live.clone(),
            rolling_size: 0,
            keep_days: 0,
            compress_archive: false,
        };
        let (tid_tx, tid_rx) = std::sync::mpsc::channel();
        let writer = std::thread::spawn(move || {
            let _lifetime = lifetime;
            // SAFETY: gettid has no preconditions.
            tid_tx.send(unsafe { libc::gettid() }).unwrap();
            writer::run_access(cfg, rx, state, None, true);
        });
        let tid = tid_rx.recv().unwrap();
        let queued = |limit: u64| {
            let started = std::time::Instant::now();
            while logger.state.usage().0 >= limit {
                assert!(
                    started.elapsed() < Duration::from_millis(150),
                    "still asleep"
                );
                std::thread::sleep(Duration::from_millis(1));
            }
        };

        logger.log_chunk(b"first\n".to_vec(), 1);
        std::thread::sleep(Duration::from_millis(20));
        let window = std::time::Instant::now();
        let before = switches(tid);
        for _ in 0..20 {
            logger.log_chunk(b"line\n".to_vec(), 1);
            std::thread::sleep(Duration::from_millis(5));
        }
        let woken = switches(tid) - before;
        if window.elapsed() < Duration::from_millis(200) {
            assert_eq!(woken, 0, "lines woke the writer");
        }

        std::thread::sleep(Duration::from_millis(300));
        logger.log_chunk(b"next window\n".to_vec(), 1);
        std::thread::sleep(Duration::from_millis(20));
        logger.log_chunk(vec![b'\n'; WAKE_LINES as usize], WAKE_LINES as u32);
        queued(1);

        std::thread::sleep(Duration::from_millis(300));
        logger.log_chunk(b"before the reopen\n".to_vec(), 1);
        std::thread::sleep(Duration::from_millis(20));
        let rolled = dir.join("rolled.log");
        std::fs::rename(&live, &rolled).unwrap();
        let started = std::time::Instant::now();
        logger.reopen();
        while !live.exists() {
            assert!(
                started.elapsed() < Duration::from_millis(150),
                "late reopen"
            );
            std::thread::sleep(Duration::from_millis(1));
        }
        let text = std::fs::read_to_string(&rolled).unwrap();
        assert!(text.starts_with("first\n") && text.ends_with("before the reopen\n"));
        assert_eq!(text.matches("line\n").count(), 20);

        logger.log_chunk(b"last\n".to_vec(), 1);
        std::thread::sleep(Duration::from_millis(20));
        let started = std::time::Instant::now();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        runtime.block_on(logger.shutdown());
        assert!(
            started.elapsed() < Duration::from_millis(150),
            "late shutdown"
        );
        writer.join().unwrap();
        assert_eq!(std::fs::read_to_string(&live).unwrap(), "last\n");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// A burst that fills the buffer is on disk soon after it ends, also when a trickle of
    /// single lines follows it.
    #[tokio::test]
    async fn a_trickle_after_a_burst_does_not_hold_the_burst_back() {
        let dir = std::env::temp_dir().join(format!("hj-log-burst-{}", std::process::id()));
        let live = dir.join("access.log");
        let logger = AccessLogger::spawn_coalesced(&live, LogFormat::Combined, 0, 0, false, None);
        for _ in 0..5 {
            logger.log_chunk([b"x".repeat(15 * 1024 - 1), b"\n".to_vec()].concat(), 1);
        }
        let started = std::time::Instant::now();
        while std::fs::metadata(&live).map_or(0, |m| m.len()) < 75 * 1024 {
            assert!(
                started.elapsed() < Duration::from_millis(900),
                "the burst is still in memory"
            );
            logger.log_chunk(b"line\n".to_vec(), 1);
            tokio::time::sleep(Duration::from_millis(30)).await;
        }
        logger.shutdown().await;
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// (#349) The borrowed chunk renderer must produce BYTE-IDENTICAL lines to
    /// AccessRecord::render (plus the trailing newline) for both formats.
    #[test]
    fn borrowed_render_matches_record_render() {
        let ts = SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1_766_000_000);
        for format in [
            LogFormat::Common,
            LogFormat::Combined,
            LogFormat::CombinedHost,
            LogFormat::Headers(LOG_VHOST),
            LogFormat::Headers(LOG_USERAGENT | LOG_VHOST),
            LogFormat::Json,
        ] {
            for (query, referer, ua, reqid) in [
                (None, None, None, None),
                (
                    Some("a=1&b=%22x"),
                    Some("https://ref.example/\"q"),
                    Some("UA/1.0 (X11; \u{7f}) caf\u{e9}"),
                    Some("00ffab12cd34ef56"),
                ),
            ] {
                let uri = match query {
                    Some(q) => format!("/p/th%20x?{q}"),
                    None => "/p/th%20x".to_string(),
                };
                let record = AccessRecord {
                    client_ip: "203.0.113.9".parse().unwrap(),
                    ts,
                    method: std::borrow::Cow::Borrowed("GET"),
                    uri,
                    protocol: "HTTP/2",
                    status: 200,
                    bytes: 1234,
                    referer: referer.map(|v: &str| v.as_bytes().to_vec()),
                    user_agent: ua.map(|v: &str| v.as_bytes().to_vec()),
                    host: reqid.map(|_| b"forum.example".to_vec()),
                    remote_user: reqid.map(|_| "alice".to_string()),
                    request_id: reqid.map(str::to_string),
                    peer_unix: false,
                };
                let mut expected = record.render(format).into_bytes();
                expected.push(b'\n');
                let mut got = Vec::new();
                let id_disp = reqid.map(|r| r.to_string());
                render_access_line_with_host_into(
                    &mut got,
                    format,
                    record.client_ip,
                    ts,
                    "GET",
                    "/p/th%20x",
                    query,
                    "HTTP/2",
                    200,
                    1234,
                    referer.map(str::as_bytes),
                    ua.map(str::as_bytes),
                    reqid.map(|_| &b"forum.example"[..]),
                    reqid.map(|_| "alice"),
                    id_disp.as_ref().map(|s| s as &dyn std::fmt::Display),
                    false,
                );
                assert_eq!(
                    String::from_utf8_lossy(&got),
                    String::from_utf8_lossy(&expected),
                    "format {format:?} query {query:?}"
                );
            }
        }
        // #633: JSON + peer_unix must also match AccessRecord (unix:, remote_user).
        let record = AccessRecord {
            client_ip: "127.0.0.1".parse().unwrap(),
            ts,
            method: std::borrow::Cow::Borrowed("GET"),
            uri: "/uds".to_string(),
            protocol: "HTTP/1.1",
            status: 200,
            bytes: 5,
            referer: None,
            user_agent: None,
            host: None,
            remote_user: None,
            request_id: None,
            peer_unix: true,
        };
        let mut expected = record.render(LogFormat::Json).into_bytes();
        expected.push(b'\n');
        let mut got = Vec::new();
        render_access_line_into(
            &mut got,
            LogFormat::Json,
            record.client_ip,
            ts,
            "GET",
            "/uds",
            None,
            "HTTP/1.1",
            200,
            5,
            None,
            None,
            None,
            true,
        );
        assert_eq!(
            String::from_utf8_lossy(&got),
            String::from_utf8_lossy(&expected)
        );
    }

    #[test]
    fn combined_host_appends_the_host_field() {
        // LiteSpeed logHeaders bit 4 (LOG_VHOST): Host follows the User-Agent (#825).
        let record = AccessRecord {
            client_ip: "203.0.113.9".parse().unwrap(),
            ts: SystemTime::UNIX_EPOCH,
            method: std::borrow::Cow::Borrowed("GET"),
            uri: "/".into(),
            protocol: "HTTP/2",
            status: 200,
            bytes: 1,
            referer: None,
            user_agent: Some("UA".into()),
            host: Some("forum.example".into()),
            remote_user: None,
            request_id: Some("ab".into()),
            peer_unix: false,
        };
        assert!(
            record
                .render(LogFormat::CombinedHost)
                .ends_with("\"-\" \"UA\" \"forum.example\" reqid=ab")
        );
        assert!(!record.render(LogFormat::Combined).contains("forum.example"));
    }

    /// Prod runs `logHeaders` 3 and 7: both must render byte-for-byte as before
    /// the per-bit selection existed (#917).
    #[test]
    fn log_headers_three_and_seven_are_byte_identical() {
        let r = sample();
        assert_eq!(LogFormat::from_log_headers(3), LogFormat::Combined);
        assert_eq!(LogFormat::from_log_headers(7), LogFormat::CombinedHost);
        assert_eq!(
            r.render(LogFormat::from_log_headers(3)),
            r#"203.0.113.7 - - [10/Oct/2000:13:55:36 +0000] "GET /index.html?x=1 HTTP/1.1" 200 2326 "https://example.com/start" "Mozilla/5.0""#
        );
        assert_eq!(
            r.render(LogFormat::from_log_headers(7)),
            r#"203.0.113.7 - - [10/Oct/2000:13:55:36 +0000] "GET /index.html?x=1 HTTP/1.1" 200 2326 "https://example.com/start" "Mozilla/5.0" "example.com""#
        );
    }

    #[test]
    fn log_headers_bits_select_each_field() {
        let r = sample();
        let head = r#"203.0.113.7 - - [10/Oct/2000:13:55:36 +0000] "GET /index.html?x=1 HTTP/1.1" 200 2326"#;
        let cases: [(u8, &str); 8] = [
            (0, ""),
            (1, r#" "https://example.com/start""#),
            (2, r#" "Mozilla/5.0""#),
            (3, r#" "https://example.com/start" "Mozilla/5.0""#),
            (4, r#" "example.com""#),
            (5, r#" "https://example.com/start" "example.com""#),
            (6, r#" "Mozilla/5.0" "example.com""#),
            (
                7,
                r#" "https://example.com/start" "Mozilla/5.0" "example.com""#,
            ),
        ];
        for (mask, fields) in cases {
            assert_eq!(
                r.render(LogFormat::from_log_headers(mask)),
                format!("{head}{fields}"),
                "logHeaders={mask}"
            );
        }
        assert_eq!(LogFormat::from_log_headers(0), LogFormat::Common);
    }

    #[test]
    fn zero_body_bytes_render_dash_in_text_and_zero_in_json() {
        let mut r = sample();
        r.bytes = 0;
        assert!(
            r.render(LogFormat::Common)
                .ends_with(r#""GET /index.html?x=1 HTTP/1.1" 200 -"#)
        );
        assert!(r.render(LogFormat::Combined).contains(r#"" 200 - "https"#));
        assert!(r.render(LogFormat::Json).contains(r#""bytes":0,"#));
    }

    #[test]
    fn numbers_and_addresses_render_like_display() {
        let mut r = sample();
        r.client_ip = "2001:db8::7".parse().unwrap();
        r.status = 599;
        r.bytes = u64::MAX;
        assert!(r.render(LogFormat::Common).starts_with("2001:db8::7 - - ["));
        assert!(
            r.render(LogFormat::Common)
                .ends_with(r#"" 599 18446744073709551615"#)
        );
        r.client_ip = "10.0.0.9".parse().unwrap();
        r.status = 200;
        r.bytes = 7;
        assert!(r.render(LogFormat::Common).starts_with("10.0.0.9 - - ["));
        assert!(r.render(LogFormat::Common).ends_with(r#"" 200 7"#));
    }

    #[test]
    fn dotted_decimal_covers_every_octet_in_each_position() {
        let mut out = Vec::new();
        for byte in 0..=u8::MAX {
            let ip = IpAddr::from([byte, byte.wrapping_add(1), 255 - byte, byte]);
            out.clear();
            push_ip(&mut out, ip);
            assert_eq!(out, ip.to_string().as_bytes());
        }
    }

    #[test]
    fn json_uri_preserves_utf8_and_escapes_each_ascii_control() {
        let mut record = sample();
        record.uri = (0..=127).map(char::from).collect();
        record.uri.push_str("é日\u{85}\u{2028}\u{2029}");
        let quoted = format!(r#""uri":"{}","#, json_escape(&record.uri));
        assert!(record.render(LogFormat::Json).contains(&quoted));
    }

    #[test]
    fn non_ascii_headers_are_escaped_not_dropped() {
        let mut r = sample();
        r.user_agent = Some(b"caf\xc3\xa9 \xff\"x\\".to_vec());
        r.referer = Some(b"https://r.example/\xe9".to_vec());
        r.host = Some(b"h\xc3\xb6st.example".to_vec());
        let line = r.render(LogFormat::CombinedHost);
        assert!(
            line.ends_with(
                r#" "https://r.example/\xe9" "caf\xc3\xa9 \xff\"x\\" "h\xc3\xb6st.example""#
            ),
            "{line}"
        );
        let json = r.render(LogFormat::Json);
        assert!(
            json.contains("\"user_agent\":\"caf\u{e9} \\\\xff\\\"x\\\\\""),
            "{json}"
        );
        assert!(
            json.contains(r#""referer":"https://r.example/\\xe9""#),
            "{json}"
        );
        let mut borrowed = Vec::new();
        render_access_line_with_host_into(
            &mut borrowed,
            LogFormat::CombinedHost,
            r.client_ip,
            r.ts,
            "GET",
            "/index.html",
            Some("x=1"),
            "HTTP/1.1",
            200,
            2326,
            r.referer.as_deref(),
            r.user_agent.as_deref(),
            r.host.as_deref(),
            None,
            None,
            false,
        );
        assert_eq!(String::from_utf8(borrowed).unwrap(), format!("{line}\n"));
    }

    #[test]
    fn remote_user_is_quoted_and_escaped_like_ols() {
        let mut r = sample();
        r.remote_user = Some("bob \"x\" caf\u{e9}".into());
        assert!(
            r.render(LogFormat::Combined)
                .starts_with(r#"203.0.113.7 - "bob \"x\" caf\xc3\xa9" ["#)
        );
        assert!(
            r.render(LogFormat::Json)
                .contains("\"remote_user\":\"bob \\\"x\\\" caf\u{e9}\"")
        );
    }

    #[test]
    fn text_request_id_is_escaped() {
        let mut r = sample();
        r.request_id = Some("abc\r\nforged".into());
        let line = r.render(LogFormat::Combined);
        assert!(!line.contains('\r') && !line.contains('\n'), "{line}");
        assert!(line.contains(r"reqid=abc\r\nforged"), "{line}");
    }

    #[test]
    fn json_request_id_is_escaped() {
        let mut r = sample();
        r.request_id = Some("id\"\\line\nnext".into());
        let json = r.render(LogFormat::Json);
        assert!(
            json.contains(r#""reqid":"id\"\\line\nnext""#),
            "request_id must be JSON-escaped, got: {json}"
        );
    }

    #[test]
    fn shed_chunk_recycles_buffer_and_counts_dropped_lines() {
        let (tx, _rx) = flume::unbounded();
        let state: LoggerState = Arc::new(LoggerStateInner::new());
        assert!(state.admit(MAX_QUEUED_LINES, MAX_QUEUED_BYTES / 2));
        let logger = AccessLogger {
            tx,
            format: LogFormat::Combined,
            state,
        };
        assert!(!logger.try_admit_chunk(7, 72 * 1024));
        assert_eq!(logger.dropped_lines(), 7);

        let mut buf = Vec::with_capacity(72 * 1024);
        buf.extend_from_slice(b"line\n");
        let ptr = buf.as_ptr();
        logger.log_chunk(buf, 3);
        assert_eq!(logger.dropped_lines(), 10);

        let recycled = logger.take_chunk_buf(72 * 1024);
        assert_eq!(recycled.as_ptr(), ptr);
        assert!(recycled.is_empty());
    }
}
