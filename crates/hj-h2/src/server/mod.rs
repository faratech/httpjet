//! HTTP/2 server connection driver.
//!
//! [`serve_local`] and its variants run a full connection on a monoio (io_uring) thread: the
//! SETTINGS handshake, then a loop that assembles request HEADERS (+CONTINUATION) and DATA
//! into an [`hj_core::Request`] via the HPACK decoder, invokes the service, and writes the
//! response back as a HEADERS frame (HPACK-encoded) plus DATA frames, alongside control-frame
//! handling (SETTINGS, PING, WINDOW_UPDATE, GOAWAY, RST_STREAM).
//!
//! All of a connection's streams are multiplexed **concurrently on this one task**, without a
//! spawn per stream: handler futures run in a `FuturesUnordered`, response bodies are written
//! incrementally under HTTP/2 send flow control, and streaming bodies (LSAPI / proxy / SSE) are
//! pulled chunk-by-chunk via a second `FuturesUnordered`. Responses are batched into one
//! vectored write per wake. Request bodies are buffered before dispatch (request-side flow
//! control is permissive); send-side flow control is enforced.
//!
//! The connection loop and shared output machinery ([`OutQueue`], `monoio_flush`) live here;
//! the inbound frame processing is in [`recv`], the response writing in [`send`], and the
//! per-connection/per-stream state structs in [`state`].

mod flush_progress;
pub use flush_progress::{WireProgress, bytes_acked};
mod recv;
mod send;
mod state;
mod streaming;

pub use send::{is_early_hint_link, set_io_handle};

use std::future::Future;
// FxHashMap/FxHashSet (rustc-hash): the per-connection stream maps are keyed by u32 stream IDs,
// where SipHash's DoS resistance is pure overhead. Internal/trusted keys only.
use rustc_hash::{FxHashMap, FxHashSet};

#[cfg(test)]
use crate::hpack::Encoder;
use crate::hpack::{Decoder, PooledEncoder};
use bytes::Bytes;
use futures_util::future::{AbortHandle, Abortable};
use hj_core::body_deadline::BodyProgress;
use hj_core::{Request, Response};

use crate::frame::{self, FrameHeader, error_code, flags, kind, settings};
use recv::{FrameOutcome, process_frame_with_ready};
use send::{
    SendSchedule, apply_pull, begin_ready_response, begin_response, cancel_outstream, new_pulls,
    pump_streams_merged, reset_drain_idle_streams, reset_stalled_streams,
};
use state::{OutStream, PeerSettings, Recv, StreamState};

use std::sync::atomic::Ordering;

/// Connections this server closed on its idle timer vs. ones the peer closed first. Behind a
/// pooling proxy the split shows who is the closer: if the idle timer dominates, the proxy
/// would have reused the connection and every close costs it a fresh handshake.
static IDLE_CLOSES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static PEER_CLOSES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
/// Responses reset because they moved too little while waiting on the peer's flow-control
/// credit for [`Config::send_stall_timeout`] (#599).
pub(super) static SEND_STALL_RESETS: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// Responses reset by the send-stall deadline.
pub fn send_stall_resets() -> u64 {
    SEND_STALL_RESETS.load(Ordering::Relaxed)
}

/// Connections sent GOAWAY(ENHANCE_YOUR_CALM) for exhausting the rapid-reset budget.
pub(super) static RAPID_RESET_GOAWAYS: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// Connections closed for exhausting the rapid-reset budget.
pub fn rapid_reset_goaways() -> u64 {
    RAPID_RESET_GOAWAYS.load(Ordering::Relaxed)
}

/// Why a connection of the io_uring (monoio) loop ended. The first cause recorded
/// for a connection is the one counted, once, when its loop exits.
#[derive(Clone, Copy)]
enum ConnEnd {
    /// Never classified: the task was dropped, or the loop drained after a cause
    /// that is not tracked.
    Other,
    /// Our idle timer sent GOAWAY.
    Idle,
    /// The peer closed its side with no GOAWAY first.
    PeerEof,
    /// The peer sent GOAWAY.
    PeerGoaway,
    /// We sent GOAWAY with an error code.
    ProtocolError,
    /// A read or write on the socket failed (reset, timeout, bad preface).
    IoError,
    /// This server is shutting down.
    Shutdown,
}

const CONN_END_REASONS: [&str; 7] = [
    "other",
    "idle",
    "peer_eof",
    "peer_goaway",
    "protocol_error",
    "io_error",
    "shutdown",
];

static CONN_ENDS: [std::sync::atomic::AtomicU64; 7] =
    [const { std::sync::atomic::AtomicU64::new(0) }; 7];

/// Records why a connection ends and counts it when the connection's loop exits.
struct ConnEndGuard(std::cell::Cell<ConnEnd>);

impl ConnEndGuard {
    fn new() -> Self {
        ConnEndGuard(std::cell::Cell::new(ConnEnd::Other))
    }

    /// Keep the first cause: a peer EOF after our idle GOAWAY is still an idle close.
    fn note(&self, cause: ConnEnd) {
        if matches!(self.0.get(), ConnEnd::Other) {
            self.0.set(cause);
        }
    }
}

impl Drop for ConnEndGuard {
    fn drop(&mut self) {
        if let Some(counter) = CONN_ENDS.get(self.0.get() as usize) {
            counter.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Connections of the io_uring (monoio) loop that ended, by cause. Behind a pooling
/// proxy that never resumes TLS every ended connection costs a full handshake, and
/// this split shows whether this server or the peer ends them.
pub fn connection_end_counts() -> [(&'static str, u64); 7] {
    let mut counts = [("", 0); 7];
    for ((slot, reason), counter) in counts.iter_mut().zip(CONN_END_REASONS).zip(&CONN_ENDS) {
        *slot = (reason, counter.load(Ordering::Relaxed));
    }
    counts
}

#[cfg(test)]
mod conn_end_tests {
    use super::*;

    fn count(reason: &str) -> u64 {
        connection_end_counts()
            .into_iter()
            .find(|(name, _)| *name == reason)
            .map(|(_, count)| count)
            .unwrap()
    }

    #[test]
    fn reason_labels_follow_the_enum_order() {
        for (cause, label) in [
            (ConnEnd::Other, "other"),
            (ConnEnd::Idle, "idle"),
            (ConnEnd::PeerEof, "peer_eof"),
            (ConnEnd::PeerGoaway, "peer_goaway"),
            (ConnEnd::ProtocolError, "protocol_error"),
            (ConnEnd::IoError, "io_error"),
            (ConnEnd::Shutdown, "shutdown"),
        ] {
            assert_eq!(CONN_END_REASONS.get(cause as usize), Some(&label));
        }
    }

    /// Other tests end connections concurrently, so only growth is asserted.
    #[test]
    fn a_connection_is_counted_under_its_first_cause_when_it_ends() {
        let before = count("peer_goaway");
        let end = ConnEndGuard::new();
        end.note(ConnEnd::PeerGoaway);
        end.note(ConnEnd::IoError);
        assert!(matches!(end.0.get(), ConnEnd::PeerGoaway));
        assert_eq!(
            count("peer_goaway"),
            before,
            "counted at the end, not before"
        );
        drop(end);
        assert!(count("peer_goaway") > before);
    }
}

/// `(closed by our idle timer, closed by the peer)` for the io_uring (monoio) loop.
pub fn connection_close_counts() -> (u64, u64) {
    (
        IDLE_CLOSES.load(Ordering::Relaxed),
        PEER_CLOSES.load(Ordering::Relaxed),
    )
}

/// Responses that entered a flow-control-blocked state with bytes pending, split by the
/// window that ran out: the connection window vs. the stream's own window.
pub(super) static SEND_BLOCKED_CONN: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);
pub(super) static SEND_BLOCKED_STREAM: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// `(blocked on the connection window, blocked on the stream window)` transitions.
pub fn send_blocked_counts() -> (u64, u64) {
    (
        SEND_BLOCKED_CONN.load(Ordering::Relaxed),
        SEND_BLOCKED_STREAM.load(Ordering::Relaxed),
    )
}

/// Inclusive upper bounds of the peer-SETTINGS buckets; a value above the last bound lands
/// in one trailing overflow bucket. INITIAL_WINDOW_SIZE ≤ 2^31-1 and MAX_FRAME_SIZE ≤ 2^24-1
/// by RFC 9113 §6.5.2, so only HEADER_TABLE_SIZE can reach its overflow bucket.
const PEER_IWS_BOUNDS: [u64; 18] = [
    1 << 14,
    1 << 15,
    1 << 16,
    1 << 17,
    1 << 18,
    1 << 19,
    1 << 20,
    1 << 21,
    1 << 22,
    1 << 23,
    1 << 24,
    1 << 25,
    1 << 26,
    1 << 27,
    1 << 28,
    1 << 29,
    1 << 30,
    1 << 31,
];
const PEER_HTS_BOUNDS: [u64; 10] = [0, 256, 512, 1024, 2048, 4096, 8192, 16384, 32768, 65536];
const PEER_MFS_BOUNDS: [u64; 11] = [
    1 << 14,
    1 << 15,
    1 << 16,
    1 << 17,
    1 << 18,
    1 << 19,
    1 << 20,
    1 << 21,
    1 << 22,
    1 << 23,
    1 << 24,
];
static PEER_IWS: [std::sync::atomic::AtomicU64; PEER_IWS_BOUNDS.len() + 1] =
    [const { std::sync::atomic::AtomicU64::new(0) }; PEER_IWS_BOUNDS.len() + 1];
static PEER_HTS: [std::sync::atomic::AtomicU64; PEER_HTS_BOUNDS.len() + 1] =
    [const { std::sync::atomic::AtomicU64::new(0) }; PEER_HTS_BOUNDS.len() + 1];
static PEER_MFS: [std::sync::atomic::AtomicU64; PEER_MFS_BOUNDS.len() + 1] =
    [const { std::sync::atomic::AtomicU64::new(0) }; PEER_MFS_BOUNDS.len() + 1];

fn peer_settings_bucket(bounds: &[u64], value: u64) -> usize {
    bounds
        .iter()
        .position(|&b| value <= b)
        .unwrap_or(bounds.len())
}

/// Count one connection's effective values after its FIRST peer SETTINGS frame (parameters
/// the frame omits keep their RFC defaults).
pub(super) fn record_peer_settings(initial_window: u64, header_table: u64, max_frame: u64) {
    for (counts, bounds, value) in [
        (&PEER_IWS[..], &PEER_IWS_BOUNDS[..], initial_window),
        (&PEER_HTS[..], &PEER_HTS_BOUNDS[..], header_table),
        (&PEER_MFS[..], &PEER_MFS_BOUNDS[..], max_frame),
    ] {
        if let Some(count) = counts.get(peer_settings_bucket(bounds, value)) {
            count.fetch_add(1, Ordering::Relaxed);
        }
    }
}

static HEADER_BLOCKS: [std::sync::atomic::AtomicU64; 3] =
    [const { std::sync::atomic::AtomicU64::new(0) }; 3];

const HEADER_BLOCK_FLUSH_BATCH: u64 = 64;

thread_local! {
    static LOCAL_HEADER_BLOCKS: std::cell::Cell<(u64, u64, u64)> =
        const { std::cell::Cell::new((0, 0, 0)) };
}

#[inline]
pub(super) fn flush_local_header_blocks() {
    let _ = LOCAL_HEADER_BLOCKS.try_with(|cell| {
        let (b, w, d) = cell.replace((0, 0, 0));
        if b != 0 {
            HEADER_BLOCKS[0].fetch_add(b, Ordering::Relaxed);
            HEADER_BLOCKS[1].fetch_add(w, Ordering::Relaxed);
            HEADER_BLOCKS[2].fetch_add(d, Ordering::Relaxed);
        }
    });
}

/// Count one decoded request header block: its HPACK bytes and the name and value bytes
/// it decoded to. Their ratio is how well the peer compresses, which is what a larger
/// advertised table (`ServerConfig::header_table_size`) would change.
/// Batched in a thread-local accumulator to avoid cross-core cache-line bouncing on every
/// non-template H2 request.
pub(super) fn record_header_block(wire: usize, decoded: usize) {
    LOCAL_HEADER_BLOCKS.with(|cell| {
        let (b, w, d) = cell.get();
        let nb = b + 1;
        let nw = w + wire as u64;
        let nd = d + decoded as u64;
        if nb >= HEADER_BLOCK_FLUSH_BATCH {
            cell.set((0, 0, 0));
            HEADER_BLOCKS[0].fetch_add(nb, Ordering::Relaxed);
            HEADER_BLOCKS[1].fetch_add(nw, Ordering::Relaxed);
            HEADER_BLOCKS[2].fetch_add(nd, Ordering::Relaxed);
        } else {
            cell.set((nb, nw, nd));
        }
    });
}

/// `(blocks, hpack_bytes, decoded_bytes)` over all request header blocks decoded so far.
pub fn header_block_counts() -> (u64, u64, u64) {
    flush_local_header_blocks();
    (
        HEADER_BLOCKS[0].load(Ordering::Relaxed),
        HEADER_BLOCKS[1].load(Ordering::Relaxed),
        HEADER_BLOCKS[2].load(Ordering::Relaxed),
    )
}

/// `(param, bucket, connections)` for every bucket, zeros included: `bucket` is `<=N` for an
/// inclusive upper bound or `>N` for the overflow above the last bound. Non-cumulative.
pub fn peer_settings_counts() -> Vec<(&'static str, String, u64)> {
    let params: [(&'static str, &[u64], &[std::sync::atomic::AtomicU64]); 3] = [
        ("initial_window_size", &PEER_IWS_BOUNDS, &PEER_IWS),
        ("header_table_size", &PEER_HTS_BOUNDS, &PEER_HTS),
        ("max_frame_size", &PEER_MFS_BOUNDS, &PEER_MFS),
    ];
    let mut out = Vec::new();
    for (param, bounds, counts) in params {
        for (i, count) in counts.iter().enumerate() {
            let bucket = match bounds.get(i) {
                Some(b) => format!("<={b}"),
                None => format!(">{}", bounds.last().copied().unwrap_or_default()),
            };
            out.push((param, bucket, count.load(Ordering::Relaxed)));
        }
    }
    out
}

const H2_INBUF_IDLE: usize = 8 * 1024;
/// Upper bound on the closing flush of a connection that is shutting down.
const FINAL_FLUSH_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);
/// Default [`Config::goaway_drain_timeout`].
const GOAWAY_DRAIN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(300);
/// Default [`Config::shutdown_idle_stream_timeout`].
const SHUTDOWN_IDLE_STREAM_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(2);

/// Most request heads one read turn processes before it flushes. A burst of heads
/// answered inline (a memo or cache hit) queues a header block each without ever
/// holding a stream slot; the rest of the buffer is handled after the flush.
const MAX_HEADS_PER_TURN: usize = 256;
const H2_READ_CHUNK: usize = 16 * 1024;
const H2_INBUF_SHRINK_TRIGGER: usize = 64 * 1024;

/// Warm input buffers of connections that went idle, per thread. An idle connection
/// keeps only the buffer its posted read owns; the frame-assembly buffer goes back here
/// and the next request takes one, so the memory follows active connections instead of
/// open ones. A pool rather than free/alloc: with eager purging a freed 8 KiB block is
/// returned to the OS and faulted back in on the next request.
const INBUF_POOL_CAP: usize = 64;

thread_local! {
    static INBUF_POOL: std::cell::RefCell<Vec<Vec<u8>>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

fn inbuf_pool_put(mut buf: Vec<u8>) {
    if buf.capacity() < H2_READ_CHUNK || buf.capacity() > H2_INBUF_SHRINK_TRIGGER {
        return;
    }
    buf.clear();
    INBUF_POOL.with(|pool| {
        let mut pool = pool.borrow_mut();
        if pool.len() < INBUF_POOL_CAP {
            pool.push(buf);
        }
    });
}

fn inbuf_pool_take() -> Vec<u8> {
    INBUF_POOL
        .with(|pool| pool.borrow_mut().pop())
        .unwrap_or_else(|| Vec::with_capacity(H2_READ_CHUNK))
}

/// The head of a request whose body is still to come, as offered to
/// [`Config::early_reject`].
pub struct RequestHead<'a> {
    pub method: &'a http::Method,
    pub uri: &'a http::Uri,
    /// `:authority`, which the dispatched request carries as its `Host` header.
    pub authority: Option<&'a http::HeaderValue>,
    pub headers: &'a http::HeaderMap,
}

/// A previously validated, complete single-frame END_STREAM GET head.
/// Headers already reflect :authority -> Host exactly as build_request does.
/// Borrowing ends before any async handler or send operation is started.
pub struct BorrowedRequestHead<'a> {
    pub template_id: u64,
    pub method: &'a http::Method,
    pub uri: &'a http::Uri,
    pub headers: &'a http::HeaderMap,
    /// Optional per-read-batch timestamp shared across frames in the same TCP read.
    pub now: Option<std::time::Instant>,
}

/// An authorized status-200 full response with the same pre-sanitized shared
/// header contract as hj_core::SharedHeaders. This is a response, not a cached
/// permission result. The normal H2 sender still enforces frames and windows.
pub struct SharedFullResponse {
    pub headers: std::sync::Arc<http::HeaderMap>,
    pub body: bytes::Bytes,
    pub date_override: Option<[u8; 29]>,
}

pub type BorrowedMemoProbeFn = dyn Fn(
        &BorrowedRequestHead<'_>,
        &mut dyn FnMut(
            &std::sync::Arc<http::HeaderMap>,
            &bytes::Bytes,
            Option<&[u8; 29]>,
            bool,
        ) -> bool,
    ) -> bool
    + Send
    + Sync;

#[derive(Clone)]
pub struct BorrowedMemoProbe(pub std::sync::Arc<BorrowedMemoProbeFn>);

impl std::fmt::Debug for BorrowedMemoProbe {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("BorrowedMemoProbe(..)")
    }
}

/// Optional batch-commit callback for intra-read-batch identical H2 memo frames:
/// `(template_id, batch_now, extra_count)` where `extra_count == 0` queries
/// whether `template_id` is batch-eligible and `extra_count > 0` commits.
pub type BorrowedMemoBatchCommitFn = dyn Fn(u64, std::time::Instant, u64) -> bool + Send + Sync;

#[derive(Clone)]
pub struct BorrowedMemoBatchCommit(pub std::sync::Arc<BorrowedMemoBatchCommitFn>);

/// Installed only on application connections. Sampling happens on the
/// connection thread before the callback, preserving the borrowed hit path.
#[derive(Clone)]
pub struct ReplayObserver(
    pub std::sync::Arc<dyn Fn(std::time::Instant, u64) -> hj_core::ResponseCompletion + Send + Sync>,
);
impl std::fmt::Debug for ReplayObserver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ReplayObserver")
    }
}

impl std::fmt::Debug for BorrowedMemoBatchCommit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("BorrowedMemoBatchCommit(..)")
    }
}

pub(super) enum ReadyResponse {
    Ordinary(Response),
    // Keep sampled replays in shared form so the per-hit Date is retained.
    SharedFull(SharedFullResponse, Option<hj_core::ResponseCompletion>),
}

/// Decides from its head whether a body-carrying request is refused outright. A
/// `Some((status, headers))` is sent as a complete bodiless response before any DATA is
/// accepted or `100 Continue` is sent; the stream is then reset with NO_ERROR and its
/// remaining DATA discarded.
pub type EarlyRejectFn =
    dyn Fn(&RequestHead<'_>) -> Option<(http::StatusCode, http::HeaderMap)> + Send + Sync;

#[derive(Clone)]
pub struct EarlyReject(pub std::sync::Arc<EarlyRejectFn>);

impl std::fmt::Debug for EarlyReject {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("EarlyReject(..)")
    }
}

/// Server-side HTTP/2 connection parameters we advertise + enforce.
#[derive(Debug, Clone)]
pub struct Config {
    /// Advertise and admit RFC 8441 WebSocket extended CONNECT.
    pub websocket_connect: bool,
    /// Enable streaming request bodies for HTTP/2 POST `application/grpc*`.
    /// Must be enabled only when at least one configured proxy target supports gRPC.
    pub rpc_streaming: bool,
    pub header_table_size: u32,
    pub max_concurrent_streams: u32,
    pub initial_window_size: u32,
    pub max_frame_size: u32,
    /// SETTINGS_MAX_HEADER_LIST_SIZE (RFC 7540 §6.5.2): the cap we advertise + enforce on the
    /// *decoded* header list (summed per field as name+value+32). Bounds the "HTTP/2 Bomb"
    /// where a tiny block of indexed entries expands to a huge header map. 128 KiB sits well
    /// above any real CF request yet an order of magnitude below the bomb's ~2 MB.
    pub header_list_size: u32,
    /// Max buffered request body, PER STREAM (LiteSpeed `maxReqBodySize`). The native stack
    /// buffers the whole request body before dispatch, so an over-cap stream is answered
    /// 413 (#1014). The per-connection aggregate is bounded at `4 ×` this value.
    pub max_request_body: usize,
    /// Server-wide buffered-body budget shared with the other transports (#236 residual).
    /// `None` (default) skips global accounting — per-stream/per-connection caps still apply.
    /// Body-pending streams also reserve their decoded request headers from it.
    pub body_budget: Option<std::sync::Arc<hj_core::budget::BodyBufferBudget>>,
    /// Per-connection cap on the decoded request headers held by streams whose body is
    /// still arriving (each field charged at name + value + its map overhead). A new
    /// body-pending stream past it is refused with REFUSED_STREAM. The 4 MiB default
    /// leaves 100 concurrent uploads with ~6 KiB of headers each well under it, while 256
    /// streams at a 16 KiB list cap would otherwise pin ~22 MB per connection.
    pub pending_header_mem: usize,
    /// Connection-idle timeout: if no frame arrives within this window, send a graceful GOAWAY
    /// and drain (defense-in-depth against slowloris-style holds — e.g. a HEADERS block left
    /// open without END_STREAM pinning its decoded map). `None` disables the timer.
    /// Deliberately SEPARATE from [`Config::preface_timeout`]: this one may be raised so a
    /// pooling proxy (Cloudflare holds idle origin conns ~90s) closes first and keeps reusing
    /// the connection, without widening the pre-request slowloris hold window.
    pub conn_idle_timeout: Option<std::time::Duration>,
    /// Deadline for the 24-byte client preface after transport setup. A peer that completes
    /// TCP/TLS then stalls is cut here; keep it short regardless of `conn_idle_timeout`.
    /// `None` falls back to `conn_idle_timeout` (the pre-split behavior).
    pub preface_timeout: Option<std::time::Duration>,
    /// Absolute deadline for completing one frame once any byte of its header
    /// or payload has arrived. Progress on that frame does not reset it.
    pub frame_read_timeout: Option<std::time::Duration>,
    /// Deadline for completing a request body after its initial HEADERS block. Only
    /// that stream's own progress extends it: each `BODY_MIN_PROGRESS` of its DATA
    /// restarts the window, up to [`Config::request_body_ceiling`] (#1035). Traffic on
    /// other streams does not.
    pub request_body_timeout: Option<std::time::Duration>,
    /// Hard bound on receiving one request body from its initial HEADERS block,
    /// however steadily it progresses.
    pub request_body_ceiling: std::time::Duration,
    /// (Tier 2) Per-connection egress cap in bytes/sec. 0 (default) = unlimited. When set,
    /// EVERY DATA/header flush on this connection is paced through one token bucket —
    /// connection-level semantics: all streams share the pipe, so a paced stream
    /// head-of-line-blocks the connection by design. The H1 path refines per context;
    /// h2 multiplexing makes a per-response rate ill-defined.
    pub bandwidth_limit: u64,
    /// Reserve 1 KiB of the native DATA batch for HTTP/2 framing when the
    /// transport normally accepts 64 KiB of plaintext in one write.
    pub reserve_tls_framing: bool,
    /// Send-progress deadline, per response: a response with bytes waiting on the peer's
    /// flow-control credit that delivers less than `SEND_STALL_MIN_PROGRESS` within this
    /// window is reset (RST_STREAM CANCEL), releasing its pinned body and backend. Each
    /// response is judged on its own progress, so traffic on other streams cannot keep a
    /// starved one alive (#599). `None` disables it.
    pub send_stall_timeout: Option<std::time::Duration>,
    /// A TLS transport can report partial socket writes before an entire
    /// record batch has flushed. Install a fresh counter per connection.
    pub wire_progress: Option<WireProgress>,
    /// The TCP socket under the stream, open for as long as the connection is served.
    /// With it a reader that keeps acknowledging data is not taken for a stalled one
    /// while a large send buffer drains.
    pub tcp_fd: Option<std::os::fd::RawFd>,
    /// Hard bound on a graceful drain after a peer GOAWAY (the accept loop bounds the drain
    /// after our own shutdown GOAWAY).
    /// Reads continue while streams are pending so window-blocked bodies still get
    /// credit; each piece of work is bounded by its own handler / send-stall deadline.
    /// If this elapses first, every pending stream is RST_STREAM(CANCEL)ed and a
    /// GOAWAY is sent, never a silent truncation (#906).
    pub goaway_drain_timeout: std::time::Duration,
    /// (#1034) After the shutdown signal, a response that waits this long on its backend
    /// with nothing left to send (an SSE or long-poll body) is reset with
    /// RST_STREAM(CANCEL) rather than holding the drain to the transport's bound.
    /// Responses still producing, window-blocked bodies and handlers that have not
    /// answered are unaffected. `None` keeps every response until the drain bound.
    pub shutdown_idle_stream_timeout: Option<std::time::Duration>,
    /// Consulted only for a request whose header block completes without END_STREAM;
    /// `None` (default) never inspects a request before its body.
    pub early_reject: Option<EarlyReject>,
    /// Optional synchronous memo probe, offered only an exact stable, complete
    /// bodiless GET head. A miss takes the unchanged Request/handler path.
    pub borrowed_memo_probe: Option<BorrowedMemoProbe>,
    pub borrowed_memo_batch_commit: Option<BorrowedMemoBatchCommit>,
    pub replay_observer: Option<ReplayObserver>,
}

impl Default for Config {
    fn default() -> Self {
        Config {
            websocket_connect: false,
            rpc_streaming: false,
            header_table_size: 4096,
            max_concurrent_streams: 256,
            initial_window_size: 1 << 21,
            max_frame_size: 16384,
            header_list_size: 131072,
            max_request_body: 64 * 1024 * 1024,
            body_budget: None,
            pending_header_mem: 4 << 20,
            conn_idle_timeout: Some(std::time::Duration::from_secs(60)),
            preface_timeout: None,
            frame_read_timeout: Some(std::time::Duration::from_secs(15)),
            request_body_timeout: Some(std::time::Duration::from_secs(60)),
            request_body_ceiling: hj_core::body_deadline::BODY_DEADLINE_CEILING,
            bandwidth_limit: 0,
            reserve_tls_framing: false,
            send_stall_timeout: Some(std::time::Duration::from_secs(60)),
            wire_progress: None,
            tcp_fd: None,
            goaway_drain_timeout: GOAWAY_DRAIN_TIMEOUT,
            shutdown_idle_stream_timeout: Some(SHUTDOWN_IDLE_STREAM_TIMEOUT),
            early_reject: None,
            borrowed_memo_probe: None,
            borrowed_memo_batch_commit: None,
            replay_observer: None,
        }
    }
}

/// Start the body deadline of every stream whose initial header block completed with a
/// body to come, and extend each body that received `BODY_MIN_PROGRESS` since its last
/// extension (#1035). Extension state lives beside `StreamState`, not in it, and only
/// for streams with a body: a larger per-stream entry moved the stream map into an
/// allocation class that re-faulted pages under `MIMALLOC_PURGE_DELAY=0` (see
/// `reset_drain_idle_streams`). Entries of streams that left the map are dropped here;
/// stream ids are never reused, so a stale entry is never applied to another stream.
fn write_server_settings(out: &mut Vec<u8>, cfg: &Config) {
    let settings = [
        (settings::HEADER_TABLE_SIZE, cfg.header_table_size),
        (settings::MAX_CONCURRENT_STREAMS, cfg.max_concurrent_streams),
        (settings::INITIAL_WINDOW_SIZE, cfg.initial_window_size),
        (settings::MAX_FRAME_SIZE, cfg.max_frame_size),
        (settings::MAX_HEADER_LIST_SIZE, cfg.header_list_size),
        (0x08, 1), // RFC 8441 SETTINGS_ENABLE_CONNECT_PROTOCOL.
    ];
    let count = settings.len() - usize::from(!cfg.websocket_connect);
    frame::write_settings(out, &settings[..count]);
}

/// A streaming (gRPC) request is bounded only until its response starts. From then on the
/// client may listen for as long as the call lives, as over a WebSocket (#1497).
fn advance_body_deadlines(
    streams: &mut FxHashMap<u32, StreamState>,
    outstreams: &FxHashMap<u32, OutStream>,
    progress: &mut FxHashMap<u32, BodyProgress<tokio::time::Instant>>,
    timeout: std::time::Duration,
    ceiling: std::time::Duration,
) {
    let now = tokio::time::Instant::now();
    for (&sid, st) in streams.iter_mut() {
        if st.streaming.is_some() && outstreams.contains_key(&sid) {
            if st.body_deadline.take().is_some() {
                progress.remove(&sid);
            }
            continue;
        }
        if st.headers_done && !st.end_stream && st.body_deadline.is_none() && !st.websocket() {
            st.body_deadline = Some(now + timeout);
            progress.insert(
                sid,
                BodyProgress::new(now, ceiling, st.received_body_len() as u64),
            );
        }
    }
    if progress.is_empty() {
        return;
    }
    progress.retain(|sid, progress| {
        let Some(st) = streams.get_mut(sid) else {
            return false;
        };
        let received = st.received_body_len() as u64;
        let flow_blocked = st.streaming.is_some() && st.recv_window <= 0;
        if let Some(deadline) = st.body_deadline.as_mut() {
            if flow_blocked {
                progress.pause(deadline, timeout, || now);
            } else {
                progress.extend(deadline, received, timeout, || now);
            }
        }
        true
    });
}

/// (#906) The drain bound elapsed with streams still pending: reset each one and send
/// our GOAWAY so the peer sees an explicit end rather than a truncated response.
fn abandon_drain(
    recv: &mut Recv,
    streams: &mut FxHashMap<u32, StreamState>,
    outstreams: &mut FxHashMap<u32, OutStream>,
    inflight_sids: &mut FxHashMap<u32, AbortHandle>,
    cancelled: &mut FxHashSet<u32>,
    pending_window: &mut FxHashMap<u32, i64>,
    out: &mut OutQueue,
) {
    let receiving: Vec<u32> = streams.keys().copied().collect();
    for sid in receiving {
        if recv.expire_receiving(streams, sid) {
            out.frames(|b| frame::write_rst_stream(b, sid, error_code::CANCEL));
        }
    }
    for (sid, abort) in inflight_sids.drain() {
        abort.abort();
        if cancelled.len() < recv.max_concurrent.saturating_mul(2) {
            cancelled.insert(sid);
        }
        out.frames(|b| frame::write_rst_stream(b, sid, error_code::CANCEL));
    }
    let sending: Vec<u32> = outstreams.keys().copied().collect();
    for sid in sending {
        out.frames(|b| frame::write_rst_stream(b, sid, error_code::CANCEL));
        cancel_outstream(outstreams, sid);
    }
    pending_window.clear();
    let last = recv.goaway_last_stream_id();
    out.frames(|b| frame::write_goaway(b, last, error_code::NO_ERROR));
}

/// A request-handler future tagged with its stream id and whether the request was a HEAD (so
/// the response is sent headers-only, never DATA), polled on the connection task. It is one
/// concrete type, so it goes into [`Inflight`] without a `Box::pin` per request. The handler
/// future is several KiB; its recycled slot keeps the per-stream `FuturesUnordered` node small
/// and its memory resident across streams.
pub(super) struct Tagged<F> {
    sid: u32,
    is_head: bool,
    inner: Abortable<hj_core::Recycled<F>>,
}

impl<F: Future<Output = Response>> Tagged<F> {
    fn cancellable(sid: u32, is_head: bool, inner: hj_core::Recycled<F>) -> (Self, AbortHandle) {
        let (abort, registration) = AbortHandle::new_pair();
        (
            Self {
                sid,
                is_head,
                inner: Abortable::new(inner, registration),
            },
            abort,
        )
    }
}

impl<F: Future<Output = Response>> Future for Tagged<F> {
    type Output = (u32, bool, Option<Response>);

    fn poll(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Self::Output> {
        // `Recycled` is Unpin whatever it holds, so this projection needs no unsafe.
        let this = self.get_mut();
        let (sid, is_head) = (this.sid, this.is_head);
        std::pin::Pin::new(&mut this.inner)
            .poll(cx)
            .map(|result| (sid, is_head, result.ok()))
    }
}

type Inflight<F> = futures_util::stream::FuturesUnordered<Tagged<F>>;

/// (#1012) An open header block gets `frame_read_timeout` from the frame that opened it to
/// reach END_HEADERS. Unlike the partial-frame deadline, completed CONTINUATION frames do not
/// restart it: each one empties the read buffer and restarts the idle timer, so periodic empty
/// CONTINUATIONs would otherwise pin the stream's block (and the connection) indefinitely.
fn next_header_block_deadline<T>(
    was_open: bool,
    open: bool,
    current: Option<T>,
    arm: impl FnOnce() -> Option<T>,
) -> Option<T> {
    match (was_open, open) {
        (_, false) => None,
        (false, true) => arm(),
        (true, true) => current,
    }
}

/// What is left of an open header block's `frame_read_timeout` once shutdown begins. Its
/// request has not been dispatched, so it must not hold the stop for the whole timeout.
const SHUTDOWN_HEADER_BLOCK_GRACE: std::time::Duration = std::time::Duration::from_millis(250);

/// Resolves once `shutdown` is cancelled; never without a token.
async fn shutdown_signal(shutdown: Option<&tokio_util::sync::CancellationToken>) {
    match shutdown {
        Some(token) => token.cancelled().await,
        None => std::future::pending().await,
    }
}

#[allow(clippy::too_many_arguments)]
fn reset_request(
    sid: u32,
    code: u32,
    recv: &mut Recv,
    streams: &mut FxHashMap<u32, StreamState>,
    outgoing: &mut FxHashMap<u32, OutStream>,
    handlers: &mut FxHashMap<u32, AbortHandle>,
    cancelled: &mut FxHashSet<u32>,
    pending_window: &mut FxHashMap<u32, i64>,
    out: &mut OutQueue,
) {
    if let Some(abort) = handlers.remove(&sid) {
        abort.abort();
        if cancelled.len() < recv.max_concurrent.saturating_mul(2) {
            cancelled.insert(sid);
        }
    }
    cancel_outstream(outgoing, sid);
    pending_window.remove(&sid);
    if recv.expire_receiving(streams, sid) {
        out.frames(|bytes| frame::write_rst_stream(bytes, sid, code));
    } else {
        // Finish decoding an already-open trailer block before emitting its reset.
        recv.discard_rst_code = code;
    }
}

/// Only connections that have admitted an RPC pay for credit/deadline bookkeeping.
#[cold]
#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn maintain_rpc(
    recv: &mut Recv,
    streams: &mut FxHashMap<u32, StreamState>,
    outgoing: &mut FxHashMap<u32, OutStream>,
    handlers: &mut FxHashMap<u32, AbortHandle>,
    cancelled: &mut FxHashSet<u32>,
    pending_window: &mut FxHashMap<u32, i64>,
    out: &mut OutQueue,
) -> Option<std::time::Instant> {
    let connection = recv.streaming.as_mut()?;
    if connection.active.is_empty() {
        return None;
    }
    // An answer may have waited for the connection, and the rest of this pass sends it. So
    // only the next pass resets a call whose time is up.
    let checked = std::mem::replace(&mut connection.checked, std::time::Instant::now());
    let finished: Vec<_> = connection
        .active
        .iter()
        .filter_map(|(&sid, reset)| {
            let answering =
                handlers.contains_key(&sid) || outgoing.get(&sid).is_some_and(|st| !st.done);
            if !answering {
                if streams.get(&sid).is_some_and(|state| {
                    state.websocket()
                        && state
                            .streaming
                            .as_ref()
                            .is_some_and(|input| !input.stopped())
                }) {
                    // A successful tunnel can still carry client-to-backend data
                    // after the upstream has half-closed its write half.
                    return None;
                }
                Some((sid, error_code::NO_ERROR))
            } else if reset.is_some_and(|reset| reset <= checked) {
                Some((sid, error_code::CANCEL))
            } else {
                None
            }
        })
        .collect();
    for (sid, code) in finished {
        if streams.contains_key(&sid) || code == error_code::CANCEL {
            reset_request(
                sid,
                code,
                recv,
                streams,
                outgoing,
                handlers,
                cancelled,
                pending_window,
                out,
            );
        }
        if let Some(connection) = recv.streaming.as_mut() {
            connection.active.remove(&sid);
        }
    }
    for (&sid, state) in streams.iter_mut() {
        let Some(input) = state.streaming.as_mut() else {
            continue;
        };
        input.pending_credit = input.pending_credit.saturating_add(input.credits.take());
        if state.recv_window <= recv.our_initial_window / 2 && !input.stopped() {
            let room = recv
                .our_initial_window
                .saturating_sub(state.recv_window)
                .max(0) as u64;
            let credit = input.pending_credit.min(room).min(i32::MAX as u64);
            if credit != 0 {
                input.pending_credit -= credit;
                state.recv_window += credit as i64;
                out.frames(|bytes| frame::write_window_update(bytes, sid, credit as u32));
            }
        }
    }
    recv.streaming
        .as_ref()
        .and_then(|connection| connection.deadline())
        .map(|deadline| deadline.into_std())
}

fn earliest<T: Ord>(a: Option<T>, b: Option<T>) -> Option<T> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}

/// Should the connection loop close *now*, after pumping output but before it blocks
/// on the next read?
///
/// Two close cases: (1) reads have stopped and there is nothing left to *produce* or to
/// send — `inflight` (running handlers) and `pulls` (streaming bodies) are drained, and
/// the last pump stopped for lack of credit, not at the end of a batch (`send_again`).
/// Remaining `outstreams` are then window-blocked and can only advance via a peer
/// WINDOW_UPDATE, impossible once reads stop. (2) a graceful drain
/// (post-GOAWAY) has cleared all in-flight work *including* outstreams (reads continue
/// during a drain, so window-blocked streams can still finish).
fn should_close(
    reading: bool,
    draining: bool,
    send_again: bool,
    inflight_empty: bool,
    pulls_empty: bool,
    outstreams_empty: bool,
    receiving_empty: bool,
) -> bool {
    if !reading && !send_again && inflight_empty && pulls_empty {
        return true;
    }
    // A request still uploading its body has no handler yet (dispatch waits for
    // END_STREAM) but was admitted below our GOAWAY's last-stream-id, so the peer
    // cannot retry it: a drain must let it finish (#695).
    if draining && inflight_empty && pulls_empty && outstreams_empty && receiving_empty {
        return true;
    }
    false
}

/// One ordered output segment: either a run of small frame bytes copied into the inline
/// buffer (control frames, HEADERS blocks, DATA frame *headers*), or a large DATA body
/// referenced by `Bytes` and never copied — it is gathered straight into the socket
/// write via `writev`, so the TLS layer encrypts it in place with no prior body memcpy.
enum Seg {
    /// `(offset, len)` into [`OutQueue::inline`].
    Inline(usize, usize),
    /// A response body chunk, held by reference (zero copy).
    Body(Bytes),
    /// A sub-slice of `OutQueue::body_backings[backing]`, allowing multiple
    /// 16 KiB DATA frames from one 64 KiB body to share a single `Bytes` handle.
    BodySlice {
        backing: usize,
        offset: usize,
        len: usize,
    },
}

/// Vectored output queue. Small frames are coalesced into one contiguous `inline` buffer
/// while large bodies are appended by reference; a single vectored flush writes the whole
/// batch. This keeps the multiplexing win (one flush for many streams) while removing the
/// body→buffer copy that dominated large-response CPU — the bytes go page-cache `Bytes` →
/// TLS record directly.
pub(super) struct OutQueue {
    inline: PooledInlineBuf,
    segs: Vec<Seg>,
    queued_bytes: usize,
    body_backings: Vec<Bytes>,
    flush_gen: u64,
    completions: Vec<hj_core::ResponseCompletion>,
    replay_observer: Option<ReplayObserver>,
    sampled_writes: Vec<hj_core::timing::Trace>,
    first_writes: Vec<std::sync::Arc<std::sync::OnceLock<std::time::Instant>>>,
    // Trailer metadata stays budgeted until its encoded field section is flushed.
    trailer_bodies: Vec<hj_core::StreamBody>,
    /// DATA bytes the current batch may still take.
    data_remaining: usize,
    #[cfg(any(target_arch = "aarch64", test))]
    reserve_headroom_on_bulk: bool,
    write_backings: Vec<Bytes>,
    write_spans: Vec<crate::owned_iovec::IoVecSpan>,
    write_storage: crate::owned_iovec::IoVecStorage,
}

/// Largest single-frame payload eligible for inline replay. Frame credit
/// and the remaining per-turn DATA budget are checked on every emission.
pub const SMALL_BODY_INLINE_MAX: usize = 4096;
/// Thread-local pool for `OutQueue::inline` backing buffers: each H2 connection
/// otherwise grows `inline` from `0 → 64 KiB → 256 KiB` via realloc/memmove and
/// decommits it on close under `MIMALLOC_PURGE_DELAY=0`.
const OUT_INLINE_INIT_CAP: usize = 16 * 1024;
const OUT_INLINE_MAX_RETAIN: usize = 256 * 1024;
const OUT_INLINE_POOL_MAX: usize = 32;

thread_local! {
    static OUT_INLINE_POOL: std::cell::RefCell<Vec<Vec<u8>>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

#[derive(Default, Debug, PartialEq, Eq)]
pub(super) struct PooledInlineBuf(Vec<u8>);

impl PooledInlineBuf {
    pub(super) fn take_pooled() -> Self {
        Self(
            OUT_INLINE_POOL
                .with(|cell| cell.borrow_mut().pop())
                .unwrap_or_else(|| Vec::with_capacity(OUT_INLINE_INIT_CAP)),
        )
    }

    /// A read can be a partial frame, credit for an empty stream or a request
    /// that waits on PHP. Leave parked storage available to other connections
    /// until this one actually needs to encode output.
    #[inline]
    fn for_append(&mut self) -> &mut Vec<u8> {
        if self.0.capacity() == 0 {
            *self = Self::take_pooled();
        }
        &mut self.0
    }
}

impl std::ops::Deref for PooledInlineBuf {
    type Target = Vec<u8>;
    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl std::ops::DerefMut for PooledInlineBuf {
    #[inline]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl Drop for PooledInlineBuf {
    fn drop(&mut self) {
        let mut buf = std::mem::take(&mut self.0);
        if buf.capacity() >= OUT_INLINE_INIT_CAP && buf.capacity() <= OUT_INLINE_MAX_RETAIN {
            buf.clear();
            let _ = OUT_INLINE_POOL.try_with(|cell| {
                let mut pool = cell.borrow_mut();
                if pool.len() < OUT_INLINE_POOL_MAX {
                    pool.push(buf);
                }
            });
        }
    }
}
#[cfg(any(target_arch = "aarch64", test))]
const TLS_FRAMING_HEADROOM: usize = 1024;

// Flush metadata kept between writes. One large response must not grow the scratch
// of every idle connection for its lifetime.
const RETAINED_FLUSH_METADATA: usize = 256;
#[cfg(test)]
mod completion_tests;
mod fairness;
#[cfg(test)]
#[path = "../../tests/common/transport.rs"]
mod transport;

/// Without a batch limit.
#[cfg(test)]
impl Default for OutQueue {
    fn default() -> Self {
        Self::new(usize::MAX)
    }
}

impl OutQueue {
    fn new(data_limit: usize) -> Self {
        Self {
            inline: PooledInlineBuf::default(),
            segs: Vec::new(),
            queued_bytes: 0,
            body_backings: Vec::new(),
            flush_gen: 0,
            completions: Vec::new(),
            replay_observer: None,
            sampled_writes: Vec::new(),
            first_writes: Vec::new(),
            trailer_bodies: Vec::new(),
            data_remaining: data_limit,
            #[cfg(any(target_arch = "aarch64", test))]
            reserve_headroom_on_bulk: false,
            write_backings: Vec::new(),
            write_spans: Vec::new(),
            write_storage: Default::default(),
        }
    }

    /// Only called after a completed flush with no streams or handlers left.
    /// Park the empty assembly storage on the worker. The HPACK state, posted
    /// read and all transport-owned writes keep their original owners.
    fn park_idle_output(&mut self) {
        if self.inline.capacity() >= OUT_INLINE_INIT_CAP
            && self.inline.is_empty()
            && self.is_empty()
            && self.body_backings.is_empty()
            && self.queued_bytes == 0
        {
            // Dropping the wrapper uses the existing size and count limits.
            self.inline = PooledInlineBuf::default();
        }
    }

    #[inline]
    fn observe_write(&mut self, done: &hj_core::ResponseCompletion) {
        if let Some(t) = done.trace() {
            self.sampled_writes.push(t.clone());
        }
    }

    #[inline]
    fn replay_completion(
        &self,
        start: Option<std::time::Instant>,
        len: usize,
    ) -> Option<hj_core::ResponseCompletion> {
        let observer = self.replay_observer.as_ref()?;
        if !hj_core::timing::selected() {
            return None;
        }
        Some((observer.0)(
            start.unwrap_or_else(std::time::Instant::now),
            len as u64,
        ))
    }

    #[cold]
    fn replay_ready(
        &mut self,
        done: hj_core::ResponseCompletion,
        stream: Option<&mut state::OutStream>,
    ) {
        self.observe_write(&done);
        if let Some(clock) = done.first_write_clock() {
            self.first_writes.push(clock.clone());
        }
        if let Some(deferred) = stream {
            if deferred.send_blocked
                && let Some(t) = done.trace()
            {
                t.credit(true);
            }
            deferred.completion = Some(done);
        } else {
            self.completions.push(done);
        }
    }

    #[inline]
    fn finish_responses(&mut self, success: bool) {
        self.sampled_writes.clear();
        self.trailer_bodies.clear();
        if !self.first_writes.is_empty() {
            if success {
                let now = std::time::Instant::now();
                for clock in &self.first_writes {
                    let _ = clock.set(now);
                }
            }
            self.first_writes.clear();
        }
        if self.completions.is_empty() {
            return;
        }
        for completion in self.completions.drain(..) {
            completion.finish(if success {
                hj_core::ResponseEnd::Complete
            } else {
                hj_core::ResponseEnd::Error
            });
        }
    }
    #[inline]
    fn is_empty(&self) -> bool {
        self.segs.is_empty()
    }
    /// (Tier 2) Total queued wire bytes — the token bucket's acquire size.
    #[inline]
    fn total_bytes(&self) -> usize {
        debug_assert_eq!(
            self.queued_bytes,
            self.segs
                .iter()
                .map(|s| match s {
                    Seg::Inline(_, l) => *l,
                    Seg::Body(b) => b.len(),
                    Seg::BodySlice { len, .. } => *len,
                })
                .sum::<usize>()
        );
        self.queued_bytes
    }
    /// Append small frame bytes via `f` (control frames / a HEADERS block / a DATA frame
    /// header), recording the written span as one inline segment.
    #[inline]
    pub(super) fn frames(&mut self, f: impl FnOnce(&mut Vec<u8>)) {
        let inline = self.inline.for_append();
        let start = inline.len();
        f(inline);
        let len = inline.len() - start;
        if len > 0 {
            self.queued_bytes += len;
            if let Some(Seg::Inline(offset, previous)) = self.segs.last_mut()
                && *offset + *previous == start
            {
                *previous += len;
                return;
            }
            self.segs.push(Seg::Inline(start, len));
        }
    }
    fn remaining_data(&self) -> usize {
        self.data_remaining
    }

    #[inline]
    fn remaining_data_for(&self, bytes: usize) -> usize {
        #[cfg(any(target_arch = "aarch64", test))]
        if self.reserve_headroom_on_bulk && bytes > SMALL_BODY_INLINE_MAX {
            return self.remaining_data().saturating_sub(TLS_FRAMING_HEADROOM);
        }
        let _ = bytes;
        self.remaining_data()
    }

    /// ARM userspace TLS preserves the full budget for batches of short
    /// responses. Reserve framing space once, when bulk DATA joins a batch.
    #[inline]
    fn reserve_bulk_headroom(&mut self, bytes: usize) {
        #[cfg(any(target_arch = "aarch64", test))]
        if self.reserve_headroom_on_bulk && bytes > SMALL_BODY_INLINE_MAX {
            self.reserve_headroom_on_bulk = false;
            self.data_remaining = self.data_remaining.saturating_sub(TLS_FRAMING_HEADROOM);
        }
        let _ = bytes;
    }

    #[inline]
    pub(super) fn consume_data(&mut self, bytes: usize) {
        self.data_remaining = self.data_remaining.saturating_sub(bytes);
    }

    #[inline]
    pub(super) fn flush_gen(&self) -> u64 {
        self.flush_gen
    }

    #[inline]
    pub(super) fn push_body_backing(&mut self, b: Bytes) -> usize {
        let idx = self.body_backings.len();
        self.body_backings.push(b);
        idx
    }

    #[inline]
    pub(super) fn push_body_backing_dedup(&mut self, b: &Bytes) -> usize {
        let ptr = b.as_ptr();
        let len = b.len();
        let n = self.body_backings.len();
        for idx in (n.saturating_sub(2)..n).rev() {
            if let Some(existing) = self.body_backings.get(idx)
                && existing.as_ptr() == ptr
                && existing.len() == len
            {
                return idx;
            }
        }
        let idx = n;
        self.body_backings.push(b.clone());
        idx
    }

    #[inline]
    pub(super) fn replay_inline_frame(
        &mut self,
        resp_start: usize,
        resp_end: usize,
        sid: u32,
        second_hdr_rel: usize,
        data_rel: usize,
        has_data: bool,
    ) {
        let dst = self.inline.len();
        self.inline.extend_from_within(resp_start..resp_end);
        let added = self.inline.len() - dst;
        if added == 0 {
            return;
        }
        self.queued_bytes += added;
        let sid_bytes = (sid & 0x7fff_ffff).to_be_bytes();
        if let Some(slot) = self.inline.get_mut(dst + 5..dst + 9) {
            slot.copy_from_slice(&sid_bytes);
        }
        if second_hdr_rel > 0
            && let Some(slot) = self
                .inline
                .get_mut(dst + second_hdr_rel + 5..dst + second_hdr_rel + 9)
        {
            slot.copy_from_slice(&sid_bytes);
        }
        if has_data && let Some(slot) = self.inline.get_mut(dst + data_rel + 5..dst + data_rel + 9)
        {
            slot.copy_from_slice(&sid_bytes);
        }
        if let Some(Seg::Inline(off, len)) = self.segs.last_mut()
            && *off + *len == dst
        {
            *len += added;
        } else {
            self.segs.push(Seg::Inline(dst, added));
        }
    }

    #[inline]
    pub(super) fn body_slice(&mut self, backing: usize, offset: usize, len: usize) {
        if len == 0 {
            return;
        }
        self.consume_data(len);
        self.queued_bytes += len;
        if len <= SMALL_BODY_INLINE_MAX
            && let Some(slice) = self
                .body_backings
                .get(backing)
                .and_then(|b| b.get(offset..offset + len))
        {
            let inline = self.inline.for_append();
            let start = inline.len();
            inline.extend_from_slice(slice);
            if let Some(Seg::Inline(off, prev)) = self.segs.last_mut()
                && *off + *prev == start
            {
                *prev += len;
                return;
            }
            self.segs.push(Seg::Inline(start, len));
            return;
        }
        self.segs.push(Seg::BodySlice {
            backing,
            offset,
            len,
        });
    }

    /// Append a DATA body chunk. Small bodies (<= 2 KiB) coalesce into `inline` so a
    /// multiplexed batch of small responses flushes as one contiguous segment instead of
    /// overflowing `STACK_IOV` / `RETAINED_FLUSH_METADATA`. Larger bodies stay zero-copy.
    #[inline]
    pub(super) fn body(&mut self, b: Bytes) {
        if b.is_empty() {
            return;
        }
        self.consume_data(b.len());
        if b.len() <= SMALL_BODY_INLINE_MAX {
            self.frames(|buf| buf.extend_from_slice(&b));
            return;
        }
        self.queued_bytes += b.len();
        self.segs.push(Seg::Body(b));
    }
    fn clear(&mut self) {
        self.inline.clear();
        if self.inline.capacity() > 256 * 1024 {
            self.inline.shrink_to(64 * 1024);
        }
        self.segs.clear();
        self.queued_bytes = 0;
        self.body_backings.clear();
        self.flush_gen = self.flush_gen.wrapping_add(1);
    }
}

/// True when `inbuf` already holds at least one whole frame past the preface.
fn first_frame_buffered(inbuf: &[u8]) -> bool {
    FrameHeader::parse(inbuf).is_some_and(|h| FrameHeader::LEN + h.length as usize <= inbuf.len())
}

/// Flush an [`OutQueue`] over a monoio stream. The normal path retains the inline frame
/// allocation and every body [`Bytes`] inside an owned iovec buffer until io_uring returns
/// completion, so cancellation cannot leave kernel-visible pointers dangling.
/// (Tier 2) Paced wrapper around [`monoio_flush`]: one token bucket per
/// connection, acquiring for the queued byte count before the write goes out.
async fn paced_flush<IO: monoio::io::AsyncWriteRent>(
    wh: &mut IO,
    q: &mut OutQueue,
    pacer: &mut Option<hj_core::budget::BandwidthThrottle>,
) -> std::io::Result<()> {
    if let Some(p) = pacer.as_mut()
        && !q.is_empty()
    {
        let wait = p.acquire(q.total_bytes() as u64);
        if wait > 0 {
            monoio::time::sleep(std::time::Duration::from_micros(wait)).await;
        }
    }
    monoio_flush(wh, q).await
}

/// The send-progress timer of [`bounded_paced_flush`], owned by the connection and
/// re-armed lazily: an armed deadline that is still ahead and no later than the one
/// a flush needs is reused, so steady traffic touches the timer wheel about once
/// per window instead of once per flush.
#[derive(Default)]
struct FlushTimer {
    armed: Option<(std::time::Instant, std::pin::Pin<Box<monoio::time::Sleep>>)>,
}

impl FlushTimer {
    fn arm_by(&mut self, deadline: std::time::Instant, now: std::time::Instant) {
        if let Some((armed, _)) = &self.armed
            && *armed > now
            && *armed <= deadline
        {
            return;
        }
        let wait = deadline.saturating_duration_since(now);
        match self.armed.as_mut() {
            Some((armed, sleep)) => {
                *armed = deadline;
                sleep.as_mut().set(monoio::time::sleep(wait));
            }
            None => self.armed = Some((deadline, Box::pin(monoio::time::sleep(wait)))),
        }
    }
}

/// Only traffic that advances the blocked write can renew the deadline.
/// A flush that completes on its first poll never touches the timer. A configured
/// bandwidth pace is waited out before the clock starts.
async fn bounded_paced_flush<IO: monoio::io::AsyncWriteRent>(
    wh: &mut IO,
    q: &mut OutQueue,
    pacer: &mut Option<hj_core::budget::BandwidthThrottle>,
    window: Option<std::time::Duration>,
    timer: &mut FlushTimer,
    wire: Option<&WireProgress>,
    tcp_fd: Option<std::os::fd::RawFd>,
) -> std::io::Result<()> {
    let Some(window) = window.filter(|_| !q.is_empty()) else {
        return paced_flush(wh, q, pacer).await;
    };
    if let Some(p) = pacer.as_mut() {
        let wait = p.acquire(q.total_bytes() as u64);
        if wait > 0 {
            monoio::time::sleep(std::time::Duration::from_micros(wait)).await;
        }
    }
    let acked = || tcp_fd.and_then(bytes_acked);
    if let Some(wire) = wire {
        let flush = std::pin::pin!(monoio_flush(wh, q));
        return watch_flush(flush, window, timer, || wire.read(), acked).await;
    }
    let written = std::cell::Cell::new(0);
    let mut counted = flush_progress::CountWrites {
        inner: wh,
        count: &written,
        staged: 0,
    };
    let flush = std::pin::pin!(monoio_flush(&mut counted, q));
    watch_flush(flush, window, timer, || written.get(), acked).await
}

// A write counts its bytes only once the socket takes them, so what the peer
// acknowledged counts as well. The first sample waits for a flush that is stuck, so an
// ordinary one costs no system call; the window it opens runs from there.
//
// Borrow the pinned write. Passing it by value and pinning it here
// reserves two flush futures in each connection's suspended state.
async fn watch_flush(
    mut flush: std::pin::Pin<&mut impl Future<Output = std::io::Result<()>>>,
    window: std::time::Duration,
    timer: &mut FlushTimer,
    progress: impl Fn() -> u64,
    acked: impl Fn() -> Option<u64>,
) -> std::io::Result<()> {
    let first = std::future::poll_fn(|cx| {
        std::task::Poll::Ready(match flush.as_mut().poll(cx) {
            std::task::Poll::Ready(result) => Some(result),
            std::task::Poll::Pending => None,
        })
    })
    .await;
    if let Some(result) = first {
        return result;
    }
    let mut last = progress();
    let mut last_acked = None;
    let now = std::time::Instant::now();
    let mut deadline = now + window;
    let mut check = now + window / 16;
    timer.arm_by(check, now);
    loop {
        let Some((_, sleep)) = timer.armed.as_mut() else {
            return flush.await;
        };
        monoio::select! {
            result = flush.as_mut() => return result,
            () = sleep.as_mut() => {
                let now = std::time::Instant::now();
                if now >= deadline {
                    let (current, current_acked) = (progress(), acked());
                    let drained = last_acked
                        .zip(current_acked)
                        .map_or(0, |(then, now): (u64, u64)| now.saturating_sub(then));
                    if current.wrapping_sub(last).max(drained) < send::SEND_STALL_MIN_PROGRESS {
                        timer.armed = None;
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "h2 send made insufficient progress within its window",
                        ));
                    }
                    last = current;
                    last_acked = current_acked;
                    deadline = now + window;
                } else if now >= check {
                    last_acked = acked();
                    if last_acked.is_some() {
                        deadline = now + window;
                    }
                }
                check = if now >= check { deadline } else { check };
                timer.arm_by(check, now);
            }
        }
    }
}

async fn monoio_flush<IO: monoio::io::AsyncWriteRent>(
    stream: &mut IO,
    q: &mut OutQueue,
) -> std::io::Result<()> {
    let result = if q.sampled_writes.is_empty() {
        monoio_flush_inner(stream, q).await
    } else {
        let mut traces = std::mem::take(&mut q.sampled_writes);
        let ret = hj_core::timing::pending_writes(&traces, monoio_flush_inner(stream, q)).await;
        traces.clear();
        q.sampled_writes = traces;
        ret
    };
    q.finish_responses(result.is_ok());
    result
}

async fn monoio_flush_inner<IO: monoio::io::AsyncWriteRent>(
    stream: &mut IO,
    q: &mut OutQueue,
) -> std::io::Result<()> {
    use crate::owned_iovec::{IoVecSpan, OwnedIoVec, write_all_owned};
    use monoio::io::AsyncWriteRentExt;
    if q.is_empty() {
        return Ok(());
    }
    // Fast path for single-inline batches (100% of Empty, Static, and
    // Rewrite-heavy H2 flushes): write `q.inline` directly via `write_all` and
    // reclaim the `Vec<u8>` without converting `Vec -> Bytes -> OwnedIoVec -> Vec`.
    if q.segs.len() == 1
        && matches!(q.segs.first(), Some(Seg::Inline(0, len)) if *len == q.inline.len())
    {
        let buf = std::mem::take(&mut q.inline.0);
        q.segs.clear();
        q.queued_bytes = 0;
        q.body_backings.clear();
        q.flush_gen = q.flush_gen.wrapping_add(1);
        let (res, mut buf) = stream.write_all(buf).await;
        buf.clear();
        if buf.capacity() > 256 * 1024 {
            buf.shrink_to(64 * 1024);
        }
        q.inline.0 = buf;
        if q.segs.capacity() > RETAINED_FLUSH_METADATA {
            q.segs = Vec::new();
        }
        res?;
        return Ok(());
    }
    // Zero-alloc borrowed-slice TLS fast path: `monoio_rustls::WriteHalf`
    // encrypts plaintext synchronously into pooled owned TLS record buffers
    // before any `.await`, so no borrowed pointer ever enters `io_uring`.
    // Only `(seg_idx, seg_off)` (16 B) lives across `.await`, keeping `[IoSlice]`
    // off the H2 connection task's async state machine.
    if stream.stages_borrowed_slices() {
        fn stage_from_outqueue<S: monoio::io::AsyncWriteRent>(
            stream: &mut S,
            q: &OutQueue,
            seg_idx: &mut usize,
            seg_off: &mut usize,
        ) -> std::io::Result<bool> {
            const CHUNK_SLICES: usize = 64;
            let mut slices = [std::io::IoSlice::new(&[]); CHUNK_SLICES];
            let mut lens = [0usize; CHUNK_SLICES];
            let mut idxs = [0usize; CHUNK_SLICES];
            let mut count = 0usize;
            let mut cur_idx = *seg_idx;
            let mut cur_off = *seg_off;
            while cur_idx < q.segs.len() && count < CHUNK_SLICES {
                let raw: &[u8] = match &q.segs[cur_idx] {
                    Seg::Inline(off, len) => &q.inline[*off..*off + *len],
                    Seg::Body(b) => &b[..],
                    Seg::BodySlice {
                        backing,
                        offset,
                        len,
                    } => q
                        .body_backings
                        .get(*backing)
                        .and_then(|b| b.get(*offset..*offset + *len))
                        .unwrap_or(&[]),
                };
                let rem_bytes = raw.get(cur_off..).unwrap_or(&[]);
                if !rem_bytes.is_empty() {
                    slices[count] = std::io::IoSlice::new(rem_bytes);
                    lens[count] = rem_bytes.len();
                    idxs[count] = cur_idx;
                    count += 1;
                }
                cur_idx += 1;
                cur_off = 0;
            }
            if count == 0 {
                *seg_idx = q.segs.len();
                *seg_off = 0;
                return Ok(true);
            }
            let mut staged = stream.stage_borrowed_slices(&slices[..count])?;
            if staged == 0 {
                return Ok(false);
            }
            for i in 0..count {
                let slen = lens[i];
                let sidx = idxs[i];
                let base_off = if sidx == *seg_idx { *seg_off } else { 0 };
                if staged < slen {
                    *seg_idx = sidx;
                    *seg_off = base_off + staged;
                    return Ok(false);
                }
                staged -= slen;
            }
            *seg_idx = cur_idx;
            *seg_off = 0;
            Ok(true)
        }

        let mut seg_idx = 0usize;
        let mut seg_off = 0usize;
        let mut flush_err: Option<std::io::Error> = None;
        while seg_idx < q.segs.len() {
            let prev_idx = seg_idx;
            let prev_off = seg_off;
            // Stage consecutive 64-slice chunks into rustls until either all
            // segments are staged or rustls's write buffer is full (`Ok(false)`),
            // avoiding split `sendmsg` syscalls and partial TLS records under m=32.
            while seg_idx < q.segs.len() {
                match stage_from_outqueue(stream, q, &mut seg_idx, &mut seg_off) {
                    Ok(true) => {}
                    Ok(false) => break,
                    Err(e) => {
                        flush_err = Some(e);
                        break;
                    }
                }
            }
            if flush_err.is_some() {
                break;
            }
            if let Err(e) = stream.flush_staged().await {
                flush_err = Some(e);
                break;
            }
            if seg_idx == prev_idx && seg_off == prev_off && seg_idx < q.segs.len() {
                match stage_from_outqueue(stream, q, &mut seg_idx, &mut seg_off) {
                    Ok(_) if seg_idx != prev_idx || seg_off != prev_off => {
                        if let Err(e) = stream.flush_staged().await {
                            flush_err = Some(e);
                            break;
                        }
                    }
                    Ok(_) => {
                        flush_err = Some(std::io::Error::new(
                            std::io::ErrorKind::WriteZero,
                            "tls stage_borrowed_slices made no progress",
                        ));
                        break;
                    }
                    Err(e) => {
                        flush_err = Some(e);
                        break;
                    }
                }
            }
        }
        q.clear();
        if q.segs.capacity() > RETAINED_FLUSH_METADATA {
            q.segs = Vec::new();
        }
        if let Some(e) = flush_err {
            return Err(e);
        }
        return Ok(());
    }
    // Vectored write: move the queue's allocations into the submitted IoVecBuf. Monoio
    // retains that value after future cancellation until the kernel completion is reaped;
    // retaining only raw iovecs that borrowed `q` would leave dangling pointers when the
    // connection task is dropped. The inline allocation is recovered after a complete write.
    let inline = Bytes::from(std::mem::take(&mut q.inline.0));
    let mut backings = std::mem::take(&mut q.write_backings);
    let mut spans = std::mem::take(&mut q.write_spans);
    backings.reserve(q.body_backings.len() + q.segs.len() + 1);
    spans.reserve(q.segs.len());
    backings.push(inline);
    let body_base = backings.len();
    backings.extend(q.body_backings.drain(..));
    q.flush_gen = q.flush_gen.wrapping_add(1);
    q.queued_bytes = 0;
    for segment in q.segs.drain(..) {
        match segment {
            Seg::Inline(offset, len) => spans.push(IoVecSpan::new(0, offset, len)),
            Seg::Body(body) => {
                let backing = backings.len();
                let len = body.len();
                backings.push(body);
                spans.push(IoVecSpan::new(backing, 0, len));
            }
            Seg::BodySlice {
                backing,
                offset,
                len,
            } => spans.push(IoVecSpan::new(body_base + backing, offset, len)),
        }
    }
    let buffer = OwnedIoVec::with_storage(backings, &spans, std::mem::take(&mut q.write_storage))?;
    let buffer = write_all_owned(stream, buffer).await?;
    let (mut backings, mut storage) = buffer.into_reusable_parts();
    q.inline.0 = backings
        .first_mut()
        .map(std::mem::take)
        .map(Vec::from)
        .unwrap_or_default();
    q.inline.clear();
    // Only metadata capacity survives a completed write: clearing releases every body.
    backings.clear();
    spans.clear();
    if backings.capacity() <= RETAINED_FLUSH_METADATA {
        q.write_backings = backings;
    }
    if spans.capacity() <= RETAINED_FLUSH_METADATA {
        q.write_spans = spans;
    }
    storage.trim(RETAINED_FLUSH_METADATA);
    q.write_storage = storage;
    if q.segs.capacity() > RETAINED_FLUSH_METADATA {
        q.segs = Vec::new();
    }
    Ok(())
}

/// Serves one HTTP/2 connection on a monoio (io_uring) thread: process buffered frames →
/// drain ready handlers (`now_or_never`) → flush → wait for the next read, handler or body
/// chunk.
pub async fn serve_local<IO, S, F>(stream: IO, service: S, config: Config) -> std::io::Result<()>
where
    IO: monoio::io::AsyncReadRent + monoio::io::AsyncWriteRent + monoio::io::Splitable + 'static,
    IO::OwnedRead: monoio::io::AsyncReadRent + 'static,
    IO::OwnedWrite: monoio::io::AsyncWriteRent + 'static,
    S: Fn(Request) -> F,
    F: Future<Output = Response> + 'static,
{
    serve_local_with_prefix(stream, Vec::new(), service, config, None).await
}

fn monoio_read_once<R>(
    mut reader: R,
    buffer: Vec<u8>,
) -> impl Future<Output = (std::io::Result<usize>, Vec<u8>, R)>
where
    R: monoio::io::AsyncReadRent,
{
    async move {
        let (result, buffer) = reader.read(buffer).await;
        (result, buffer, reader)
    }
}

/// Like [`serve_local`] but seeds the inbound buffer with `prefix` bytes already
/// read from the socket — used by the uring plaintext listener, which must peek
/// the first bytes to distinguish H1 from the h2c prior-knowledge preface and so
/// consumes them before deciding to route here (monoio streams aren't peekable).
pub async fn serve_local_with_prefix<IO, S, F>(
    stream: IO,
    prefix: Vec<u8>,
    service: S,
    config: Config,
    shutdown: Option<tokio_util::sync::CancellationToken>,
) -> std::io::Result<()>
where
    IO: monoio::io::AsyncReadRent + monoio::io::AsyncWriteRent + monoio::io::Splitable + 'static,
    IO::OwnedRead: monoio::io::AsyncReadRent + 'static,
    IO::OwnedWrite: monoio::io::AsyncWriteRent + 'static,
    S: Fn(Request) -> F,
    F: Future<Output = Response> + 'static,
{
    serve_local_with_stream_load(
        stream,
        prefix,
        |request, _| service(request),
        config,
        shutdown,
    )
    .await
}

/// How many streams a connection has in progress. For scheduling only: an upload may count
/// in more than one stage.
#[derive(Clone, Default)]
pub struct StreamLoad {
    /// The most at once when the request arrived, that request included.
    pub peak: usize,
    live: Option<std::rc::Rc<std::cell::Cell<usize>>>,
}

impl StreamLoad {
    /// Track the current count when a transport shares a local counter
    /// across handlers. Read it again after asynchronous PHP dispatch.
    pub fn tracked(live: std::rc::Rc<std::cell::Cell<usize>>) -> Self {
        Self {
            peak: live.get(),
            live: Some(live),
        }
    }

    /// The number now, which has changed since the request arrived.
    pub fn live(&self) -> usize {
        self.live.as_ref().map_or(self.peak, |live| live.get())
    }
}

impl From<usize> for StreamLoad {
    fn from(peak: usize) -> Self {
        Self { peak, live: None }
    }
}

/// Like [`serve_local_with_prefix`], and tells the service how busy the connection is.
pub async fn serve_local_with_stream_load<IO, S, F>(
    stream: IO,
    prefix: Vec<u8>,
    service: S,
    config: Config,
    shutdown: Option<tokio_util::sync::CancellationToken>,
) -> std::io::Result<()>
where
    IO: monoio::io::AsyncReadRent + monoio::io::AsyncWriteRent + monoio::io::Splitable + 'static,
    IO::OwnedRead: monoio::io::AsyncReadRent + 'static,
    IO::OwnedWrite: monoio::io::AsyncWriteRent + 'static,
    S: Fn(Request, StreamLoad) -> F,
    F: Future<Output = Response> + 'static,
{
    let end = ConnEndGuard::new();
    let result = serve_local_conn(stream, prefix, service, config, shutdown, &end).await;
    if result.is_err() {
        end.note(ConnEnd::IoError);
    }
    result
}

async fn serve_local_conn<IO, S, F>(
    stream: IO,
    prefix: Vec<u8>,
    service: S,
    config: Config,
    shutdown: Option<tokio_util::sync::CancellationToken>,
    end: &ConnEndGuard,
) -> std::io::Result<()>
where
    IO: monoio::io::AsyncReadRent + monoio::io::AsyncWriteRent + monoio::io::Splitable + 'static,
    IO::OwnedRead: monoio::io::AsyncReadRent + 'static,
    IO::OwnedWrite: monoio::io::AsyncWriteRent + 'static,
    S: Fn(Request, StreamLoad) -> F,
    F: Future<Output = Response> + 'static,
{
    use futures_util::stream::StreamExt;
    use monoio::io::{AsyncReadRent, AsyncWriteRent};

    // (Tier 2) One bucket per h2 CONNECTION: every flush is paced when a rate is
    // configured. Connection-level semantics — multiplexed streams share the pipe.
    let mut pacer = hj_core::budget::BandwidthThrottle::new(config.bandwidth_limit);

    // Split into owned read/write halves so the step-5 read future can persist
    // ACROSS select! iterations (a handler completing must NOT cancel an in-flight
    // read — some monoio stream wrappers, e.g. monoio-rustls's SafeRead, lose their
    // buffer when a read future is dropped mid-flight). The write half flushes
    // independently. `Splitable` lets wrappers provide structurally separate halves
    // instead of monoio's UnsafeCell-based generic `Split` implementation.
    let (mut rh, mut wh) = stream.into_split();

    // Client connection preface (24 bytes). Seeded with any pre-read prefix, which
    // becomes the inbound buffer itself rather than a copy kept for the connection.
    let mut inbuf = prefix;
    inbuf.reserve(H2_INBUF_IDLE.saturating_sub(inbuf.len()));
    // Bound the preface read so a peer that completes the TCP/TLS handshake then stalls
    // cannot pin this connection task forever. On timeout we close, so cancelling the
    // in-flight read is harmless (the stream is never reused).
    let preface_deadline = config
        .preface_timeout
        .or(config.conn_idle_timeout)
        .map(|duration| monoio::time::Instant::now() + duration);
    if inbuf.len() < crate::conn::PREFACE.len() {
        // Reuse a warm 16 KiB pool buffer instead of allocating + zeroing a fresh
        // 4 KiB Vec per connection; returned to the pool immediately once the
        // 24-byte preface is received (or on early exit/cancellation).
        let mut preface_buffer = inbuf_pool_take();
        while inbuf.len() < crate::conn::PREFACE.len() {
            // (#1034) No stream exists yet, so the shutdown signal closes at once instead
            // of letting a silent peer hold the drain to its bound.
            let (res, b) = monoio::select! {
                rb = rh.read(preface_buffer) => rb,
                _ = async { match preface_deadline { Some(deadline) => monoio::time::sleep_until(deadline).await, None => std::future::pending::<()>().await } } => {
                    return Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "h2 preface timeout"));
                }
                _ = shutdown_signal(shutdown.as_ref()) => {
                    end.note(ConnEnd::Shutdown);
                    return Ok(());
                }
            };
            preface_buffer = b;
            let n = match res {
                Ok(n) => n,
                Err(e) => {
                    inbuf_pool_put(preface_buffer);
                    return Err(e);
                }
            };
            if n == 0 {
                inbuf_pool_put(preface_buffer);
                return Err(std::io::ErrorKind::UnexpectedEof.into());
            }
            if let Some(chunk) = preface_buffer.get(..n) {
                inbuf.extend_from_slice(chunk);
            }
            preface_buffer.clear();
        }
        inbuf_pool_put(preface_buffer);
    }
    if &inbuf[..crate::conn::PREFACE.len()] != crate::conn::PREFACE {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "bad HTTP/2 preface",
        ));
    }
    inbuf.drain(..crate::conn::PREFACE.len());

    // Bound DATA batches so the connection loop can service newly ready
    // streams between flushes while still fitting multiple full 64 KiB
    // responses into one 16-record TLS `sendmsg` without 63K+1K splits.
    const DATA_BATCH_LIMIT: usize = 256 * 1024;
    const TLS_RECORD: usize = 16 * 1024;
    const TLS_BATCH: usize = 15 * TLS_RECORD;
    const BUSY_TLS_BATCH: usize = 12 * TLS_RECORD;
    let bulk_headroom = cfg!(target_arch = "aarch64") && config.reserve_tls_framing;
    let data_limit = if config.reserve_tls_framing && !bulk_headroom {
        // 15 x 16 KiB = 240 KiB: exact 16 KiB frame alignment (no 12K+4K tail
        // split) while leaving full framing headroom inside a 16-record TLS write.
        TLS_BATCH
    } else {
        DATA_BATCH_LIMIT
    };
    let mut out = OutQueue {
        replay_observer: config.replay_observer.clone(),
        #[cfg(any(target_arch = "aarch64", test))]
        reserve_headroom_on_bulk: bulk_headroom,
        ..OutQueue::new(data_limit)
    };
    // Per-connection scratch for the HPACK response header block, reused across responses.
    let mut block_scratch: Vec<u8> = Vec::new();
    out.frames(|b| {
        write_server_settings(b, &config);
        // SETTINGS_INITIAL_WINDOW_SIZE governs only stream windows (§6.9.2); the connection
        // window stays at 65535 until an explicit stream-0 WINDOW_UPDATE (§6.9.1). Without
        // this, concurrent uploads on one connection share a 64 KiB budget and stall about
        // one round trip per 64 KiB, whatever each stream is allowed.
        if let Some(delta) = config
            .initial_window_size
            .checked_sub(65535)
            .filter(|&d| d > 0)
        {
            frame::write_window_update(b, 0, delta);
        }
    });
    // The client's first frames usually arrive with its preface. The loop below parses what is
    // buffered before it flushes, so our SETTINGS then leave in the same write as the ACK of
    // theirs (and any response ready by then) instead of in a write of their own.
    if !first_frame_buffered(&inbuf) {
        paced_flush(&mut wh, &mut out, &mut pacer).await?;
    }

    let mut dec = Decoder::new(
        config.header_table_size as usize,
        config.header_list_size as usize,
    );
    let mut enc = PooledEncoder::take();
    let mut peer = PeerSettings::default();
    let mut recv = Recv {
        streaming: None,
        websocket_connect: config.websocket_connect,
        rpc_streaming: config.rpc_streaming,
        seen_settings: false,
        last_client_stream: 0,
        last_dispatched_stream: 0,
        goaway_last: None,
        open_header_block: None,
        discarding_header_block: false,
        discard_header_block: Vec::new(),
        discard_rst_code: error_code::STREAM_CLOSED,
        reset_ids: Default::default(),
        sent_reset_ids: Default::default(),
        max_concurrent: config.max_concurrent_streams as usize,
        conn_recv_window: (config.initial_window_size.max(65535)) as i64,
        our_initial_window: config.initial_window_size as i64,
        header_count_hint: 0,
        #[cfg(target_arch = "x86_64")]
        stable_request: Default::default(),
        #[cfg(target_arch = "aarch64")]
        sampled_request: Default::default(),
        reset_debt_until: None,
        total_buffered: 0,
        max_request_body: config.max_request_body,
        per_conn_request_body: config.max_request_body.saturating_mul(4),
        pending_header_bytes: 0,
        pending_header_mem: config.pending_header_mem,
        body_budget: config.body_budget.clone(),
        no_progress_frames: 0,
        early_reject: config.early_reject.clone(),
    };
    // The per-stream maps start empty and grow with the first streams: pre-sizing them made
    // every connection hold 64-bucket tables, and most Cloudflare connections carry a couple
    // of requests (29% none) while sitting idle for the keep-alive window.
    let mut streams: FxHashMap<u32, StreamState> = FxHashMap::default();
    let mut stream_peak = 0;
    let live_streams = std::rc::Rc::new(std::cell::Cell::new(0));
    let mut inflight: Inflight<F> = Inflight::new();
    let mut outstreams: FxHashMap<u32, OutStream> = FxHashMap::default();
    let mut drain_idle: FxHashMap<u32, std::time::Instant> = FxHashMap::default();
    let mut send_schedule = SendSchedule::default();
    let mut pulls = new_pulls();
    // The connection-level send window (§6.9), default 65535 until the peer grows it.
    let mut send_conn: i64 = 65535;
    // Per-stream send-window credit that arrived (WINDOW_UPDATE) before the response was
    // generated: clients grant window right after HEADERS, well before a slow handler (LSAPI
    // render) produces the body. Folded into the stream's window when `begin_response` creates
    // it; without this a streamed body stalls at the 65535 initial window.
    let mut pending_window: FxHashMap<u32, i64> = FxHashMap::default();
    // Streams the peer reset whose cancelled handler still has an aborted completion queued in
    // `inflight`. The marker is consumed with that completion and is a second guard against
    // ever sending a response on the closed stream.
    let mut cancelled: FxHashSet<u32> = FxHashSet::default();
    // Cancellation handles of the handlers in `inflight`. A reset removes and fires the handle
    // at once; the two drain sites remove it on normal completion.
    let mut inflight_sids: FxHashMap<u32, AbortHandle> = FxHashMap::default();
    let mut ready_responses: Vec<(u32, bool, ReadyResponse)> = Vec::new();
    let mut cursor = 0usize;
    let mut reading = true;
    let mut accepting = true;
    let mut sync_turns: u8 = 0;
    let short_turns = fairness::AVAILABLE
        && config.reserve_tls_framing
        && monoio::io::AsyncWriteRent::stages_borrowed_slices(&wh);
    // Graceful-drain state: on the shutdown signal we
    // GOAWAY, stop accepting new streams (`accepting=false`), keep reading so in-flight
    // bodies still get flow-control credit, and `draining=true` so the loop exits once
    // in-flight work clears. The overall drain is bounded by the per-core accept loop,
    // which abandons still-running connection tasks after a grace window.
    let mut draining = false;
    // The shutdown signal has been observed (whatever GOAWAY state the connection was in);
    // from here a response idle on its backend is ended (#1034).
    let mut shutdown_drain = false;
    let mut shutdown_fut = std::pin::pin!(shutdown_signal(shutdown.as_ref()));
    let mut peer_goaway_deadline: Option<std::time::Instant> = None;
    let cap = config.max_frame_size.min(1 << 24);
    // A partially-received frame gets `frame_read_timeout` to complete, and a request
    // whose headers arrived but whose END_STREAM body never does gets
    // `request_body_timeout`: with only the preface and idle bounds, a peer trickling one
    // byte per idle window could pin the connection and its buffers indefinitely.
    let frame_read_timeout = config.frame_read_timeout;
    let request_body_timeout = config.request_body_timeout;
    let request_body_ceiling = config.request_body_ceiling;
    let mut body_progress: FxHashMap<u32, BodyProgress<tokio::time::Instant>> =
        FxHashMap::default();
    let send_stall_timeout = config.send_stall_timeout;
    let mut partial_frame_deadline: Option<std::time::Instant> = None;
    let mut header_block_deadline: Option<std::time::Instant> = None;

    // The read future stays pinned across select iterations because cancelling a monoio-rustls
    // read can lose its owned buffer. The box is allocated once; after a completed read,
    // `Pin::set` replaces the future in place with the same concrete future type and hands its
    // returned Vec straight into the next read.
    // The rental uses the Vec's capacity and initializes only the bytes read.
    let mut read_fut = Box::pin(monoio_read_once(rh, inbuf_pool_take()));
    let mut pending_reader: Option<IO::OwnedRead> = None;
    // A completed `read_fut` must never be polled again; only EOF leaves it so.
    let mut read_eof = false;
    // Lazy pinned idle timer: armed once per idle window instead of inserting
    // and cancelling a fresh timer-wheel entry on every H2 turn.
    let mut last_activity = std::time::Instant::now();
    // Output sent since the idle timer last fired. A slow client can take longer than the
    // idle window to receive a response, and has nothing to send while it does (#1504).
    let mut sent_since_idle_check = false;
    let mut idle_sleep = config
        .conn_idle_timeout
        .map(|d| Box::pin(monoio::time::sleep(d)));
    // Single reusable pinned timer for all non-idle deadlines (frame, body,
    // stall, drain-idle, peer-goaway): avoids per-turn `Instant::now()` and
    // timer-wheel insert/cancel churn on active streams.
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum ActiveDeadlineKind {
        Frame,
        Body,
        Stall,
        DrainIdle,
        PeerGoaway,
    }
    let mut deadline_sleep: Option<(std::time::Instant, std::pin::Pin<Box<monoio::time::Sleep>>)> =
        None;
    let mut flush_timer = FlushTimer::default();

    loop {
        // 1) Process every complete buffered frame (synchronous, so cancellation can never
        // split a frame).
        let mut completed_frame = false;
        let mut batch_now: Option<std::time::Instant> = Some(last_activity);
        struct ActiveMemoBatch {
            template_id: u64,
            req_block_start: usize,
            req_block_end: usize,
            resp_start: usize,
            resp_end: usize,
            second_hdr_off: usize,
            data_hdr_off: usize,
            body_len: usize,
            shared_body: Option<bytes::Bytes>,
            shared_backing: Option<usize>,
            extra_count: u64,
        }
        let mut active_batch: Option<ActiveMemoBatch> = None;
        let mut heads_this_turn = 0;
        // Set when this turn stopped with whole frames still buffered: the loop
        // flushes, then runs again at once instead of waiting for the socket.
        let mut more_input = false;
        while reading && inbuf.len() - cursor >= FrameHeader::LEN {
            // Responses answered inline never hold a stream slot, so the stream
            // limit does not bound what one read queues: bound the turn instead.
            if heads_this_turn >= MAX_HEADS_PER_TURN {
                more_input = true;
                break;
            }
            let Some(hdr) = FrameHeader::parse(&inbuf[cursor..]) else {
                {
                    // Report the streams already processed (RFC 9113 §6.8, #876).
                    let last = recv.goaway_last_stream_id();
                    end.note(ConnEnd::ProtocolError);
                    out.frames(|b| frame::write_goaway(b, last, error_code::PROTOCOL_ERROR));
                }
                reading = false;
                accepting = false;
                break;
            };
            if hdr.length > cap {
                {
                    // Report the streams already processed (RFC 9113 §6.8, #876).
                    let last = recv.goaway_last_stream_id();
                    end.note(ConnEnd::ProtocolError);
                    out.frames(|b| frame::write_goaway(b, last, error_code::FRAME_SIZE_ERROR));
                }
                reading = false;
                accepting = false;
                break;
            }
            let total = FrameHeader::LEN + hdr.length as usize;
            if inbuf.len() - cursor < total {
                break;
            }
            let payload = cursor + FrameHeader::LEN..cursor + total;
            cursor += total;
            completed_frame = true;
            // A response emitted inline can disappear from all stream
            // collections before the next head in the same read. Include
            // those requests when estimating the peak for this connection.
            if hdr.kind == kind::HEADERS {
                heads_this_turn += 1;
                stream_peak = stream_peak
                    .max(heads_this_turn)
                    .max(1 + streams.len() + inflight.len() + outstreams.len());
            }

            // Intra-batch fast loop: when Frame 1 already validated every guard
            // and this frame carries byte-identical HPACK HEADERS on a valid new
            // odd stream, copy the already-encoded wire bytes via `extend_from_within`
            // and patch the 4-byte stream IDs (0 dyn, 0 ArcSwap, 0 TLS, 0 Arc/Bytes
            // clones, 0 replay_shared_response). Also keep the batch alive across
            // valid stream-0 WINDOW_UPDATE frames.
            if let Some(batch) = active_batch.as_mut() {
                if hdr.kind == kind::WINDOW_UPDATE && hdr.stream_id == 0 && hdr.length == 4 {
                    if let Some(raw) = inbuf.get(payload.clone())
                        && let Ok(arr) = <[u8; 4]>::try_from(raw)
                    {
                        let inc = u32::from_be_bytes(arr) & 0x7fff_ffff;
                        if inc > 0 && send_conn + inc as i64 <= i32::MAX as i64 {
                            let next_no_progress = recv.no_progress_frames.saturating_add(1);
                            let was_blocked = send_conn <= 0;
                            if was_blocked || next_no_progress <= recv::NO_PROGRESS_BUDGET {
                                send_conn += inc as i64;
                                recv.no_progress_frames = if was_blocked && send_conn > 0 {
                                    0
                                } else {
                                    next_no_progress
                                };
                                continue;
                            }
                        }
                    }
                }
                if accepting
                    && hdr.kind == kind::HEADERS
                    && hdr.flags == (flags::END_HEADERS | flags::END_STREAM)
                    && hdr.stream_id > recv.last_client_stream
                    && (hdr.stream_id & 1) == 1
                    && recv.open_header_block.is_none()
                    && streams.is_empty()
                    && inflight.is_empty()
                    && pending_window.is_empty()
                    && inbuf.get(payload.clone())
                        == inbuf.get(batch.req_block_start..batch.req_block_end)
                {
                    if let Some(backing) = batch.shared_backing
                        && outstreams.is_empty()
                        && recv.max_concurrent >= 1
                        && batch.body_len <= out.remaining_data_for(batch.body_len)
                        && (batch.body_len as i64) <= send_conn.min(peer.initial_window)
                    {
                        let body_len = batch.body_len;
                        recv.last_client_stream = hdr.stream_id;
                        recv.note_dispatched(hdr.stream_id);
                        recv.no_progress_frames = 0;
                        let second_hdr_rel = if batch.second_hdr_off > 0 {
                            batch.second_hdr_off.saturating_sub(batch.resp_start)
                        } else {
                            0
                        };
                        let data_rel = batch.data_hdr_off.saturating_sub(batch.resp_start);
                        let has_data = batch.data_hdr_off > 0;
                        out.reserve_bulk_headroom(body_len);
                        out.replay_inline_frame(
                            batch.resp_start,
                            batch.resp_end,
                            hdr.stream_id,
                            second_hdr_rel,
                            data_rel,
                            has_data,
                        );
                        if has_data {
                            out.body_slice(backing, 0, body_len);
                        } else {
                            send::emit_direct_backing_frames(
                                &mut out,
                                hdr.stream_id,
                                backing,
                                body_len,
                                peer.max_frame_size as usize,
                            );
                        }
                        send_conn -= body_len as i64;
                        if let Some(done) = out.replay_completion(batch_now, body_len) {
                            out.replay_ready(done, None);
                        }
                        batch.extra_count += 1;
                        continue;
                    } else if let Some(shared_body) = batch.shared_body.as_ref() {
                        if outstreams.len() < recv.max_concurrent {
                            recv.last_client_stream = hdr.stream_id;
                            recv.note_dispatched(hdr.stream_id);
                            recv.no_progress_frames = 0;
                            let backing = *batch
                                .shared_backing
                                .get_or_insert_with(|| out.push_body_backing_dedup(shared_body));
                            let flush_gen = out.flush_gen();
                            let second_hdr_rel = if batch.second_hdr_off > 0 {
                                batch.second_hdr_off.saturating_sub(batch.resp_start)
                            } else {
                                0
                            };
                            // If the seed was a single-frame direct-emit, strip its trailing
                            // 9-byte DATA FrameHeader so OutStream emits its own DATA frame.
                            let hdr_only_end = if batch.data_hdr_off > 0 {
                                batch.data_hdr_off
                            } else {
                                batch.resp_end
                            };
                            out.replay_inline_frame(
                                batch.resp_start,
                                hdr_only_end,
                                hdr.stream_id,
                                second_hdr_rel,
                                0,
                                false,
                            );
                            outstreams.insert(
                                hdr.stream_id,
                                OutStream {
                                    completion: None,
                                    pending: shared_body.clone(),
                                    pending_off: 0,
                                    out_backing: Some((flush_gen, backing)),
                                    body: None,
                                    pulling: false,
                                    eof: true,
                                    done: false,
                                    window: peer.initial_window.min(i32::MAX as i64),
                                    cancel: None,
                                    stall: None,
                                    send_blocked: false,
                                    send_queued: true,
                                },
                            );
                            send_schedule.ready.push_back(hdr.stream_id);
                            if let Some(done) = out.replay_completion(batch_now, batch.body_len) {
                                out.replay_ready(done, outstreams.get_mut(&hdr.stream_id));
                            }
                            batch.extra_count += 1;
                            continue;
                        }
                    } else if outstreams.is_empty() && recv.max_concurrent >= 1 {
                        let body_len = batch.body_len;
                        let can_emit = body_len == 0
                            || (body_len <= SMALL_BODY_INLINE_MAX
                                && body_len <= out.remaining_data_for(body_len)
                                && (body_len as i64) <= send_conn.min(peer.initial_window));
                        if can_emit {
                            recv.last_client_stream = hdr.stream_id;
                            recv.note_dispatched(hdr.stream_id);
                            recv.no_progress_frames = 0;
                            let second_hdr_rel = if batch.second_hdr_off > 0 {
                                batch.second_hdr_off.saturating_sub(batch.resp_start)
                            } else {
                                0
                            };
                            let data_rel = batch.data_hdr_off.saturating_sub(batch.resp_start);
                            let has_data = batch.data_hdr_off > 0;
                            out.replay_inline_frame(
                                batch.resp_start,
                                batch.resp_end,
                                hdr.stream_id,
                                second_hdr_rel,
                                data_rel,
                                has_data,
                            );
                            if body_len > 0 {
                                out.consume_data(body_len);
                                send_conn -= body_len as i64;
                            }
                            if let Some(done) = out.replay_completion(batch_now, body_len) {
                                out.replay_ready(done, None);
                            }
                            batch.extra_count += 1;
                            continue;
                        }
                    }
                }
                if batch.extra_count > 0
                    && let Some(commit) = config.borrowed_memo_batch_commit.as_ref()
                    && let Some(now) = batch_now
                {
                    (commit.0)(batch.template_id, now, batch.extra_count);
                }
                active_batch = None;
            }

            let block_was_open = recv.open_header_block.is_some();
            let more_frames_buffered = inbuf.len() - cursor >= FrameHeader::LEN;
            let mut batch_seed: Option<recv::BatchSeed> = None;
            let seed_opt = if more_frames_buffered
                && config.borrowed_memo_batch_commit.is_some()
                && hdr.kind == kind::HEADERS
                && hdr.flags == (flags::END_HEADERS | flags::END_STREAM)
            {
                Some(&mut batch_seed)
            } else {
                None
            };
            let outstreams_len = outstreams.len();
            let outcome = process_frame_with_ready(
                hdr,
                &inbuf[payload.clone()],
                &mut streams,
                &mut dec,
                &mut enc,
                &mut out,
                &mut peer,
                &mut recv,
                outstreams_len,
                accepting,
                &|req| {
                    let load = StreamLoad {
                        peak: stream_peak,
                        live: Some(std::rc::Rc::clone(&live_streams)),
                    };
                    service(req, load)
                },
                &mut inflight,
                &mut cancelled,
                &mut inflight_sids,
                Some(&mut ready_responses),
                config.borrowed_memo_probe.as_ref(),
                Some(recv::InlineSendCtx {
                    send_conn: &mut send_conn,
                    pending_window: &mut pending_window,
                    outstreams: &mut outstreams,
                    send_schedule: &mut send_schedule,
                    batch_now: &mut batch_now,
                    batch_seed: seed_opt,
                }),
            );
            if let Some(seed) = batch_seed.take() {
                active_batch = Some(ActiveMemoBatch {
                    template_id: seed.template_id,
                    req_block_start: payload.start,
                    req_block_end: payload.end,
                    resp_start: seed.resp_start,
                    resp_end: seed.resp_end,
                    second_hdr_off: seed.second_hdr_off,
                    data_hdr_off: seed.data_hdr_off,
                    body_len: seed.body_len,
                    shared_body: seed.shared_body,
                    shared_backing: seed.shared_backing,
                    // Frame 1 deferred its accounting into this batch when `visit`
                    // returned `true`, so all `1 + extra` frames commit in one shot.
                    extra_count: 1,
                });
            }
            if !ready_responses.is_empty() {
                for (sid, is_head, resp) in ready_responses.drain(..) {
                    begin_ready_response(
                        sid,
                        is_head,
                        resp,
                        &mut enc,
                        &mut out,
                        &mut outstreams,
                        &mut send_schedule,
                        &mut pending_window,
                        &mut send_conn,
                        &peer,
                        &mut block_scratch,
                    );
                }
            }
            header_block_deadline = next_header_block_deadline(
                block_was_open,
                recv.open_header_block.is_some(),
                header_block_deadline,
                || {
                    let limit = if shutdown_drain {
                        frame_read_timeout.map(|d| d.min(SHUTDOWN_HEADER_BLOCK_GRACE))
                    } else {
                        frame_read_timeout
                    };
                    limit.map(|d| std::time::Instant::now() + d)
                },
            );
            match outcome {
                FrameOutcome::Continue => {}
                FrameOutcome::StopReading => {
                    end.note(ConnEnd::ProtocolError);
                    reading = false;
                    accepting = false;
                    break;
                }
                FrameOutcome::PeerGoaway => {
                    end.note(ConnEnd::PeerGoaway);
                    if !draining {
                        draining = true;
                        peer_goaway_deadline =
                            Some(std::time::Instant::now() + config.goaway_drain_timeout);
                    }
                    accepting = false;
                }
                FrameOutcome::ResetStream(sid) => {
                    cancel_outstream(&mut outstreams, sid);
                    pending_window.remove(&sid);
                }
                FrameOutcome::WindowUpdate {
                    stream_id: 0,
                    increment,
                } => {
                    // (#241) Only a grant that unblocks genuinely-blocked credit is
                    // forward progress; an unblocked conn window absorbing +1s is not.
                    let was_blocked = send_conn <= 0;
                    send_conn += increment as i64;
                    if send_conn > i32::MAX as i64 {
                        {
                            // Report the streams already processed (RFC 9113 §6.8, #876).
                            let last = recv.goaway_last_stream_id();
                            end.note(ConnEnd::ProtocolError);
                            out.frames(|b| {
                                frame::write_goaway(b, last, error_code::FLOW_CONTROL_ERROR)
                            });
                        }
                        reading = false;
                        accepting = false;
                        break;
                    }
                    if was_blocked && send_conn > 0 {
                        recv.no_progress_frames = 0;
                    }
                }
                FrameOutcome::WindowUpdate {
                    stream_id,
                    increment,
                } => {
                    if let Some(st) = outstreams.get_mut(&stream_id) {
                        let was_blocked = st.window <= 0;
                        st.window += increment as i64;
                        if st.window > i32::MAX as i64 {
                            out.frames(|b| {
                                frame::write_rst_stream(
                                    b,
                                    stream_id,
                                    error_code::FLOW_CONTROL_ERROR,
                                )
                            });
                            cancel_outstream(&mut outstreams, stream_id);
                        } else if was_blocked && st.window > 0 {
                            if !st.pending_is_empty() {
                                send_schedule.wake(stream_id, st);
                            }
                            // (#241) Real forward progress; grants on idle/closed/
                            // never-blocked streams do NOT clear the flood counter.
                            recv.no_progress_frames = 0;
                        }
                    } else if (streams.contains_key(&stream_id)
                        || inflight_sids.contains_key(&stream_id))
                        && (pending_window.len() < 4096 || pending_window.contains_key(&stream_id))
                    {
                        // Credit granted before the response exists: kept for when
                        // `begin_response` creates the stream. Only a stream still receiving
                        // its request or awaiting its handler can take it: a grant racing the
                        // END_STREAM of a finished response (§6.9 allows ignoring it) would
                        // otherwise be parked forever and fill the map on a long-lived
                        // connection. The cap bounds a flood for never-answered streams; one
                        // past it just uses the initial window. The sum must not exceed
                        // 2^31-1 (§6.9.1).
                        let c = pending_window.entry(stream_id).or_insert(0);
                        *c += increment as i64;
                        if peer.initial_window + *c > i32::MAX as i64 {
                            out.frames(|b| {
                                frame::write_rst_stream(
                                    b,
                                    stream_id,
                                    error_code::FLOW_CONTROL_ERROR,
                                )
                            });
                            pending_window.remove(&stream_id);
                            // Tear down the receiving side too, so later DATA cannot
                            // dispatch the stream (#598).
                            recv.teardown_receiving(&mut streams, stream_id);
                            if let Some(abort) = inflight_sids.remove(&stream_id) {
                                abort.abort();
                                if cancelled.len() < recv.max_concurrent.saturating_mul(2) {
                                    cancelled.insert(stream_id);
                                }
                                // (#905) A provoked reset of live work draws on the
                                // rapid-reset budget like a peer RST_STREAM.
                                if recv.charge_inflight_reset() {
                                    let last = recv.goaway_last_stream_id();
                                    end.note(ConnEnd::ProtocolError);
                                    out.frames(|b| {
                                        frame::write_goaway(b, last, error_code::ENHANCE_YOUR_CALM)
                                    });
                                    reading = false;
                                    accepting = false;
                                    break;
                                }
                            }
                        }
                    }
                }
                FrameOutcome::InitialWindowDelta(delta, max_delta) => {
                    // §6.9.2: shift every in-flight stream's send window by the change,
                    // checking the high-water mark for intermediate overflow (#1317).
                    let mut overflow = false;
                    let max_initial = peer.initial_window - delta + max_delta;
                    for (&sid, st) in &mut outstreams {
                        let was_blocked = st.window <= 0;
                        overflow |= st.window + max_delta > i32::MAX as i64;
                        st.window += delta;
                        overflow |= st.window > i32::MAX as i64;
                        if was_blocked && st.window > 0 && !st.pending_is_empty() {
                            send_schedule.wake(sid, st);
                        }
                    }
                    for &credit in pending_window.values() {
                        overflow |= max_initial + credit > i32::MAX as i64
                            || peer.initial_window + credit > i32::MAX as i64;
                    }
                    if overflow {
                        {
                            // Report the streams already processed (RFC 9113 §6.8, #876).
                            let last = recv.goaway_last_stream_id();
                            end.note(ConnEnd::ProtocolError);
                            out.frames(|b| {
                                frame::write_goaway(b, last, error_code::FLOW_CONTROL_ERROR)
                            });
                        }
                        reading = false;
                        accepting = false;
                        break;
                    }
                }
            }
        }
        if let Some(batch) = active_batch.take()
            && batch.extra_count > 0
            && let Some(commit) = config.borrowed_memo_batch_commit.as_ref()
            && let Some(now) = batch_now
        {
            (commit.0)(batch.template_id, now, batch.extra_count);
        }
        if cursor == inbuf.len() {
            inbuf.clear();
            cursor = 0;
        } else if cursor > 0 {
            inbuf.drain(..cursor);
            cursor = 0;
        }
        if inbuf.is_empty() && inbuf.capacity() > H2_INBUF_SHRINK_TRIGGER {
            inbuf.shrink_to(H2_INBUF_IDLE);
        }
        if let Some(reader) = pending_reader.take() {
            // Common case: Step 1 consumed every buffered frame, so hand the exact
            // same L1/L2-warm `inbuf` straight back into `read_fut` with zero
            // `INBUF_POOL` TLS borrows and zero second-buffer allocations.
            let mut b = if inbuf.is_empty() {
                std::mem::take(&mut inbuf)
            } else {
                inbuf_pool_take()
            };
            b.clear();
            b.reserve(H2_READ_CHUNK);
            read_fut.as_mut().set(monoio_read_once(reader, b));
        } else if inbuf.capacity() != 0
            && inbuf.is_empty()
            && streams.is_empty()
            && inflight.is_empty()
            && pulls.is_empty()
            && outstreams.is_empty()
        {
            inbuf_pool_put(std::mem::take(&mut inbuf));
        }

        // A deadline begins with the first bytes of an incomplete frame and is retained
        // across partial reads; completing a frame permits a fresh deadline only for a
        // distinct trailing frame already in the buffer.
        if inbuf.is_empty() {
            partial_frame_deadline = None;
        } else if completed_frame || partial_frame_deadline.is_none() {
            partial_frame_deadline = frame_read_timeout.map(|d| std::time::Instant::now() + d);
        }
        // Checked on every pass, not only by the timer arm, so a peer keeping the
        // biased read arm ready cannot starve it.
        if reading && header_block_deadline.is_some_and(|d| d <= std::time::Instant::now()) {
            if shutdown_drain {
                let last = recv.goaway_last_dispatched_stream_id();
                out.frames(|b| frame::write_goaway(b, last, error_code::NO_ERROR));
            } else {
                let last = recv.goaway_last_stream_id();
                end.note(ConnEnd::ProtocolError);
                out.frames(|b| frame::write_goaway(b, last, error_code::PROTOCOL_ERROR));
            }
            header_block_deadline = None;
            reading = false;
            accepting = false;
        }

        let rpc_deadline = if recv.streaming.is_some() {
            maintain_rpc(
                &mut recv,
                &mut streams,
                &mut outstreams,
                &mut inflight_sids,
                &mut cancelled,
                &mut pending_window,
                &mut out,
            )
        } else {
            None
        };

        // Start body deadlines only after the initial header block is fully decoded
        // (END_STREAM requests dispatch synchronously) and extend those that progressed,
        // then expire any stream whose body stalled: release its body accounting and RST it.
        if !streams.is_empty() || !body_progress.is_empty() {
            if let Some(d) = request_body_timeout {
                advance_body_deadlines(
                    &mut streams,
                    &outstreams,
                    &mut body_progress,
                    d,
                    request_body_ceiling,
                );
            }
            let now = std::time::Instant::now();
            let expired: Vec<u32> = streams
                .iter()
                .filter_map(|(&sid, st)| {
                    st.body_deadline
                        .filter(|&deadline| deadline.into_std() <= now)
                        .map(|_| sid)
                })
                .collect();
            for sid in expired {
                pending_window.remove(&sid);
                reset_request(
                    sid,
                    error_code::CANCEL,
                    &mut recv,
                    &mut streams,
                    &mut outstreams,
                    &mut inflight_sids,
                    &mut cancelled,
                    &mut pending_window,
                    &mut out,
                );
            }
        }

        live_streams.set(streams.len() + inflight.len() + outstreams.len());
        // 2) Drain handlers + body pulls ready right now (immediate handlers resolve here).
        if !inflight.is_empty() {
            while let Some((sid, is_head, resp)) =
                futures_util::FutureExt::now_or_never(inflight.next()).flatten()
            {
                inflight_sids.remove(&sid);
                let Some(resp) = resp else {
                    cancelled.remove(&sid);
                    continue;
                };
                if cancelled.remove(&sid) {
                    continue;
                }
                begin_response(
                    sid,
                    is_head,
                    resp,
                    &mut enc,
                    &mut out,
                    &mut outstreams,
                    &mut send_schedule,
                    &mut pending_window,
                    &mut send_conn,
                    &peer,
                    &mut block_scratch,
                );
            }
        }
        if !pulls.is_empty() {
            while let Some((sid, body, res)) =
                futures_util::FutureExt::now_or_never(pulls.next()).flatten()
            {
                if !drain_idle.is_empty() {
                    drain_idle.remove(&sid);
                }
                apply_pull(
                    sid,
                    body,
                    res,
                    &mut outstreams,
                    &mut out,
                    &mut send_schedule,
                    &mut enc,
                    &peer,
                );
            }
        }
        let mut mixed = false;
        if short_turns {
            if outstreams.is_empty() {
                fairness::observe_short(last_activity, heads_this_turn, out.total_bytes());
            } else {
                fairness::observe_busy(heads_this_turn);
            }
        }
        let (send_again, stall_deadline) = if outstreams.is_empty() {
            (false, None)
        } else {
            // When more streams are ready than fit a default DATA frame
            // each, give the receiver an earlier flush. Twelve records
            // fit whole 64 KiB and 96 KiB bodies. Preserve the amount
            // already used by direct responses in this turn.
            if cfg!(target_arch = "x86_64")
                && config.reserve_tls_framing
                && send_schedule.ready.len() > TLS_BATCH / TLS_RECORD
            {
                out.data_remaining = out
                    .data_remaining
                    .saturating_sub(TLS_BATCH - BUSY_TLS_BATCH);
            }
            if short_turns
                && let Some(large) = send_schedule
                    .ready
                    .front()
                    .and_then(|id| outstreams.get(id))
            {
                mixed = fairness::constrain(&mut out.data_remaining, large.pending_len());
            }
            let send_again = pump_streams_merged(
                &mut outstreams,
                &mut send_schedule,
                &mut out,
                &mut send_conn,
                &mut pulls,
                &mut drain_idle,
                &peer,
                &mut enc,
            );
            // Checked on every pass (not only by the timer arm below) so a peer that keeps
            // the biased, first-polled read arm ready cannot starve the deadline.
            let stall_deadline = if send_schedule.has_stalled {
                let dl = reset_stalled_streams(&mut outstreams, &mut out, send_stall_timeout);
                if dl.is_none() {
                    send_schedule.has_stalled = false;
                }
                dl
            } else {
                None
            };
            (send_again, stall_deadline)
        };
        let drain_idle_deadline = match config.shutdown_idle_stream_timeout {
            Some(grace) if shutdown_drain => {
                reset_drain_idle_streams(&mut outstreams, &mut drain_idle, &mut out, grace)
            }
            _ => None,
        };

        // 3) Flush queued output.
        sent_since_idle_check |= !out.is_empty();
        bounded_paced_flush(
            &mut wh,
            &mut out,
            &mut pacer,
            config.send_stall_timeout,
            &mut flush_timer,
            config.wire_progress.as_ref(),
            config.tcp_fd,
        )
        .await?;
        // A nonblocking TLS send can complete without yielding to the ring.
        // Always reap available userspace CQ completions (~3 ns ring head/tail
        // check, zero syscalls when empty) on `send_again` so a bulk H2 stream
        // yields at 240 KiB instead of holding the core for 2.16 MiB while
        // sibling connections arrive.
        #[cfg(target_os = "linux")]
        let mixed_yield = send_again && {
            if mixed {
                monoio::buf_ring::submit_if_pending();
            }
            monoio::buf_ring::reap_completions()
        };
        #[cfg(not(target_os = "linux"))]
        let mixed_yield = false;
        out.data_remaining = data_limit;
        #[cfg(any(target_arch = "aarch64", test))]
        {
            out.reserve_headroom_on_bulk = bulk_headroom;
        }

        // 4) Termination. Once `reading` stops we must still drain `inflight` (running handlers) and `pulls`
        // (streaming bodies) so a client that half-closes / GOAWAYs while a slow response
        // is in flight still gets its response. The read select arm below is gated
        // `if reading`, so a completed-but-not-recreated `read_fut` is never re-polled
        // after EOF.
        if should_close(
            reading,
            draining,
            send_again,
            inflight.is_empty(),
            pulls.is_empty(),
            outstreams.is_empty(),
            streams.is_empty(),
        ) {
            break;
        }

        // 5) Wait for the next event: a completed read (persistent `read_fut`), a handler
        // or body-pull completing, or the shutdown signal. `biased` polls the read FIRST.
        // Awaiting `&mut read_fut` (a `Pin<Box<_>>`, Unpin) does NOT consume it, so a
        // losing branch leaves the in-flight read intact (recreated only after it
        // resolves) — this is what makes the non-cancel-safe monoio-rustls read safe.
        // On shutdown: GOAWAY + stop accepting new streams, but keep reading so in-flight
        // response bodies still receive flow-control credit and finish.
        let mut read_done: Option<(std::io::Result<usize>, Vec<u8>, IO::OwnedRead)> = None;
        let mut nearest_deadline: Option<(std::time::Instant, ActiveDeadlineKind)> = None;
        if !send_again && !more_input {
            let frame_dl = if reading {
                earliest(partial_frame_deadline, header_block_deadline)
            } else {
                None
            };
            let body_dl = if reading || rpc_deadline.is_some() {
                let stream_body_dl = if streams.is_empty() {
                    None
                } else {
                    streams
                        .values()
                        .filter_map(|st| st.body_deadline)
                        .map(|dl| dl.into_std())
                        .min()
                };
                earliest(stream_body_dl, rpc_deadline)
            } else {
                None
            };
            let peer_goaway_dl = if reading { peer_goaway_deadline } else { None };
            let mut consider = |dl: Option<std::time::Instant>, kind: ActiveDeadlineKind| {
                if let Some(d) = dl
                    && nearest_deadline.is_none_or(|(cur, _)| d < cur)
                {
                    nearest_deadline = Some((d, kind));
                }
            };
            consider(frame_dl, ActiveDeadlineKind::Frame);
            consider(body_dl, ActiveDeadlineKind::Body);
            consider(stall_deadline, ActiveDeadlineKind::Stall);
            consider(drain_idle_deadline, ActiveDeadlineKind::DrainIdle);
            consider(peer_goaway_dl, ActiveDeadlineKind::PeerGoaway);
            if let Some((target_dl, _)) = nearest_deadline {
                let needs_rearm = match &deadline_sleep {
                    None => true,
                    Some((armed_dl, _)) => target_dl < *armed_dl,
                };
                if needs_rearm {
                    let wait = target_dl.saturating_duration_since(std::time::Instant::now());
                    match deadline_sleep.as_mut() {
                        Some((armed_dl, sleep)) => {
                            *armed_dl = target_dl;
                            sleep.as_mut().set(monoio::time::sleep(wait));
                        }
                        None => {
                            deadline_sleep = Some((target_dl, Box::pin(monoio::time::sleep(wait))));
                        }
                    }
                }
            }
        }
        let stream_notify = if send_again || more_input {
            None
        } else {
            recv.streaming
                .as_ref()
                .map(|connection| connection.shared.clone())
        };
        let active = streams.len() + inflight.len() + outstreams.len();
        live_streams.set(active);
        let idle = active == 0
            && !send_again
            && pulls.is_empty()
            && inbuf.is_empty()
            && recv.open_header_block.is_none()
            && !recv.discarding_header_block;
        monoio::select! {
            biased;
            // With whole frames still buffered, take no new input until they are
            // handled: the read stays queued in the kernel and the buffer bounded.
            // A ready read can reuse the assembly buffer immediately. Return
            // it to the worker only when an idle connection actually waits.
            rb = std::future::poll_fn(|cx| {
                let next = read_fut.as_mut().poll(cx);
                if next.is_pending() && idle {
                    out.park_idle_output();
                }
                next
            }), if reading && !more_input => { read_done = Some(rb); }
            _ = async {
                match deadline_sleep.as_mut() {
                    Some((_, sleep)) => sleep.as_mut().await,
                    None => std::future::pending::<()>().await,
                }
            }, if nearest_deadline.is_some() => {
                if let Some((target_dl, kind)) = nearest_deadline {
                    let now = std::time::Instant::now();
                    if now < target_dl {
                        if let Some((armed_dl, sleep)) = deadline_sleep.as_mut() {
                            *armed_dl = target_dl;
                            sleep
                                .as_mut()
                                .set(monoio::time::sleep(target_dl.saturating_duration_since(now)));
                        }
                    } else {
                        deadline_sleep = None;
                        match kind {
                            ActiveDeadlineKind::Frame => {
                                if shutdown_drain && header_block_deadline.is_some_and(|d| d <= now)
                                {
                                    let last = recv.goaway_last_dispatched_stream_id();
                                    out.frames(|b| {
                                        frame::write_goaway(b, last, error_code::NO_ERROR)
                                    });
                                    header_block_deadline = None;
                                } else {
                                    let last = recv.goaway_last_stream_id();
                                    end.note(ConnEnd::ProtocolError);
                                    out.frames(|b| {
                                        frame::write_goaway(b, last, error_code::PROTOCOL_ERROR)
                                    });
                                }
                                reading = false;
                                accepting = false;
                            }
                            ActiveDeadlineKind::PeerGoaway => {
                                abandon_drain(&mut recv, &mut streams, &mut outstreams, &mut inflight_sids, &mut cancelled, &mut pending_window, &mut out);
                                reading = false;
                                accepting = false;
                            }
                            ActiveDeadlineKind::Body
                            | ActiveDeadlineKind::Stall
                            | ActiveDeadlineKind::DrainIdle => {}
                        }
                    }
                }
            }
            _ = async { if let Some(shared) = &stream_notify { shared.changed.notified().await; } }, if stream_notify.is_some() => {}
            Some((sid, is_head, resp)) = inflight.next(), if !inflight.is_empty() => {
                inflight_sids.remove(&sid);
                if let Some(resp) = resp && !cancelled.remove(&sid) {
                    begin_response(sid, is_head, resp, &mut enc, &mut out, &mut outstreams, &mut send_schedule, &mut pending_window, &mut send_conn, &peer, &mut block_scratch);
                } else {
                    cancelled.remove(&sid);
                }
            }
            Some((sid, body, res)) = pulls.next(), if !pulls.is_empty() => {
                if !drain_idle.is_empty() {
                    drain_idle.remove(&sid);
                }
                apply_pull(sid, body, res, &mut outstreams, &mut out, &mut send_schedule, &mut enc, &peer);
            }
            _ = shutdown_fut.as_mut(), if !shutdown_drain => {
                end.note(ConnEnd::Shutdown);
                shutdown_drain = true;
                header_block_deadline = header_block_deadline
                    .map(|at| at.min(std::time::Instant::now() + SHUTDOWN_HEADER_BLOCK_GRACE));
                if reading && accepting {
                    let last = recv.goaway_last_stream_id();
                    out.frames(|b| frame::write_goaway(b, last, error_code::NO_ERROR));
                    accepting = false;
                    draining = true;
                }
            }
            // Idle bound: no inbound frame within `conn_idle_timeout`. The pinned
            // timer is re-armed lazily when it fires if activity occurred since it
            // was armed, avoiding per-turn timer-wheel insert/cancel churn. First
            // fire GOAWAY + drain (let in-flight responses finish); a second idle while
            // already draining forces the close.
            _ = async {
                match idle_sleep.as_mut() {
                    Some(sleep) => sleep.as_mut().await,
                    None => std::future::pending::<()>().await,
                }
            }, if reading && idle_sleep.is_some() => {
                if let Some(d) = config.conn_idle_timeout {
                    let elapsed = last_activity.elapsed();
                    let sent = std::mem::take(&mut sent_since_idle_check);
                    if elapsed < d {
                        if let Some(sleep) = idle_sleep.as_mut() {
                            sleep.as_mut().set(monoio::time::sleep(d - elapsed));
                        }
                    } else if sent || !inflight.is_empty() || !pulls.is_empty() {
                        // A request the server is still answering is not an idle
                        // connection: the peer has nothing to send while it waits.
                        last_activity = std::time::Instant::now();
                        if let Some(sleep) = idle_sleep.as_mut() {
                            sleep.as_mut().set(monoio::time::sleep(d));
                        }
                    } else if accepting {
                        IDLE_CLOSES.fetch_add(1, Ordering::Relaxed);
                        end.note(ConnEnd::Idle);
                        let last = recv.goaway_last_stream_id();
                        out.frames(|b| frame::write_goaway(b, last, error_code::NO_ERROR));
                        accepting = false;
                        draining = true;
                        last_activity = std::time::Instant::now();
                        if let Some(sleep) = idle_sleep.as_mut() {
                            sleep.as_mut().set(monoio::time::sleep(d));
                        }
                    } else {
                        reading = false;
                    }
                }
            }
            // With credit still available, pump again even if the peer has no
            // new frames to send. Give reads, completions and timers first poll.
            // Cooperatively yield after 8 consecutive synchronous turns so
            // sibling connections on the same monoio core never starve.
            _ = async {
                if mixed_yield || sync_turns >= 8 {
                    sync_turns = 0;
                    let mut yielded = false;
                    std::future::poll_fn(|cx| {
                        if yielded {
                            std::task::Poll::Ready(())
                        } else {
                            yielded = true;
                            cx.waker().wake_by_ref();
                            std::task::Poll::Pending
                        }
                    })
                    .await;
                } else {
                    sync_turns += 1;
                }
            }, if send_again || more_input => {}
        }
        if read_done.is_some() {
            sync_turns = 0;
        }
        if let Some((res, mut b, reader)) = read_done {
            last_activity = std::time::Instant::now();
            match res {
                Ok(0) => {
                    if accepting {
                        PEER_CLOSES.fetch_add(1, Ordering::Relaxed);
                    }
                    end.note(ConnEnd::PeerEof);
                    reading = false;
                    accepting = false;
                    read_eof = true;
                    inbuf_pool_put(b);
                }
                Ok(n) => {
                    if inbuf.is_empty() && cursor == 0 {
                        b.truncate(n);
                        inbuf = b;
                        pending_reader = Some(reader);
                    } else {
                        if let Some(prefix) = b.get(..n) {
                            inbuf.extend_from_slice(prefix);
                        }
                        if reading {
                            b.clear();
                            b.reserve(H2_READ_CHUNK);
                            read_fut.as_mut().set(monoio_read_once(reader, b));
                        } else {
                            inbuf_pool_put(b);
                        }
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
                    if accepting {
                        PEER_CLOSES.fetch_add(1, Ordering::Relaxed);
                    }
                    end.note(ConnEnd::PeerEof);
                    reading = false;
                    accepting = false;
                    read_eof = true;
                    inbuf_pool_put(b);
                }
                Err(e) => {
                    inbuf_pool_put(b);
                    return Err(e);
                }
            }
        }
    }

    // Bounded: a peer that stopped reading at the TCP level would otherwise pin the task
    // on its full send buffer after the send-stall deadline already gave up on it.
    match monoio::time::timeout(
        FINAL_FLUSH_TIMEOUT,
        paced_flush(&mut wh, &mut out, &mut pacer),
    )
    .await
    {
        Ok(result) => result?,
        Err(_) => return Ok(()),
    }
    let _ = AsyncWriteRent::shutdown(&mut wh).await;
    // Unread inbound bytes (WINDOW_UPDATEs for
    // the last response, a PING after the peer's GOAWAY) make the kernel answer
    // the close with a RST that discards our unsent tail. Bounded so a peer
    // holding its write side open cannot pin the task.
    if !read_eof {
        let _ = monoio::time::timeout(std::time::Duration::from_millis(500), async {
            loop {
                let (res, b, reader) = read_fut.as_mut().await;
                if !matches!(res, Ok(n) if n > 0) {
                    inbuf_pool_put(b);
                    break;
                }
                read_fut.as_mut().set(monoio_read_once(reader, b));
            }
        })
        .await;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::stream::StreamExt;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;
    use tokio::io::{AsyncRead, AsyncWrite};

    /// Serves one in-memory connection with the production loop.
    async fn serve<I, S, F>(
        io: I,
        service: S,
        config: Config,
        shutdown: Option<tokio_util::sync::CancellationToken>,
    ) -> std::io::Result<()>
    where
        I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
        S: Fn(Request) -> F + Send + 'static,
        F: Future<Output = Response> + 'static,
    {
        transport::on_monoio(move || {
            serve_local_with_prefix(
                transport::Transport(io),
                Vec::new(),
                service,
                config,
                shutdown,
            )
        })
        .await
    }

    #[test]
    fn monoio_preface_timeout_is_absolute_across_partial_reads() {
        use std::io::Write;

        let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = std_listener.local_addr().unwrap();
        std_listener.set_nonblocking(true).unwrap();
        let client = std::thread::spawn(move || {
            let mut stream = std::net::TcpStream::connect(address).unwrap();
            for byte in crate::conn::PREFACE.iter().take(12) {
                if stream.write_all(std::slice::from_ref(byte)).is_err() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(30));
            }
        });

        let mut runtime = monoio::RuntimeBuilder::<monoio::IoUringDriver>::new()
            .enable_timer()
            .build()
            .unwrap();
        let result = runtime.block_on(async move {
            let listener = monoio::net::TcpListener::from_std(std_listener).unwrap();
            let (stream, _) = listener.accept().await.unwrap();
            let config = Config {
                conn_idle_timeout: None,
                preface_timeout: Some(Duration::from_millis(80)),
                ..Config::default()
            };
            serve_local_with_prefix(
                stream,
                Vec::new(),
                |_| {
                    std::future::ready(hj_core::text_response(
                        http::StatusCode::OK,
                        "unexpected request",
                    ))
                },
                config,
                None,
            )
            .await
        });
        client.join().unwrap();
        assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::TimedOut);
    }

    /// Regression (c03e287 parity): the connection loop must enforce
    /// `frame_read_timeout` on a partially-received frame. The old loop only had
    /// the preface + idle bounds, so a peer trickling one byte at a time kept the
    /// connection (and its buffers) pinned forever. The idle timeout is DISABLED
    /// here so only the frame deadline can close the connection.
    #[test]
    fn monoio_partial_frame_deadline_closes_slow_trickle() {
        use std::io::{Read, Write};
        use std::time::Instant;

        let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = std_listener.local_addr().unwrap();
        std_listener.set_nonblocking(true).unwrap();

        let client = std::thread::spawn(move || {
            let mut stream = std::net::TcpStream::connect(address).unwrap();
            let mut wire = crate::conn::PREFACE.to_vec();
            frame::write_settings(&mut wire, &[]);
            // A HEADERS frame announcing 20 payload bytes; only the first 5 arrive,
            // then the rest trickle one byte per 30 ms — well past the deadline.
            let mut block = Vec::new();
            let mut encoder = Encoder::new();
            for (name, value) in [
                (":method", "GET"),
                (":path", "/"),
                (":scheme", "https"),
                (":authority", "example.com"),
            ] {
                encoder.encode_header(&mut block, name, value);
            }
            let mut head = [0u8; 9];
            let len = block.len().min(20) as u32;
            head[0] = (len >> 16) as u8;
            head[1] = (len >> 8) as u8;
            head[2] = len as u8;
            head[3] = frame::kind::HEADERS;
            head[4] = frame::flags::END_HEADERS;
            head[5..9].copy_from_slice(&1u32.to_be_bytes());
            wire.extend_from_slice(&head);
            wire.extend_from_slice(&block[..5]);
            stream.write_all(&wire).unwrap();

            let started = Instant::now();
            let mut last_byte = Instant::now();
            let mut eof_at: Option<Duration> = None;
            let mut buf = [0u8; 4096];
            stream
                .set_read_timeout(Some(Duration::from_millis(5)))
                .unwrap();
            let mut sent = 5usize;
            while started.elapsed() < Duration::from_secs(3) {
                match stream.read(&mut buf) {
                    Ok(0) => {
                        eof_at = Some(started.elapsed());
                        break;
                    }
                    Ok(_) => {}
                    Err(e)
                        if e.kind() == std::io::ErrorKind::WouldBlock
                            || e.kind() == std::io::ErrorKind::TimedOut => {}
                    Err(_) => break,
                }
                if sent < len as usize && last_byte.elapsed() >= Duration::from_millis(30) {
                    stream.write_all(&block[sent..sent + 1]).unwrap();
                    sent += 1;
                    last_byte = Instant::now();
                }
            }
            (eof_at, block.len())
        });

        let mut runtime = monoio::RuntimeBuilder::<monoio::IoUringDriver>::new()
            .enable_timer()
            .build()
            .unwrap();
        let result = runtime.block_on(async move {
            let listener = monoio::net::TcpListener::from_std(std_listener).unwrap();
            let (stream, _) = listener.accept().await.unwrap();
            let config = Config {
                conn_idle_timeout: None,
                frame_read_timeout: Some(Duration::from_millis(150)),
                ..Config::default()
            };
            serve_local_with_prefix(
                stream,
                Vec::new(),
                |_| {
                    std::future::ready(hj_core::text_response(
                        http::StatusCode::OK,
                        "unexpected request",
                    ))
                },
                config,
                None,
            )
            .await
        });

        let (eof_at, block_len) = client.join().unwrap();
        assert!(result.is_ok(), "the connection should close cleanly");
        let eof = eof_at.expect("server must close while the frame is still trickling");
        assert!(
            eof < Duration::from_millis(2500),
            "the frame deadline must close the connection well before the \
             3 s trickle budget is exhausted (closed after {eof:?}); the frame \
             needed {} more bytes at 30 ms each",
            block_len - 5
        );
    }

    /// Client half of the header-block deadline tests: HEADERS without END_HEADERS, then
    /// `continuation_gap`-spaced empty CONTINUATIONs; `None` instead sends the closing
    /// CONTINUATION in the same write. Returns (time of EOF, GOAWAY code, response seen).
    fn header_block_client(
        address: std::net::SocketAddr,
        continuation_gap: Option<Duration>,
    ) -> (Option<Duration>, Option<u32>, bool) {
        use std::io::{Read, Write};
        use std::time::Instant;

        let mut stream = std::net::TcpStream::connect(address).unwrap();
        let mut block = Vec::new();
        let mut encoder = Encoder::new();
        for (name, value) in [
            (":method", "GET"),
            (":path", "/"),
            (":scheme", "https"),
            (":authority", "example.com"),
        ] {
            encoder.encode_header(&mut block, name, value);
        }
        let (first, rest) = block.split_at(block.len() / 2);
        let mut wire = crate::conn::PREFACE.to_vec();
        frame::write_settings(&mut wire, &[]);
        frame::write_frame(
            &mut wire,
            frame::kind::HEADERS,
            frame::flags::END_STREAM,
            1,
            first,
        );
        if continuation_gap.is_none() {
            frame::write_frame(
                &mut wire,
                frame::kind::CONTINUATION,
                frame::flags::END_HEADERS,
                1,
                rest,
            );
        }
        stream.write_all(&wire).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_millis(5)))
            .unwrap();

        let started = Instant::now();
        let mut last_continuation = Instant::now();
        let (mut seen, mut at) = (Vec::new(), 0usize);
        let (mut eof_at, mut goaway, mut responded) = (None, None, false);
        let mut buf = [0u8; 4096];
        while started.elapsed() < Duration::from_secs(3) {
            match stream.read(&mut buf) {
                Ok(0) => {
                    eof_at = Some(started.elapsed());
                    break;
                }
                Ok(n) => seen.extend_from_slice(&buf[..n]),
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::TimedOut => {}
                Err(_) => break,
            }
            while let Some(header) = seen.get(at..at + 9) {
                let len = u32::from_be_bytes([0, header[0], header[1], header[2]]) as usize;
                let Some(payload) = seen.get(at + 9..at + 9 + len) else {
                    break;
                };
                let sid = u32::from_be_bytes(header[5..9].try_into().unwrap());
                match header[3] {
                    frame::kind::HEADERS if sid == 1 => responded = true,
                    frame::kind::GOAWAY => {
                        goaway = Some(u32::from_be_bytes(payload[4..8].try_into().unwrap()));
                    }
                    _ => {}
                }
                at += 9 + len;
            }
            if responded && continuation_gap.is_none() {
                break;
            }
            if let Some(gap) = continuation_gap
                && last_continuation.elapsed() >= gap
            {
                let mut empty = Vec::new();
                frame::write_frame(&mut empty, frame::kind::CONTINUATION, 0, 1, &[]);
                if stream.write_all(&empty).is_err() {
                    break;
                }
                last_continuation = Instant::now();
            }
        }
        (eof_at, goaway, responded)
    }

    fn header_block_server(std_listener: std::net::TcpListener) -> std::io::Result<()> {
        let mut runtime = monoio::RuntimeBuilder::<monoio::IoUringDriver>::new()
            .enable_timer()
            .build()
            .unwrap();
        runtime.block_on(async move {
            let listener = monoio::net::TcpListener::from_std(std_listener).unwrap();
            let (stream, _) = listener.accept().await.unwrap();
            let config = Config {
                conn_idle_timeout: None,
                frame_read_timeout: Some(Duration::from_millis(150)),
                ..Config::default()
            };
            serve_local_with_prefix(
                stream,
                Vec::new(),
                |_| std::future::ready(hj_core::text_response(http::StatusCode::OK, "ok")),
                config,
                None,
            )
            .await
        })
    }

    /// Regression (#1012): a header block kept open by periodic empty CONTINUATION frames
    /// gets one absolute `frame_read_timeout` deadline. Every frame is complete (so the
    /// partial-frame deadline never runs) and the idle timeout is disabled, so only the
    /// header-block deadline can close the connection.
    #[test]
    fn monoio_unfinished_header_block_deadline_closes_continuation_trickle() {
        let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = std_listener.local_addr().unwrap();
        std_listener.set_nonblocking(true).unwrap();
        let server = std::thread::spawn(move || header_block_server(std_listener));
        let (eof_at, goaway, responded) =
            header_block_client(address, Some(Duration::from_millis(30)));
        assert!(server.join().unwrap().is_ok());
        assert!(!responded, "the unfinished block must never be dispatched");
        assert_eq!(goaway, Some(error_code::PROTOCOL_ERROR));
        let eof = eof_at.expect("server must close while CONTINUATIONs keep arriving");
        assert!(
            eof < Duration::from_millis(1500),
            "CONTINUATION frames must not extend the header-block deadline (closed after {eof:?})"
        );
    }

    /// Control for #1012: HEADERS + CONTINUATION arriving in one burst is served.
    #[test]
    fn monoio_header_block_completed_in_one_burst_is_served() {
        let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = std_listener.local_addr().unwrap();
        std_listener.set_nonblocking(true).unwrap();
        let server = std::thread::spawn(move || header_block_server(std_listener));
        let (_, goaway, responded) = header_block_client(address, None);
        assert!(responded, "a completed header block must be served");
        assert_eq!(goaway, None);
        assert!(server.join().unwrap().is_ok());
    }

    /// A client that leaves a header block open must not hold a restart for the whole
    /// `frame_read_timeout`, and must not cost another request its answer.
    #[test]
    fn shutdown_does_not_wait_for_an_unfinished_header_block() {
        use std::io::{Read, Write};
        use std::time::Instant;

        for other_request in [false, true] {
            let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let address = std_listener.local_addr().unwrap();
            std_listener.set_nonblocking(true).unwrap();
            let shutdown = tokio_util::sync::CancellationToken::new();
            let stop = shutdown.clone();
            let server = std::thread::spawn(move || {
                let mut runtime = monoio::RuntimeBuilder::<monoio::IoUringDriver>::new()
                    .enable_timer()
                    .build()
                    .unwrap();
                runtime.block_on(async move {
                    let listener = monoio::net::TcpListener::from_std(std_listener).unwrap();
                    let (stream, _) = listener.accept().await.unwrap();
                    let config = Config {
                        conn_idle_timeout: None,
                        frame_read_timeout: Some(Duration::from_secs(15)),
                        ..Config::default()
                    };
                    let handler = |_| async {
                        monoio::time::sleep(SHUTDOWN_HEADER_BLOCK_GRACE * 3).await;
                        hj_core::text_response(http::StatusCode::OK, "slow-done")
                    };
                    serve_local_with_prefix(stream, Vec::new(), handler, config, Some(shutdown))
                        .await
                })
            });

            let mut block = Vec::new();
            let mut encoder = Encoder::new();
            for (name, value) in [
                (":method", "GET"),
                (":path", "/"),
                (":scheme", "https"),
                (":authority", "example.com"),
            ] {
                encoder.encode_header(&mut block, name, value);
            }
            let mut wire = crate::conn::PREFACE.to_vec();
            frame::write_settings(&mut wire, &[]);
            let mut get = |sid, flags| {
                frame::write_frame(&mut wire, frame::kind::HEADERS, flags, sid, &block);
            };
            if other_request {
                get(1, frame::flags::END_STREAM | frame::flags::END_HEADERS);
            }
            get(3, frame::flags::END_STREAM);
            let mut stream = std::net::TcpStream::connect(address).unwrap();
            stream.write_all(&wire).unwrap();
            // The server has read everything once it has acknowledged the SETTINGS.
            let ack = [
                0,
                0,
                0,
                frame::kind::SETTINGS,
                frame::flags::ACK,
                0,
                0,
                0,
                0,
            ];
            let mut seen = Vec::new();
            while !seen.ends_with(&ack) {
                let mut byte = [0];
                stream.read_exact(&mut byte).unwrap();
                seen.push(byte[0]);
            }
            let stopped = Instant::now();
            stop.cancel();
            stream.read_to_end(&mut seen).unwrap();
            let took = stopped.elapsed();
            assert!(server.join().unwrap().is_ok());
            assert!(took < Duration::from_secs(8), "closed after {took:?}");
            let answered = seen.windows(9).any(|bytes| bytes == b"slow-done");
            assert_eq!(answered, other_request);
        }
    }

    /// A header block opened *after* the stop signal — either on a refused new stream or as
    /// trailers on an already-open upload — must also get only `SHUTDOWN_HEADER_BLOCK_GRACE`,
    /// not the full `frame_read_timeout`, while a running request still finishes.
    #[test]
    fn shutdown_does_not_wait_for_a_header_block_opened_after_stop() {
        use std::io::{Read, Write};
        use std::time::Instant;

        for trailers in [false, true] {
            let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let address = std_listener.local_addr().unwrap();
            std_listener.set_nonblocking(true).unwrap();
            let shutdown = tokio_util::sync::CancellationToken::new();
            let stop = shutdown.clone();
            let server = std::thread::spawn(move || {
                let mut runtime = monoio::RuntimeBuilder::<monoio::IoUringDriver>::new()
                    .enable_timer()
                    .build()
                    .unwrap();
                runtime.block_on(async move {
                    let listener = monoio::net::TcpListener::from_std(std_listener).unwrap();
                    let (stream, _) = listener.accept().await.unwrap();
                    let config = Config {
                        conn_idle_timeout: None,
                        frame_read_timeout: Some(Duration::from_secs(5)),
                        ..Config::default()
                    };
                    let handler = |_| async {
                        monoio::time::sleep(SHUTDOWN_HEADER_BLOCK_GRACE * 3).await;
                        hj_core::text_response(http::StatusCode::OK, "slow-done")
                    };
                    serve_local_with_prefix(stream, Vec::new(), handler, config, Some(shutdown))
                        .await
                })
            });

            let encode = |fields: &[(&str, &str)]| {
                let mut block = Vec::new();
                let mut encoder = Encoder::new();
                for (name, value) in fields {
                    encoder.encode_header(&mut block, name, value);
                }
                block
            };
            let get_block = encode(&[
                (":method", "GET"),
                (":path", "/"),
                (":scheme", "https"),
                (":authority", "example.com"),
            ]);
            let post_block = encode(&[
                (":method", "POST"),
                (":path", "/"),
                (":scheme", "https"),
                (":authority", "example.com"),
            ]);
            let trailer_block = encode(&[("x-trailer", "1")]);

            let mut wire = crate::conn::PREFACE.to_vec();
            frame::write_settings(&mut wire, &[]);
            frame::write_frame(
                &mut wire,
                frame::kind::HEADERS,
                frame::flags::END_STREAM | frame::flags::END_HEADERS,
                1,
                &get_block,
            );
            if trailers {
                frame::write_frame(
                    &mut wire,
                    frame::kind::HEADERS,
                    frame::flags::END_HEADERS,
                    3,
                    &post_block,
                );
                frame::write_frame(&mut wire, frame::kind::DATA, 0, 3, b"a");
            }

            let mut stream = std::net::TcpStream::connect(address).unwrap();
            stream.write_all(&wire).unwrap();

            // Wait for SETTINGS ACK, then cancel shutdown and wait for the shutdown GOAWAY
            // so `shutdown_drain` is definitely active before the second header block opens.
            let mut seen = Vec::new();
            let mut read_until = |pred: &dyn Fn(&[u8]) -> bool| {
                while !pred(&seen) {
                    let mut byte = [0];
                    stream.read_exact(&mut byte).unwrap();
                    seen.push(byte[0]);
                }
            };
            let ack = [
                0,
                0,
                0,
                frame::kind::SETTINGS,
                frame::flags::ACK,
                0,
                0,
                0,
                0,
            ];
            read_until(&|buf| buf.ends_with(&ack));
            let stopped = Instant::now();
            stop.cancel();
            let has_goaway = |buf: &[u8]| {
                let mut pos = 0;
                while let Some(hdr) = FrameHeader::parse(&buf[pos..]) {
                    let total = FrameHeader::LEN + hdr.length as usize;
                    if buf.len() - pos < total {
                        break;
                    }
                    if hdr.kind == frame::kind::GOAWAY {
                        return true;
                    }
                    pos += total;
                }
                false
            };
            read_until(&has_goaway);

            // Open an unfinished header block after shutdown has begun.
            let mut late = Vec::new();
            if trailers {
                frame::write_frame(
                    &mut late,
                    frame::kind::HEADERS,
                    frame::flags::END_STREAM,
                    3,
                    &trailer_block,
                );
            } else {
                frame::write_frame(
                    &mut late,
                    frame::kind::HEADERS,
                    frame::flags::END_STREAM,
                    3,
                    &get_block,
                );
            }
            stream.write_all(&late).unwrap();
            stream.read_to_end(&mut seen).unwrap();
            let took = stopped.elapsed();
            assert!(server.join().unwrap().is_ok());
            assert!(
                took < Duration::from_secs(2),
                "trailers={trailers}: closed after {took:?}"
            );
            assert!(
                seen.windows(9).any(|bytes| bytes == b"slow-done"),
                "trailers={trailers}: running stream 1 must still be answered"
            );
        }
    }

    /// When shutdown cuts short an unfinished header block, the final GOAWAY must use
    /// `NO_ERROR` (not `PROTOCOL_ERROR`) and report a `last_stream_id` that excludes the
    /// never-dispatched stream while preserving streams that were already dispatched.
    #[test]
    fn shutdown_ending_an_unfinished_header_block_sends_no_error_below_the_unfinished_stream() {
        use std::io::{Read, Write};

        // (dispatched_sids, open_sid, trickle_continuations, expected_final_last_sid)
        let cases: &[(&[u32], u32, bool, u32)] = &[
            (&[], 1, false, 0),
            (&[1], 3, false, 1),
            (&[1, 3], 5, false, 3),
            (&[1], 3, true, 1),
        ];

        for &(dispatched, open_sid, trickle, expected_last) in cases {
            let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let address = std_listener.local_addr().unwrap();
            std_listener.set_nonblocking(true).unwrap();
            let shutdown = tokio_util::sync::CancellationToken::new();
            let stop = shutdown.clone();
            let server = std::thread::spawn(move || {
                let mut runtime = monoio::RuntimeBuilder::<monoio::IoUringDriver>::new()
                    .enable_timer()
                    .build()
                    .unwrap();
                runtime.block_on(async move {
                    let listener = monoio::net::TcpListener::from_std(std_listener).unwrap();
                    let (stream, _) = listener.accept().await.unwrap();
                    let config = Config {
                        conn_idle_timeout: None,
                        frame_read_timeout: Some(Duration::from_secs(15)),
                        ..Config::default()
                    };
                    let handler = |req: Request| async move {
                        if req.uri().path() == "/slow" {
                            monoio::time::sleep(SHUTDOWN_HEADER_BLOCK_GRACE * 3).await;
                        }
                        hj_core::text_response(http::StatusCode::OK, "ok")
                    };
                    serve_local_with_prefix(stream, Vec::new(), handler, config, Some(shutdown))
                        .await
                })
            });

            let encode = |path: &str| {
                let mut block = Vec::new();
                let mut encoder = Encoder::new();
                for (name, value) in [
                    (":method", "GET"),
                    (":path", path),
                    (":scheme", "https"),
                    (":authority", "example.com"),
                ] {
                    encoder.encode_header(&mut block, name, value);
                }
                block
            };
            let slow_block = encode("/slow");
            let fast_block = encode("/fast");

            let mut wire = crate::conn::PREFACE.to_vec();
            frame::write_settings(&mut wire, &[]);
            for &sid in dispatched {
                let block = if sid == 1 { &slow_block } else { &fast_block };
                frame::write_frame(
                    &mut wire,
                    frame::kind::HEADERS,
                    frame::flags::END_STREAM | frame::flags::END_HEADERS,
                    sid,
                    block,
                );
            }
            // Open an unfinished header block (missing END_HEADERS) on `open_sid`.
            frame::write_frame(
                &mut wire,
                frame::kind::HEADERS,
                frame::flags::END_STREAM,
                open_sid,
                &fast_block,
            );

            let mut stream = std::net::TcpStream::connect(address).unwrap();
            stream.write_all(&wire).unwrap();

            let ack = [
                0,
                0,
                0,
                frame::kind::SETTINGS,
                frame::flags::ACK,
                0,
                0,
                0,
                0,
            ];
            let mut seen = Vec::new();
            while !seen.ends_with(&ack) {
                let mut byte = [0];
                stream.read_exact(&mut byte).unwrap();
                seen.push(byte[0]);
            }
            stop.cancel();
            if trickle {
                // Keep sending empty CONTINUATION frames to exercise the inline check path.
                let mut writer = stream.try_clone().unwrap();
                let _ = std::thread::spawn(move || {
                    let mut cont = Vec::new();
                    frame::write_frame(&mut cont, frame::kind::CONTINUATION, 0, open_sid, &[]);
                    for _ in 0..40 {
                        if writer.write_all(&cont).is_err() {
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(15));
                    }
                });
            }
            stream.read_to_end(&mut seen).unwrap();
            assert!(server.join().unwrap().is_ok());

            let mut goaways = Vec::new();
            let mut pos = 0;
            while let Some(hdr) = FrameHeader::parse(&seen[pos..]) {
                let total = FrameHeader::LEN + hdr.length as usize;
                assert!(seen.len() - pos >= total);
                if hdr.kind == frame::kind::GOAWAY {
                    let body = &seen[pos + FrameHeader::LEN..pos + total];
                    let last_sid =
                        u32::from_be_bytes([body[0], body[1], body[2], body[3]]) & 0x7fff_ffff;
                    let code = u32::from_be_bytes([body[4], body[5], body[6], body[7]]);
                    goaways.push((last_sid, code));
                }
                pos += total;
            }
            assert!(
                !goaways.is_empty(),
                "case {dispatched:?}/{open_sid}: expected at least one GOAWAY"
            );
            for &(last_sid, code) in &goaways {
                assert_eq!(
                    code,
                    error_code::NO_ERROR,
                    "case {dispatched:?}/{open_sid}/trickle={trickle}: unexpected error code in {goaways:?}"
                );
                assert!(
                    last_sid <= open_sid,
                    "case {dispatched:?}/{open_sid}: last_sid {last_sid} exceeded {open_sid}"
                );
            }
            // Monotonically non-increasing last_stream_id (RFC 9113 §6.8).
            for pair in goaways.windows(2) {
                assert!(
                    pair[1].0 <= pair[0].0,
                    "GOAWAY last_stream_id increased: {goaways:?}"
                );
            }
            let &(final_last, final_code) = goaways.last().unwrap();
            assert_eq!(
                (final_last, final_code),
                (expected_last, error_code::NO_ERROR),
                "case {dispatched:?}/{open_sid}/trickle={trickle}: goaways={goaways:?}"
            );
        }
    }

    /// Regression (c03e287 parity): the connection loop must enforce
    /// `request_body_timeout` — headers complete but the promised request body
    /// never arrives → RST_STREAM(CANCEL) on that stream. The idle timeout is
    /// DISABLED here so only the body deadline can act.
    #[derive(Clone, Copy, PartialEq)]
    enum Credit {
        /// Never grant stream credit.
        Withhold,
        /// Grant plenty of credit once.
        Grant,
        /// One byte of credit on stream 1 every 100 ms.
        Trickle,
        /// Starve streams 1-7 while downloading a fresh, fully granted request every
        /// 100 ms, so the CONNECTION keeps making progress.
        ProgressElsewhere,
    }

    #[derive(Default)]
    struct StallReport {
        resets: std::collections::HashMap<u32, u32>,
        data: std::collections::HashMap<u32, usize>,
        goaway: Option<u32>,
        all_starved_reset_at: Option<Duration>,
    }

    /// Client side of the send-stall tests: open with INITIAL_WINDOW_SIZE=0, issue GETs on
    /// streams 1-7, PING every 50 ms (so the idle timer never fires) and apply `credit`.
    fn send_stall_client(address: std::net::SocketAddr, credit: Credit) -> StallReport {
        use std::io::{Read, Write};
        use std::time::Instant;

        let starved = [1u32, 3, 5, 7];
        let mut stream = std::net::TcpStream::connect(address).unwrap();
        let mut enc = Encoder::new();
        let mut get = |sid: u32, wire: &mut Vec<u8>| {
            let mut block = Vec::new();
            enc.encode_header(&mut block, ":method", "GET");
            enc.encode_header(&mut block, ":path", "/big");
            enc.encode_header(&mut block, ":scheme", "https");
            enc.encode_header(&mut block, ":authority", "example.com");
            frame::write_frame(
                wire,
                frame::kind::HEADERS,
                frame::flags::END_HEADERS | frame::flags::END_STREAM,
                sid,
                &block,
            );
        };
        let mut wire = crate::conn::PREFACE.to_vec();
        frame::write_settings(&mut wire, &[(settings::INITIAL_WINDOW_SIZE, 0)]);
        for sid in starved {
            get(sid, &mut wire);
        }
        stream.write_all(&wire).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_millis(20)))
            .unwrap();

        let started = Instant::now();
        let run_for = Duration::from_millis(if credit == Credit::Grant { 900 } else { 2500 });
        let mut report = StallReport::default();
        let (mut seen, mut at) = (Vec::new(), 0usize);
        let (mut last_ping, mut last_tick) = (Instant::now(), Instant::now());
        let mut granted = false;
        let mut next_sid = 9u32;
        let mut buf = [0u8; 16384];
        while started.elapsed() < run_for {
            match stream.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => seen.extend_from_slice(&buf[..n]),
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::TimedOut => {}
                Err(_) => break,
            }
            while let Some(header) = seen.get(at..at + 9) {
                let len = u32::from_be_bytes([0, header[0], header[1], header[2]]) as usize;
                let Some(payload) = seen.get(at + 9..at + 9 + len) else {
                    break;
                };
                let (kind, sid) = (
                    header[3],
                    u32::from_be_bytes(header[5..9].try_into().unwrap()),
                );
                match kind {
                    frame::kind::DATA => *report.data.entry(sid).or_default() += len,
                    frame::kind::RST_STREAM => {
                        report
                            .resets
                            .insert(sid, u32::from_be_bytes(payload[..4].try_into().unwrap()));
                    }
                    frame::kind::GOAWAY => {
                        report.goaway = Some(u32::from_be_bytes(payload[4..8].try_into().unwrap()));
                    }
                    _ => {}
                }
                at += 9 + len;
            }
            if report.all_starved_reset_at.is_none()
                && starved.iter().all(|sid| report.resets.contains_key(sid))
            {
                report.all_starved_reset_at = Some(started.elapsed());
            }
            let mut send = Vec::new();
            if last_ping.elapsed() >= Duration::from_millis(50) {
                frame::write_frame(&mut send, frame::kind::PING, 0, 0, &[0u8; 8]);
                last_ping = Instant::now();
            }
            let tick = last_tick.elapsed() >= Duration::from_millis(100);
            match credit {
                Credit::Grant if !granted && started.elapsed() > Duration::from_millis(100) => {
                    for sid in [0u32, 1, 3, 5, 7] {
                        frame::write_window_update(&mut send, sid, 1 << 20);
                    }
                    granted = true;
                }
                Credit::Trickle if tick => {
                    frame::write_window_update(&mut send, 0, 1);
                    frame::write_window_update(&mut send, 1, 1);
                    last_tick = Instant::now();
                }
                Credit::ProgressElsewhere if tick => {
                    get(next_sid, &mut send);
                    frame::write_window_update(&mut send, 0, 64 * 1024);
                    frame::write_window_update(&mut send, next_sid, 64 * 1024);
                    next_sid += 2;
                    last_tick = Instant::now();
                }
                _ => {}
            }
            if !send.is_empty() && stream.write_all(&send).is_err() {
                break;
            }
        }
        report
    }

    fn send_stall_server(std_listener: std::net::TcpListener) {
        let mut runtime = monoio::RuntimeBuilder::<monoio::IoUringDriver>::new()
            .enable_timer()
            .build()
            .unwrap();
        runtime.block_on(async move {
            let listener = monoio::net::TcpListener::from_std(std_listener).unwrap();
            let (stream, _) = listener.accept().await.unwrap();
            let config = Config {
                conn_idle_timeout: Some(Duration::from_secs(10)),
                send_stall_timeout: Some(Duration::from_millis(300)),
                ..Config::default()
            };
            let _ = serve_local_with_prefix(
                stream,
                Vec::new(),
                |_| {
                    std::future::ready(Response::new(hj_core::Body::Full(Bytes::from(vec![
                        b'x';
                        64 * 1024
                    ]))))
                },
                config,
                None,
            )
            .await;
        });
    }

    fn run_send_stall(credit: Credit) -> StallReport {
        let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = std_listener.local_addr().unwrap();
        std_listener.set_nonblocking(true).unwrap();
        std::thread::spawn(move || send_stall_server(std_listener));
        send_stall_client(address, credit)
    }

    fn assert_starved_streams_reset(report: &StallReport, mode: &str) {
        for sid in [1u32, 3, 5, 7] {
            assert_eq!(
                report.resets.get(&sid),
                Some(&frame::error_code::CANCEL),
                "{mode}: stream {sid} must be reset with CANCEL"
            );
        }
        let at = report.all_starved_reset_at.unwrap();
        assert!(
            at < Duration::from_millis(1500),
            "{mode}: reset after {at:?}"
        );
        assert_eq!(
            report.goaway, None,
            "{mode}: only the starved responses are reset"
        );
    }

    /// More request heads than one turn processes, all in one write: the turn
    /// flushes and resumes on the buffered rest without waiting for new input.
    #[test]
    fn monoio_heads_past_the_turn_limit_are_all_answered() {
        use std::io::{Read, Write};
        let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = std_listener.local_addr().unwrap();
        std_listener.set_nonblocking(true).unwrap();
        std::thread::spawn(move || {
            let mut runtime = monoio::RuntimeBuilder::<monoio::IoUringDriver>::new()
                .enable_timer()
                .build()
                .unwrap();
            runtime.block_on(async move {
                let listener = monoio::net::TcpListener::from_std(std_listener).unwrap();
                let (stream, _) = listener.accept().await.unwrap();
                let config = Config {
                    conn_idle_timeout: Some(Duration::from_secs(5)),
                    ..Config::default()
                };
                let _ = serve_local_with_prefix(
                    stream,
                    Vec::new(),
                    |_| {
                        std::future::ready(Response::new(hj_core::Body::Full(Bytes::from_static(
                            b"ok",
                        ))))
                    },
                    config,
                    None,
                )
                .await;
            });
        });
        let count = 3 * MAX_HEADS_PER_TURN as u32;
        let mut stream = std::net::TcpStream::connect(address).unwrap();
        let mut enc = Encoder::new();
        let mut wire = crate::conn::PREFACE.to_vec();
        frame::write_settings(&mut wire, &[]);
        for i in 0..count {
            let mut block = Vec::new();
            enc.encode_header(&mut block, ":method", "GET");
            enc.encode_header(&mut block, ":path", "/");
            enc.encode_header(&mut block, ":scheme", "https");
            enc.encode_header(&mut block, ":authority", "example.com");
            frame::write_frame(
                &mut wire,
                frame::kind::HEADERS,
                frame::flags::END_HEADERS | frame::flags::END_STREAM,
                2 * i + 1,
                &block,
            );
        }
        stream.write_all(&wire).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let mut seen = Vec::new();
        let mut answered = std::collections::HashSet::new();
        let mut at = 0usize;
        let mut buf = [0u8; 65536];
        while answered.len() < count as usize {
            let n = match stream.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => n,
            };
            seen.extend_from_slice(&buf[..n]);
            while let Some(header) = seen.get(at..at + 9) {
                let len = u32::from_be_bytes([0, header[0], header[1], header[2]]) as usize;
                if seen.len() < at + 9 + len {
                    break;
                }
                let sid = u32::from_be_bytes(header[5..9].try_into().unwrap()) & 0x7fff_ffff;
                if header[3] == frame::kind::HEADERS {
                    answered.insert(sid);
                }
                at += 9 + len;
            }
        }
        assert_eq!(answered.len(), count as usize, "every request is answered");
    }

    /// A reader that grants wide windows but drains nothing (PINGs keep the idle
    /// timer away) blocks the steady-state flush on the socket: the flush's own
    /// send-progress deadline must end the connection.
    #[test]
    fn monoio_blocked_flush_with_wide_windows_closes_the_connection() {
        use std::io::Write;
        use std::time::Instant;
        let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = std_listener.local_addr().unwrap();
        std_listener.set_nonblocking(true).unwrap();
        std::thread::spawn(move || {
            let mut runtime = monoio::RuntimeBuilder::<monoio::IoUringDriver>::new()
                .enable_timer()
                .build()
                .unwrap();
            runtime.block_on(async move {
                let listener = monoio::net::TcpListener::from_std(std_listener).unwrap();
                let (stream, _) = listener.accept().await.unwrap();
                let config = Config {
                    conn_idle_timeout: Some(Duration::from_secs(30)),
                    send_stall_timeout: Some(Duration::from_millis(100)),
                    ..Config::default()
                };
                let _ = serve_local_with_prefix(
                    stream,
                    Vec::new(),
                    |_| {
                        std::future::ready(Response::new(hj_core::Body::Full(Bytes::from(
                            vec![b'x'; 8 << 20],
                        ))))
                    },
                    config,
                    None,
                )
                .await;
            });
        });
        let mut stream = std::net::TcpStream::connect(address).unwrap();
        let mut enc = Encoder::new();
        let mut wire = crate::conn::PREFACE.to_vec();
        frame::write_settings(&mut wire, &[(settings::INITIAL_WINDOW_SIZE, 0x7fff_ffff)]);
        frame::write_window_update(&mut wire, 0, 0x7fff_0000);
        for sid in [1u32, 3, 5, 7] {
            let mut block = Vec::new();
            enc.encode_header(&mut block, ":method", "GET");
            enc.encode_header(&mut block, ":path", "/big");
            enc.encode_header(&mut block, ":scheme", "https");
            enc.encode_header(&mut block, ":authority", "example.com");
            frame::write_frame(
                &mut wire,
                frame::kind::HEADERS,
                frame::flags::END_HEADERS | frame::flags::END_STREAM,
                sid,
                &block,
            );
        }
        stream.write_all(&wire).unwrap();
        let started = Instant::now();
        let mut closed_at = None;
        while started.elapsed() < Duration::from_secs(20) {
            std::thread::sleep(Duration::from_millis(50));
            let mut ping = Vec::new();
            frame::write_frame(&mut ping, frame::kind::PING, 0, 0, &[0u8; 8]);
            if stream.write_all(&ping).is_err() {
                closed_at = Some(started.elapsed());
                break;
            }
        }
        let closed_at = closed_at.expect("a never-draining reader kept the connection");
        assert!(
            closed_at < Duration::from_secs(15),
            "closed after {closed_at:?}"
        );
    }

    /// Regression (#599): a reader that withholds flow-control credit (while keeping the
    /// connection alive with PINGs) can no longer pin finished responses indefinitely.
    #[test]
    fn monoio_send_stall_resets_responses_of_a_credit_withholding_reader() {
        let before = send_stall_resets();
        let report = run_send_stall(Credit::Withhold);
        assert_starved_streams_reset(&report, "withhold");
        assert!(report.data.is_empty(), "no credit, no DATA");
        assert!(send_stall_resets() >= before + 4);
    }

    /// A reader granting a byte at a time does not restart a response's clock: it only
    /// restarts after `SEND_STALL_MIN_PROGRESS` bytes of that response's own progress.
    #[test]
    fn monoio_send_stall_resets_a_trickled_response() {
        let report = run_send_stall(Credit::Trickle);
        assert_starved_streams_reset(&report, "trickle");
        let trickled = report.data.get(&1).copied().unwrap_or(0);
        assert!(trickled > 0, "the trickle delivered some bytes");
        assert!((trickled as u64) < send::SEND_STALL_MIN_PROGRESS);
    }

    /// Progress on OTHER streams cannot keep a starved response alive: each response is
    /// judged on its own delivery.
    #[test]
    fn monoio_send_stall_judges_each_response_on_its_own_progress() {
        let report = run_send_stall(Credit::ProgressElsewhere);
        assert_starved_streams_reset(&report, "progress elsewhere");
        let elsewhere: usize = report
            .data
            .iter()
            .filter(|(sid, _)| **sid >= 9)
            .map(|(_, n)| n)
            .sum();
        assert!(
            elsewhere >= 64 * 1024,
            "the connection kept making progress"
        );
        assert!(
            report.resets.keys().all(|sid| *sid < 9),
            "fully granted responses are never reset: {:?}",
            report.resets
        );
    }

    /// Control: a reader that grants credit receives every body and nothing is reset.
    #[test]
    fn monoio_send_stall_spares_a_reader_that_grants_credit() {
        let report = run_send_stall(Credit::Grant);
        assert!(report.resets.is_empty(), "{:?}", report.resets);
        for sid in [1u32, 3, 5, 7] {
            assert_eq!(report.data.get(&sid), Some(&(64 * 1024)), "stream {sid}");
        }
    }

    #[test]
    fn monoio_body_deadline_resets_withheld_request_body() {
        use std::io::{Read, Write};
        use std::time::Instant;

        let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = std_listener.local_addr().unwrap();
        std_listener.set_nonblocking(true).unwrap();

        let client = std::thread::spawn(move || {
            let mut stream = std::net::TcpStream::connect(address).unwrap();
            let wire = body_budget_request_wire(false);
            stream.write_all(&wire).unwrap();

            // Wait for the RST_STREAM(CANCEL) on stream 1.
            let started = Instant::now();
            let mut seen = Vec::new();
            stream
                .set_read_timeout(Some(Duration::from_millis(5)))
                .unwrap();
            let mut buf = [0u8; 4096];
            let rst_at: Option<Duration> = loop {
                if started.elapsed() > Duration::from_secs(3) {
                    break None;
                }
                match stream.read(&mut buf) {
                    Ok(0) => break None,
                    Ok(n) => {
                        seen.extend_from_slice(&buf[..n]);
                        let hit = seen.windows(9).any(|w| {
                            w[3] == frame::kind::RST_STREAM
                                && u32::from_be_bytes([w[5], w[6], w[7], w[8]]) == 1
                        });
                        if hit {
                            break Some(started.elapsed());
                        }
                    }
                    Err(e)
                        if e.kind() == std::io::ErrorKind::WouldBlock
                            || e.kind() == std::io::ErrorKind::TimedOut => {}
                    Err(_) => break None,
                }
            };
            drop(stream);
            rst_at
        });

        let mut runtime = monoio::RuntimeBuilder::<monoio::IoUringDriver>::new()
            .enable_timer()
            .build()
            .unwrap();
        let result = runtime.block_on(async move {
            let listener = monoio::net::TcpListener::from_std(std_listener).unwrap();
            let (stream, _) = listener.accept().await.unwrap();
            let config = Config {
                conn_idle_timeout: None,
                request_body_timeout: Some(Duration::from_millis(200)),
                ..Config::default()
            };
            serve_local_with_prefix(
                stream,
                Vec::new(),
                |_| {
                    std::future::ready(hj_core::text_response(
                        http::StatusCode::OK,
                        "unexpected request",
                    ))
                },
                config,
                None,
            )
            .await
        });

        let rst_at = client.join().unwrap();
        assert!(result.is_ok(), "the connection should close cleanly on EOF");
        let rst = rst_at.expect("an incomplete request body must be reset by the deadline");
        assert!(
            rst < Duration::from_secs(2),
            "the body deadline must RST the stream promptly (took {rst:?})"
        );
    }

    /// (#1035) How stream 1 of a paced upload ended, and when (from its HEADERS).
    #[derive(Debug)]
    enum PacedEnd {
        /// The response completed with this body.
        Answered(Vec<u8>, Duration),
        /// RST_STREAM with this code.
        Reset(u32, Duration),
        /// The connection closed with neither.
        Closed,
    }

    /// (#1035) POSTs `chunks` DATA frames of `chunk` bytes on stream 1, one every `gap`,
    /// to a monoio connection whose request-body timeout is 1 s and ceiling `ceiling`.
    /// The handler answers with the body length it received.
    fn paced_h2_upload(ceiling: Duration, chunk: usize, chunks: usize, gap: Duration) -> PacedEnd {
        use std::io::{Read, Write};
        use std::time::Instant;

        let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = std_listener.local_addr().unwrap();
        std_listener.set_nonblocking(true).unwrap();
        std::thread::spawn(move || {
            let mut runtime = monoio::RuntimeBuilder::<monoio::IoUringDriver>::new()
                .enable_timer()
                .build()
                .unwrap();
            runtime.block_on(async move {
                let listener = monoio::net::TcpListener::from_std(std_listener).unwrap();
                let (stream, _) = listener.accept().await.unwrap();
                let config = Config {
                    conn_idle_timeout: None,
                    request_body_timeout: Some(Duration::from_secs(1)),
                    request_body_ceiling: ceiling,
                    ..Config::default()
                };
                let _ = serve_local_with_prefix(
                    stream,
                    Vec::new(),
                    |req: Request| async move {
                        let body = http_body_util::BodyExt::collect(req.into_body())
                            .await
                            .unwrap()
                            .to_bytes();
                        hj_core::text_response(http::StatusCode::OK, body.len().to_string())
                    },
                    config,
                    None,
                )
                .await;
            });
        });

        let mut stream = std::net::TcpStream::connect(address).unwrap();
        let mut wire = crate::conn::PREFACE.to_vec();
        frame::write_settings(&mut wire, &[]);
        let mut block = Vec::new();
        let mut encoder = Encoder::new();
        let length = (chunk * chunks).to_string();
        for (name, value) in [
            (":method", "POST"),
            (":path", "/upload"),
            (":scheme", "https"),
            (":authority", "example.com"),
            ("content-length", length.as_str()),
        ] {
            encoder.encode_header(&mut block, name, value);
        }
        frame::write_frame(
            &mut wire,
            frame::kind::HEADERS,
            frame::flags::END_HEADERS,
            1,
            &block,
        );
        stream.write_all(&wire).unwrap();
        let started = Instant::now();
        let mut writer = stream.try_clone().unwrap();
        std::thread::spawn(move || {
            for index in 0..chunks {
                let mut data = Vec::new();
                let flags = if index + 1 == chunks {
                    frame::flags::END_STREAM
                } else {
                    0
                };
                frame::write_frame(&mut data, frame::kind::DATA, flags, 1, &vec![b'x'; chunk]);
                if writer.write_all(&data).is_err() {
                    return;
                }
                if index + 1 < chunks {
                    std::thread::sleep(gap);
                }
            }
        });

        stream
            .set_read_timeout(Some(Duration::from_secs(20)))
            .unwrap();
        let mut seen = Vec::new();
        let mut body = Vec::new();
        let mut buf = [0u8; 16 * 1024];
        let end = 'read: loop {
            while seen.len() >= FrameHeader::LEN {
                let hdr = FrameHeader::parse(&seen).unwrap();
                let total = FrameHeader::LEN + hdr.length as usize;
                if seen.len() < total {
                    break;
                }
                let payload = seen[FrameHeader::LEN..total].to_vec();
                seen.drain(..total);
                if hdr.stream_id != 1 {
                    continue;
                }
                match hdr.kind {
                    frame::kind::RST_STREAM => {
                        let code = u32::from_be_bytes(payload[..4].try_into().unwrap());
                        break 'read PacedEnd::Reset(code, started.elapsed());
                    }
                    frame::kind::DATA => {
                        body.extend_from_slice(&payload);
                        if hdr.flags & frame::flags::END_STREAM != 0 {
                            break 'read PacedEnd::Answered(body, started.elapsed());
                        }
                    }
                    _ => {}
                }
            }
            match stream.read(&mut buf) {
                Ok(n) if n > 0 => seen.extend_from_slice(&buf[..n]),
                _ => break PacedEnd::Closed,
            }
        };
        // Ends the writer and the server's connection.
        let _ = stream.shutdown(std::net::Shutdown::Both);
        end
    }

    #[test]
    fn monoio_steady_upload_outlasting_the_body_timeout_is_answered() {
        // 16 KiB every 400 ms for 2.4 s: past twice the 1 s body timeout.
        match paced_h2_upload(
            hj_core::body_deadline::BODY_DEADLINE_CEILING,
            16 * 1024,
            7,
            Duration::from_millis(400),
        ) {
            PacedEnd::Answered(body, took) => {
                assert_eq!(body, b"114688");
                assert!(took > Duration::from_secs(2), "{took:?}");
            }
            other => panic!("a steady upload must not be reset: {other:?}"),
        }
    }

    #[test]
    fn monoio_trickled_upload_is_reset_at_the_body_timeout() {
        match paced_h2_upload(
            hj_core::body_deadline::BODY_DEADLINE_CEILING,
            1,
            100,
            Duration::from_millis(100),
        ) {
            PacedEnd::Reset(code, took) => {
                assert_eq!(code, frame::error_code::CANCEL);
                assert!(
                    took >= Duration::from_millis(950) && took < Duration::from_millis(1700),
                    "{took:?}"
                );
            }
            other => panic!("a trickle below the floor must be reset: {other:?}"),
        }
    }

    #[test]
    fn monoio_steady_upload_is_reset_at_the_body_ceiling() {
        let ceiling = Duration::from_millis(1500);
        match paced_h2_upload(ceiling, 16 * 1024, 10, Duration::from_millis(300)) {
            PacedEnd::Reset(code, took) => {
                assert_eq!(code, frame::error_code::CANCEL);
                assert!(
                    took >= ceiling - Duration::from_millis(50)
                        && took < ceiling + Duration::from_millis(700),
                    "{took:?}"
                );
            }
            other => panic!("progress must not outlast the ceiling: {other:?}"),
        }
    }

    /// Regression for the monoio-loop in-flight abandonment bug: once reads stop, the loop
    /// must keep running while `inflight` or `pulls` is non-empty so a slow handler's
    /// response is still delivered to a client that half-closed / GOAWAYed mid-request.
    /// The old monoio path had an unconditional `if !reading { break }` that closed first.
    #[test]
    fn should_close_drains_inflight_after_reads_stop() {
        // reading stopped, a handler still running -> must NOT close (the bug).
        assert!(!should_close(
            false, false, false, /*inflight*/ false, /*pulls*/ true, true, true
        ));
        // reading stopped, a streaming body still producing -> must NOT close.
        assert!(!should_close(
            false, false, false, true, /*pulls*/ false, true, true
        ));
        // reading stopped, nothing left to produce -> close (window-blocked outstreams
        // can't advance without reads, so they are intentionally ignored).
        assert!(should_close(
            false, false, false, true, true, /*outstreams*/ false, true
        ));
        assert!(should_close(false, false, false, true, true, true, true));
        // reading stopped between two batches of a response -> must NOT close (#1503).
        assert!(!should_close(
            false, false, /*send_again*/ true, true, true, false, true
        ));
        // still reading -> never close here (the select drives the next read).
        assert!(!should_close(true, false, false, true, true, true, true));
        // graceful drain keeps reading, so it only closes once EVERYTHING (incl.
        // outstreams) has drained.
        assert!(!should_close(
            true, true, false, true, true, /*outstreams*/ false, true
        ));
        assert!(should_close(true, true, false, true, true, true, true));
        // #695: a graceful drain waits for a request still uploading its body.
        assert!(!should_close(true, true, false, true, true, true, false));
    }

    struct DropPending {
        started: Arc<AtomicBool>,
        dropped: Arc<AtomicBool>,
    }

    impl Future for DropPending {
        type Output = Response;

        fn poll(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Self::Output> {
            self.started.store(true, Ordering::Release);
            std::task::Poll::Pending
        }
    }

    impl Drop for DropPending {
        fn drop(&mut self) {
            self.dropped.store(true, Ordering::Release);
        }
    }

    fn peer_settings_count(param: &str, bucket: &str) -> u64 {
        peer_settings_counts()
            .into_iter()
            .find(|(p, b, _)| *p == param && b == bucket)
            .map(|(_, _, n)| n)
            .unwrap_or_else(|| panic!("no bucket {param} {bucket}"))
    }

    #[test]
    fn peer_settings_buckets_are_inclusive_powers_of_two() {
        assert_eq!(peer_settings_bucket(&PEER_IWS_BOUNDS, 0), 0);
        assert_eq!(peer_settings_bucket(&PEER_IWS_BOUNDS, 65_535), 2);
        assert_eq!(peer_settings_bucket(&PEER_IWS_BOUNDS, 65_536), 2);
        assert_eq!(peer_settings_bucket(&PEER_IWS_BOUNDS, 65_537), 3);
        assert_eq!(
            peer_settings_bucket(&PEER_IWS_BOUNDS, i32::MAX as u64),
            PEER_IWS_BOUNDS.len() - 1
        );
        assert_eq!(peer_settings_bucket(&PEER_HTS_BOUNDS, 0), 0);
        assert_eq!(peer_settings_bucket(&PEER_HTS_BOUNDS, 4096), 5);
        assert_eq!(
            peer_settings_bucket(&PEER_HTS_BOUNDS, u32::MAX as u64),
            PEER_HTS_BOUNDS.len()
        );
        assert_eq!(
            peer_settings_bucket(&PEER_MFS_BOUNDS, (1 << 24) - 1),
            PEER_MFS_BOUNDS.len() - 1
        );
        let counts = peer_settings_counts();
        assert_eq!(
            counts.len(),
            PEER_IWS_BOUNDS.len() + PEER_HTS_BOUNDS.len() + PEER_MFS_BOUNDS.len() + 3
        );
        assert!(
            counts
                .iter()
                .any(|(p, b, _)| *p == "header_table_size" && b == ">65536")
        );
        assert!(
            counts
                .iter()
                .any(|(p, b, _)| *p == "initial_window_size" && b == "<=2147483648")
        );
    }

    /// Only a connection's FIRST SETTINGS frame is counted; a later one (and omitted
    /// parameters, which keep their defaults) must not add samples.
    #[test]
    fn first_peer_settings_frame_is_counted_once_per_connection() {
        use super::recv::process_frame;
        use crate::frame::kind;

        let service = |_req: Request| std::future::ready(Response::new(hj_core::Body::Empty));
        let mut streams = FxHashMap::default();
        let mut dec = Decoder::new(4096, 8192);
        let mut enc = Encoder::new();
        let mut out = OutQueue::default();
        let mut peer = PeerSettings::default();
        let mut recv = recv_for_header_test(0);
        let mut inflight: Inflight<std::future::Ready<Response>> = Inflight::new();
        let mut cancelled = FxHashSet::default();
        let mut inflight_sids: FxHashMap<u32, AbortHandle> = FxHashMap::default();
        let mut payload = Vec::new();
        for (id, value) in [
            (settings::INITIAL_WINDOW_SIZE, 999_999_999u32),
            (settings::MAX_FRAME_SIZE, 1 << 20),
        ] {
            payload.extend_from_slice(&id.to_be_bytes());
            payload.extend_from_slice(&value.to_be_bytes());
        }
        let iws_before = peer_settings_count("initial_window_size", "<=1073741824");
        let mfs_before = peer_settings_count("max_frame_size", "<=1048576");
        let hts_before = peer_settings_count("header_table_size", "<=4096");
        for _ in 0..3 {
            let outcome = process_frame(
                FrameHeader {
                    length: payload.len() as u32,
                    kind: kind::SETTINGS,
                    flags: 0,
                    stream_id: 0,
                },
                &payload,
                &mut streams,
                &mut dec,
                &mut enc,
                &mut out,
                &mut peer,
                &mut recv,
                0,
                true,
                &service,
                &mut inflight,
                &mut cancelled,
                &mut inflight_sids,
            );
            assert!(!matches!(outcome, FrameOutcome::StopReading));
        }
        assert!(peer.first_settings_recorded);
        assert_eq!(
            peer_settings_count("initial_window_size", "<=1073741824") - iws_before,
            1
        );
        assert!(peer_settings_count("max_frame_size", "<=1048576") > mfs_before);
        assert!(peer_settings_count("header_table_size", "<=4096") > hts_before);
    }

    #[tokio::test]
    async fn rst_stream_cancels_the_running_handler() {
        use super::recv::process_frame;
        use crate::frame::{flags, kind};

        let started = Arc::new(AtomicBool::new(false));
        let dropped = Arc::new(AtomicBool::new(false));
        let service = {
            let started = started.clone();
            let dropped = dropped.clone();
            move |_req: Request| DropPending {
                started: started.clone(),
                dropped: dropped.clone(),
            }
        };
        let mut streams = FxHashMap::default();
        let mut dec = Decoder::new(4096, 8192);
        let mut enc = Encoder::new();
        let mut out = OutQueue::default();
        let mut peer = PeerSettings::default();
        let mut recv = recv_for_header_test(0);
        let mut inflight: Inflight<DropPending> = Inflight::new();
        let mut cancelled = FxHashSet::default();
        let mut inflight_sids: FxHashMap<u32, AbortHandle> = FxHashMap::default();
        let headers = [0x82, 0x87, 0x84];

        let outcome = process_frame(
            FrameHeader {
                length: headers.len() as u32,
                kind: kind::HEADERS,
                flags: flags::END_HEADERS | flags::END_STREAM,
                stream_id: 1,
            },
            &headers,
            &mut streams,
            &mut dec,
            &mut enc,
            &mut out,
            &mut peer,
            &mut recv,
            0,
            true,
            &service,
            &mut inflight,
            &mut cancelled,
            &mut inflight_sids,
        );
        assert!(matches!(outcome, FrameOutcome::Continue));
        assert!(inflight_sids.contains_key(&1));

        let _ = futures_util::FutureExt::now_or_never(inflight.next());
        tokio::time::timeout(Duration::from_secs(1), async {
            while !started.load(Ordering::Acquire) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("handler must start before the reset");

        let outcome = process_frame(
            FrameHeader {
                length: 4,
                kind: kind::RST_STREAM,
                flags: 0,
                stream_id: 1,
            },
            &error_code::CANCEL.to_be_bytes(),
            &mut streams,
            &mut dec,
            &mut enc,
            &mut out,
            &mut peer,
            &mut recv,
            0,
            true,
            &service,
            &mut inflight,
            &mut cancelled,
            &mut inflight_sids,
        );
        assert!(matches!(outcome, FrameOutcome::ResetStream(1)));
        assert!(!inflight_sids.contains_key(&1));
        let completed = tokio::time::timeout(Duration::from_secs(1), inflight.next())
            .await
            .expect("aborted handler must become ready")
            .expect("aborted handler must remain queued until drained");
        assert_eq!((completed.0, completed.1), (1, false));
        assert!(
            completed.2.is_none(),
            "a reset stream must yield no response"
        );
        cancelled.remove(&1);

        tokio::time::timeout(Duration::from_secs(1), async {
            while !dropped.load(Ordering::Acquire) {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("RST_STREAM must drop the handler instead of leaving backend work running");
    }

    fn recv_for_header_test(last_client_stream: u32) -> Recv {
        Recv {
            streaming: None,
            websocket_connect: false,
            rpc_streaming: false,
            seen_settings: true,
            last_client_stream,
            last_dispatched_stream: last_client_stream,
            goaway_last: None,
            open_header_block: None,
            discarding_header_block: false,
            discard_header_block: Vec::new(),
            discard_rst_code: error_code::STREAM_CLOSED,
            reset_ids: Default::default(),
            sent_reset_ids: Default::default(),
            max_concurrent: 100,
            conn_recv_window: 65535,
            our_initial_window: 65535,
            header_count_hint: 0,
            #[cfg(target_arch = "x86_64")]
            stable_request: Default::default(),
            #[cfg(target_arch = "aarch64")]
            sampled_request: Default::default(),
            reset_debt_until: None,
            total_buffered: 0,
            max_request_body: 1 << 20,
            per_conn_request_body: 4 << 20,
            pending_header_bytes: 0,
            pending_header_mem: 4 << 20,
            body_budget: None,
            no_progress_frames: 0,
            early_reject: None,
        }
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn borrowed_h2_hit_avoids_handler_construction_and_keeps_stream_guards() {
        use crate::frame::{flags, kind};
        use std::sync::{
            Arc,
            atomic::{AtomicUsize, Ordering},
        };
        let calls = std::cell::Cell::new(0usize);
        let service = |_request: Request| {
            calls.set(calls.get() + 1);
            std::future::ready(Response::new(hj_core::Body::Empty))
        };
        let hits = Arc::new(AtomicUsize::new(0));
        let first_head = Arc::new(AtomicUsize::new(0));
        let (hit_count, head_identity) = (hits.clone(), first_head.clone());
        let probe = BorrowedMemoProbe(Arc::new(move |head, visit| {
            assert_eq!(head.method, &http::Method::GET);
            assert_eq!(head.headers[http::header::HOST], "first.local");
            let address = head.headers as *const http::HeaderMap as usize;
            let previous = head_identity.swap(address, Ordering::Relaxed);
            if previous != 0 {
                assert_eq!(previous, address, "the same normalized map is borrowed");
            }
            hit_count.fetch_add(1, Ordering::Relaxed);
            let hdrs = Arc::new(http::HeaderMap::new());
            let body = Bytes::from_static(b"ok");
            let _ = visit(&hdrs, &body, None, false);
            true
        }));
        let mut dec = Decoder::new(4096, 8192);
        dec.decode_octets(b"\x41\x0bfirst.local", |_, _| {})
            .unwrap();
        let block = b"\x82\x87\x04\x06/stuff\xbe";
        let mut recv = recv_for_header_test(0);
        let mut streams = FxHashMap::default();
        let mut enc = Encoder::new();
        let mut out = OutQueue::default();
        let mut peer = PeerSettings::default();
        let mut inflight: Inflight<std::future::Ready<Response>> = Inflight::new();
        let mut cancelled = FxHashSet::default();
        let mut inflight_sids = FxHashMap::default();
        let mut ready = Vec::new();
        for sid in [1, 3, 5, 7] {
            let result = process_frame_with_ready(
                FrameHeader {
                    length: block.len() as u32,
                    kind: kind::HEADERS,
                    flags: flags::END_HEADERS | flags::END_STREAM,
                    stream_id: sid,
                },
                block,
                &mut streams,
                &mut dec,
                &mut enc,
                &mut out,
                &mut peer,
                &mut recv,
                0,
                true,
                &service,
                &mut inflight,
                &mut cancelled,
                &mut inflight_sids,
                Some(&mut ready),
                Some(&probe),
                None,
            );
            assert!(matches!(result, FrameOutcome::Continue));
            assert_eq!(ready.len(), 1);
            assert_eq!(
                matches!(ready[0].2, ReadyResponse::SharedFull(..)),
                sid >= 5
            );
            ready.clear();
            assert!(inflight.is_empty() && streams.is_empty());
            assert_eq!(recv.pending_header_bytes, 0);
        }
        assert_eq!(
            calls.get(),
            2,
            "warm hits must not even construct the service future"
        );
        assert_eq!(hits.load(Ordering::Relaxed), 2);
        assert_eq!(
            recv.last_client_stream, 7,
            "borrowed hits advance the processed stream bound"
        );
        assert_eq!(
            recv.goaway_last_stream_id(),
            7,
            "GOAWAY must include the borrowed hit"
        );
        // No GOAWAY was sent by this inspection; continue independent parser
        // guard cases with the ordinary not-yet-draining fixture state.
        recv.goaway_last = None;
        dec.decode_octets(b"\x41\x0csecond.local", |_, _| {})
            .unwrap();
        for (sid, limit) in [(9, 100), (11, 0)] {
            recv.max_concurrent = limit;
            let _ = process_frame_with_ready(
                FrameHeader {
                    length: block.len() as u32,
                    kind: kind::HEADERS,
                    flags: flags::END_HEADERS | flags::END_STREAM,
                    stream_id: sid,
                },
                block,
                &mut streams,
                &mut dec,
                &mut enc,
                &mut out,
                &mut peer,
                &mut recv,
                0,
                true,
                &service,
                &mut inflight,
                &mut cancelled,
                &mut inflight_sids,
                Some(&mut ready),
                Some(&probe),
                None,
            );
            if sid == 9 {
                assert!(matches!(ready[0].2, ReadyResponse::Ordinary(_)));
            } else {
                assert!(
                    ready.is_empty(),
                    "concurrency refusal must precede the hook"
                );
            }
            ready.clear();
        }
        assert_eq!(calls.get(), 3);
        assert_eq!(
            hits.load(Ordering::Relaxed),
            2,
            "changed HPACK state must not borrow the old authority"
        );
        let result = process_frame_with_ready(
            FrameHeader {
                length: 1,
                kind: kind::PING,
                flags: 0,
                stream_id: 0,
            },
            &[0],
            &mut streams,
            &mut dec,
            &mut enc,
            &mut out,
            &mut peer,
            &mut recv,
            0,
            true,
            &service,
            &mut inflight,
            &mut cancelled,
            &mut inflight_sids,
            Some(&mut ready),
            Some(&probe),
            None,
        );
        assert!(matches!(result, FrameOutcome::StopReading));
        let mut wire = out.inline.as_slice();
        let mut saw_goaway = false;
        while !wire.is_empty() {
            let header = FrameHeader::parse(wire).unwrap();
            let end = FrameHeader::LEN + header.length as usize;
            if header.kind == kind::GOAWAY {
                let last = u32::from_be_bytes(
                    wire[FrameHeader::LEN..FrameHeader::LEN + 4]
                        .try_into()
                        .unwrap(),
                ) & 0x7fff_ffff;
                assert!(
                    last >= 7,
                    "GOAWAY cannot mark a served borrowed stream retryable"
                );
                saw_goaway = true;
            }
            wire = &wire[end..];
        }
        assert!(saw_goaway);
    }

    /// The rapid-reset budget is a burst refilled by time alone: nothing but elapsed time
    /// pays reset debt back, the refill never banks more than one burst, and a steady
    /// cancel rate at the refill rate is sustainable indefinitely.
    #[test]
    fn rapid_reset_budget_refills_with_time_only() {
        let t0 = tokio::time::Instant::now();
        let mut recv = recv_for_header_test(0);
        for n in 1..=200 {
            assert!(
                !recv.charge_inflight_reset_at(t0),
                "reset {n} is in the burst"
            );
        }
        assert!(
            recv.charge_inflight_reset_at(t0),
            "reset 201 exceeds the burst"
        );

        let mut recv = recv_for_header_test(0);
        for _ in 0..200 {
            recv.charge_inflight_reset_at(t0);
        }
        let t1 = t0 + Duration::from_secs(1);
        for n in 1..=10 {
            assert!(
                !recv.charge_inflight_reset_at(t1),
                "credit {n} refilled in 1 s"
            );
        }
        assert!(
            recv.charge_inflight_reset_at(t1),
            "only 10 credits refill per second"
        );

        let t2 = t1 + Duration::from_secs(3600);
        for _ in 0..200 {
            assert!(!recv.charge_inflight_reset_at(t2));
        }
        assert!(
            recv.charge_inflight_reset_at(t2),
            "idle time banks one burst, no more"
        );

        let mut recv = recv_for_header_test(0);
        let mut t = t0;
        for _ in 0..10_000 {
            assert!(!recv.charge_inflight_reset_at(t));
            t += Duration::from_millis(100);
        }
    }

    /// Every way a body-pending stream leaves the receive map returns its decoded-header
    /// charge; a leak would refuse uploads on a long-lived connection.
    #[tokio::test]
    async fn pending_header_charge_is_returned_on_every_teardown() {
        use super::recv::process_frame;
        use crate::frame::{flags, kind};

        let mut streams: FxHashMap<u32, StreamState> = FxHashMap::default();
        let mut dec = Decoder::new(4096, 8192);
        let mut enc = Encoder::new();
        let mut client = Encoder::new();
        let mut out = OutQueue::default();
        let mut peer = PeerSettings::default();
        let mut recv = recv_for_header_test(0);
        recv.max_request_body = 8;
        let mut inflight: Inflight<std::future::Ready<Response>> = Inflight::new();
        let mut cancelled: FxHashSet<u32> = FxHashSet::default();
        let mut inflight_sids: FxHashMap<u32, AbortHandle> = FxHashMap::default();
        let service = |_req: Request| std::future::ready(Response::new(hj_core::Body::Empty));
        macro_rules! send {
            ($kind:expr, $flags:expr, $sid:expr, $payload:expr) => {{
                let payload: &[u8] = $payload;
                process_frame(
                    FrameHeader {
                        length: payload.len() as u32,
                        kind: $kind,
                        flags: $flags,
                        stream_id: $sid,
                    },
                    payload,
                    &mut streams,
                    &mut dec,
                    &mut enc,
                    &mut out,
                    &mut peer,
                    &mut recv,
                    0,
                    true,
                    &service,
                    &mut inflight,
                    &mut cancelled,
                    &mut inflight_sids,
                )
            }};
        }
        let open = |client: &mut Encoder, extra: &[(&str, &str)]| {
            let mut block = Vec::new();
            for (name, value) in [
                (":method", "POST"),
                (":path", "/upload"),
                (":scheme", "https"),
                (":authority", "example.com"),
            ]
            .iter()
            .chain(extra)
            {
                client.encode_header(&mut block, name, value);
            }
            block
        };

        let teardowns: [(&str, u32); 8] = [
            ("peer RST_STREAM", 1),
            ("dispatch", 3),
            ("413 past max_request_body", 5),
            ("provoked reset", 7),
            ("body deadline", 9),
            ("malformed trailers", 11),
            ("content-length mismatch", 13),
            ("unterminated trailers", 15),
        ];
        for (how, sid) in teardowns {
            let extra: &[(&str, &str)] = if sid == 13 {
                &[("content-length", "2")]
            } else {
                &[]
            };
            let block = open(&mut client, extra);
            send!(kind::HEADERS, flags::END_HEADERS, sid, &block);
            assert!(streams.contains_key(&sid), "{how}: stream admitted");
            assert!(recv.pending_header_bytes > 0, "{how}: headers charged");
            match sid {
                1 => {
                    send!(kind::RST_STREAM, 0, sid, &error_code::CANCEL.to_be_bytes());
                }
                3 | 13 => {
                    send!(kind::DATA, flags::END_STREAM, sid, b"x");
                }
                5 => {
                    send!(kind::DATA, 0, sid, b"123456789");
                }
                7 => {
                    send!(kind::WINDOW_UPDATE, 0, sid, &[0, 0, 0, 0]);
                }
                9 => {
                    recv.expire_receiving(&mut streams, sid);
                }
                11 => {
                    let mut trailers = Vec::new();
                    client.encode_header(&mut trailers, ":path", "/");
                    send!(
                        kind::HEADERS,
                        flags::END_HEADERS | flags::END_STREAM,
                        sid,
                        &trailers
                    );
                }
                _ => {
                    let mut trailers = Vec::new();
                    client.encode_header(&mut trailers, "x-trailer", "1");
                    send!(kind::HEADERS, flags::END_HEADERS, sid, &trailers);
                }
            }
            assert!(!streams.contains_key(&sid), "{how}: stream left the map");
            assert_eq!(recv.pending_header_bytes, 0, "{how}: charge returned");
        }
        assert_eq!(
            inflight.len(),
            1,
            "only the dispatched stream reached a handler"
        );
    }

    fn request_block_referencing_first_dynamic_entry() -> Vec<u8> {
        vec![0x82, 0x87, 0x84, 0xbe]
    }

    #[tokio::test]
    async fn first_frame_must_be_non_ack_settings() {
        // #625 (RFC 9113 §3.4)
        use super::recv::process_frame;
        use crate::frame::{flags, kind};
        let run = |kind: u8, flags_v: u8, payload: &[u8]| {
            let mut streams = FxHashMap::default();
            let mut dec = Decoder::new(4096, 8192);
            let mut enc = Encoder::new();
            let mut out = OutQueue::default();
            let mut peer = PeerSettings::default();
            let mut recv = recv_for_header_test(0);
            recv.seen_settings = false;
            let mut inflight: Inflight<std::future::Ready<Response>> = Inflight::new();
            let mut cancelled = FxHashSet::default();
            let mut inflight_sids = FxHashMap::default();
            let service = |_req: Request| std::future::ready(Response::new(hj_core::Body::Empty));
            process_frame(
                FrameHeader {
                    length: payload.len() as u32,
                    kind,
                    flags: flags_v,
                    stream_id: if kind == kind::HEADERS { 1 } else { 0 },
                },
                payload,
                &mut streams,
                &mut dec,
                &mut enc,
                &mut out,
                &mut peer,
                &mut recv,
                0,
                true,
                &service,
                &mut inflight,
                &mut cancelled,
                &mut inflight_sids,
            )
        };
        assert!(matches!(
            run(kind::HEADERS, flags::END_HEADERS, &[0x82, 0x87, 0x84]),
            FrameOutcome::StopReading
        ));
        assert!(matches!(
            run(kind::SETTINGS, flags::ACK, &[]),
            FrameOutcome::StopReading
        ));
        assert!(!matches!(
            run(kind::SETTINGS, 0, &[]),
            FrameOutcome::StopReading
        ));
    }

    #[tokio::test]
    async fn self_priority_error_decodes_hpack_before_reset() {
        use super::recv::process_frame;
        use crate::frame::{flags, kind};

        let mut streams = FxHashMap::default();
        let mut dec = Decoder::new(4096, 8192);
        let mut enc = Encoder::new();
        let mut out = OutQueue::default();
        let mut peer = PeerSettings::default();
        let mut recv = recv_for_header_test(0);
        let mut inflight: Inflight<std::future::Ready<Response>> = Inflight::new();
        let mut cancelled = FxHashSet::default();
        let mut inflight_sids = FxHashMap::default();
        let service = |_req: Request| std::future::ready(Response::new(hj_core::Body::Empty));

        let mut rejected = vec![0, 0, 0, 1, 16];
        rejected.extend_from_slice(&[0x40, 1, b'x', 1, b'y']);
        let outcome = process_frame(
            FrameHeader {
                length: rejected.len() as u32,
                kind: kind::HEADERS,
                flags: flags::PRIORITY | flags::END_HEADERS,
                stream_id: 1,
            },
            &rejected,
            &mut streams,
            &mut dec,
            &mut enc,
            &mut out,
            &mut peer,
            &mut recv,
            0,
            true,
            &service,
            &mut inflight,
            &mut cancelled,
            &mut inflight_sids,
        );
        assert!(matches!(outcome, FrameOutcome::ResetStream(1)));
        assert_eq!(
            recv.last_client_stream, 1,
            "a rejected new stream id must still be marked seen"
        );

        let same_stream = [0x82, 0x87, 0x84];
        let outcome = process_frame(
            FrameHeader {
                length: same_stream.len() as u32,
                kind: kind::HEADERS,
                flags: flags::END_HEADERS | flags::END_STREAM,
                stream_id: 1,
            },
            &same_stream,
            &mut streams,
            &mut dec,
            &mut enc,
            &mut out,
            &mut peer,
            &mut recv,
            0,
            true,
            &service,
            &mut inflight,
            &mut cancelled,
            &mut inflight_sids,
        );
        // (#242) The reused-closed-id rejection now surfaces as ResetStream (with
        // outbound teardown) instead of a bare Continue — still no connection error.
        assert!(matches!(outcome, FrameOutcome::ResetStream(1)));
        assert_eq!(inflight.len(), 0, "the reset id cannot be reopened");

        let next = request_block_referencing_first_dynamic_entry();
        let outcome = process_frame(
            FrameHeader {
                length: next.len() as u32,
                kind: kind::HEADERS,
                flags: flags::END_HEADERS | flags::END_STREAM,
                stream_id: 3,
            },
            &next,
            &mut streams,
            &mut dec,
            &mut enc,
            &mut out,
            &mut peer,
            &mut recv,
            0,
            true,
            &service,
            &mut inflight,
            &mut cancelled,
            &mut inflight_sids,
        );
        assert!(matches!(outcome, FrameOutcome::Continue));
        assert_eq!(inflight.len(), 1, "the later dynamic reference must decode");
    }

    #[tokio::test]
    async fn self_priority_on_idle_even_stream_is_a_connection_error() {
        use super::recv::process_frame;
        use crate::frame::{flags, kind};

        let mut streams = FxHashMap::default();
        let mut dec = Decoder::new(4096, 8192);
        let mut enc = Encoder::new();
        let mut out = OutQueue::default();
        let mut peer = PeerSettings::default();
        let mut recv = recv_for_header_test(0);
        let mut inflight: Inflight<std::future::Ready<Response>> = Inflight::new();
        let mut cancelled = FxHashSet::default();
        let mut inflight_sids = FxHashMap::default();
        let service = |_req: Request| std::future::ready(Response::new(hj_core::Body::Empty));
        let mut block = vec![0, 0, 0, 2, 16];
        block.extend_from_slice(&[0x82, 0x87, 0x84]);

        let outcome = process_frame(
            FrameHeader {
                length: block.len() as u32,
                kind: kind::HEADERS,
                flags: flags::PRIORITY | flags::END_HEADERS | flags::END_STREAM,
                stream_id: 2,
            },
            &block,
            &mut streams,
            &mut dec,
            &mut enc,
            &mut out,
            &mut peer,
            &mut recv,
            0,
            true,
            &service,
            &mut inflight,
            &mut cancelled,
            &mut inflight_sids,
        );
        assert!(matches!(outcome, FrameOutcome::StopReading));
        assert_eq!(recv.last_client_stream, 0);
    }

    #[tokio::test]
    async fn unterminated_trailers_decode_continuation_before_reset() {
        use super::recv::process_frame;
        use crate::frame::{flags, kind};

        let mut streams = FxHashMap::default();
        streams.insert(
            1,
            StreamState {
                headers_done: true,
                recv_window: 65535,
                ..Default::default()
            },
        );
        let mut dec = Decoder::new(4096, 8192);
        let mut enc = Encoder::new();
        let mut out = OutQueue::default();
        let mut peer = PeerSettings::default();
        let mut recv = recv_for_header_test(1);
        let mut inflight: Inflight<std::future::Ready<Response>> = Inflight::new();
        let mut cancelled = FxHashSet::default();
        let mut inflight_sids = FxHashMap::default();
        let service = |_req: Request| std::future::ready(Response::new(hj_core::Body::Empty));

        let first = [0x40, 1, b'x'];
        let outcome = process_frame(
            FrameHeader {
                length: first.len() as u32,
                kind: kind::HEADERS,
                flags: 0,
                stream_id: 1,
            },
            &first,
            &mut streams,
            &mut dec,
            &mut enc,
            &mut out,
            &mut peer,
            &mut recv,
            0,
            true,
            &service,
            &mut inflight,
            &mut cancelled,
            &mut inflight_sids,
        );
        assert!(matches!(outcome, FrameOutcome::Continue));
        assert!(recv.discarding_header_block);

        let rest = [1, b'y'];
        let outcome = process_frame(
            FrameHeader {
                length: rest.len() as u32,
                kind: kind::CONTINUATION,
                flags: flags::END_HEADERS,
                stream_id: 1,
            },
            &rest,
            &mut streams,
            &mut dec,
            &mut enc,
            &mut out,
            &mut peer,
            &mut recv,
            0,
            true,
            &service,
            &mut inflight,
            &mut cancelled,
            &mut inflight_sids,
        );
        // (#242) The self-priority stream error now returns ResetStream so the
        // session tears down outbound state — still a STREAM reset, not GOAWAY.
        assert!(matches!(outcome, FrameOutcome::ResetStream(1)));

        let next = request_block_referencing_first_dynamic_entry();
        let outcome = process_frame(
            FrameHeader {
                length: next.len() as u32,
                kind: kind::HEADERS,
                flags: flags::END_HEADERS | flags::END_STREAM,
                stream_id: 3,
            },
            &next,
            &mut streams,
            &mut dec,
            &mut enc,
            &mut out,
            &mut peer,
            &mut recv,
            0,
            true,
            &service,
            &mut inflight,
            &mut cancelled,
            &mut inflight_sids,
        );
        assert!(matches!(outcome, FrameOutcome::Continue));
        assert_eq!(inflight.len(), 1, "the later dynamic reference must decode");
    }

    /// (audit-2026-07-01) A malformed trailer section (here a `:method` pseudo-header, illegal in
    /// trailers per RFC 9113 §8.1) arriving AFTER the request body was buffered must un-account the
    /// stream's buffered bytes from `Recv::total_buffered`. The old Decoded::Malformed arm removed
    /// the stream but leaked the budget, so a repeated malformed-trailer-after-body would inflate
    /// `total_buffered` until a later legitimate DATA byte tripped a spurious GOAWAY(ENHANCE_YOUR_CALM).
    #[test]
    fn malformed_trailer_after_body_unaccounts_buffered_bytes() {
        use super::recv::process_frame;
        use crate::frame::{flags, kind};

        let body_len = 100usize;
        let mut streams: FxHashMap<u32, StreamState> = FxHashMap::default();
        streams.insert(
            1,
            StreamState {
                headers_done: true,
                body: vec![0u8; body_len],
                recv_window: 65535,
                ..Default::default()
            },
        );
        let mut dec = Decoder::new(4096, 8192);
        let mut enc = Encoder::new();
        let mut out = OutQueue::default();
        let mut peer = PeerSettings::default();
        let mut recv = Recv {
            streaming: None,
            websocket_connect: false,
            rpc_streaming: false,
            seen_settings: true,
            last_client_stream: 1,
            last_dispatched_stream: 1,
            goaway_last: None,
            open_header_block: None,
            discarding_header_block: false,
            discard_header_block: Vec::new(),
            discard_rst_code: error_code::STREAM_CLOSED,
            reset_ids: Default::default(),
            sent_reset_ids: Default::default(),
            max_concurrent: 100,
            conn_recv_window: 65535,
            our_initial_window: 65535,
            header_count_hint: 0,
            #[cfg(target_arch = "x86_64")]
            stable_request: Default::default(),
            #[cfg(target_arch = "aarch64")]
            sampled_request: Default::default(),
            reset_debt_until: None,
            total_buffered: body_len,
            max_request_body: 1 << 20,
            per_conn_request_body: 4 << 20,
            pending_header_bytes: 0,
            pending_header_mem: 4 << 20,
            body_budget: None,
            no_progress_frames: 0,
            early_reject: None,
        };
        let mut inflight: Inflight<std::future::Ready<Response>> = Inflight::new();
        let mut cancelled: FxHashSet<u32> = FxHashSet::default();
        let mut inflight_sids: FxHashMap<u32, AbortHandle> = FxHashMap::default();
        let service = |_req: Request| std::future::ready(Response::new(hj_core::Body::Empty));

        // HPACK indexed field, static-table index 2 = `:method: GET` — a pseudo-header, malformed
        // in a trailer section.
        let block = [0x82u8];
        let hdr = FrameHeader {
            length: block.len() as u32,
            kind: kind::HEADERS,
            flags: flags::END_HEADERS | flags::END_STREAM,
            stream_id: 1,
        };
        let outcome = process_frame(
            hdr,
            &block,
            &mut streams,
            &mut dec,
            &mut enc,
            &mut out,
            &mut peer,
            &mut recv,
            0,
            true,
            &service,
            &mut inflight,
            &mut cancelled,
            &mut inflight_sids,
        );
        assert!(
            matches!(outcome, FrameOutcome::ResetStream(1)),
            "a malformed trailer resets the stream (#242: with outbound teardown), not the connection"
        );
        assert!(
            !streams.contains_key(&1),
            "the malformed-trailer stream is removed"
        );
        assert_eq!(
            recv.total_buffered, 0,
            "the buffered request body must be un-accounted (it was leaking)"
        );
    }

    /// Regression (#581): a server RST_STREAM (here via a zero WINDOW_UPDATE)
    /// must tear down the receiving stream — a later DATA...END_STREAM must
    /// not complete and dispatch the already-reset request.
    #[test]
    fn server_rst_tears_down_receiving_stream() {
        use super::recv::process_frame;
        use crate::frame::{flags, kind};

        let mut streams: FxHashMap<u32, StreamState> = FxHashMap::default();
        streams.insert(
            1,
            StreamState {
                headers_done: true,
                body: vec![0u8; 10],
                recv_window: 65535,
                ..Default::default()
            },
        );
        let mut dec = Decoder::new(4096, 8192);
        let mut enc = Encoder::new();
        let mut out = OutQueue::default();
        let mut peer = PeerSettings::default();
        let mut recv = Recv {
            streaming: None,
            websocket_connect: false,
            rpc_streaming: false,
            seen_settings: true,
            last_client_stream: 1,
            last_dispatched_stream: 1,
            goaway_last: None,
            open_header_block: None,
            discarding_header_block: false,
            discard_header_block: Vec::new(),
            discard_rst_code: error_code::STREAM_CLOSED,
            reset_ids: Default::default(),
            sent_reset_ids: Default::default(),
            max_concurrent: 100,
            conn_recv_window: 65535,
            our_initial_window: 65535,
            header_count_hint: 0,
            #[cfg(target_arch = "x86_64")]
            stable_request: Default::default(),
            #[cfg(target_arch = "aarch64")]
            sampled_request: Default::default(),
            reset_debt_until: None,
            total_buffered: 10,
            max_request_body: 1 << 20,
            per_conn_request_body: 4 << 20,
            pending_header_bytes: 0,
            pending_header_mem: 4 << 20,
            body_budget: None,
            no_progress_frames: 0,
            early_reject: None,
        };
        let mut inflight: Inflight<std::future::Ready<Response>> = Inflight::new();
        let mut cancelled: FxHashSet<u32> = FxHashSet::default();
        let mut inflight_sids: FxHashMap<u32, AbortHandle> = FxHashMap::default();
        let service = |_req: Request| std::future::ready(Response::new(hj_core::Body::Empty));

        // Zero-increment WINDOW_UPDATE on the body-pending stream -> RST.
        let outcome = process_frame(
            FrameHeader {
                length: 4,
                kind: kind::WINDOW_UPDATE,
                flags: 0,
                stream_id: 1,
            },
            &[0, 0, 0, 0],
            &mut streams,
            &mut dec,
            &mut enc,
            &mut out,
            &mut peer,
            &mut recv,
            0,
            true,
            &service,
            &mut inflight,
            &mut cancelled,
            &mut inflight_sids,
        );
        assert!(matches!(outcome, FrameOutcome::ResetStream(1)));
        assert!(!streams.contains_key(&1), "receiving stream torn down");
        assert_eq!(recv.total_buffered, 0, "buffered body un-accounted");

        // A later DATA...END_STREAM on the reset stream must not dispatch.
        let outcome = process_frame(
            FrameHeader {
                length: 3,
                kind: kind::DATA,
                flags: flags::END_STREAM,
                stream_id: 1,
            },
            b"abc",
            &mut streams,
            &mut dec,
            &mut enc,
            &mut out,
            &mut peer,
            &mut recv,
            0,
            true,
            &service,
            &mut inflight,
            &mut cancelled,
            &mut inflight_sids,
        );
        // §5.1: ignored, not re-reset (#877).
        assert!(matches!(outcome, FrameOutcome::Continue));
        assert_eq!(inflight.len(), 0, "reset request must never dispatch");
    }

    #[test]
    fn recent_ids_keep_the_newest_entries() {
        let mut ids = super::state::RecentIds::default();
        for sid in [1, 3, 5, 3] {
            ids.insert(sid, 3);
        }
        assert!(ids.contains(1) && ids.contains(3) && ids.contains(5));
        ids.insert(7, 3);
        assert!(!ids.contains(1), "the oldest id is evicted at the cap");
        assert!(ids.contains(3) && ids.contains(5) && ids.contains(7));
        let mut none = super::state::RecentIds::default();
        none.insert(1, 0);
        assert!(!none.contains(1));
    }

    /// Regression (#976): on a long-lived connection, resets past the cap used to go
    /// unrecorded, so late frames racing our newest RST_STREAMs were misjudged — DATA
    /// drew an RST instead of being ignored (#877) and trailers escalated to GOAWAY.
    /// The most recent resets are remembered; only evicted old ids fail closed.
    #[test]
    fn late_frames_after_many_resets_still_track_the_newest_resets() {
        use super::recv::process_frame;
        use crate::frame::{flags, kind};

        const RESETS: u32 = 600;
        let mut streams: FxHashMap<u32, StreamState> = FxHashMap::default();
        let mut dec = Decoder::new(4096, 8192);
        let mut enc = Encoder::new();
        let mut out = OutQueue::default();
        let mut peer = PeerSettings::default();
        let mut recv = Recv {
            streaming: None,
            websocket_connect: false,
            rpc_streaming: false,
            seen_settings: true,
            last_client_stream: 2 * RESETS - 1,
            last_dispatched_stream: 2 * RESETS - 1,
            goaway_last: None,
            open_header_block: None,
            discarding_header_block: false,
            discard_header_block: Vec::new(),
            discard_rst_code: error_code::STREAM_CLOSED,
            reset_ids: Default::default(),
            sent_reset_ids: Default::default(),
            max_concurrent: 256,
            conn_recv_window: 65535,
            our_initial_window: 65535,
            header_count_hint: 0,
            #[cfg(target_arch = "x86_64")]
            stable_request: Default::default(),
            #[cfg(target_arch = "aarch64")]
            sampled_request: Default::default(),
            reset_debt_until: None,
            total_buffered: 0,
            max_request_body: 1 << 20,
            per_conn_request_body: 4 << 20,
            pending_header_bytes: 0,
            pending_header_mem: 4 << 20,
            body_budget: None,
            no_progress_frames: 0,
            early_reject: None,
        };
        for sid in (1..2 * RESETS).step_by(2) {
            recv.teardown_receiving(&mut streams, sid);
        }
        let mut inflight: Inflight<std::future::Ready<Response>> = Inflight::new();
        let mut cancelled: FxHashSet<u32> = FxHashSet::default();
        let mut inflight_sids: FxHashMap<u32, AbortHandle> = FxHashMap::default();
        let service = |_req: Request| std::future::ready(Response::new(hj_core::Body::Empty));
        let mut trailers = Vec::new();
        Encoder::new().encode_header(&mut trailers, "x-trailer", "1");
        let newest = 2 * RESETS - 1;
        let late = [
            (kind::DATA, flags::END_STREAM, newest, &b"abc"[..]),
            (
                kind::HEADERS,
                flags::END_HEADERS | flags::END_STREAM,
                newest - 2,
                &trailers[..],
            ),
            (kind::DATA, flags::END_STREAM, 1, &b"abc"[..]),
            (
                kind::HEADERS,
                flags::END_HEADERS | flags::END_STREAM,
                3,
                &trailers[..],
            ),
        ];
        let mut outcomes = Vec::new();
        for (kind, flags, stream_id, payload) in late {
            outcomes.push(process_frame(
                FrameHeader {
                    length: payload.len() as u32,
                    kind,
                    flags,
                    stream_id,
                },
                payload,
                &mut streams,
                &mut dec,
                &mut enc,
                &mut out,
                &mut peer,
                &mut recv,
                0,
                true,
                &service,
                &mut inflight,
                &mut cancelled,
                &mut inflight_sids,
            ));
        }
        assert!(
            matches!(outcomes[0], FrameOutcome::Continue),
            "late DATA on our newest reset is ignored (#877)"
        );
        assert!(
            matches!(outcomes[1], FrameOutcome::ResetStream(sid) if sid == newest - 2),
            "racing trailers on a recent reset stay stream-scoped"
        );
        assert!(
            matches!(outcomes[2], FrameOutcome::ResetStream(1)),
            "an evicted id gets the RST answer"
        );
        assert!(
            matches!(outcomes[3], FrameOutcome::StopReading),
            "HEADERS on an evicted id fails closed to GOAWAY"
        );
        assert_eq!(inflight.len(), 0);
    }

    #[test]
    fn data_frame_respects_server_wide_body_budget() {
        // (#236 residual) The per-stream and per-connection caps leave the SERVER-WIDE
        // aggregate unbounded; the shared budget must refuse a reservation once exhausted
        // and release exactly what was buffered when a stream is torn down, so the
        // H1/H2/H3/LSAPI layers share one honest ledger.
        let budget = std::sync::Arc::new(hj_core::budget::BodyBufferBudget::new(16));
        let mut body_lease = hj_core::budget::BodyBufferLease::new(budget.clone());
        assert!(body_lease.reserve(8));
        use super::recv::process_frame;
        use crate::frame::kind;
        let mut streams: FxHashMap<u32, StreamState> = FxHashMap::default();
        streams.insert(
            1,
            StreamState {
                headers_done: true,
                body: vec![0u8; 8],
                body_lease: Some(body_lease),
                recv_window: 65535,
                ..Default::default()
            },
        );
        let mut dec = Decoder::new(4096, 8192);
        let mut enc = Encoder::new();
        let mut out = OutQueue::default();
        let mut peer = PeerSettings::default();
        let mut recv = Recv {
            streaming: None,
            websocket_connect: false,
            rpc_streaming: false,
            seen_settings: true,
            last_client_stream: 1,
            last_dispatched_stream: 1,
            goaway_last: None,
            open_header_block: None,
            discarding_header_block: false,
            discard_header_block: Vec::new(),
            discard_rst_code: error_code::STREAM_CLOSED,
            reset_ids: Default::default(),
            sent_reset_ids: Default::default(),
            max_concurrent: 100,
            conn_recv_window: 65535,
            our_initial_window: 65535,
            header_count_hint: 0,
            #[cfg(target_arch = "x86_64")]
            stable_request: Default::default(),
            #[cfg(target_arch = "aarch64")]
            sampled_request: Default::default(),
            reset_debt_until: None,
            total_buffered: 8,
            max_request_body: 1 << 20,
            per_conn_request_body: 4 << 20,
            pending_header_bytes: 0,
            pending_header_mem: 4 << 20,
            body_budget: Some(budget.clone()),
            no_progress_frames: 0,
            early_reject: None,
        };
        let mut inflight: Inflight<std::future::Ready<Response>> = Inflight::new();
        let mut cancelled: FxHashSet<u32> = FxHashSet::default();
        let mut inflight_sids: FxHashMap<u32, AbortHandle> = FxHashMap::default();
        let service = |_req: Request| std::future::ready(Response::new(hj_core::Body::Empty));
        // A DATA frame that fits every per-stream/per-conn cap but exhausts the global one.
        let data = [0u8; 32];
        let hdr = FrameHeader {
            length: data.len() as u32,
            kind: kind::DATA,
            flags: 0,
            stream_id: 1,
        };
        let outcome = process_frame(
            hdr,
            &data,
            &mut streams,
            &mut dec,
            &mut enc,
            &mut out,
            &mut peer,
            &mut recv,
            0,
            true,
            &service,
            &mut inflight,
            &mut cancelled,
            &mut inflight_sids,
        );
        // (#597) The budget is server-wide, so its exhaustion refuses this stream
        // (retry-safe) instead of tearing down a connection that may carry others.
        assert!(
            matches!(outcome, FrameOutcome::ResetStream(1)),
            "exhausting the server-wide budget must refuse the stream, not GOAWAY"
        );
        assert!(!streams.contains_key(&1), "the refused stream is torn down");
        assert_eq!(
            recv.total_buffered, 0,
            "its buffered bytes are un-accounted"
        );
        assert_eq!(
            budget.in_flight(),
            0,
            "dropping the refused stream releases its lease; the failed reservation never landed"
        );
    }

    fn body_budget_request_block() -> Vec<u8> {
        let mut block = Vec::new();
        let mut encoder = Encoder::new();
        for (name, value) in [
            (":method", "POST"),
            (":path", "/upload"),
            (":scheme", "https"),
            (":authority", "example.com"),
            ("content-length", "8"),
        ] {
            encoder.encode_header(&mut block, name, value);
        }
        block
    }

    /// The server-wide reservation the body-pending request's decoded headers hold.
    fn body_budget_header_charge() -> u64 {
        u64::from(super::recv::pending_header_charge_of(
            &body_budget_request_block(),
        ))
    }

    fn body_budget_request_wire(end_stream: bool) -> Vec<u8> {
        let mut wire = crate::conn::PREFACE.to_vec();
        frame::write_settings(&mut wire, &[]);
        frame::write_frame(
            &mut wire,
            frame::kind::HEADERS,
            frame::flags::END_HEADERS,
            1,
            &body_budget_request_block(),
        );
        frame::write_frame(
            &mut wire,
            frame::kind::DATA,
            if end_stream {
                frame::flags::END_STREAM
            } else {
                0
            },
            1,
            b"12345678",
        );
        wire
    }

    async fn wait_for_body_budget(budget: &hj_core::budget::BodyBufferBudget, bytes: u64) {
        tokio::time::timeout(Duration::from_secs(2), async {
            while budget.in_flight() != bytes {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("body budget did not reach the expected allocation charge");
    }

    #[tokio::test]
    async fn incomplete_request_budget_is_released_on_connection_teardown() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // Exercise actual connection exits in memory, without binding sockets or sending
        // malformed requests to a running server.
        for exit in [
            "eof",
            "cancel",
            "stream_reset",
            "goaway",
            "protocol_error",
            "idle_timeout",
        ] {
            let headers = body_budget_header_charge();
            let budget = Arc::new(hj_core::budget::BodyBufferBudget::new(16 + headers));
            let (mut client, server) = tokio::io::duplex(16 * 1024);
            let config = Config {
                body_budget: Some(budget.clone()),
                conn_idle_timeout: (exit == "idle_timeout").then_some(Duration::from_millis(20)),
                ..Config::default()
            };
            let task = tokio::spawn(async move {
                serve(
                    server,
                    |_req| async { Response::new(hj_core::Body::Empty) },
                    config,
                    None,
                )
                .await
            });
            client
                .write_all(&body_budget_request_wire(false))
                .await
                .unwrap();
            wait_for_body_budget(&budget, headers + 8).await;
            // Once the server's SETTINGS ACK has arrived it has nothing left to write, so a
            // client that goes away is not also a failed write.
            let mut seen = Vec::new();
            while !parse_frames(&seen)
                .iter()
                .any(|f| (f.0, f.1) == (frame::kind::SETTINGS, frame::flags::ACK))
            {
                assert!(client.read_buf(&mut seen).await.unwrap() > 0, "{exit}");
            }

            match exit {
                "eof" => drop(client),
                "goaway" => {
                    // A peer GOAWAY lets the admitted upload finish (#695); the peer
                    // then going away is what tears the connection down.
                    let mut wire = Vec::new();
                    frame::write_goaway(&mut wire, 1, frame::error_code::NO_ERROR);
                    client.write_all(&wire).await.unwrap();
                    drop(client);
                }
                "cancel" => {
                    task.abort();
                    drop(client);
                }
                "stream_reset" => {
                    let mut wire = Vec::new();
                    frame::write_rst_stream(&mut wire, 1, frame::error_code::CANCEL);
                    client.write_all(&wire).await.unwrap();
                    wait_for_body_budget(&budget, 0).await;
                    drop(client);
                }
                _ => {
                    let mut wire = Vec::new();
                    if exit == "protocol_error" {
                        // PING payload must be exactly eight bytes.
                        frame::write_frame(&mut wire, frame::kind::PING, 0, 0, &[0]);
                    }
                    client.write_all(&wire).await.unwrap();
                    tokio::time::timeout(
                        Duration::from_secs(2),
                        client.read_to_end(&mut Vec::new()),
                    )
                    .await
                    .expect("connection teardown must finish")
                    .unwrap();
                    drop(client);
                }
            }
            let result = tokio::time::timeout(Duration::from_secs(2), task)
                .await
                .expect("connection task must terminate");
            if exit == "cancel" {
                // The connection is dropped on its own thread, after the abort returns.
                wait_for_body_budget(&budget, 0).await;
            } else {
                result.unwrap().unwrap_or_else(|e| panic!("{exit}: {e}"));
            }
            assert_eq!(budget.in_flight(), 0, "{exit} leaked a reservation");
            assert!(
                budget.try_acquire(budget.capacity()),
                "an unrelated upload must still fit after {exit}"
            );
            budget.release(budget.capacity());
        }
    }

    #[tokio::test]
    async fn dispatched_body_budget_follows_retained_frames_beyond_connection() {
        use http_body_util::BodyExt;
        use tokio::io::AsyncWriteExt;

        let budget = Arc::new(hj_core::budget::BodyBufferBudget::new(
            16 + body_budget_header_charge(),
        ));
        let (mut client, server) = tokio::io::duplex(16 * 1024);
        let (sender, mut receiver) = tokio::sync::mpsc::unbounded_channel();
        let config = Config {
            body_budget: Some(budget.clone()),
            ..Config::default()
        };
        let task = tokio::spawn(async move {
            serve(
                server,
                move |req| {
                    sender.send(req).unwrap();
                    std::future::ready(Response::new(hj_core::Body::Empty))
                },
                config,
                None,
            )
            .await
        });
        client
            .write_all(&body_budget_request_wire(true))
            .await
            .unwrap();
        let req = tokio::time::timeout(Duration::from_secs(2), receiver.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            budget.in_flight(),
            8,
            "dispatch returns the header charge; END_STREAM must not release retained bytes"
        );
        assert!(
            !budget.try_acquire(budget.capacity() - 7),
            "retained handler bodies count against admission"
        );
        drop(client);
        let _ = task.await.expect("the connection ends with its client");
        assert_eq!(
            budget.in_flight(),
            8,
            "the connection's end cannot release a transferred body"
        );

        let bytes = req.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&bytes[..], b"12345678");
        let tail = bytes.slice(4..);
        drop(bytes);
        assert_eq!(
            budget.in_flight(),
            8,
            "slices retain the complete body allocation"
        );
        drop(tail);
        assert_eq!(budget.in_flight(), 0);
    }

    /// Bytes the transport consumed before routing here become the inbound buffer: a
    /// partial preface is completed from the socket, and bytes past the preface are
    /// framed exactly as if they had arrived on the connection.
    #[test]
    fn monoio_prefix_seeds_the_preface_whole_or_split() {
        use std::io::Write;

        let mut wire = crate::conn::PREFACE.to_vec();
        frame::write_settings(&mut wire, &[]);
        get_headers(&mut Encoder::new(), 1, "/body", &mut wire);
        let preface = crate::conn::PREFACE.len();
        for split in [0, 10, preface, preface + 9, wire.len()] {
            let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let address = std_listener.local_addr().unwrap();
            std_listener.set_nonblocking(true).unwrap();
            let (prefix, rest) = wire.split_at(split);
            let (prefix, rest) = (prefix.to_vec(), rest.to_vec());
            let client = std::thread::spawn(move || {
                let mut stream = std::net::TcpStream::connect(address).unwrap();
                stream.write_all(&rest).unwrap();
                let mut seen = Vec::new();
                read_frames_until(&mut stream, &mut seen, Duration::from_secs(3), |f| {
                    f.iter().any(|&(kind, flags, sid, _)| {
                        kind == frame::kind::DATA
                            && sid == 1
                            && flags & frame::flags::END_STREAM != 0
                    })
                })
            });
            let mut runtime = monoio::RuntimeBuilder::<monoio::IoUringDriver>::new()
                .enable_timer()
                .build()
                .unwrap();
            let _ = runtime.block_on(async move {
                let listener = monoio::net::TcpListener::from_std(std_listener).unwrap();
                let (stream, _) = listener.accept().await.unwrap();
                serve_local_with_prefix(
                    stream,
                    prefix,
                    |_| {
                        std::future::ready(hj_core::text_response(
                            http::StatusCode::OK,
                            "0123456789",
                        ))
                    },
                    Config {
                        conn_idle_timeout: Some(Duration::from_millis(500)),
                        ..Config::default()
                    },
                    None,
                )
                .await
            });
            let frames = client.join().unwrap();
            let body: Vec<u8> = frames
                .iter()
                .filter(|&&(kind, _, sid, _)| kind == frame::kind::DATA && sid == 1)
                .flat_map(|(.., payload)| payload.iter().copied())
                .collect();
            assert_eq!(body, b"0123456789", "split at {split}");
        }
    }

    /// Raw frames the server wrote, as `(kind, flags, stream_id, payload)`.
    fn read_frames_until(
        stream: &mut std::net::TcpStream,
        seen: &mut Vec<u8>,
        limit: Duration,
        mut done: impl FnMut(&[(u8, u8, u32, Vec<u8>)]) -> bool,
    ) -> Vec<(u8, u8, u32, Vec<u8>)> {
        use std::io::Read;
        stream
            .set_read_timeout(Some(Duration::from_millis(5)))
            .unwrap();
        let started = std::time::Instant::now();
        let mut frames = Vec::new();
        let mut buf = [0u8; 16384];
        while started.elapsed() < limit {
            while seen.len() >= 9 {
                let len = (usize::from(seen[0]) << 16)
                    | (usize::from(seen[1]) << 8)
                    | usize::from(seen[2]);
                if seen.len() < 9 + len {
                    break;
                }
                let sid = u32::from_be_bytes([seen[5], seen[6], seen[7], seen[8]]) & 0x7fff_ffff;
                frames.push((seen[3], seen[4], sid, seen[9..9 + len].to_vec()));
                seen.drain(..9 + len);
            }
            if done(&frames) {
                return frames;
            }
            match stream.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => seen.extend_from_slice(&buf[..n]),
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::TimedOut => {}
                Err(_) => break,
            }
        }
        frames
    }

    fn get_headers(encoder: &mut Encoder, sid: u32, path: &str, out: &mut Vec<u8>) {
        let mut block = Vec::new();
        for (name, value) in [
            (":method", "GET"),
            (":path", path),
            (":scheme", "https"),
            (":authority", "example.com"),
        ] {
            encoder.encode_header(&mut block, name, value);
        }
        frame::write_frame(
            out,
            frame::kind::HEADERS,
            frame::flags::END_HEADERS | frame::flags::END_STREAM,
            sid,
            &block,
        );
    }

    fn serve_one_monoio_connection(std_listener: std::net::TcpListener, config: Config) {
        let mut runtime = monoio::RuntimeBuilder::<monoio::IoUringDriver>::new()
            .enable_timer()
            .build()
            .unwrap();
        let _ = runtime.block_on(async move {
            let listener = monoio::net::TcpListener::from_std(std_listener).unwrap();
            let (stream, _) = listener.accept().await.unwrap();
            serve_local_with_prefix(
                stream,
                Vec::new(),
                |req: Request| {
                    use futures_util::future::Either;
                    let body = match req.uri().path() {
                        "/slow" => return Either::Right(std::future::pending()),
                        "/body" => "0123456789",
                        _ => "",
                    };
                    Either::Left(std::future::ready(hj_core::text_response(
                        http::StatusCode::OK,
                        body,
                    )))
                },
                config,
                None,
            )
            .await
        });
    }

    #[test]
    fn monoio_idle_resume_preserves_hpack_and_control_frames() {
        use std::io::Write;

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let client = std::thread::spawn(move || {
            let mut stream = std::net::TcpStream::connect(address).unwrap();
            let mut encoder = Encoder::new();
            let mut seen = Vec::new();
            let mut wire = crate::conn::PREFACE.to_vec();
            frame::write_settings(&mut wire, &[]);
            for sid in [1, 3, 5] {
                if sid != 1 {
                    wire.clear();
                    frame::write_frame(&mut wire, frame::kind::PING, 0, 0, b"pingpong");
                }
                get_headers(&mut encoder, sid, "/body", &mut wire);
                stream.write_all(&wire).unwrap();
                let frames =
                    read_frames_until(&mut stream, &mut seen, Duration::from_secs(3), |f| {
                        f.iter().any(|&(kind, flags, id, _)| {
                            kind == frame::kind::DATA
                                && sid == id
                                && flags & frame::flags::END_STREAM != 0
                        })
                    });
                assert!(frames.iter().any(|(kind, _, id, data)| {
                    *kind == frame::kind::DATA && *id == sid && data == b"0123456789"
                }));
                if sid != 1 {
                    assert!(frames.iter().any(|(kind, flags, _, data)| {
                        *kind == frame::kind::PING
                            && *flags == frame::flags::ACK
                            && data == b"pingpong"
                    }));
                }
            }
        });
        serve_one_monoio_connection(listener, Config::default());
        client.join().unwrap();
    }

    fn trailer_block_split_wire() -> (Vec<u8>, Vec<u8>) {
        let mut block = Vec::new();
        Encoder::new().encode_header(&mut block, "x-trailer", "split-across-continuation");
        let (first, rest) = block.split_at(block.len() / 2);
        let mut headers = Vec::new();
        frame::write_frame(
            &mut headers,
            frame::kind::HEADERS,
            frame::flags::END_STREAM,
            1,
            first,
        );
        let mut continuation = Vec::new();
        frame::write_frame(
            &mut continuation,
            frame::kind::CONTINUATION,
            frame::flags::END_HEADERS,
            1,
            rest,
        );
        (headers, continuation)
    }

    fn parse_frames(wire: &[u8]) -> Vec<(u8, u8, u32, Vec<u8>)> {
        let mut frames = Vec::new();
        let mut rest = wire;
        while let Some(head) = rest.get(..9) {
            let len =
                (usize::from(head[0]) << 16) | (usize::from(head[1]) << 8) | usize::from(head[2]);
            let Some(payload) = rest.get(9..9 + len) else {
                break;
            };
            let sid = u32::from_be_bytes([head[5], head[6], head[7], head[8]]) & 0x7fff_ffff;
            frames.push((head[3], head[4], sid, payload.to_vec()));
            rest = &rest[9 + len..];
        }
        frames
    }

    fn assert_trailer_continuation_survived(frames: &[(u8, u8, u32, Vec<u8>)]) {
        assert!(
            !frames.iter().any(|&(kind, ..)| kind == frame::kind::GOAWAY),
            "a CONTINUATION completing trailers on an expired stream must not tear down the connection"
        );
        assert!(
            frames
                .iter()
                .any(|(kind, _, sid, payload)| *kind == frame::kind::RST_STREAM
                    && *sid == 1
                    && payload.as_slice() == frame::error_code::CANCEL.to_be_bytes()),
            "the expired stream is still reset with CANCEL"
        );
        assert!(
            frames
                .iter()
                .any(|&(kind, _, sid, _)| kind == frame::kind::HEADERS && sid == 3),
            "the next request on the same connection must still be answered"
        );
    }

    /// Regression: the body deadline expiring while a trailer block is open left
    /// the block open on a removed stream, so its CONTINUATION was a connection error.
    #[test]
    fn monoio_trailer_continuation_after_body_deadline_keeps_the_connection() {
        use std::io::Write;

        let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = std_listener.local_addr().unwrap();
        std_listener.set_nonblocking(true).unwrap();

        let client = std::thread::spawn(move || {
            let mut stream = std::net::TcpStream::connect(address).unwrap();
            let (trailer_headers, continuation) = trailer_block_split_wire();
            stream.write_all(&body_budget_request_wire(false)).unwrap();
            std::thread::sleep(Duration::from_millis(50));
            stream.write_all(&trailer_headers).unwrap();
            std::thread::sleep(Duration::from_millis(600));
            let mut wire = continuation;
            get_headers(&mut Encoder::new(), 3, "/", &mut wire);
            stream.write_all(&wire).unwrap();
            let mut seen = Vec::new();
            read_frames_until(&mut stream, &mut seen, Duration::from_secs(3), |f| {
                f.iter().any(|&(kind, _, sid, _)| {
                    kind == frame::kind::GOAWAY || (kind == frame::kind::HEADERS && sid == 3)
                })
            })
        });

        serve_one_monoio_connection(
            std_listener,
            Config {
                conn_idle_timeout: Some(Duration::from_secs(2)),
                request_body_timeout: Some(Duration::from_millis(300)),
                ..Config::default()
            },
        );
        assert_trailer_continuation_survived(&client.join().unwrap());
    }

    use std::pin::Pin;
    use std::task::{Context, Poll};

    struct Recording {
        inner: tokio::io::DuplexStream,
        writes: std::sync::Arc<std::sync::Mutex<Vec<Vec<u8>>>>,
    }
    impl AsyncRead for Recording {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut tokio::io::ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }
    impl AsyncWrite for Recording {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            let polled = Pin::new(&mut self.inner).poll_write(cx, buf);
            if let Poll::Ready(Ok(n)) = &polled {
                self.writes.lock().unwrap().push(buf[..*n].to_vec());
            }
            polled
        }
        fn poll_write_vectored(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            bufs: &[std::io::IoSlice<'_>],
        ) -> Poll<std::io::Result<usize>> {
            let polled = Pin::new(&mut self.inner).poll_write_vectored(cx, bufs);
            if let Poll::Ready(Ok(n)) = &polled {
                let mut all: Vec<u8> = bufs.iter().flat_map(|b| b.iter().copied()).collect();
                all.truncate(*n);
                self.writes.lock().unwrap().push(all);
            }
            polled
        }
        fn is_write_vectored(&self) -> bool {
            self.inner.is_write_vectored()
        }
        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }
        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<std::io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    /// Serve one GET whose response body is `chunks` (all ready at once) and return the body the
    /// client read and every write the server made, in order.
    async fn streamed_response_writes(chunks: Vec<&'static [u8]>) -> (Vec<u8>, Vec<Vec<u8>>) {
        use http_body_util::BodyExt;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (mut client, server) = tokio::io::duplex(1024 * 1024);
        let writes = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let io = Recording {
            inner: server,
            writes: writes.clone(),
        };
        let task = tokio::spawn(async move {
            serve(
                io,
                move |_req| {
                    let frames: Vec<Result<http_body::Frame<Bytes>, hj_core::BoxError>> = chunks
                        .iter()
                        .map(|c| Ok(http_body::Frame::data(Bytes::from_static(c))))
                        .collect();
                    async move {
                        let body =
                            http_body_util::StreamBody::new(futures_util::stream::iter(frames));
                        Response::new(hj_core::Body::Stream(BodyExt::boxed(body)))
                    }
                },
                Config::default(),
                None,
            )
            .await
        });
        let mut wire = crate::conn::PREFACE.to_vec();
        frame::write_settings(&mut wire, &[]);
        get_headers(&mut Encoder::new(), 1, "/", &mut wire);
        client.write_all(&wire).await.unwrap();
        let mut seen = Vec::new();
        let mut buf = [0u8; 4096];
        let mut body = Vec::new();
        'read: loop {
            let n = tokio::time::timeout(Duration::from_secs(3), client.read(&mut buf))
                .await
                .expect("the response arrives")
                .unwrap();
            assert!(n > 0, "the server closed before the response ended");
            seen.extend_from_slice(&buf[..n]);
            body.clear();
            for (kind, flags, sid, payload) in parse_frames(&seen[..]) {
                if kind == frame::kind::DATA && sid == 1 {
                    body.extend_from_slice(&payload);
                    if flags & frame::flags::END_STREAM != 0 {
                        break 'read;
                    }
                }
            }
        }
        drop(client);
        let _ = task.await;
        let recorded = writes.lock().unwrap().clone();
        (body, recorded)
    }

    /// Number of non-empty DATA frames for stream 1 in `write` when it also carries the HEADERS of
    /// stream 1, else 0.
    fn data_frames_with_headers(write: &[u8]) -> usize {
        let frames = parse_frames(write);
        if !frames
            .iter()
            .any(|f| f.0 == frame::kind::HEADERS && f.2 == 1)
        {
            return 0;
        }
        frames
            .iter()
            .filter(|f| f.0 == frame::kind::DATA && f.2 == 1 && !f.3.is_empty())
            .count()
    }

    /// A streamed response whose first chunk is already queued leaves in the same write as its
    /// HEADERS (one TLS record and one segment on the wire), not in a write of its own.
    #[tokio::test]
    async fn streamed_headers_share_a_write_with_a_ready_first_chunk() {
        let (body, writes) = streamed_response_writes(vec![b"first chunk ", b"second chunk"]).await;
        assert_eq!(body, b"first chunk second chunk");
        assert!(
            writes.iter().any(|w| data_frames_with_headers(w) >= 1),
            "the response HEADERS left alone; writes: {:?}",
            writes
                .iter()
                .map(|w| parse_frames(w)
                    .iter()
                    .map(|f| (f.0, f.2))
                    .collect::<Vec<_>>())
                .collect::<Vec<_>>()
        );
    }

    /// Chunks that are all ready leave together with the HEADERS, not one flush cycle each.
    #[tokio::test]
    async fn streamed_ready_chunks_leave_in_one_write() {
        let (body, writes) =
            streamed_response_writes(vec![b"aaaa", b"bbbb", b"cccc", b"dddd", b"eeee"]).await;
        assert_eq!(body, b"aaaabbbbccccddddeeee");
        let best = writes.iter().map(|w| data_frames_with_headers(w)).max();
        assert!(
            best >= Some(4),
            "ready chunks were spread over several writes; most DATA frames sharing the HEADERS write: {best:?}"
        );
    }

    /// The initial SETTINGS wait for the first loop flush only when a whole client frame is
    /// already buffered; anything less (empty, partial header, partial payload) is flushed at once.
    #[test]
    fn first_frame_buffered_needs_a_whole_frame() {
        let mut settings = Vec::new();
        frame::write_settings(&mut settings, &[(frame::settings::MAX_FRAME_SIZE, 16384)]);
        assert!(!first_frame_buffered(&[]));
        assert!(!first_frame_buffered(&settings[..FrameHeader::LEN - 1]));
        assert!(!first_frame_buffered(&settings[..settings.len() - 1]));
        assert!(first_frame_buffered(&settings));
        let mut more = settings.clone();
        more.extend_from_slice(&[0, 0]);
        assert!(first_frame_buffered(&more));
        let mut empty_settings = Vec::new();
        frame::write_settings(&mut empty_settings, &[]);
        assert!(first_frame_buffered(&empty_settings));
    }

    /// A request that outlasts the idle window is not an idle connection: no GOAWAY
    /// may precede its response.
    #[test]
    fn monoio_idle_timer_waits_for_a_slow_handler() {
        use std::io::Write;

        let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = std_listener.local_addr().unwrap();
        let client = std::thread::spawn(move || {
            let mut stream = std::net::TcpStream::connect(address).unwrap();
            let mut wire = crate::conn::PREFACE.to_vec();
            frame::write_settings(&mut wire, &[]);
            get_headers(&mut Encoder::new(), 1, "/slow", &mut wire);
            stream.write_all(&wire).unwrap();
            let mut seen = Vec::new();
            read_frames_until(&mut stream, &mut seen, Duration::from_secs(3), |f| {
                f.iter().any(|&(kind, _, _, _)| kind == frame::kind::DATA)
            })
        });
        let mut runtime = monoio::RuntimeBuilder::<monoio::IoUringDriver>::new()
            .enable_timer()
            .build()
            .unwrap();
        let _ = runtime.block_on(async move {
            let (stream, _) = std_listener.accept().unwrap();
            stream.set_nonblocking(true).unwrap();
            let stream = monoio::net::TcpStream::from_std(stream).unwrap();
            serve_local(
                stream,
                |_req: Request| async {
                    // Finished from another thread, as the production bridge does.
                    let (done, wait) = tokio::sync::oneshot::channel::<()>();
                    std::thread::spawn(move || {
                        std::thread::sleep(Duration::from_millis(400));
                        let _ = done.send(());
                    });
                    let _ = wait.await;
                    Response::new(hj_core::Body::Full(Bytes::from_static(b"late")))
                },
                Config {
                    conn_idle_timeout: Some(Duration::from_millis(100)),
                    ..Config::default()
                },
            )
            .await
        });
        let frames = client.join().unwrap();
        let kinds: Vec<u8> = frames.iter().map(|f| f.0).collect();
        let goaway = kinds.iter().position(|&k| k == frame::kind::GOAWAY);
        let data = kinds
            .iter()
            .position(|&k| k == frame::kind::DATA)
            .unwrap_or_else(|| panic!("no response arrived: {kinds:?}"));
        assert!(
            goaway.is_none_or(|g| g > data),
            "GOAWAY preceded the response of a request in flight: {kinds:?}"
        );
    }

    /// A response leaves in batches, and between two of them the connection waits for
    /// nothing. Neither a client that has stopped sending (#1503) nor the idle timer (#1504)
    /// may end it there.
    #[test]
    fn a_response_between_two_batches_is_finished() {
        use std::io::Write;

        const BODY: usize = 1 << 20;
        let paced = Config {
            conn_idle_timeout: Some(Duration::from_millis(50)),
            bandwidth_limit: 768 << 10,
            ..Config::default()
        };
        for (half_closed, config) in [(false, paced), (true, Config::default())] {
            let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let address = std_listener.local_addr().unwrap();
            let client = std::thread::spawn(move || {
                let mut stream = std::net::TcpStream::connect(address).unwrap();
                let mut wire = crate::conn::PREFACE.to_vec();
                let window = [(frame::settings::INITIAL_WINDOW_SIZE, 1 << 21)];
                frame::write_settings(&mut wire, &window);
                frame::write_window_update(&mut wire, 0, 1 << 21);
                get_headers(&mut Encoder::new(), 1, "/large", &mut wire);
                stream.write_all(&wire).unwrap();
                if half_closed {
                    stream.shutdown(std::net::Shutdown::Write).unwrap();
                }
                read_frames_until(&mut stream, &mut Vec::new(), Duration::from_secs(5), |f| {
                    f.iter().any(|(kind, flags, _, _)| {
                        *kind == frame::kind::DATA && flags & frame::flags::END_STREAM != 0
                    })
                })
            });
            let mut runtime = monoio::RuntimeBuilder::<monoio::IoUringDriver>::new()
                .enable_timer()
                .build()
                .unwrap();
            let _ = runtime.block_on(async move {
                let (stream, _) = std_listener.accept().unwrap();
                stream.set_nonblocking(true).unwrap();
                let stream = monoio::net::TcpStream::from_std(stream).unwrap();
                let respond = |_req: Request| async {
                    Response::new(hj_core::Body::Full(Bytes::from(vec![b'x'; BODY])))
                };
                serve_local(stream, respond, config).await
            });
            let frames = client.join().unwrap();
            let received: usize = frames
                .iter()
                .filter(|(kind, ..)| *kind == frame::kind::DATA)
                .map(|(.., payload)| payload.len())
                .sum();
            let goaway = frames.iter().any(|(kind, ..)| *kind == frame::kind::GOAWAY);
            assert_eq!(
                (received, goaway),
                (BODY, false),
                "half closed: {half_closed}"
            );
        }
    }

    /// The loop polls a new handler once with a waker that does nothing, so a timer started
    /// in that poll has to take the waker of the next one.
    #[test]
    fn a_timer_wakes_the_task_that_polled_it_last() {
        use std::task::{Context, Waker};
        let mut runtime = monoio::RuntimeBuilder::<monoio::IoUringDriver>::new()
            .enable_timer()
            .build()
            .unwrap();
        let waited = runtime.block_on(async {
            let started = std::time::Instant::now();
            let mut timer = std::pin::pin!(monoio::time::sleep(Duration::from_millis(20)));
            let first = timer.as_mut().poll(&mut Context::from_waker(Waker::noop()));
            assert!(first.is_pending());
            // The longer timer ends the test if the first one wakes nobody.
            monoio::select! {
                _ = timer => {}
                _ = monoio::time::sleep(Duration::from_secs(2)) => {}
            }
            started.elapsed()
        });
        assert!(waited < Duration::from_secs(1), "woken after {waited:?}");
    }

    /// A burst raises the peak for good, but the number of streams in progress drops back.
    #[test]
    fn stream_load_follows_the_connection() {
        use std::io::Write;
        let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = std_listener.local_addr().unwrap();
        let client = std::thread::spawn(move || {
            let mut stream = std::net::TcpStream::connect(address).unwrap();
            let mut encoder = Encoder::new();
            let mut wire = crate::conn::PREFACE.to_vec();
            frame::write_settings(&mut wire, &[]);
            get_headers(&mut encoder, 1, "/burst", &mut wire);
            get_headers(&mut encoder, 3, "/burst", &mut wire);
            let mut seen = Vec::new();
            for answers in [2, 1] {
                stream.write_all(&wire).unwrap();
                read_frames_until(&mut stream, &mut seen, Duration::from_secs(3), |f| {
                    f.iter().filter(|f| f.0 == frame::kind::DATA).count() == answers
                });
                wire.clear();
                get_headers(&mut encoder, 5, "/alone", &mut wire);
            }
        });
        let loads = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let seen = loads.clone();
        let mut runtime = monoio::RuntimeBuilder::<monoio::IoUringDriver>::new()
            .enable_timer()
            .build()
            .unwrap();
        let _ = runtime.block_on(async move {
            let (stream, _) = std_listener.accept().unwrap();
            stream.set_nonblocking(true).unwrap();
            serve_local_with_stream_load(
                monoio::net::TcpStream::from_std(stream).unwrap(),
                Vec::new(),
                move |_req: Request, load: StreamLoad| {
                    let seen = seen.clone();
                    async move {
                        monoio::time::sleep(Duration::from_millis(50)).await;
                        seen.borrow_mut().push((load.peak, load.live()));
                        Response::new(hj_core::Body::Full(Bytes::from_static(b"done")))
                    }
                },
                Config::default(),
                None,
            )
            .await
        });
        client.join().unwrap();
        let loads = loads.borrow();
        assert_eq!(loads[0], (1, 2), "both of the burst are in progress");
        assert_eq!(loads[2], (2, 1), "the last one is alone");
    }

    /// Regression: the loop closed with the peer's in-flight WINDOW_UPDATEs
    /// unread, so the kernel answered the close with a RST that discarded the
    /// unsent tail of the final response.
    #[test]
    fn monoio_close_drains_unread_input_before_dropping_socket() {
        use std::io::{Read, Write};

        const BODY: usize = 16 * 1024 * 1024;
        const WINDOW: u32 = 8 * 1024 * 1024;

        let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = std_listener.local_addr().unwrap();
        let client = std::thread::spawn(move || {
            let socket = rustix::net::socket(
                rustix::net::AddressFamily::INET,
                rustix::net::SocketType::STREAM,
                None,
            )
            .unwrap();
            rustix::net::sockopt::set_socket_recv_buffer_size(&socket, 64 * 1024).unwrap();
            rustix::net::connect(&socket, &address).unwrap();
            let mut stream = std::net::TcpStream::from(socket);
            let mut wire = crate::conn::PREFACE.to_vec();
            frame::write_settings(&mut wire, &[(frame::settings::INITIAL_WINDOW_SIZE, WINDOW)]);
            frame::write_window_update(&mut wire, 0, WINDOW - 65_535);
            get_headers(&mut Encoder::new(), 1, "/big", &mut wire);
            frame::write_goaway(&mut wire, 0, frame::error_code::NO_ERROR);
            stream.write_all(&wire).unwrap();

            let mut seen = Vec::new();
            let mut buf = vec![0u8; 64 * 1024];
            let (mut cursor, mut unacked, mut data, mut end_stream) =
                (0usize, 0usize, 0usize, false);
            let outcome = loop {
                std::thread::sleep(Duration::from_micros(300));
                match stream.read(&mut buf) {
                    Ok(0) => break "eof".to_string(),
                    Ok(n) => seen.extend_from_slice(&buf[..n]),
                    Err(e) => break e.to_string(),
                }
                for (kind, flags, _, payload) in parse_frames(&seen[cursor..]) {
                    cursor += 9 + payload.len();
                    if kind == frame::kind::DATA {
                        data += payload.len();
                        unacked += payload.len();
                        end_stream |= flags & frame::flags::END_STREAM != 0;
                    }
                }
                if unacked >= 1 << 20 && !end_stream {
                    let mut wire = Vec::new();
                    frame::write_window_update(&mut wire, 0, unacked as u32);
                    frame::write_window_update(&mut wire, 1, unacked as u32);
                    unacked = 0;
                    let _ = stream.write_all(&wire);
                }
            };
            (data, end_stream, outcome)
        });

        let mut runtime = monoio::RuntimeBuilder::<monoio::IoUringDriver>::new()
            .enable_timer()
            .build()
            .unwrap();
        let _ = runtime.block_on(async move {
            let (stream, _) = std_listener.accept().unwrap();
            rustix::net::sockopt::set_socket_send_buffer_size(&stream, 256 * 1024).unwrap();
            stream.set_nonblocking(true).unwrap();
            let stream = monoio::net::TcpStream::from_std(stream).unwrap();
            let body = Bytes::from(vec![b'a'; BODY]);
            serve_local(
                stream,
                move |_req: Request| {
                    std::future::ready(Response::new(hj_core::Body::Full(body.clone())))
                },
                Config::default(),
            )
            .await
        });
        // Keep the ring alive so the deferred close is actually submitted.
        runtime.block_on(async { monoio::time::sleep(Duration::from_millis(300)).await });
        let (data, end_stream, outcome) = client.join().unwrap();
        assert_eq!(
            (data, end_stream, outcome.as_str()),
            (BODY, true, "eof"),
            "the final response must arrive whole and end in an orderly close"
        );
    }

    /// Regression: a stream the body deadline reset must be recorded like every other
    /// server RST. Otherwise the client's trailers racing our RST_STREAM look like
    /// §5.1.1 stream-id reuse and GOAWAY every stream on the connection.
    #[test]
    fn monoio_trailers_after_body_deadline_reset_keep_the_connection() {
        use std::io::Write;

        let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = std_listener.local_addr().unwrap();
        std_listener.set_nonblocking(true).unwrap();

        let client = std::thread::spawn(move || {
            let mut stream = std::net::TcpStream::connect(address).unwrap();
            stream.write_all(&body_budget_request_wire(false)).unwrap();
            let mut seen = Vec::new();
            let frames = read_frames_until(&mut stream, &mut seen, Duration::from_secs(3), |f| {
                f.iter()
                    .any(|&(kind, _, sid, _)| kind == frame::kind::RST_STREAM && sid == 1)
            });
            assert!(
                frames
                    .iter()
                    .any(|&(kind, _, sid, _)| kind == frame::kind::RST_STREAM && sid == 1),
                "the body deadline must reset stream 1"
            );

            // Trailers for the reset stream, then a fresh request on stream 3.
            let mut wire = Vec::new();
            let mut trailer_block = Vec::new();
            let mut trailer_encoder = Encoder::new();
            trailer_encoder.encode_header(&mut trailer_block, "x-trailer", "1");
            frame::write_frame(
                &mut wire,
                frame::kind::HEADERS,
                frame::flags::END_HEADERS | frame::flags::END_STREAM,
                1,
                &trailer_block,
            );
            let mut encoder = Encoder::new();
            get_headers(&mut encoder, 3, "/", &mut wire);
            stream.write_all(&wire).unwrap();
            let frames = read_frames_until(&mut stream, &mut seen, Duration::from_secs(3), |f| {
                f.iter().any(|&(kind, _, sid, _)| {
                    kind == frame::kind::GOAWAY || (kind == frame::kind::HEADERS && sid == 3)
                })
            });
            frames
        });

        serve_one_monoio_connection(
            std_listener,
            Config {
                conn_idle_timeout: Some(Duration::from_secs(2)),
                request_body_timeout: Some(Duration::from_millis(100)),
                ..Config::default()
            },
        );

        let frames = client.join().unwrap();
        assert!(
            !frames.iter().any(|&(kind, ..)| kind == frame::kind::GOAWAY),
            "late trailers on a stream we reset must not tear down the connection"
        );
        assert!(
            frames
                .iter()
                .any(|&(kind, _, sid, _)| kind == frame::kind::HEADERS && sid == 3),
            "the next request on the same connection must still be answered"
        );
    }

    /// The production loop: one cheap completed request per cancelled dispatched one must
    /// not keep paying the rapid-reset budget back.
    #[test]
    fn monoio_cheap_completions_do_not_refund_the_rapid_reset_budget() {
        use std::io::Write;

        let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = std_listener.local_addr().unwrap();
        std_listener.set_nonblocking(true).unwrap();

        let client = std::thread::spawn(move || {
            let mut stream = std::net::TcpStream::connect(address).unwrap();
            let mut wire = crate::conn::PREFACE.to_vec();
            frame::write_settings(&mut wire, &[]);
            stream.write_all(&wire).unwrap();
            let mut encoder = Encoder::new();
            let mut seen = Vec::new();
            for pair in 0..1000u32 {
                let (fast, slow) = (1 + 4 * pair, 3 + 4 * pair);
                let mut wire = Vec::new();
                get_headers(&mut encoder, fast, "/", &mut wire);
                get_headers(&mut encoder, slow, "/slow", &mut wire);
                frame::write_rst_stream(&mut wire, slow, error_code::CANCEL);
                stream.write_all(&wire).unwrap();
                let frames =
                    read_frames_until(&mut stream, &mut seen, Duration::from_secs(3), |f| {
                        f.iter().any(|&(kind, _, sid, _)| {
                            kind == frame::kind::GOAWAY
                                || (kind == frame::kind::HEADERS && sid == fast)
                        })
                    });
                if let Some((.., payload)) = frames
                    .iter()
                    .find(|&&(kind, ..)| kind == frame::kind::GOAWAY)
                {
                    let code = u32::from_be_bytes(payload[4..8].try_into().unwrap());
                    return Some((pair, code));
                }
                assert!(
                    frames
                        .iter()
                        .any(|&(kind, _, sid, _)| kind == frame::kind::HEADERS && sid == fast),
                    "pair {pair}: the cheap request must be answered"
                );
            }
            None
        });

        let goaways_before = rapid_reset_goaways();
        serve_one_monoio_connection(std_listener, Config::default());

        let (pairs, code) = client
            .join()
            .unwrap()
            .expect("1:1 cancel:complete pairs never exhausted the reset budget");
        assert_eq!(code, error_code::ENHANCE_YOUR_CALM);
        assert!(rapid_reset_goaways() > goaways_before);
        assert!(
            (190..=300).contains(&pairs),
            "cut off after {pairs} pairs; the burst is 200 plus slow refill"
        );
    }

    /// Regression: WINDOW_UPDATEs for streams whose responses already finished used to be
    /// parked as "pre-response credit" forever. Once 4096 had accumulated on a long-lived
    /// connection, real pre-response credit was dropped and a response that needed it
    /// stalled. The peer here advertises a zero initial window, so the final response body
    /// can only flow on the credit granted before the response begins.
    #[test]
    fn monoio_finished_stream_credit_does_not_starve_new_streams() {
        use std::io::Write;

        const BATCH: u32 = 128;
        const WARMUP_STREAMS: u32 = 4096;

        let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = std_listener.local_addr().unwrap();
        std_listener.set_nonblocking(true).unwrap();

        let client = std::thread::spawn(move || {
            let mut stream = std::net::TcpStream::connect(address).unwrap();
            let mut encoder = Encoder::new();
            let mut wire = crate::conn::PREFACE.to_vec();
            frame::write_settings(&mut wire, &[(frame::settings::INITIAL_WINDOW_SIZE, 0)]);
            stream.write_all(&wire).unwrap();

            let mut seen = Vec::new();
            let mut next_sid = 1u32;
            let mut finished = 0u32;
            while finished < WARMUP_STREAMS {
                let first = next_sid;
                let mut wire = Vec::new();
                for _ in 0..BATCH {
                    get_headers(&mut encoder, next_sid, "/", &mut wire);
                    next_sid += 2;
                }
                stream.write_all(&wire).unwrap();
                let last = next_sid - 2;
                let frames =
                    read_frames_until(&mut stream, &mut seen, Duration::from_secs(10), |f| {
                        f.iter().any(|&(kind, flags, sid, _)| {
                            kind == frame::kind::HEADERS
                                && sid == last
                                && flags & frame::flags::END_STREAM != 0
                        })
                    });
                assert!(
                    !frames.iter().any(|&(kind, ..)| kind == frame::kind::GOAWAY),
                    "warm-up must not trip a connection error"
                );
                // Credit for every stream that just finished — the grants that leaked.
                let mut wire = Vec::new();
                let mut sid = first;
                while sid <= last {
                    frame::write_window_update(&mut wire, sid, 1);
                    sid += 2;
                }
                stream.write_all(&wire).unwrap();
                finished += BATCH;
            }

            let body_sid = next_sid;
            let mut wire = Vec::new();
            get_headers(&mut encoder, body_sid, "/body", &mut wire);
            frame::write_window_update(&mut wire, body_sid, 10);
            stream.write_all(&wire).unwrap();
            let frames = read_frames_until(&mut stream, &mut seen, Duration::from_secs(3), |f| {
                f.iter().any(|&(kind, flags, sid, _)| {
                    kind == frame::kind::DATA
                        && sid == body_sid
                        && flags & frame::flags::END_STREAM != 0
                })
            });
            (frames, body_sid)
        });

        serve_one_monoio_connection(
            std_listener,
            Config {
                conn_idle_timeout: Some(Duration::from_secs(5)),
                ..Config::default()
            },
        );

        let (frames, body_sid) = client.join().unwrap();
        let body: Vec<u8> = frames
            .iter()
            .filter(|&&(kind, _, sid, _)| kind == frame::kind::DATA && sid == body_sid)
            .flat_map(|(_, _, _, payload)| payload.iter().copied())
            .collect();
        assert_eq!(
            body, b"0123456789",
            "pre-response credit must reach the new stream despite earlier late grants"
        );
    }
}

#[cfg(test)]
mod pacer_tests {
    use super::*;

    #[test]
    fn out_queue_total_bytes_covers_inline_and_body_segments() {
        let mut q = OutQueue::default();
        q.frames(|f| f.extend_from_slice(b"1234"));
        q.body(bytes::Bytes::from_static(b"abcdef"));
        assert_eq!(q.total_bytes(), 10, "inline + body segment lengths");
        assert!(!q.is_empty());
        assert_eq!(OutQueue::default().total_bytes(), 0);
    }

    #[test]
    fn h2_config_pacing_defaults_off() {
        assert_eq!(Config::default().bandwidth_limit, 0);
    }
}

#[cfg(test)]
mod peer_goaway_monoio_tests {
    use super::*;
    use std::io::{Read, Write};
    use std::time::{Duration, Instant};

    const BODY_LEN: usize = 100_000;

    fn get(enc: &mut Encoder, wire: &mut Vec<u8>, sid: u32) {
        let mut block = Vec::new();
        enc.encode_header(&mut block, ":method", "GET");
        enc.encode_header(&mut block, ":path", "/");
        enc.encode_header(&mut block, ":scheme", "https");
        enc.encode_header(&mut block, ":authority", "example.com");
        frame::write_frame(
            wire,
            frame::kind::HEADERS,
            frame::flags::END_HEADERS | frame::flags::END_STREAM,
            sid,
            &block,
        );
    }

    /// Returns (body bytes on stream 1, END_STREAM seen, streams refused, server closed).
    fn run(credit_with_goaway: bool, extra_stream: bool) -> (usize, bool, Vec<u32>, bool) {
        let std_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = std_listener.local_addr().unwrap();
        std_listener.set_nonblocking(true).unwrap();
        let server = std::thread::spawn(move || {
            let mut runtime = monoio::RuntimeBuilder::<monoio::IoUringDriver>::new()
                .enable_timer()
                .build()
                .unwrap();
            runtime.block_on(async move {
                let listener = monoio::net::TcpListener::from_std(std_listener).unwrap();
                let (stream, _) = listener.accept().await.unwrap();
                serve_local_with_prefix(
                    stream,
                    Vec::new(),
                    |_| {
                        std::future::ready(Response::new(hj_core::Body::Full(Bytes::from(
                            vec![b'x'; BODY_LEN],
                        ))))
                    },
                    Config::default(),
                    None,
                )
                .await
            })
        });

        let mut stream = std::net::TcpStream::connect(address).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_millis(50)))
            .unwrap();
        let mut enc = Encoder::new();
        let mut wire = crate::conn::PREFACE.to_vec();
        frame::write_settings(&mut wire, &[(settings::INITIAL_WINDOW_SIZE, 16384)]);
        get(&mut enc, &mut wire, 1);
        frame::write_goaway(&mut wire, 0, error_code::NO_ERROR);
        if credit_with_goaway {
            frame::write_window_update(&mut wire, 1, 1_000_000);
            frame::write_window_update(&mut wire, 0, 1_000_000);
        }
        if extra_stream {
            get(&mut enc, &mut wire, 3);
        }
        stream.write_all(&wire).unwrap();

        let (mut seen, mut at) = (Vec::new(), 0usize);
        let (mut body, mut ended, mut refused, mut closed) = (0usize, false, Vec::new(), false);
        let mut granted = credit_with_goaway;
        let started = Instant::now();
        let mut buf = [0u8; 16384];
        while started.elapsed() < Duration::from_secs(3) {
            match stream.read(&mut buf) {
                Ok(0) => {
                    closed = true;
                    break;
                }
                Ok(n) => seen.extend_from_slice(&buf[..n]),
                Err(e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::TimedOut => {}
                Err(_) => break,
            }
            while let Some(h) = seen.get(at..at + 9) {
                let hdr = FrameHeader::parse(h).unwrap();
                let Some(p) = seen.get(at + 9..at + 9 + hdr.length as usize) else {
                    break;
                };
                match hdr.kind {
                    frame::kind::DATA if hdr.stream_id == 1 => {
                        body += p.len();
                        ended |= hdr.flags & frame::flags::END_STREAM != 0;
                    }
                    frame::kind::RST_STREAM
                        if u32::from_be_bytes(p[..4].try_into().unwrap())
                            == error_code::REFUSED_STREAM =>
                    {
                        refused.push(hdr.stream_id);
                    }
                    _ => {}
                }
                at += 9 + hdr.length as usize;
            }
            if !granted && body >= 16384 {
                granted = true;
                let mut w = Vec::new();
                frame::write_window_update(&mut w, 1, 1_000_000);
                frame::write_window_update(&mut w, 0, 1_000_000);
                stream.write_all(&w).unwrap();
            }
        }
        drop(stream);
        server.join().unwrap().unwrap();
        (body, ended, refused, closed)
    }

    #[test]
    fn monoio_peer_goaway_keeps_reading_window_updates() {
        let (body, ended, _, closed) = run(false, false);
        assert!(ended && body == BODY_LEN, "truncated: {body}/{BODY_LEN}");
        assert!(closed, "server closes once the drained response completes");
    }

    #[test]
    fn monoio_peer_goaway_with_window_update_in_same_write() {
        let (body, ended, _, closed) = run(true, false);
        assert!(ended && body == BODY_LEN, "truncated: {body}/{BODY_LEN}");
        assert!(closed);
    }

    #[test]
    fn monoio_peer_goaway_refuses_later_streams() {
        let (body, ended, refused, closed) = run(false, true);
        assert!(ended && body == BODY_LEN, "truncated: {body}/{BODY_LEN}");
        assert_eq!(refused, vec![3]);
        assert!(closed);
    }

    #[test]
    fn idle_output_can_move_between_connections_only_after_flush() {
        OUT_INLINE_POOL.with(|cell| cell.borrow_mut().clear());
        let mut a = OutQueue {
            inline: PooledInlineBuf::take_pooled(),
            ..OutQueue::default()
        };
        let original = a.inline.as_ptr();
        a.frames(|out| out.extend_from_slice(b"first"));
        a.park_idle_output();
        assert_eq!(a.inline.as_slice(), b"first");
        assert_eq!(a.total_bytes(), 5);
        a.clear();
        a.park_idle_output();
        a.park_idle_output();
        assert_eq!(a.inline.capacity(), 0);
        let mut b = OutQueue::default();
        // An input-only turn (including a flush with no output) must not
        // check the buffer back out. The first writer gets it.
        a.clear();
        assert_eq!(a.inline.capacity(), 0);
        assert!(b.inline.is_empty());
        b.frames(|out| out.extend_from_slice(b"second"));
        assert_eq!(b.inline.as_ptr(), original);
        a.frames(|out| out.extend_from_slice(b"third"));
        assert_ne!(a.inline.as_ptr(), b.inline.as_ptr());
        assert_eq!(b.inline.as_slice(), b"second");
        assert_eq!(a.inline.as_slice(), b"third");
    }

    #[test]
    fn inline_body_slice_reclaims_only_on_first_copy() {
        OUT_INLINE_POOL.with(|cell| cell.borrow_mut().clear());
        let mut out = OutQueue::default();
        out.frames(|buf| buf.extend_from_slice(b"flushed"));
        let original = out.inline.as_ptr();
        out.clear();
        out.park_idle_output();
        let backing = out.push_body_backing(Bytes::from_static(b"012345"));
        out.body_slice(backing, 2, 0);
        assert_eq!(out.inline.capacity(), 0);
        out.body_slice(backing, 2, 2);
        out.frames(|buf| buf.push(b'!'));
        assert_eq!(out.inline.as_ptr(), original);
        assert_eq!(out.inline.as_slice(), b"23!");
        assert_eq!(out.total_bytes(), 3);
        assert!(matches!(out.segs.as_slice(), [Seg::Inline(0, 3)]));
        out.park_idle_output();
        assert_eq!(out.inline.as_slice(), b"23!");
    }

    #[test]
    fn out_queue_recycles_bounded_inline_buffers_and_drops_oversized() {
        OUT_INLINE_POOL.with(|cell| cell.borrow_mut().clear());
        let q = OutQueue {
            inline: PooledInlineBuf::take_pooled(),
            ..OutQueue::default()
        };
        let ptr = q.inline.as_ptr();
        assert!(q.inline.capacity() >= OUT_INLINE_INIT_CAP);
        drop(q);

        let reused = PooledInlineBuf::take_pooled();
        assert_eq!(reused.as_ptr(), ptr);
        drop(reused);

        let big = OutQueue {
            inline: PooledInlineBuf(Vec::with_capacity(OUT_INLINE_MAX_RETAIN + 4096)),
            ..OutQueue::default()
        };
        drop(big);
        OUT_INLINE_POOL.with(|cell| {
            assert!(
                cell.borrow()
                    .iter()
                    .all(|b| b.capacity() <= OUT_INLINE_MAX_RETAIN)
            );
        });
    }
}
