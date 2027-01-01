//! Cross-runtime bridge: the monoio io_uring request cores hand each request to a
//! **tokio side-runtime** that owns `ServerState` and runs the (tokio-coupled)
//! httpjet pipeline (`pipeline::handle` → vhost/cache/rewrite/lsphp/proxy), then
//! the response is buffered back to the monoio caller to write over io_uring.
//!
//! This lets the io_uring TCP transports (H1/H2) serve the REAL pipeline without
//! porting lsphp/proxy/cache off tokio. The hop is a channel send + a oneshot
//! await; the oneshot is awaited on the monoio executor and woken by the tokio
//! side — wakers are runtime-agnostic, so it crosses the boundary cleanly. The
//! per-request cost (~µs) is negligible against PHP/pipeline work.

use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use bytes::Bytes;
use http_body_util::BodyExt;
#[cfg(test)]
use tokio::sync::Semaphore;
use tokio::sync::{Notify, mpsc, oneshot};
use tokio::task::JoinHandle;

use hj_core::{Body, Proto, Recycled, Request, Response};

use crate::lscache::after_reply::{self, AfterReply};
use crate::serving_generation::RequestGeneration;

/// What a serving core hands to the pipeline with a request it declined.
#[derive(Clone)]
pub(crate) enum PreparedPrefix {
    Checked(CheckedPrefix),
    /// A completed PHP GET, paired with the request's single-use LsapiResume.
    Rendered(crate::pipeline::RenderedPage),
    /// A percent-decoded path from a declined H2 probe. Policy still runs in full.
    Decoded(crate::pipeline::DecodedPath),
}

/// Pre-validated request prefix computed on the monoio serving core when
/// `fast_serve` declines post-prefix (e.g. script miss, cache miss, or
/// adaptive LSAPI shedding). Adopted by `pipeline::handle_inner` when
/// `generation == state.generation` so Tokio skips redundant vhost resolution,
/// ACL classification, client-IP resolution, and mTLS gate checks.
#[derive(Clone)]
pub(crate) struct CheckedPrefix {
    pub generation: u64,
    pub vhost_name: String,
    pub vhost: Arc<hj_core::config::VHostConfig>,
    pub route_kind: hj_core::RouteMatch,
    pub trusted_proxy: bool,
    pub effective_https: bool,
    pub forwarding_trusted: bool,
    pub client_ip: std::net::IpAddr,
    pub req_host: String,
    pub host_foreign: bool,
}

/// Per-request connection context the pipeline needs (peer/local addr, protocol,
/// TLS + mTLS state, SNI, SSL_* params). Carried across the runtime boundary
/// alongside the request. Its connection metadata is built once per handshake
/// and cloned per request; dispatch may then attach a request-generation snapshot.
#[derive(Clone)]
pub(crate) struct BridgeCtx {
    pub peer: std::net::SocketAddr,
    pub local: std::net::SocketAddr,
    pub proto: Proto,
    pub is_tls: bool,
    /// This connection's H1 writer can consume a pinned `Body::File` directly.
    /// True only for plain TCP H1 and successfully upgraded TLS 1.3 kTLS H1;
    /// userspace TLS, H2/H3, and UDS must stream through their existing paths.
    pub direct_file_egress: bool,
    /// (Tier 2) UDS connection: peer/local are loopback fabrications.
    pub peer_unix: bool,
    /// The listener requests a client certificate (`clientVerify` >= 1), so only a
    /// presented one lets forwarded client identity through (real IP, forwarding
    /// headers). Refusing a cert-less peer (`clientVerify` 2) happens at accept.
    pub client_auth_requested: bool,
    /// TLS SNI server_name (vhost routing key on the secure listener).
    pub sni: Option<std::sync::Arc<str>>,
    /// SSL_* CGI params (protocol/cipher/client-cert) for the LSAPI env, mirroring
    /// the tokio TLS path's `extract_tls_meta`.
    pub tls: Option<hj_core::TlsParams>,
    /// Application generation selected by the transport before dispatch. This
    /// travels beside the request instead of through `http::Extensions`, so a
    /// normal bridged request does not allocate an extension map merely to pin
    /// its reload snapshot.
    pub request_generation: Option<RequestGeneration>,
    /// Pre-validated routing + ACL + real-IP prefix carried from the monoio
    /// fast path into Tokio `handle_inner` when declining post-prefix.
    pub prepared_prefix: Option<Recycled<PreparedPrefix>>,
    /// Sideband correlated path trace (replaces `req.extensions_mut()` `Trace`).
    pub trace: Option<hj_core::timing::Trace>,
    /// Sideband on-core LSAPI execution outcome (avoids `req.extensions_mut()` on rendered pages).
    pub lsapi_resume: Option<hj_lsapi::LsapiResume>,
    /// This connection's share of the server-wide body budget for bridged
    /// response streams, shared by every request the connection carries
    /// (see [`CONNECTION_RESPONSE_MEM`]).
    pub response_budget: Arc<hj_core::budget::BodyBufferBudget>,
    /// The connection's TCP socket. Only for the serving core, which owns it, to read
    /// how far the peer has acknowledged a blocked H1 or H2 response.
    pub tcp_fd: Option<std::os::fd::RawFd>,
}

impl BridgeCtx {
    /// Reuse the forwarder's nonblocking read and its two memory leases.
    /// Plaintext and kTLS H1 keep their direct file transfer.
    pub(crate) fn try_resident_range(
        &self,
        file: &hj_core::FileBody,
        global: &Arc<hj_core::budget::BodyBufferBudget>,
    ) -> Option<Bytes> {
        if self.direct_file_egress {
            return None;
        }
        resident_range(
            file,
            &ResponseBudget {
                global: global.clone(),
                connection: self.response_budget.clone(),
            },
        )
    }

    /// A unix-domain-socket context: peer/local are fabricated loopback, the
    /// filesystem mode is the real access boundary.
    pub(crate) fn unix(local: std::net::SocketAddr, proto: Proto) -> Self {
        BridgeCtx {
            peer: std::net::SocketAddr::from(([127, 0, 0, 1], 0)),
            local,
            proto,
            is_tls: false,
            direct_file_egress: false,
            peer_unix: true,
            client_auth_requested: false,
            sni: None,
            tls: None,
            request_generation: None,
            prepared_prefix: None,
            trace: None,
            lsapi_resume: None,
            response_budget: connection_response_budget(),
            tcp_fd: None,
        }
    }

    /// A plaintext (non-TLS) context for the given peer/local/proto.
    pub(crate) fn plain(
        peer: std::net::SocketAddr,
        local: std::net::SocketAddr,
        proto: Proto,
    ) -> Self {
        BridgeCtx {
            peer,
            local,
            proto,
            is_tls: false,
            direct_file_egress: proto == Proto::Http1,
            peer_unix: false,
            client_auth_requested: false,
            sni: None,
            tls: None,
            request_generation: None,
            prepared_prefix: None,
            trace: None,
            lsapi_resume: None,
            response_budget: connection_response_budget(),
            tcp_fd: None,
        }
    }
}

/// The body half of a [`BridgeResp`]: either fully buffered (the common small / cache-HIT
/// case — byte-identical to the pre-streaming path) or a chunk channel the monoio side
/// drains incrementally (large files, large renders, SSE).
pub(crate) enum BridgeBody {
    Full(Bytes),
    /// A pinned file/range retained across the runtime boundary. Produced only
    /// when the H1 writer can use `sendfile(2)` (plain TCP or TLS 1.3 kTLS).
    File(hj_core::FileBody),
    /// Incremental items from the tokio forwarder. `len` is the total length when it is known
    /// up front. `trailers` is set when the body may end in [`StreamItem::Trailers`]: H1 then
    /// frames it `Transfer-Encoding: chunked` even if the length is known.
    Stream {
        rx: mpsc::Receiver<StreamItem>,
        len: Option<u64>,
        trailers: bool,
    },
}

/// One item of a [`BridgeBody::Stream`]. The channel closes at the end of the body.
pub(crate) enum StreamItem {
    Data(Bytes),
    /// The trailer section, always the last item.
    Trailers(Box<StreamTrailers>),
    /// The backend failed after the head was sent: the transport aborts the response
    /// (connection close / RST_STREAM) rather than finishing it cleanly.
    Abort,
}

pub(crate) struct StreamTrailers {
    pub(super) fields: http::HeaderMap,
    pub(super) lease: ResponseLease,
}

#[cfg(test)]
impl StreamItem {
    /// The item as a chunk of data; `Err` is an abort.
    pub(crate) fn data(self) -> Result<Bytes, ()> {
        match self {
            Self::Data(data) => Ok(data),
            Self::Trailers(_) => panic!("trailers in a body without them"),
            Self::Abort => Err(()),
        }
    }

    pub(crate) fn trailers(fields: http::HeaderMap) -> Self {
        let lease = ResponseBudget {
            global: connection_response_budget(),
            connection: connection_response_budget(),
        }
        .lease();
        Self::Trailers(Box::new(StreamTrailers { fields, lease }))
    }
}

/// A response handed back across the runtime boundary.
pub(crate) struct BridgeResp {
    pub suppress_h2_hints: bool,
    pub completion: Option<hj_core::ResponseCompletion>,
    pub status: http::StatusCode,
    pub headers: http::HeaderMap,
    /// Shared immutable response headers from `fast_memo` hits (avoids cloning
    /// `HeaderMap` on every H1/H3 fast-memo hit).
    pub shared_headers: Option<Arc<http::HeaderMap>>,
    pub body: BridgeBody,
    /// (Tier 2) Per-connection egress rate (bytes/sec) the H1 writer should pace this
    /// response with; None ⇒ the connection-wide ServeConfig default. Popped from the
    /// pipeline's `PerConnBandwidth` response extension.
    pub bw_rate: Option<u64>,
}

#[derive(Clone)]
pub(crate) struct UringUpgradeRequest {
    ready: mpsc::Sender<UringUpgradeIo>,
}

pub(crate) struct UringUpgradeIo {
    pub to_upstream: mpsc::Sender<Bytes>,
    pub from_upstream: mpsc::Receiver<Result<Bytes, ()>>,
}

impl UringUpgradeRequest {
    pub(crate) fn channel() -> (Self, mpsc::Receiver<UringUpgradeIo>) {
        let (ready, receiver) = mpsc::channel(1);
        (Self { ready }, receiver)
    }

    pub(crate) async fn handoff(self, io: UringUpgradeIo) -> Result<(), UringUpgradeIo> {
        self.ready.send(io).await.map_err(|e| e.0)
    }
}

/// Where a bridged request's reply goes. It travels in a recycled slot: a reply is some 300
/// bytes, and as part of the channel each would be new memory on the serving core.
pub(crate) struct ReplyTo(oneshot::Sender<Recycled<BridgeResp>>);

pub(crate) struct PendingReply(oneshot::Receiver<Recycled<BridgeResp>>);

pub(crate) fn reply_channel() -> (ReplyTo, PendingReply) {
    let (tx, rx) = oneshot::channel();
    (ReplyTo(tx), PendingReply(rx))
}

impl ReplyTo {
    /// Fails if the request was given up.
    fn send(self, reply: BridgeResp) -> Result<(), ()> {
        self.0.send(Recycled::new(reply)).map_err(drop)
    }

    fn is_closed(&self) -> bool {
        self.0.is_closed()
    }

    async fn closed(&mut self) {
        self.0.closed().await;
    }
}

#[cfg(test)]
impl PendingReply {
    fn try_recv(&mut self) -> Result<BridgeResp, oneshot::error::TryRecvError> {
        self.0.try_recv().map(Recycled::into_inner)
    }
}

impl Future for PendingReply {
    type Output = Result<BridgeResp, oneshot::error::RecvError>;

    fn poll(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Self::Output> {
        std::pin::Pin::new(&mut self.0)
            .poll(cx)
            .map_ok(Recycled::into_inner)
    }
}

struct BridgeReq {
    /// Reported by [`pages_wait`] until it is taken from the finishing queue.
    counted: bool,
    req: Request,
    ctx: BridgeCtx,
    resp: ReplyTo,
    permit: AdmissionPermit,
    body_budget: Arc<hj_core::budget::BodyBufferBudget>,
}

/// Buffer-vs-stream cutoff for a `Body::Stream`: a response that fully buffers within this
/// stays `Full` (so the dominant dynamic MISS path — forum pages are <100 KiB — keeps its
/// byte-identical `Content-Length` framing); a stream that exceeds it switches to
/// incremental delivery. SSE and `Body::File` bypass this and stream immediately.
const STREAM_THRESHOLD: usize = 256 * 1024;
/// Disk read chunk for a streamed `Body::File`.
pub(crate) const FILE_CHUNK: usize = 64 * 1024;
/// Bounded backpressure between the tokio forwarder and the monoio drainer.
const STREAM_CHANNEL_DEPTH: usize = 8;
/// Disk read size of a streamed file. Every piece costs a hand-over to the serving core:
/// half the size took a 20 MB download over HTTP/3 half as many system calls again, and
/// twice the size saved nothing more.
const FILE_PIECE: usize = 512 * 1024;
/// File pieces read ahead of the drainer. Each one holds a body-budget lease, so this
/// (not `STREAM_CHANNEL_DEPTH`) bounds what a stalled reader pins.
const FILE_READ_AHEAD: usize = 2;
/// Bridged response bytes one connection may hold queued across all its streams, so
/// a peer that stops reading (h2 window 0 on up to 256 streams) stalls only its own
/// streams instead of pinning the 512 MiB server-wide budget. A stalled file
/// stream pins 1.5 MiB (`FILE_READ_AHEAD` pieces plus the one the h2 sender
/// pulls even at window 0), so ~20 fit; a stream whose reader keeps up holds at most
/// `FILE_READ_AHEAD + 1` pieces, so draining downloads never wait on it.
pub(crate) const CONNECTION_RESPONSE_MEM: u64 = 32 * 1024 * 1024;
/// Connection share a stream claims before pulling its next upstream frame, held
/// while the backend produces it (unbounded for SSE). The connection's maximum
/// concurrent streams (256) all holding it idle take half of
/// [`CONNECTION_RESPONSE_MEM`].
const FRAME_CLAIM: u64 = 64 * 1024;
/// A buffered body below this size is not charged to the response budgets: a peer
/// withholding flow-control credit can pin at most 256 streams x this uncharged per
/// connection, and the lease would cost more than the bytes it accounts.
const FULL_LEASE_MIN: usize = 16 * 1024;
/// Global cap across every monoio core sharing this bridge. This stays above the
/// normal backend pool sizes while preventing multiplexed H2/H3 connections from
/// creating an unbounded number of pipeline futures.
pub(crate) const MAX_IN_FLIGHT_REQUESTS: usize = 2048;

/// (security #263/M-2) Upper bound on how long a request waits for a bridge
/// admission slot before being shed with 503. Generous enough that a genuinely
/// busy server queues briefly; short enough that a slow-stream flood cannot park
/// unbounded numbers of waiters.
const BRIDGE_ADMISSION_WAIT: std::time::Duration = std::time::Duration::from_secs(10);

fn bridge_admission_wait() -> std::time::Duration {
    if cfg!(test) {
        std::time::Duration::from_millis(200)
    } else {
        BRIDGE_ADMISSION_WAIT
    }
}

pub(crate) fn capacity_for_connection_limit(max_connections: u32) -> usize {
    match max_connections {
        0 => MAX_IN_FLIGHT_REQUESTS,
        configured => (configured as usize).min(MAX_IN_FLIGHT_REQUESTS),
    }
}

type LimitProvider = dyn Fn() -> usize + Send + Sync;

#[repr(align(64))]
struct CachePadded<T>(T);

impl<T> std::ops::Deref for CachePadded<T> {
    type Target = T;

    #[inline]
    fn deref(&self) -> &T {
        &self.0
    }
}

struct AdmissionGate {
    active: CachePadded<AtomicUsize>,
    waiters: CachePadded<AtomicUsize>,
    cached_limit: CachePadded<AtomicUsize>,
    limit: Arc<LimitProvider>,
    generation: AtomicU64,
    changed: Notify,
}

impl AdmissionGate {
    fn new(limit: Arc<LimitProvider>) -> Arc<Self> {
        let initial = (limit)().clamp(1, MAX_IN_FLIGHT_REQUESTS);
        Arc::new(Self {
            active: CachePadded(AtomicUsize::new(0)),
            waiters: CachePadded(AtomicUsize::new(0)),
            cached_limit: CachePadded(AtomicUsize::new(initial)),
            limit,
            generation: AtomicU64::new(0),
            changed: Notify::new(),
        })
    }

    #[inline]
    fn current_limit(&self) -> usize {
        self.cached_limit.0.load(Ordering::Relaxed)
    }

    fn try_acquire(self: &Arc<Self>) -> Option<AdmissionPermit> {
        loop {
            let limit = self.current_limit();
            let active = self.active.0.load(Ordering::Acquire);
            if active >= limit {
                return None;
            }
            let next = active + 1;
            if self
                .active
                .0
                .compare_exchange_weak(active, next, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
            {
                continue;
            }
            // A concurrent reload may lower the live limit between the first read and the
            // successful CAS. Confirm it before returning the permit; if this admission no
            // longer fits, roll back our own increment and wait under the new limit.
            if next <= self.cached_limit.0.load(Ordering::Acquire) {
                return Some(AdmissionPermit { gate: self.clone() });
            }
            self.active.0.fetch_sub(1, Ordering::AcqRel);
            self.changed.notify_one();
        }
    }

    async fn acquire(self: &Arc<Self>) -> AdmissionPermit {
        // Uncontended fast path: skip Notify waiter registration when capacity is open.
        if let Some(permit) = self.try_acquire() {
            return permit;
        }
        struct WaiterGuard<'a>(&'a AtomicUsize);
        impl Drop for WaiterGuard<'_> {
            fn drop(&mut self) {
                self.0.fetch_sub(1, Ordering::AcqRel);
            }
        }
        loop {
            let generation = self.generation.load(Ordering::Acquire);
            // SeqCst pairs with `AdmissionPermit::drop`'s SeqCst fetch_sub + waiters load
            // (Dekker's pattern) so a waiter on ARM64 can never miss `notify_one()`.
            self.waiters.0.fetch_add(1, Ordering::SeqCst);
            let _guard = WaiterGuard(&self.waiters.0);
            let notified = self.changed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if let Some(permit) = self.try_acquire() {
                return permit;
            }
            // `notify_waiters` does not retain a permit when no waiter is registered. The
            // generation closes that race for a limit raise between our snapshot and `enable`.
            if self.generation.load(Ordering::Acquire) != generation {
                continue;
            }
            notified.await;
        }
    }

    fn limit_changed(&self) {
        let updated = (self.limit)().clamp(1, MAX_IN_FLIGHT_REQUESTS);
        self.cached_limit.0.store(updated, Ordering::Release);
        self.generation.fetch_add(1, Ordering::AcqRel);
        self.changed.notify_waiters();
    }
}

struct AdmissionPermit {
    gate: Arc<AdmissionGate>,
}

impl Drop for AdmissionPermit {
    fn drop(&mut self) {
        let previous = self.gate.active.0.fetch_sub(1, Ordering::SeqCst);
        debug_assert!(previous > 0, "bridge admission count underflow");
        if self.gate.waiters.0.load(Ordering::SeqCst) > 0 {
            self.gate.changed.notify_one();
        }
    }
}

#[derive(Clone)]
pub(crate) struct BridgeAdmission {
    gate: Arc<AdmissionGate>,
}

impl BridgeAdmission {
    pub(crate) fn dynamic<L>(limit: L) -> Self
    where
        L: Fn() -> usize + Send + Sync + 'static,
    {
        let limit: Arc<LimitProvider> = Arc::new(limit);
        Self {
            gate: AdmissionGate::new(limit),
        }
    }

    #[cfg(test)]
    fn fixed(limit: usize) -> Self {
        assert!(limit > 0, "bridge capacity must be non-zero");
        Self::dynamic(move || limit)
    }

    pub(crate) fn limit_changed(&self) {
        self.gate.limit_changed();
    }
}

/// Cancel the request, including any pending response forwarding, until
/// the transport takes ownership of the reply.
struct AbortRequestOnDrop(Option<JoinHandle<()>>);

impl Drop for AbortRequestOnDrop {
    fn drop(&mut self) {
        if let Some(task) = &self.0 {
            task.abort();
        }
    }
}

type SpawnFn = dyn Fn(BridgeReq, &tokio::runtime::Handle) -> JoinHandle<()> + Send + Sync;

thread_local! {
    static BRIDGE_SHARD_RR: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Shared bitmaps tracking which worker shards (0..64) currently have parked
/// idle workers and which have non-empty queues, letting `enqueue_or_return`
/// jump straight to an idle empty shard in one atomic load instead of scanning
/// `2 * shard_count` cache lines per bridged request.
#[repr(align(64))]
#[derive(Default)]
struct ShardMasks {
    idle: AtomicU64,
    nonempty: AtomicU64,
}

#[repr(align(64))]
struct WorkerShard {
    rx: flume::Receiver<BridgeReq>,
    queued: AtomicUsize,
    idle: AtomicUsize,
    steal_wake: tokio::sync::Notify,
    mask_bit: u64,
    masks: Option<Arc<ShardMasks>>,
}

impl WorkerShard {
    // Publish before handing the job to flume. An in-progress send can
    // overestimate the depth, but a receiver never consumes an uncounted job.
    #[inline]
    fn enqueue_or_return(
        &self,
        tx: &flume::Sender<BridgeReq>,
        job: BridgeReq,
    ) -> Option<BridgeReq> {
        let prev = self.queued.fetch_add(1, Ordering::SeqCst);
        if prev == 0
            && let Some(masks) = &self.masks
        {
            masks.nonempty.fetch_or(self.mask_bit, Ordering::Release);
        }
        match tx.try_send(job) {
            Ok(()) => None,
            Err(flume::TrySendError::Full(job) | flume::TrySendError::Disconnected(job)) => {
                self.taken();
                Some(job)
            }
        }
    }

    #[inline]
    fn taken(&self) {
        let depth = self.queued.fetch_sub(1, Ordering::Relaxed);
        debug_assert!(depth > 0);
        if depth == 1
            && let Some(masks) = &self.masks
        {
            masks.nonempty.fetch_and(!self.mask_bit, Ordering::AcqRel);
            if self.queued.load(Ordering::SeqCst) > 0 {
                masks.nonempty.fetch_or(self.mask_bit, Ordering::Release);
            }
        }
    }

    #[inline]
    fn mark_idle(&self) {
        let prev = self.idle.fetch_add(1, Ordering::SeqCst);
        if prev == 0
            && let Some(masks) = &self.masks
        {
            masks.idle.fetch_or(self.mask_bit, Ordering::Release);
        }
    }

    #[inline]
    fn unmark_idle(&self) {
        let prev = self.idle.fetch_sub(1, Ordering::SeqCst);
        if prev == 1
            && let Some(masks) = &self.masks
        {
            masks.idle.fetch_and(!self.mask_bit, Ordering::AcqRel);
            if self.idle.load(Ordering::SeqCst) > 0 {
                masks.idle.fetch_or(self.mask_bit, Ordering::Release);
            }
        }
    }
}

// A ready handler can complete without returning to the executor. Starting
// every dequeue at home lets a replenished queue starve older work indefinitely.
#[inline]
fn pop_ready(shards: &[WorkerShard], cursor: &mut usize) -> Option<BridgeReq> {
    let mut at = *cursor;
    for _ in 0..shards.len() {
        let shard = shards.get(at)?;
        at = if at + 1 == shards.len() { 0 } else { at + 1 };
        if shard.queued.load(Ordering::SeqCst) != 0
            && let Ok(job) = shard.rx.try_recv()
        {
            shard.taken();
            *cursor = at;
            return Some(job);
        }
    }
    None
}

/// Wait for a job in the worker's own queue. `None`: look at every queue before parking again.
///
/// That is what `steal_wake` asks for, and what a worker owes that was woken for a job somebody
/// else took. While that job was coming, [`wake_spare_worker`] passed this worker over, so
/// another queue can hold one nobody was woken for. Its own queue can too: (flume 0.12) a
/// woken `RecvFut` puts its waker back only after it has released the empty queue.
async fn next_job<T>(
    own: &flume::Receiver<T>,
    mut steal_wake: std::pin::Pin<&mut tokio::sync::futures::Notified<'_>>,
) -> Option<Result<T, flume::RecvError>> {
    use std::task::Poll;
    let mut recv = own.recv_async();
    let mut waited = false;
    std::future::poll_fn(|cx| {
        if let Poll::Ready(job) = std::pin::Pin::new(&mut recv).poll(cx) {
            return Poll::Ready(Some(job));
        }
        // Take the wakeup even when leaving anyway. Dropped unread it goes to the next parked
        // worker of the shard, and with nothing to do it would go round them for ever.
        let asked = steal_wake.as_mut().poll(cx).is_ready();
        if asked || std::mem::replace(&mut waited, true) {
            return Poll::Ready(None);
        }
        Poll::Pending
    })
    .await
}

/// Wake one parked worker, preferably of another shard than `from`, to look for work queued
/// on any of them. A shard whose parked workers all have a job of their own coming is
/// passed over.
fn wake_spare_worker(shards: &[WorkerShard], from: usize) {
    for offset in 1..=shards.len() {
        if let Some(other) = shards.get((from + offset) % shards.len())
            && other.idle.load(Ordering::SeqCst) > other.queued.load(Ordering::SeqCst)
        {
            other.steal_wake.notify_one();
            return;
        }
    }
}

/// Rendered pages waiting to be finished at most; past that they run as tasks of their own.
const FINISHING_CAP: usize = 4096;

struct Finishing {
    jobs: WorkerShard,
    taken: AtomicUsize,
}

#[repr(align(128))]
struct Waiting(AtomicUsize);

fn waiting(quic: bool) -> &'static AtomicUsize {
    static TCP: Waiting = Waiting(AtomicUsize::new(0));
    static QUIC: Waiting = Waiting(AtomicUsize::new(0));
    if quic { &QUIC.0 } else { &TCP.0 }
}

/// Whether rendered pages wait for a pipeline worker.
pub(crate) fn pages_wait(quic: bool) -> bool {
    waiting(quic).load(Ordering::Relaxed) != 0
}

impl Finishing {
    /// `spare`: parked workers that have no other job coming. A page one of them is about to
    /// take does not wait, so serving cores need not hand over theirs because of it.
    fn push(
        &self,
        tx: &flume::Sender<BridgeReq>,
        mut job: BridgeReq,
        spare: usize,
    ) -> Option<BridgeReq> {
        job.counted = self.jobs.queued.load(Ordering::Relaxed) >= spare;
        if job.counted {
            waiting(job.ctx.proto == Proto::Http3).fetch_add(1, Ordering::Relaxed);
        }
        let mut unsent = self.jobs.enqueue_or_return(tx, job);
        if let Some(job) = &mut unsent {
            Self::uncount(job);
        }
        unsent
    }

    fn uncount(job: &mut BridgeReq) {
        if std::mem::take(&mut job.counted) {
            waiting(job.ctx.proto == Proto::Http3).fetch_sub(1, Ordering::Relaxed);
        }
    }

    fn pop(&self) -> Option<BridgeReq> {
        let mut job = pop_ready(std::slice::from_ref(&self.jobs), &mut 0)?;
        Self::uncount(&mut job);
        self.taken.fetch_add(1, Ordering::Relaxed);
        Some(job)
    }
}

impl Drop for Finishing {
    fn drop(&mut self) {
        // No remaining producers or consumers can reach this queue.
        // Release only the accounting owned by each abandoned request.
        for mut job in self.jobs.rx.try_iter() {
            Self::uncount(&mut job);
        }
    }
}

struct WorkerPool {
    // Only dispatch handles own senders. Retired listeners must disconnect
    // their parked workers even when other listeners keep the runtime alive.
    senders: Box<[flume::Sender<BridgeReq>]>,
    shards: Arc<[WorkerShard]>,
    masks: Arc<ShardMasks>,
    finish: flume::Sender<BridgeReq>,
    /// Pages PHP has already rendered on a serving core, and whatever arrives while some
    /// wait here: first come, first served. A worker takes a job from here and one from the
    /// shards in turn, so neither starves.
    finishing: Arc<Finishing>,
    check_finishing: mpsc::Sender<()>,
    help_threshold: usize,
    check_backlog: mpsc::Sender<Option<std::time::Instant>>,
}

impl WorkerPool {
    fn enqueue_finish(&self, job: BridgeReq, start: usize) -> Option<BridgeReq> {
        let spare = self
            .shards
            .iter()
            .map(|s| {
                let idle = s.idle.load(Ordering::Relaxed);
                idle.saturating_sub(s.queued.load(Ordering::Relaxed))
            })
            .sum();
        let unsent = self.finishing.push(&self.finish, job, spare);
        if unsent.is_none() {
            wake_spare_worker(&self.shards, start);
        }
        unsent
    }

    /// Transfer ownership once. If all candidates decline, hand the original
    /// request and permit directly back to the caller for the spawn fallback.
    #[inline]
    fn enqueue_or_return(&self, mut req: BridgeReq) -> Option<BridgeReq> {
        let len = self.shards.len();
        if len == 0 {
            return Some(req);
        }
        let start = BRIDGE_SHARD_RR.with(|c| {
            let v = c.get();
            c.set(v.wrapping_add(1));
            v % len
        });
        let prepared = matches!(
            req.ctx.prepared_prefix.as_deref(),
            Some(PreparedPrefix::Rendered(_))
        );
        // A parked worker may itself wait to be scheduled. For pages whose
        // only remaining work is finalization, let the next running worker
        // take the oldest one instead of handing it to a particular task.
        if prepared && req.ctx.proto == Proto::Http2 {
            return self.enqueue_finish(req, start);
        }
        let sent_idx = 'sent: {
            // Prefer a parked home worker with an empty queue. Use the shared
            // idle/nonempty bitmap (up to 64 shards) to jump directly to a
            // candidate without scanning every shard's cache lines.
            if len <= 64 {
                let valid = if len == 64 {
                    u64::MAX
                } else {
                    (1u64 << len) - 1
                };
                let mut candidates = self.masks.idle.load(Ordering::Relaxed)
                    & !self.masks.nonempty.load(Ordering::Relaxed)
                    & valid;
                while candidates != 0 {
                    let rotated = candidates.rotate_right(start as u32);
                    let bit = (rotated.trailing_zeros() as usize + start) & 63;
                    candidates &= !(1u64 << bit);
                    if let Some(shard) = self.shards.get(bit)
                        && shard.idle.load(Ordering::Relaxed) > 0
                        && let Some(tx) = self.senders.get(bit)
                        && shard.queued.load(Ordering::Relaxed) == 0
                    {
                        let Some(unsent) = shard.enqueue_or_return(tx, req) else {
                            break 'sent bit;
                        };
                        req = unsent;
                    }
                }
            } else {
                for offset in 0..len {
                    let idx = (start + offset) % len;
                    if let Some(shard) = self.shards.get(idx)
                        && shard.idle.load(Ordering::Relaxed) > 0
                        && let Some(tx) = self.senders.get(idx)
                        && shard.queued.load(Ordering::Relaxed) == 0
                    {
                        let Some(unsent) = shard.enqueue_or_return(tx, req) else {
                            break 'sent idx;
                        };
                        req = unsent;
                    }
                }
            }
            if prepared
                || self.finishing.jobs.queued.load(Ordering::Relaxed) != 0
                || req
                    .ctx
                    .lsapi_resume
                    .as_ref()
                    .is_some_and(hj_lsapi::LsapiResume::is_whole)
                || (!req.req.extensions().is_empty()
                    && req
                        .req
                        .extensions()
                        .get::<hj_lsapi::LsapiResume>()
                        .is_some_and(hj_lsapi::LsapiResume::is_whole))
            {
                return self.enqueue_finish(req, start);
            }
            for offset in 0..len.min(2) {
                let idx = (start + offset) % len;
                if let Some(tx) = self.senders.get(idx)
                    && let Some(shard) = self.shards.get(idx)
                {
                    let Some(unsent) = shard.enqueue_or_return(tx, req) else {
                        break 'sent idx;
                    };
                    req = unsent;
                }
            }
            return Some(req);
        };
        // Dekker cross-shard steal wakeup: if the target shard now has more
        // queued items than parked home workers, wake an idle sibling worker.
        if len > 1
            && let Some(sent_shard) = self.shards.get(sent_idx)
            && sent_shard.queued.load(Ordering::Relaxed) > sent_shard.idle.load(Ordering::SeqCst)
        {
            wake_spare_worker(&self.shards, sent_idx);
        }
        None
    }
}

/// Clonable handle the monoio cores use to dispatch a request to the side-runtime.
#[derive(Clone)]
pub(crate) struct Bridge {
    workers: Option<Arc<WorkerPool>>,
    spawn_req: Arc<SpawnFn>,
    admission: Arc<AdmissionGate>,
    timer: tokio::runtime::Handle,
    body_budget: Arc<hj_core::budget::BodyBufferBudget>,
    #[cfg(test)]
    _keepalive: Option<Arc<mpsc::Sender<()>>>,
}

impl Bridge {
    /// Adapt an already selected on-core response without executing its pipeline
    /// again. Shared cached bodies stay on the serving core. Fresh large bodies,
    /// files and streams use the existing budgeted forwarder on its Tokio runtime
    /// so H3 retains streaming, body leases and cancellation semantics.
    pub(crate) async fn forward_fast_response(
        &self,
        response: Response,
        connection_budget: Arc<hj_core::budget::BodyBufferBudget>,
    ) -> Option<BridgeResp> {
        let buffered = match response.body() {
            Body::Empty => true,
            Body::Full(bytes) => {
                let fresh = response
                    .extensions()
                    .get::<hj_core::FreshBody>()
                    .is_some_and(|mark| mark.names(bytes));
                bytes.len() < FULL_LEASE_MIN || !(fresh || bytes.is_unique())
            }
            Body::File(file) => file.cached.is_some(),
            Body::Stream(_) => false,
        };
        if buffered {
            return Some(fast_response(response, false).await);
        }
        let budget = ResponseBudget {
            global: self.body_budget.clone(),
            connection: connection_budget,
        };
        let (tx, rx) = reply_channel();
        self.timer.spawn(async move {
            let after = &mut AfterReply::default();
            forward_response_with_budget(response, tx, false, &budget, after).await;
        });
        rx.await.ok()
    }

    /// Send `req` (+ its connection context) to the tokio side-runtime and await
    /// the buffered response. `None` if the side-runtime is gone.
    pub(crate) async fn dispatch(&self, mut req: Request, ctx: BridgeCtx) -> Option<BridgeResp> {
        if let Some(t) = ctx.trace.as_ref().or_else(|| {
            if req.extensions().is_empty() {
                None
            } else {
                req.extensions().get::<hj_core::timing::Trace>()
            }
        }) {
            t.enqueued();
        }
        // (security #263/M-2) Bound the WAIT for admission. A flood of slow streaming
        // responses otherwise parks every new request on this gate forever — each
        // waiter holds a monoio task + transport buffers while slots drain at the
        // upstream's pace. Try non-blocking first (the common case pays nothing),
        // then wait at most [`BRIDGE_ADMISSION_WAIT`] before shedding 503.
        let permit = match self.admission.try_acquire() {
            Some(p) => p,
            None => {
                let wait = async { self.admission.acquire().await };
                // (#344) The sleep must be CREATED under the side-runtime's
                // handle: dispatch() polls on monoio transport threads, where a
                // bare tokio::time::sleep panics ("no reactor running") — with
                // panic=abort that took every TLS worker down the first time a
                // flood actually exhausted admission (found by the #329
                // harness; prod had never fired this path). The entered handle
                // binds the timer to the tokio side-runtime, whose wheel wakes
                // us across the runtime boundary; the future stays Send.
                let shed_timer = {
                    let _guard = self.timer.enter();
                    tokio::time::sleep(bridge_admission_wait())
                };
                tokio::select! {
                    p = wait => p,
                    _ = shed_timer => {
                        tracing::debug!("bridge admission wait exceeded; shedding request");
                        let mut unavailable=service_unavailable_resp();
                        if let Some(t) = ctx.trace.as_ref().or_else(|| {
                            if req.extensions().is_empty() {
                                None
                            } else {
                                req.extensions().get::<hj_core::timing::Trace>()
                            }
                        }) {
                            t.dequeued();
                            t.ready(None,false,false);
                            unavailable.completion=Some(t.completion());
                        }
                        return Some(unavailable);
                    }
                }
            }
        };
        if let Some(t) = ctx.trace.as_ref().or_else(|| {
            if req.extensions().is_empty() {
                None
            } else {
                req.extensions().get::<hj_core::timing::Trace>()
            }
        }) {
            t.admitted();
        }
        if ctx.proto == Proto::Http3 {
            crate::pipeline::h3_pages::enqueue_with_resume(&mut req, ctx.lsapi_resume.as_ref());
        }
        let (rtx, rrx) = reply_channel();
        let bridge_req = BridgeReq {
            counted: false,
            req,
            ctx,
            resp: rtx,
            permit,
            body_budget: self.body_budget.clone(),
        };
        let bridge_req = if let Some(pool) = &self.workers {
            match pool.enqueue_or_return(bridge_req) {
                None => {
                    // Check after enqueue so that concurrent senders cannot
                    // miss saturation by acquiring their permits out of order.
                    // A gate shared by multiple pools can overestimate demand.
                    let active = self.admission.active.load(Ordering::Acquire);
                    if active >= pool.help_threshold {
                        let reached = (active == pool.help_threshold).then(std::time::Instant::now);
                        let _ = pool.check_backlog.try_send(reached);
                        if pool.finishing.jobs.queued.load(Ordering::Relaxed) != 0 {
                            let _ = pool.check_finishing.try_send(());
                        }
                    }
                    return rrx.await.ok();
                }
                Some(req) => req,
            }
        } else {
            bridge_req
        };
        let mut task = AbortRequestOnDrop(Some((self.spawn_req)(bridge_req, &self.timer)));
        let response = rrx.await.ok();
        if response.is_some() {
            // Detach the task so an accepted streaming body can finish.
            drop(task.0.take());
        }
        response
    }

    /// Dispatch and reassemble a full `hj_core::Response` (with a `Body::Full`
    /// body). Used by the H2 monoio handler, whose service contract is
    /// `Fn(Request) -> Future<Response>` (they re-frame the response themselves),
    /// unlike the H1 path which writes the wire bytes directly from a `BridgeResp`.
    pub(crate) async fn dispatch_response(&self, req: Request, ctx: BridgeCtx) -> Response {
        match self.dispatch(req, ctx).await {
            Some(r) => bridge_resp_to_response(no_upgrade_final(r)),
            None => hj_core::text_response(http::StatusCode::BAD_GATEWAY, "bridge unavailable\n"),
        }
    }
}

/// H2/H3 have no `101` (RFC 9113 §8.6, RFC 9114 §4.5) and carry no upgrade, so a
/// backend's `101` final response becomes a 502, as the H1 writer already answers a 101
/// it has no upgrade for.
pub(crate) fn no_upgrade_final(r: BridgeResp) -> BridgeResp {
    if r.status != http::StatusCode::SWITCHING_PROTOCOLS {
        return r;
    }
    let mut out = bad_gateway();
    out.completion = r.completion;
    out
}

/// Reassemble a [`BridgeResp`] into an `hj_core::Response`. A `Full` body becomes
/// `Body::Full`; a `Stream` becomes a channel-backed `Body::Stream` the native h2/h3
/// framers stream frame-by-frame (their `pulls` machinery). Status + every header are
/// preserved verbatim; the H2/H3 framers recompute their own framing from this.
pub(crate) fn bridge_resp_to_response(r: BridgeResp) -> Response {
    let mut headers = r.headers;
    let body = match r.body {
        BridgeBody::Full(b) => Body::Full(b),
        BridgeBody::File(f) => Body::File(f),
        BridgeBody::Stream { rx, len, .. } => {
            // A known-length stream keeps its Content-Length: the exact size hint tells
            // the h2 framer the header is truthful.
            if let Some(n) = len {
                headers.insert(http::header::CONTENT_LENGTH, http::HeaderValue::from(n));
            }
            Body::Stream(
                ChannelBody {
                    rx,
                    remaining: len,
                    trailer_lease: None,
                }
                .boxed(),
            )
        }
    };
    let mut resp = http::Response::new(body);
    *resp.status_mut() = r.status;
    *resp.headers_mut() = headers;
    if r.suppress_h2_hints {
        resp.extensions_mut().insert(hj_core::SuppressH2EarlyHints);
    }
    if let Some(completion) = r.completion {
        resp.extensions_mut().insert(completion);
    }
    resp
}

/// A response body the monoio side reconstructs from the bridge's chunk channel for the
/// H2/H3 framers (which re-frame a `Response` themselves). The tokio forwarder polls the
/// REAL upstream body and sends its items here; `mpsc::Receiver::poll_recv` is
/// runtime-agnostic, so this is safe to poll on the monoio executor. An abort
/// surfaces as a body error, which the h2/h3 stack turns into a stream reset.
struct ChannelBody {
    rx: mpsc::Receiver<StreamItem>,
    /// Bytes still owed when the total is known (the forwarder aborts a short
    /// body, so the count never undershoots silently).
    remaining: Option<u64>,
    /// Charge of the trailers, held until the body is dropped.
    trailer_lease: Option<ResponseLease>,
}

impl http_body::Body for ChannelBody {
    type Data = Bytes;
    type Error = hj_core::BoxError;
    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<http_body::Frame<Bytes>, Self::Error>>> {
        use std::task::Poll;
        match self.rx.poll_recv(cx) {
            Poll::Ready(Some(StreamItem::Data(b))) => {
                if let Some(r) = self.remaining.as_mut() {
                    *r = r.saturating_sub(b.len() as u64);
                }
                Poll::Ready(Some(Ok(http_body::Frame::data(b))))
            }
            Poll::Ready(Some(StreamItem::Trailers(trailers))) => {
                self.trailer_lease = Some(trailers.lease);
                Poll::Ready(Some(Ok(http_body::Frame::trailers(trailers.fields))))
            }
            Poll::Ready(Some(StreamItem::Abort)) => {
                Poll::Ready(Some(Err("bridged upstream body error".into())))
            }
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        }
    }

    fn size_hint(&self) -> http_body::SizeHint {
        match self.remaining {
            Some(n) => http_body::SizeHint::with_exact(n),
            None => http_body::SizeHint::default(),
        }
    }
}

/// Build the direct tokio-runtime spawner for `handler`: each bridged request spawns
/// its `hj_core::Recycled` future directly onto the tokio runtime handle from
/// `Bridge::dispatch`, avoiding a single-task `mpsc` + `JoinSet` funnel.
#[cfg(test)]
fn make_spawner<F, Fut>(handler: F) -> Arc<SpawnFn>
where
    F: Fn(Request, BridgeCtx) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Response> + Send + 'static,
{
    let handler = Arc::new(handler);
    Arc::new(move |req: BridgeReq, rt: &tokio::runtime::Handle| {
        let handler = Arc::clone(&handler);
        // The request future is ~15 KiB; a recycled slot keeps the tokio task
        // small and the future's memory resident across requests on this worker.
        rt.spawn(hj_core::Recycled::new(async move {
            let BridgeReq {
                req,
                ctx,
                resp,
                permit,
                body_budget,
                ..
            } = req;
            let direct_file = ctx.direct_file_egress;
            let budget = ResponseBudget {
                global: body_budget,
                connection: ctx.response_budget.clone(),
            };
            let (response, mut after) = {
                let mut request = std::pin::pin!(after_reply::scope(handler(req, ctx)));
                let response = request.as_mut().await;
                (response, after_reply::take(request))
            };
            forward_response_with_budget(response, resp, direct_file, &budget, &mut after).await;
            after.run();
            drop(permit);
        }))
    })
}

/// A clean 502 substituted when an upstream body errors BEFORE any byte has crossed to the
/// client (still fully buffered) — a partial body under the backend's `Content-Length`
/// would be a malformed response. Once headers/bytes have been sent (streaming), a
/// mid-stream error instead aborts the response (see `BridgeBody::Stream`).
pub(crate) fn bad_gateway() -> BridgeResp {
    BridgeResp {
        suppress_h2_hints: false,
        completion: None,
        status: http::StatusCode::BAD_GATEWAY,
        headers: http::HeaderMap::new(),
        shared_headers: None,
        body: BridgeBody::Full(Bytes::from_static(b"upstream body truncated\n")),
        bw_rate: None,
    }
}

/// (security #263/M-2) Shed with 503 when admission can't be obtained in time —
/// server capacity, not a client error.
pub(crate) fn service_unavailable_resp() -> BridgeResp {
    BridgeResp {
        suppress_h2_hints: false,
        completion: None,
        status: http::StatusCode::SERVICE_UNAVAILABLE,
        headers: http::HeaderMap::new(),
        shared_headers: None,
        body: BridgeBody::Full(Bytes::from_static(b"server busy\n")),
        bw_rate: None,
    }
}

#[inline]
fn take_response_completion(
    extensions: &mut http::Extensions,
) -> Option<hj_core::ResponseCompletion> {
    if extensions.is_empty() {
        None
    } else {
        extensions.remove::<hj_core::ResponseCompletion>()
    }
}

fn full_resp(mut parts: http::response::Parts, body: Bytes, bw_rate: Option<u64>) -> BridgeResp {
    let status = parts.status;
    observe_response_head(&mut parts, status);
    let shared_headers = if parts.extensions.is_empty() {
        None
    } else {
        parts
            .extensions
            .remove::<hj_core::SharedHeaders>()
            .map(|s| s.0)
    };
    // The Full arms own `parts` outright — move the header map instead of cloning it per
    // bridged response.
    BridgeResp {
        suppress_h2_hints: parts
            .extensions
            .get::<hj_core::SuppressH2EarlyHints>()
            .is_some(),
        completion: take_response_completion(&mut parts.extensions),
        status: parts.status,
        headers: parts.headers,
        shared_headers,
        body: BridgeBody::Full(body),
        bw_rate,
    }
}

/// Convert an on-core fast-path response without discarding a direct-egress H1
/// file descriptor. Non-file bodies retain the historical fully-buffered fast
/// path; only an uncached `Body::File` eligible for direct egress stays a file.
pub(crate) async fn fast_response(r: Response, direct_file: bool) -> BridgeResp {
    let (mut parts, body) = r.into_parts();
    let bw_rate = parts
        .extensions
        .remove::<crate::pipeline::PerConnBandwidth>()
        .map(|b| b.0);
    match body {
        Body::Empty => full_resp(parts, Bytes::new(), bw_rate),
        Body::Full(bytes) => full_resp(parts, bytes, bw_rate),
        Body::File(file) if file.cached.is_some() => {
            full_resp(parts, file.cached_ranged().unwrap_or_default(), bw_rate)
        }
        Body::File(file) if direct_file => {
            let status = parts.status;
            observe_response_head(&mut parts, status);
            BridgeResp {
                suppress_h2_hints: parts
                    .extensions
                    .get::<hj_core::SuppressH2EarlyHints>()
                    .is_some(),
                completion: take_response_completion(&mut parts.extensions),
                status: parts.status,
                headers: strip_framing(parts.headers),
                shared_headers: None,
                body: BridgeBody::File(file),
                bw_rate,
            }
        }
        body => {
            let (bytes, truncated) = buffer_body(body).await;
            if truncated {
                bad_gateway_for(parts)
            } else {
                full_resp(parts, bytes, bw_rate)
            }
        }
    }
}

fn bad_gateway_for(mut parts: http::response::Parts) -> BridgeResp {
    observe_response_head(&mut parts, http::StatusCode::BAD_GATEWAY);
    let mut response = bad_gateway();
    response.completion = take_response_completion(&mut parts.extensions);
    response
}

fn service_unavailable_for(mut parts: http::response::Parts) -> BridgeResp {
    observe_response_head(&mut parts, http::StatusCode::SERVICE_UNAVAILABLE);
    let mut response = service_unavailable_resp();
    response.completion = take_response_completion(&mut parts.extensions);
    response
}

fn observe_response_head(parts: &mut http::response::Parts, status: http::StatusCode) {
    #[cfg(feature = "otel")]
    if let Some(head) = parts.extensions.remove::<crate::otel::ResponseHead>() {
        head.record(status);
    }
    #[cfg(not(feature = "otel"))]
    let _ = (parts, status);
}

/// Hop-by-hop framing headers the bridge re-derives when it streams a response (it picks
/// `Content-Length` vs `Transfer-Encoding: chunked` itself / the h2 framer reframes).
fn strip_framing(mut h: http::HeaderMap) -> http::HeaderMap {
    h.remove(http::header::CONTENT_LENGTH);
    h.remove(http::header::TRANSFER_ENCODING);
    h
}

/// An SSE response must start streaming immediately (it is open-ended / slow — buffering
/// to the threshold would never complete).
pub(crate) fn is_event_stream(h: &http::HeaderMap) -> bool {
    h.get(http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|s| {
            s.trim_start()
                .to_ascii_lowercase()
                .starts_with("text/event-stream")
        })
        .unwrap_or(false)
}

/// Classify the handler's `Body` and hand it back across the bridge. Small / in-memory
/// bodies stay `Full` (byte-identical to the pre-streaming path, zero extra copy); large
/// files and large/SSE streams are forwarded incrementally.
#[cfg(test)]
pub(crate) async fn forward_response(r: Response, resp: ReplyTo, direct_file: bool) {
    let budget = ResponseBudget {
        global: Arc::new(hj_core::budget::BodyBufferBudget::new(
            hj_core::budget::DEFAULT_BODY_BUFFER_MEM,
        )),
        connection: connection_response_budget(),
    };
    let after = &mut AfterReply::default();
    forward_response_with_budget(r, resp, direct_file, &budget, after).await;
}

/// `after` runs before the first wait on the client, if there is one; otherwise it is left for
/// the caller to run once the reply is handed over.
async fn forward_response_with_budget(
    r: Response,
    resp: ReplyTo,
    direct_file: bool,
    body_budget: &ResponseBudget,
    after: &mut AfterReply,
) {
    let (mut parts, body) = r.into_parts();
    if matches!(body, Body::Stream(_) | Body::File(_)) {
        after.run();
    }
    let bw_rate = parts
        .extensions
        .remove::<crate::pipeline::PerConnBandwidth>()
        .map(|b| b.0);
    match body {
        Body::Empty => {
            let _ = resp.send(full_resp(parts, Bytes::new(), bw_rate));
        }
        Body::Full(b) => {
            let fresh = parts
                .extensions
                .get::<hj_core::FreshBody>()
                .is_some_and(|mark| mark.names(&b));
            send_full(parts, b, fresh, resp, bw_rate, body_budget, after).await
        }
        Body::File(f) if f.cached.is_some() => {
            // `cached` holds the WHOLE file; apply the range (single-sourced, bounds-clamped) so a
            // 206 served here matches the native-H2 path — previously this emitted the whole file
            // under a partial Content-Range.
            let body = f.cached_ranged().unwrap_or_default();
            send_full(parts, body, false, resp, bw_rate, body_budget, after).await;
        }
        Body::File(f) if direct_file => {
            let status = parts.status;
            observe_response_head(&mut parts, status);
            let _ = resp.send(BridgeResp {
                suppress_h2_hints: parts
                    .extensions
                    .get::<hj_core::SuppressH2EarlyHints>()
                    .is_some(),
                completion: take_response_completion(&mut parts.extensions),
                status: parts.status,
                headers: strip_framing(parts.headers),
                shared_headers: None,
                body: BridgeBody::File(f),
                bw_rate,
            });
        }
        Body::File(f) => forward_file(parts, f, resp, bw_rate, body_budget).await,
        Body::Stream(s) => forward_stream(parts, s, resp, bw_rate, body_budget).await,
    }
}

pub(crate) fn connection_response_budget() -> Arc<hj_core::budget::BodyBufferBudget> {
    Arc::new(hj_core::budget::BodyBufferBudget::new(
        CONNECTION_RESPONSE_MEM,
    ))
}

/// The server-wide body budget and the connection's share of it; every bridged
/// response chunk is charged to both.
#[derive(Clone)]
struct ResponseBudget {
    global: Arc<hj_core::budget::BodyBufferBudget>,
    connection: Arc<hj_core::budget::BodyBufferBudget>,
}

impl ResponseBudget {
    fn lease(&self) -> ResponseLease {
        ResponseLease {
            connection: hj_core::budget::BodyBufferLease::new(self.connection.clone()),
            global: hj_core::budget::BodyBufferLease::new(self.global.clone()),
        }
    }

    /// `preferred` capped to what both budgets can ever hold at once.
    fn chunk_size(&self, preferred: usize) -> usize {
        let fits = |budget: &hj_core::budget::BodyBufferBudget| match budget.capacity() {
            0 => usize::MAX,
            cap => usize::try_from(cap).unwrap_or(usize::MAX),
        };
        preferred
            .min(fits(&self.global))
            .min(fits(&self.connection))
    }

    /// A frame larger than the whole connection share is charged all of it, so it
    /// still queues (alone) instead of being refused.
    fn connection_share(&self, n: u64) -> u64 {
        match self.connection.capacity() {
            0 => n,
            cap => n.min(cap),
        }
    }
}

/// Bytes held on both budgets of a [`ResponseBudget`]; dropping it releases both.
pub(super) struct ResponseLease {
    connection: hj_core::budget::BodyBufferLease,
    global: hj_core::budget::BodyBufferLease,
}

impl ResponseLease {
    fn release(&mut self, n: u64) {
        self.connection.release(n);
        self.global.release(n);
    }
}

pub(super) fn leased_bytes(data: Bytes, lease: ResponseLease) -> Bytes {
    struct Owned {
        data: Bytes,
        _lease: ResponseLease,
    }
    impl AsRef<[u8]> for Owned {
        fn as_ref(&self) -> &[u8] {
            &self.data
        }
    }
    Bytes::from_owner(Owned {
        data,
        _lease: lease,
    })
}

/// Hand back a buffered response, first charging a FRESH body to both budgets for as long
/// as the transport holds it: an h2 peer withholding WINDOW_UPDATE keeps every queued body
/// alive. A body that shares its allocation (page-cache, memo or static-cache bytes, a
/// static) is accounted where it lives and passes uncharged, so a hit pays one atomic
/// load. `fresh` vouches for pooled bytes, which `is_unique` cannot recognize. Like a
/// stream frame, server-wide pressure sheds the response; the connection's own share
/// waits for its other streams to drain.
async fn send_full(
    parts: http::response::Parts,
    body: Bytes,
    fresh: bool,
    mut resp: ReplyTo,
    bw_rate: Option<u64>,
    budget: &ResponseBudget,
    after: &mut AfterReply,
) {
    if body.len() < FULL_LEASE_MIN || !(fresh || body.is_unique()) {
        let _ = resp.send(full_resp(parts, body, bw_rate));
        return;
    }
    let n = body.len() as u64;
    let mut lease = budget.lease();
    if !lease.global.reserve(n) {
        drop(body);
        let _ = resp.send(service_unavailable_for(parts));
        return;
    }
    let share = budget.connection_share(n);
    if !lease.connection.reserve(share) {
        after.run();
        let reserved = tokio::select! {
            biased;
            reserved = lease.connection.reserve_wait(share) => reserved,
            _ = resp.closed() => false,
        };
        if !reserved {
            return;
        }
    }
    let _ = resp.send(full_resp(parts, leased_bytes(body, lease), bw_rate));
}

/// Wait for `bytes` on the connection's share, then on the server-wide budget, so a
/// connection whose streams stall waits on itself. `None` once the receiver is gone.
async fn reserve_queue_bytes(
    tx: &mpsc::Sender<StreamItem>,
    budget: &ResponseBudget,
    bytes: usize,
) -> Option<ResponseLease> {
    let bytes = bytes as u64;
    let mut lease = budget.lease();
    let reserved = tokio::select! {
        biased;
        reserved = async {
            lease.connection.reserve_wait(bytes).await && lease.global.reserve_wait(bytes).await
        } => reserved,
        _ = tx.closed() => false,
    };
    reserved.then_some(lease)
}

/// What a backend frame becomes once it is charged.
enum PulledFrame {
    Data(Bytes),
    Trailers(http::HeaderMap),
}

impl PulledFrame {
    fn charge(&self) -> u64 {
        match self {
            Self::Data(data) => data.len() as u64,
            // The map and the encoded copy the transport makes of it.
            Self::Trailers(fields) => fields
                .iter()
                .map(|(name, value)| name.as_str().len() + value.as_bytes().len() + 64)
                .sum::<usize>()
                .saturating_mul(2) as u64,
        }
    }
}

/// Queue one already-pulled frame. `Err` ends the stream: the receiver is gone, or the
/// frame was refused and the abort is already queued in its place.
async fn send_frame(
    tx: &mpsc::Sender<StreamItem>,
    budget: &ResponseBudget,
    frame: PulledFrame,
) -> Result<(), ()> {
    if matches!(&frame, PulledFrame::Data(data) if data.is_empty()) {
        return Ok(());
    }
    let permit = tx.reserve().await.map_err(|_| ())?;
    send_leased(permit, tx, budget, budget.lease(), frame).await
}

/// Charge `frame` and queue it into the slot `permit` holds. The upstream has already
/// allocated this frame, so server-wide pressure refuses rather than waits: the frame
/// is released and the slot carries the abort instead. The connection's own share
/// (`lease` may already hold a claim on it) waits for the connection's other streams
/// to drain.
async fn send_leased(
    permit: mpsc::Permit<'_, StreamItem>,
    tx: &mpsc::Sender<StreamItem>,
    budget: &ResponseBudget,
    mut lease: ResponseLease,
    frame: PulledFrame,
) -> Result<(), ()> {
    // Reserve the whole frame: splitting Bytes would pin its entire allocation
    // behind every slice and release accounting before the allocation dies.
    let n = frame.charge();
    if !lease.global.reserve(n) {
        drop(frame);
        permit.send(StreamItem::Abort);
        return Err(());
    }
    let share = budget.connection_share(n);
    let claimed = lease.connection.held();
    if claimed >= share {
        lease.connection.release(claimed - share);
    } else if !lease.connection.reserve(share - claimed) {
        // Wait holding none of the share: streams that each hold a claim while
        // waiting for more could otherwise exhaust the connection between them.
        lease.connection.release(claimed);
        let reserved = tokio::select! {
            biased;
            reserved = lease.connection.reserve_wait(share) => reserved,
            _ = tx.closed() => false,
        };
        if !reserved {
            return Err(());
        }
    }
    permit.send(match frame {
        PulledFrame::Data(data) => StreamItem::Data(leased_bytes(data, lease)),
        PulledFrame::Trailers(fields) => {
            StreamItem::Trailers(Box::new(StreamTrailers { fields, lease }))
        }
    });
    Ok(())
}

/// Hand over the head of a streamed response and open the channel its body follows on.
fn start_stream(
    mut parts: http::response::Parts,
    resp: ReplyTo,
    bw_rate: Option<u64>,
    depth: usize,
    len: Option<u64>,
    trailers: bool,
) -> mpsc::Sender<StreamItem> {
    let status = parts.status;
    observe_response_head(&mut parts, status);
    let (tx, rx) = mpsc::channel(depth);
    let _ = resp.send(BridgeResp {
        suppress_h2_hints: parts
            .extensions
            .get::<hj_core::SuppressH2EarlyHints>()
            .is_some(),
        completion: take_response_completion(&mut parts.extensions),
        status,
        headers: strip_framing(parts.headers),
        shared_headers: None,
        body: BridgeBody::Stream { rx, len, trailers },
        bw_rate,
    });
    tx
}

/// Try a small range directly against the kernel page cache. The caller has
/// already checked the selected file and all range conditions. A partial read,
/// cold page, unsupported filesystem or busy budget takes the usual file path.
#[cfg(target_os = "linux")]
fn resident_range(file: &hj_core::FileBody, budget: &ResponseBudget) -> Option<Bytes> {
    let (start, end) = file.range?;
    let len = end.checked_sub(start)?.checked_add(1)?;
    if end >= file.len || start > i64::MAX as u64 || len > FILE_CHUNK as u64 {
        return None;
    }
    let pinned = file.file.as_ref()?;
    let mut lease = budget.lease();
    if !lease.connection.reserve_spare(len) || !lease.global.reserve_spare(len) {
        return None;
    }
    let mut buf = vec![0; len as usize];
    let read = rustix::io::preadv2(
        pinned,
        &mut [std::io::IoSliceMut::new(&mut buf)],
        start,
        rustix::io::ReadWriteFlags::NOWAIT,
    )
    .ok()?;
    (read == buf.len()).then(|| leased_bytes(Bytes::from(buf), lease))
}

/// Stream an uncached `Body::File` from disk (the fast path already buffered small/cached
/// files, so one reaching the bridge is large or ranged). `Content-Length` is known, so H1
/// emits it and writes raw (resumable downloads); a mid-read error aborts.
async fn forward_file(
    mut parts: http::response::Parts,
    mut f: hj_core::FileBody,
    resp: ReplyTo,
    bw_rate: Option<u64>,
    body_budget: &ResponseBudget,
) {
    // Plain page-cache hits carry an internal HJPC payload range under 200.
    // Preserve their existing file streaming and accounting.
    #[cfg(target_os = "linux")]
    if parts.status == http::StatusCode::PARTIAL_CONTENT
        && let Some(bytes) = resident_range(&f, body_budget)
    {
        if let Some(hint) = parts
            .extensions
            .get::<crate::pipeline::early_bridge::RangeHint>()
        {
            hint.remember();
        }
        // Only the streamed path supplies a length hint to H2 and H3.
        parts.headers.remove(http::header::TRANSFER_ENCODING);
        parts.headers.insert(
            http::header::CONTENT_LENGTH,
            http::HeaderValue::from(bytes.len()),
        );
        let _ = resp.send(full_resp(parts, bytes, bw_rate));
        return;
    }
    let (start, len) = match f.range {
        Some((s, e)) => (s, e.saturating_sub(s) + 1),
        None => (0, f.len),
    };
    let file = match f.file.take() {
        Some(file) => file,
        None => match tokio::fs::File::open(&f.path).await {
            Ok(file) => file.into_std().await,
            Err(_) => {
                let _ = resp.send(bad_gateway_for(parts));
                return;
            }
        },
    };
    let tx = start_stream(parts, resp, bw_rate, FILE_READ_AHEAD, Some(len), false);
    let _ = rustix::fs::fadvise(
        &file,
        start,
        std::num::NonZeroU64::new(len),
        rustix::fs::Advice::Sequential,
    );
    let file = Arc::new(file);
    let piece_size = body_budget.chunk_size(FILE_PIECE);
    let mut at = start;
    let mut remaining = len;
    while remaining > 0 {
        // Queue slots first, then budget (the connection's share, then the server's),
        // then the read: a reader that stops draining parks this loop holding no
        // lease, so it pins only the chunks already queued. All slots at once, so that
        // the reader wakes this thread once for each queueful and not for each piece;
        // it still has a piece of its own to send meanwhile.
        let pieces = remaining
            .div_ceil(piece_size as u64)
            .min(FILE_READ_AHEAD as u64) as usize;
        let Ok(permits) = tx.reserve_many(pieces).await else {
            return; // client gone
        };
        for permit in permits {
            let want = remaining.min(piece_size as u64) as usize;
            if want == 0 {
                break;
            }
            let Some(mut lease) = reserve_queue_bytes(&tx, body_budget, want).await else {
                return;
            };
            match FilePiece::read(&file, at, want).await {
                Ok(piece) if (1..=want).contains(&piece.len) => {
                    let n = piece.len;
                    lease.release((want - n) as u64);
                    permit.send(StreamItem::Data(leased_bytes(
                        Bytes::from_owner(piece),
                        lease,
                    )));
                    at += n as u64;
                    remaining -= n as u64;
                }
                // Short file (truncated since stat) or a failed read: Content-Length is already
                // committed, so signal an abort rather than finish a short body under it.
                _ => {
                    permit.send(StreamItem::Abort);
                    return;
                }
            }
        }
    }
}

thread_local! {
    static PIECES_LOCAL: std::cell::RefCell<Vec<Box<[u8]>>> = const { std::cell::RefCell::new(Vec::new()) };
}

static PIECES: hj_core::TieredPool<Box<[u8]>> = hj_core::TieredPool::new(&PIECES_LOCAL, 2, 16);

/// A part of a file on its way out, in a buffer that is used again.
struct FilePiece {
    buf: Box<[u8]>,
    len: usize,
}

impl FilePiece {
    /// Up to `want` bytes from `at`; fewer only at the end of the file. What the kernel has in
    /// memory is copied here, the rest is read on the blocking pool.
    async fn read(file: &Arc<std::fs::File>, at: u64, want: usize) -> std::io::Result<Self> {
        let mut buf = PIECES
            .take()
            .unwrap_or_else(|| vec![0; FILE_PIECE].into_boxed_slice());
        let window = buf
            .get_mut(..want)
            .ok_or(std::io::ErrorKind::InvalidInput)?;
        let resident = rustix::io::preadv2(
            file,
            &mut [std::io::IoSliceMut::new(window)],
            at,
            rustix::io::ReadWriteFlags::NOWAIT,
        )
        .unwrap_or(0);
        let mut piece = Self { buf, len: resident };
        if resident == want {
            return Ok(piece);
        }
        let file = file.clone();
        tokio::task::spawn_blocking(move || {
            use std::os::unix::fs::FileExt;
            while piece.len < want {
                let dst = piece
                    .buf
                    .get_mut(piece.len..want)
                    .ok_or(std::io::ErrorKind::InvalidInput)?;
                let offset = at
                    .checked_add(piece.len as u64)
                    .ok_or(std::io::ErrorKind::InvalidInput)?;
                match file.read_at(dst, offset) {
                    Ok(0) => break,
                    Ok(n) => piece.len += n,
                    Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                    Err(error) => return Err(error),
                }
            }
            Ok(piece)
        })
        .await
        .map_err(std::io::Error::other)?
    }
}

impl AsRef<[u8]> for FilePiece {
    fn as_ref(&self) -> &[u8] {
        self.buf.get(..self.len).unwrap_or_default()
    }
}

impl Drop for FilePiece {
    fn drop(&mut self) {
        PIECES.give(std::mem::take(&mut self.buf));
    }
}

/// A proxied upstream body that must reach the client as it arrives: hj-proxy marked
/// it (unsized upstream framing or `X-Accel-Buffering: no`), and it still has no
/// `Content-Length` or still says `X-Accel-Buffering: no`. A sized proxied body keeps
/// the buffered path below, so small proxied responses stay `Full` and byte-identical.
fn is_unbuffered_proxy_body(parts: &http::response::Parts) -> bool {
    if parts.extensions.get::<hj_core::ProxiedBody>().is_none() {
        return false;
    }
    let accel_off = parts
        .headers
        .get_all("x-accel-buffering")
        .iter()
        .any(|v| v.as_bytes().trim_ascii().eq_ignore_ascii_case(b"no"));
    accel_off || !parts.headers.contains_key(http::header::CONTENT_LENGTH)
}

const READY_FRAME_YIELD_INTERVAL: usize = 64;

/// Keep an always-ready stream of empty DATA or metadata frames from monopolizing
/// a bridge worker. These frames make no response progress, so periodically yield
/// before polling the body again; a real payload resets the counter.
async fn yield_after_skipped_frame(skipped: &mut usize) {
    *skipped += 1;
    if *skipped >= READY_FRAME_YIELD_INTERVAL {
        *skipped = 0;
        tokio::task::yield_now().await;
    }
}

/// Whether `Content-Type` identifies a gRPC stream (`application/grpc` or `application/grpc+*`),
/// which relies on immediate unbuffered trailer framing.
fn is_grpc_content_type(headers: &http::HeaderMap) -> bool {
    headers
        .get(http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| {
            let mime = ct.split(';').next().unwrap_or("").trim();
            mime.eq_ignore_ascii_case("application/grpc")
                || mime
                    .get(..17)
                    .is_some_and(|p| p.eq_ignore_ascii_case("application/grpc+"))
        })
}

/// Forward a `Body::Stream`. SSE and an unbuffered proxied body stream immediately and a
/// progressive body from its first byte; everything else (including non-SSE, non-gRPC
/// `ForwardTrailers` responses) buffers up to `STREAM_THRESHOLD` (so small dynamic/proxied
/// responses stay `Full` + byte-identical when no trailers arrive) and switches cleanly to
/// incremental delivery if a trailer arrives or bytes exceed the cap.
/// An error BEFORE the switch is a clean 502; after it, the stream is aborted. A receiver
/// that goes away while buffering drops the body at once.
async fn forward_stream(
    parts: http::response::Parts,
    mut s: hj_core::StreamBody,
    mut resp: ReplyTo,
    bw_rate: Option<u64>,
    body_budget: &ResponseBudget,
) {
    use http_body_util::BodyExt;
    let forward_trailers = parts
        .extensions
        .get::<hj_core::trailers::ForwardTrailers>()
        .is_some();
    let unbuffered = is_event_stream(&parts.headers) || is_unbuffered_proxy_body(&parts);
    let progressive = parts
        .extensions
        .get::<hj_compress::ProgressiveBody>()
        .is_some();
    if unbuffered || (forward_trailers && (progressive || is_grpc_content_type(&parts.headers))) {
        let len = declared_stream_len(&parts.headers).filter(|_| forward_trailers);
        let tx = start_stream(
            parts,
            resp,
            bw_rate,
            STREAM_CHANNEL_DEPTH,
            len,
            forward_trailers,
        );
        pump_stream(s, tx, body_budget, len, forward_trailers).await;
        return;
    }
    // A progressive body (a page-cache miss stored while it streams) switches at its first
    // byte: its early frames are the page head.
    let threshold = if progressive { 0 } else { STREAM_THRESHOLD };
    // Presize from the declared length (bounded: the buffer never needs more than the stream
    // threshold before it switches to streaming) instead of doubling up from zero.
    let declared = parts
        .headers
        .get(http::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<usize>().ok());
    let mut acc: Vec<u8> = if threshold == 0 {
        Vec::new()
    } else {
        match declared {
            Some(n) => hj_core::recycle::take_sized_body(n.min(threshold)),
            None => hj_core::recycle::take_open_body(0),
        }
    };
    let freeze = |acc: Vec<u8>| hj_core::BODY_BUFS.freeze(acc, hj_core::BODY_BUF_CAP);
    let mut skipped_frames = 0usize;
    let early = parts
        .extensions
        .get::<hj_compress::SizedProxyStream>()
        .filter(|_| {
            !parts.headers.contains_key("x-accel-buffering")
                && !parts.headers.contains_key(http::header::CONTENT_RANGE)
        })
        .filter(|origin| {
            declared_stream_len(&parts.headers) == Some(origin.0)
                || (!parts.headers.contains_key(http::header::CONTENT_LENGTH)
                    && parts.headers.contains_key(http::header::CONTENT_ENCODING))
        });
    let expected = if forward_trailers {
        declared_stream_len(&parts.headers)
    } else {
        early.and_then(|_| declared_stream_len(&parts.headers))
    };
    let pace = early.is_some();
    let mut deadline = None;
    let mut first_trailers: Option<http::HeaderMap> = None;
    loop {
        // Let a complete burst retain the buffered error contract. Once we
        // have useful bytes, a stall on an opted-in route starts delivery.
        let next = tokio::select! {
            biased;
            _ = resp.closed() => return,
            frame = s.frame() => Some(frame),
            _ = async { if let Some(at)=deadline {tokio::time::sleep_until(at).await;} }, if deadline.is_some() => None,
        };
        let data = match next {
            Some(Some(Ok(frame))) => match pulled_frame(frame, forward_trailers) {
                Some(PulledFrame::Trailers(trailers)) => {
                    if expected.is_some_and(|n| n != acc.len() as u64)
                        || hj_core::trailers::validate_trailers(&trailers, MAX_TRAILERS).is_err()
                    {
                        let _ = resp.send(bad_gateway_for(parts));
                        return;
                    }
                    first_trailers = Some(trailers);
                    Bytes::new()
                }
                Some(PulledFrame::Data(d)) => {
                    skipped_frames = 0;
                    let total = acc.len().saturating_add(d.len());
                    if expected.is_some_and(|n| total as u64 > n) {
                        let _ = resp.send(bad_gateway_for(parts));
                        return;
                    }
                    if total <= threshold {
                        acc.extend_from_slice(&d);
                        if pace && deadline.is_none() && expected != Some(total as u64) {
                            deadline = Some(
                                tokio::time::Instant::now() + std::time::Duration::from_millis(1),
                            );
                        }
                        continue;
                    }
                    d
                }
                None => {
                    yield_after_skipped_frame(&mut skipped_frames).await;
                    continue;
                }
            },
            Some(Some(Err(_))) => {
                let _ = resp.send(bad_gateway_for(parts));
                return;
            }
            Some(None) => {
                if expected.is_some_and(|n| n != acc.len() as u64) {
                    let _ = resp.send(bad_gateway_for(parts));
                    return;
                }
                let none = &mut AfterReply::default();
                send_full(parts, freeze(acc), true, resp, bw_rate, body_budget, none).await;
                return;
            }
            None => Bytes::new(),
        };
        let in_hand = (acc.len() + data.len()) as u64;
        let len = declared_stream_len(&parts.headers)
            .filter(|declared| *declared >= in_hand && threshold != 0);
        let tx = start_stream(
            parts,
            resp,
            bw_rate,
            STREAM_CHANNEL_DEPTH,
            len,
            forward_trailers,
        );
        // Progressive replies already own their first frame. Skip creating
        // a Bytes owner and a second send future for the empty prefix.
        if acc.is_empty() {
            hj_core::BODY_BUFS.give_buf(acc, hj_core::BODY_BUF_CAP);
        } else if send_frame(&tx, body_budget, PulledFrame::Data(freeze(acc)))
            .await
            .is_err()
        {
            return;
        }
        if send_frame(&tx, body_budget, PulledFrame::Data(data))
            .await
            .is_err()
        {
            return;
        }
        if let Some(trailers) = first_trailers {
            let _ = send_frame(&tx, body_budget, PulledFrame::Trailers(trailers)).await;
            return;
        }
        pump_stream(
            s,
            tx,
            body_budget,
            len.map(|n| n - in_hand),
            forward_trailers,
        )
        .await;
        return;
    }
}

/// The length a streamed response declares, when it can be passed on as the response's
/// own `Content-Length`: stated once, as a number, with no transfer coding beside it.
pub(crate) fn declared_stream_len(headers: &http::HeaderMap) -> Option<u64> {
    if headers.contains_key(http::header::TRANSFER_ENCODING) {
        return None;
    }
    let mut values = headers.get_all(http::header::CONTENT_LENGTH).iter();
    let first = values.next()?;
    if values.next().is_some() {
        return None;
    }
    let digits = first.as_bytes();
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(digits).ok()?.parse().ok()
}

/// The largest trailer section passed on.
const MAX_TRAILERS: usize = 64 * 1024;

/// The part of a backend frame that is passed on. `None` is a frame without one: empty
/// DATA, or a trailer section the response does not forward.
fn pulled_frame(frame: http_body::Frame<Bytes>, forward_trailers: bool) -> Option<PulledFrame> {
    match frame.into_data() {
        Ok(data) => (!data.is_empty()).then_some(PulledFrame::Data(data)),
        Err(frame) if forward_trailers => frame.into_trailers().ok().map(PulledFrame::Trailers),
        Err(_) => None,
    }
}

/// Pump the remaining frames of a stream body into the channel until EOF, an error (an
/// abort), or the drainer drops the receiver (client gone).
///
/// `remaining` is what is left of a declared length, and exactly that many bytes go out. A
/// body that ends short is an abort, so the client never takes a truncated download for a
/// complete one. What a body yields beyond its length is dropped; one that forwards
/// trailers is aborted instead, because its end is no longer where the trailers belong.
async fn pump_stream(
    mut s: hj_core::StreamBody,
    tx: mpsc::Sender<StreamItem>,
    body_budget: &ResponseBudget,
    mut remaining: Option<u64>,
    forward_trailers: bool,
) {
    use http_body_util::BodyExt;
    let claim = body_budget.connection_share(FRAME_CLAIM);
    let mut skipped_frames = 0usize;
    loop {
        // Claim the queue slot and a frame's worth of the connection's share before
        // pulling: while the reader (or the whole connection) stalls, the next frame
        // stays with the backend instead of sitting here uncharged.
        let Ok(permit) = tx.reserve().await else {
            return;
        };
        let mut lease = body_budget.lease();
        let claimed = tokio::select! {
            biased;
            claimed = lease.connection.reserve_wait(claim) => claimed,
            _ = tx.closed() => false,
        };
        if !claimed {
            return;
        }
        let mut frame = loop {
            let frame = tokio::select! {
                frame = s.frame() => frame,
                _ = tx.closed() => return,
            };
            match frame {
                Some(Ok(frame)) => match pulled_frame(frame, forward_trailers) {
                    Some(frame) => {
                        skipped_frames = 0;
                        break frame;
                    }
                    None => yield_after_skipped_frame(&mut skipped_frames).await,
                },
                Some(Err(_)) => {
                    permit.send(StreamItem::Abort);
                    return;
                }
                None => {
                    if remaining.is_some_and(|left| left > 0) {
                        permit.send(StreamItem::Abort);
                    }
                    return;
                }
            }
        };
        let mut last = false;
        match &mut frame {
            PulledFrame::Data(data) => {
                if let Some(left) = remaining.as_mut() {
                    if forward_trailers && data.len() as u64 > *left {
                        permit.send(StreamItem::Abort);
                        return;
                    }
                    last = !forward_trailers && data.len() as u64 >= *left;
                    data.truncate(usize::try_from(*left).unwrap_or(usize::MAX));
                    *left -= data.len() as u64;
                    if data.is_empty() {
                        return;
                    }
                }
            }
            PulledFrame::Trailers(fields) => {
                if remaining.is_some_and(|left| left != 0)
                    || hj_core::trailers::validate_trailers(fields, MAX_TRAILERS).is_err()
                {
                    permit.send(StreamItem::Abort);
                    return;
                }
                last = true;
            }
        }
        if send_leased(permit, &tx, body_budget, lease, frame)
            .await
            .is_err()
            || last
        {
            return;
        }
    }
}

/// Spawn the bridge on its OWN tokio side-runtime (own threads). Used when there
/// is no ambient runtime (e.g. the bridge unit test running on monoio).
#[cfg(test)]
pub(crate) fn spawn_bridge<F, Fut>(threads: usize, handler: F) -> std::io::Result<Bridge>
where
    F: Fn(Request, BridgeCtx) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Response> + Send + 'static,
{
    spawn_bridge_with_capacity(threads, MAX_IN_FLIGHT_REQUESTS, handler)
}

#[cfg(test)]
fn spawn_bridge_with_capacity<F, Fut>(
    threads: usize,
    max_in_flight: usize,
    handler: F,
) -> std::io::Result<Bridge>
where
    F: Fn(Request, BridgeCtx) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Response> + Send + 'static,
{
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(threads.max(1))
        .thread_stack_size(crate::RUNTIME_THREAD_STACK_BYTES)
        .enable_all()
        .build()?;
    let (keepalive_tx, mut keepalive_rx) = mpsc::channel::<()>(1);
    let bridge = Bridge {
        workers: None,
        spawn_req: make_spawner(handler),
        admission: BridgeAdmission::fixed(max_in_flight).gate,
        timer: rt.handle().clone(),
        body_budget: Arc::new(hj_core::budget::BodyBufferBudget::new(
            hj_core::budget::DEFAULT_BODY_BUFFER_MEM,
        )),
        _keepalive: Some(Arc::new(keepalive_tx)),
    };
    std::thread::Builder::new()
        .name("hj-uring-bridge".into())
        .stack_size(crate::RUNTIME_THREAD_STACK_BYTES)
        .spawn(move || {
            rt.block_on(async move {
                let _ = keepalive_rx.recv().await;
            });
        })?;
    Ok(bridge)
}

/// Spawn the bridge receiver on the CURRENT (ambient) tokio runtime — used when
/// `ServerState` is built inside an existing runtime (the real serve path), so the
/// handler shares that runtime (and its lsphp pool / cache / timers).
#[cfg(test)]
pub(crate) fn spawn_on_current<F, Fut>(max_in_flight: usize, handler: F) -> Bridge
where
    F: Fn(Request, BridgeCtx) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Response> + Send + 'static,
{
    spawn_on_current_with_admission(BridgeAdmission::fixed(max_in_flight), handler)
}

#[cfg(test)]
pub(crate) fn spawn_on_current_with_admission<F, Fut>(
    admission: BridgeAdmission,
    handler: F,
) -> Bridge
where
    F: Fn(Request, BridgeCtx) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Response> + Send + 'static,
{
    spawn_on_current_with_budget(
        admission,
        Arc::new(hj_core::budget::BodyBufferBudget::new(
            hj_core::budget::DEFAULT_BODY_BUFFER_MEM,
        )),
        handler,
    )
}

const PERSISTENT_BRIDGE_WORKERS: usize = 96;

#[path = "bridge_turn.rs"]
mod turns;
#[cfg(test)]
use turns::BRIDGE_TURN;
use turns::BridgeTurn;

#[cfg(test)]
pub(crate) fn spawn_on_current_with_budget<F, Fut>(
    admission: BridgeAdmission,
    body_budget: Arc<hj_core::budget::BodyBufferBudget>,
    handler: F,
) -> Bridge
where
    F: Fn(Request, BridgeCtx) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Response> + Send + 'static,
{
    Bridge {
        workers: None,
        spawn_req: make_spawner(handler),
        admission: admission.gate,
        timer: tokio::runtime::Handle::current(),
        body_budget,
        #[cfg(test)]
        _keepalive: None,
    }
}

/// Dispatch to persistent Tokio workers. Short bursts can queue briefly
/// before any excess jobs need to run as separate tasks.
pub(crate) fn spawn_pooled_on_current_with_budget<F, Fut>(
    admission: BridgeAdmission,
    body_budget: Arc<hj_core::budget::BodyBufferBudget>,
    handler: F,
) -> Bridge
where
    F: Fn(Request, BridgeCtx) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Response> + Send + 'static,
{
    let handler = Arc::new(handler);
    let worker_count = admission
        .gate
        .current_limit()
        .clamp(1, PERSISTENT_BRIDGE_WORKERS);
    // Per-shard bounded queues eliminate single-channel mutex contention across
    // persistent Tokio workers while keeping total burst capacity >= 64.
    let shard_count = worker_count.clamp(1, 8);
    let per_shard_cap = (64usize / shard_count).clamp(8, 64);
    let mut shard_vec = Vec::with_capacity(shard_count);
    let mut senders = Vec::with_capacity(shard_count);
    let timer = tokio::runtime::Handle::current();
    let turn = BridgeTurn::new(&timer);
    let masks = Arc::new(ShardMasks::default());
    for shard_idx in 0..shard_count {
        let (tx, rx) = flume::bounded::<BridgeReq>(per_shard_cap);
        senders.push(tx);
        shard_vec.push(WorkerShard {
            rx,
            queued: AtomicUsize::new(0),
            idle: AtomicUsize::new(0),
            steal_wake: tokio::sync::Notify::new(),
            mask_bit: 1u64 << shard_idx,
            masks: Some(Arc::clone(&masks)),
        });
    }
    let shards: Arc<[WorkerShard]> = Arc::from(shard_vec);
    let (finish, rx) = flume::bounded::<BridgeReq>(FINISHING_CAP);
    let finishing = Arc::new(Finishing {
        jobs: WorkerShard {
            rx,
            queued: AtomicUsize::new(0),
            idle: AtomicUsize::new(0),
            steal_wake: tokio::sync::Notify::new(),
            mask_bit: 0,
            masks: None,
        },
        taken: AtomicUsize::new(0),
    });
    for worker_idx in 0..worker_count {
        let home = worker_idx % shard_count;
        let shards = Arc::clone(&shards);
        let finishing = Arc::clone(&finishing);
        let handler = Arc::clone(&handler);
        timer.spawn(async move {
            let Some(home_shard) = shards.get(home) else {
                return;
            };
            let mut next = home;
            let mut was_parked = false;
            let mut finished_last = false;
            let mut take_next = |next: &mut usize| {
                let new = if std::mem::take(&mut finished_last) {
                    pop_ready(&shards, next)
                } else {
                    None
                };
                if new.is_some() {
                    return new;
                }
                let rendered = finishing.pop();
                if rendered.is_some() {
                    finished_last = true;
                    return rendered;
                }
                pop_ready(&shards, next)
            };
            let mut turn = turn;
            let runtime = tokio::runtime::Handle::current().metrics();
            struct IdleGuard<'a>(&'a WorkerShard);
            impl Drop for IdleGuard<'_> {
                fn drop(&mut self) {
                    self.0.unmark_idle();
                }
            }
            loop {
                turn.begin_bridge_job(&runtime).await;
                let job = if let Some(job) = take_next(&mut next) {
                    job
                } else {
                    turn.idle();
                    crate::pipeline::flush_access_chunks();
                    was_parked = true;
                    let notified = home_shard.steal_wake.notified();
                    tokio::pin!(notified);
                    notified.as_mut().enable();
                    home_shard.mark_idle();
                    let _idle = IdleGuard(home_shard);
                    if let Some(job) = take_next(&mut next) {
                        job
                    } else {
                        match next_job(&home_shard.rx, notified).await {
                            Some(Ok(job)) => {
                                home_shard.taken();
                                next = (home + 1) % shards.len();
                                job
                            }
                            Some(Err(_)) => break,
                            None => continue,
                        }
                    }
                };
                // Senders count a parked worker as available until it stops being one. A job
                // left to this worker, or a wakeup it took for one, passes to the next.
                if std::mem::take(&mut was_parked)
                    && std::iter::once(&finishing.jobs)
                        .chain(shards.iter())
                        .any(|s| s.queued.load(Ordering::SeqCst) != 0)
                {
                    wake_spare_worker(&shards, home);
                }
                if job.resp.is_closed() {
                    continue;
                }
                let BridgeReq {
                    req,
                    ctx,
                    mut resp,
                    permit,
                    body_budget,
                    ..
                } = job;
                let direct_file = ctx.direct_file_egress;
                let budget = ResponseBudget {
                    global: body_budget,
                    connection: ctx.response_budget.clone(),
                };
                let (response, mut after) = {
                    let mut request = std::pin::pin!(after_reply::scope(handler(req, ctx)));
                    let response = tokio::select! {
                        biased;
                        res = request.as_mut() => Some(res),
                        () = resp.closed() => None,
                    };
                    (response, after_reply::take(request))
                };
                if let Some(response) = response {
                    forward_response_with_budget(response, resp, direct_file, &budget, &mut after)
                        .await;
                }
                after.run();
                drop(permit);
            }
        });
    }
    let fallback_handler = handler;
    let spawn_req: Arc<SpawnFn> = Arc::new(move |req: BridgeReq, rt: &tokio::runtime::Handle| {
        let handler = Arc::clone(&fallback_handler);
        rt.spawn(hj_core::Recycled::new(async move {
            let BridgeReq {
                req,
                ctx,
                mut resp,
                permit,
                body_budget,
                ..
            } = req;
            let direct_file = ctx.direct_file_egress;
            let budget = ResponseBudget {
                global: body_budget,
                connection: ctx.response_budget.clone(),
            };
            // A queued job can be taken by the backlog check. In that case
            // the caller only holds the reply receiver, not the task handle.
            let (response, mut after) = {
                let mut request = std::pin::pin!(after_reply::scope(handler(req, ctx)));
                let response = tokio::select! {
                    biased;
                    () = resp.closed() => None,
                    response = request.as_mut() => Some(response),
                };
                (response, after_reply::take(request))
            };
            if let Some(response) = response {
                forward_response_with_budget(response, resp, direct_file, &budget, &mut after)
                    .await;
            }
            after.run();
            drop(permit);
        }))
    });
    // One wake per burst is enough. Keep up to two extra requests in
    // progress so a quick response can reuse a connection even while its
    // neighbor stalls. If both are slow, run the backlog in parallel.
    // Dropping a JoinHandle detaches the active job. The reply receiver
    // still cancels it. Each job keeps its admission and byte limits.
    let (check_backlog, mut checks) = mpsc::channel::<Option<std::time::Instant>>(1);
    let spill = spawn_req.clone();
    let backlog_shards = Arc::clone(&shards);
    timer.spawn(async move {
        let rt = tokio::runtime::Handle::current();
        let mut reached = None;
        while let Some(signal) = checks.recv().await {
            if signal.is_some() {
                reached = signal;
            }
            if backlog_shards
                .iter()
                .all(|s| s.queued.load(Ordering::Acquire) == 0)
            {
                continue;
            }
            // If this burst itself left fewer than two workers free, let
            // those workers reuse warm connections before competing for jobs.
            // A pool that was already busy needs help immediately.
            if let Some(at) = reached.take() {
                let remaining = std::time::Duration::from_micros(250).saturating_sub(at.elapsed());
                if !remaining.is_zero() {
                    tokio::time::sleep(remaining).await;
                }
            }
            let help = |mut next| {
                let shards = &backlog_shards;
                let spill = &spill;
                let rt = &rt;
                async move {
                    while let Some(job) = pop_ready(shards, &mut next) {
                        let _ = spill(job, rt).await;
                    }
                }
            };
            let pair = async { tokio::join!(help(0), help(backlog_shards.len() / 2)) };
            if tokio::time::timeout(std::time::Duration::from_millis(1), pair)
                .await
                .is_err()
            {
                for shard in backlog_shards.iter() {
                    for job in shard.rx.drain() {
                        shard.taken();
                        drop(spill(job, &rt));
                    }
                }
            }
        }
    });
    // Finishing a page takes only CPU, so more tasks do not help while the workers get on with
    // it. When all of them wait for something else and none is taken, run the rest as tasks.
    let (check_finishing, mut checks) = mpsc::channel::<()>(1);
    let spill = spawn_req.clone();
    let stalled = Arc::clone(&finishing);
    timer.spawn(async move {
        let rt = tokio::runtime::Handle::current();
        while checks.recv().await.is_some() {
            // One long compression can keep every worker for a moment. Start with a few pages,
            // so that the rest keep their order, and double while no worker comes back.
            let mut batch = 4usize;
            while stalled.jobs.queued.load(Ordering::Acquire) != 0 {
                let taken = stalled.taken.load(Ordering::Relaxed);
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                if stalled.taken.load(Ordering::Relaxed) == taken {
                    for job in std::iter::from_fn(|| stalled.pop()).take(batch) {
                        drop(spill(job, &rt));
                    }
                    batch = batch.saturating_mul(2);
                } else {
                    batch = 4;
                }
            }
        }
    });
    Bridge {
        workers: Some(Arc::new(WorkerPool {
            senders: senders.into_boxed_slice(),
            shards,
            masks,
            finish,
            finishing,
            check_finishing,
            // Leave two jobs able to make progress while older replies stall.
            help_threshold: worker_count.saturating_sub(1).max(1),
            check_backlog,
        })),
        spawn_req,
        admission: admission.gate,
        timer,
        body_budget,
        #[cfg(test)]
        _keepalive: None,
    }
}

/// Buffer a response body to `Bytes`. The bridge returns a complete response; a
/// streaming / zero-copy egress path is a later refinement (SSE/large files
/// currently buffer).
/// Returns `(bytes, truncated)`. `truncated` is true if a streaming body errored
/// mid-flight or a file read failed — the bytes are then partial/empty and the caller
/// MUST NOT frame them under the original headers (a short body under a stale
/// Content-Length is a malformed response); the bridge substitutes a 502 instead.
pub(crate) async fn buffer_body(body: Body) -> (Bytes, bool) {
    match body {
        Body::Empty => (Bytes::new(), false),
        Body::Full(b) => (b, false),
        Body::Stream(s) => match s.collect().await {
            Ok(c) => (c.to_bytes(), false),
            Err(_) => (Bytes::new(), true),
        },
        Body::File(f) => match f.cached_ranged() {
            // `cached` holds the WHOLE file; apply the range (single-sourced) so a buffered ranged
            // cache hit yields the slice, not the whole file.
            Some(b) => (b, false),
            None => read_uncached_file_body(f).await,
        },
    }
}

/// Run blocking file I/O off the calling thread on the pipeline runtime's blocking
/// pool, inline when no runtime is reachable. `None` = the blocking task died.
async fn run_file_blocking<T: Send + 'static>(
    op: impl FnOnce() -> T + Send + 'static,
) -> Option<T> {
    match crate::lscache::pipeline_handle() {
        Some(h) => h.spawn_blocking(op).await.ok(),
        None => Some(op()),
    }
}

/// NO tokio::fs here: `buffer_body` is reached from the io_uring on-core fast path (a
/// monoio thread with no tokio reactor), where tokio file I/O panics and `panic=abort`
/// takes the process down — the same class as the h2 `file_stream_body` crash loop
/// (2026-07-12). Positional `read_at` also leaves a pinned descriptor's cursor untouched.
///
/// On the inline no-runtime fallback each op runs on the event-loop thread itself, so
/// reads go ONE bounded op per `FILE_CHUNK` with an await between: the per-op bound —
/// not the file size — caps the stall (and lets the loop interleave with the other
/// connections multiplexed on that core). On the blocking pool one op reads the range:
/// each extra op was only another pool round trip.
async fn read_uncached_file_body(f: hj_core::FileBody) -> (Bytes, bool) {
    use std::sync::Arc;
    let (start, len) = match f.range {
        Some((start, end)) => {
            let Some(len) = end.checked_sub(start).and_then(|n| n.checked_add(1)) else {
                return (Bytes::new(), true);
            };
            (start, len)
        }
        None => (0, f.len),
    };
    // An unpinned whole-file read must also fail closed on a GROWN file (= replaced
    // under us), exactly like the old std::fs::read arm — probed one byte past the
    // expected end after a full read. A pinned fd needs no probe: it holds the exact
    // inode the cache handed out.
    let probe_growth = f.range.is_none() && f.file.is_none();
    let mut f = f;
    let file = match f.file.take() {
        Some(file) => Arc::new(file),
        None => {
            let path = f.path;
            match run_file_blocking(move || std::fs::File::open(&path)).await {
                Some(Ok(file)) => Arc::new(file),
                _ => return (Bytes::new(), true),
            }
        }
    };
    let op_bytes = if crate::lscache::pipeline_handle().is_some() {
        u64::MAX
    } else {
        FILE_CHUNK as u64
    };
    let mut out: Vec<u8> = Vec::with_capacity(len.min(FILE_CHUNK as u64) as usize);
    while (out.len() as u64) < len {
        let want = (len - out.len() as u64).min(op_bytes) as usize;
        let off = start + out.len() as u64;
        let reader = Arc::clone(&file);
        // The accumulator shuttles through the op and back (no per-chunk copy).
        let mut buf = std::mem::take(&mut out);
        let step = run_file_blocking(move || {
            let cur = buf.len();
            if buf.try_reserve(want).is_err() {
                return (buf, true, 0);
            }
            let mut filled = 0usize;
            let mut err = false;
            while filled < want {
                let Some(dst) = buf.spare_capacity_mut().get_mut(filled..want) else {
                    return (buf, true, 0);
                };
                let Some(offset) = off.checked_add(filled as u64) else {
                    return (buf, true, 0);
                };
                match rustix::io::pread(&*reader, dst, offset) {
                    Ok(([], _)) => break,
                    Ok((initialized, _)) => filled += initialized.len(),
                    Err(rustix::io::Errno::INTR) => {}
                    Err(_) => {
                        err = true;
                        break;
                    }
                }
            }
            // SAFETY: each successful pread initialized exactly the next prefix.
            // Keep the previously initialized bytes and publish only those read.
            unsafe { buf.set_len(cur + filled) };
            (buf, err, filled)
        })
        .await;
        match step {
            Some((buf, false, filled)) => {
                out = buf;
                if filled == 0 {
                    break; // EOF short of `len` — the length check below fails closed
                }
            }
            // Read error or the blocking task died — partial bytes are discarded
            // by the caller (truncated => 502), so don't carry them.
            _ => return (Bytes::new(), true),
        }
    }
    let mut truncated = out.len() as u64 != len;
    if probe_growth && !truncated {
        let reader = Arc::clone(&file);
        let end = start + len;
        let grown = run_file_blocking(move || {
            let mut b = [0u8; 1];
            loop {
                match std::os::unix::fs::FileExt::read_at(&*reader, &mut b, end) {
                    Ok(n) => return Ok(n > 0),
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                    Err(_) => return Err(()),
                }
            }
        })
        .await;
        truncated = !matches!(grown, Some(Ok(false)));
    }
    (Bytes::from(out), truncated)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn test_ctx() -> BridgeCtx {
        BridgeCtx::plain(
            "127.0.0.1:1".parse().unwrap(),
            "127.0.0.1:80".parse().unwrap(),
            Proto::Http1,
        )
    }

    fn test_request(sequence: usize) -> Request {
        http::Request::get(format!("/bridge-test/{sequence}"))
            .body(hj_core::empty_incoming())
            .unwrap()
    }

    async fn wait_for_count(counter: &AtomicUsize, expected: usize) {
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            while counter.load(Ordering::SeqCst) != expected {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap_or_else(|_| {
            panic!(
                "counter did not reach {expected}; current={}",
                counter.load(Ordering::SeqCst)
            )
        });
    }

    struct ActiveGuard(Arc<AtomicUsize>);

    impl Drop for ActiveGuard {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::SeqCst);
        }
    }

    #[test]
    fn connection_limit_configures_bridge_capacity_with_a_hard_ceiling() {
        assert_eq!(capacity_for_connection_limit(0), MAX_IN_FLIGHT_REQUESTS);
        assert_eq!(capacity_for_connection_limit(17), 17);
        assert_eq!(
            capacity_for_connection_limit(u32::MAX),
            MAX_IN_FLIGHT_REQUESTS
        );
    }

    #[tokio::test]
    async fn dynamic_admission_applies_live_lower_and_raise() {
        let limit = Arc::new(AtomicUsize::new(3));
        let gate = AdmissionGate::new({
            let limit = limit.clone();
            Arc::new(move || limit.load(Ordering::Acquire))
        });
        let first = gate.acquire().await;
        let second = gate.acquire().await;
        let third = gate.acquire().await;
        assert_eq!(gate.active.load(Ordering::Acquire), 3);

        limit.store(1, Ordering::Release);
        gate.limit_changed();
        let blocked = {
            let gate = gate.clone();
            tokio::spawn(async move { gate.acquire().await })
        };
        tokio::task::yield_now().await;
        assert!(!blocked.is_finished());

        drop(first);
        drop(second);
        tokio::task::yield_now().await;
        assert_eq!(gate.active.load(Ordering::Acquire), 1);
        assert!(
            !blocked.is_finished(),
            "lowering below active work must admit nothing until the count drains below the new limit"
        );
        drop(third);
        let fourth = tokio::time::timeout(std::time::Duration::from_secs(1), blocked)
            .await
            .expect("a released slot must wake the waiter")
            .expect("waiter task must not fail");
        assert_eq!(gate.active.load(Ordering::Acquire), 1);

        let raised_a = {
            let gate = gate.clone();
            tokio::spawn(async move { gate.acquire().await })
        };
        let raised_b = {
            let gate = gate.clone();
            tokio::spawn(async move { gate.acquire().await })
        };
        tokio::task::yield_now().await;
        assert!(!raised_a.is_finished() && !raised_b.is_finished());
        limit.store(3, Ordering::Release);
        gate.limit_changed();
        let raised_a = tokio::time::timeout(std::time::Duration::from_secs(1), raised_a)
            .await
            .expect("raising the limit must wake queued acquisition immediately")
            .expect("first raised waiter must not fail");
        let raised_b = tokio::time::timeout(std::time::Duration::from_secs(1), raised_b)
            .await
            .expect("raising the limit must wake every newly eligible acquisition")
            .expect("second raised waiter must not fail");
        assert_eq!(gate.active.load(Ordering::Acquire), 3);

        drop((fourth, raised_a, raised_b));
        assert_eq!(gate.active.load(Ordering::Acquire), 0);
    }

    #[tokio::test]
    async fn cancelled_admission_waiter_leaks_no_slot_and_permits_release() {
        let gate = AdmissionGate::new(Arc::new(|| 1));
        let held = gate.acquire().await;
        let cancelled = {
            let gate = gate.clone();
            tokio::spawn(async move { gate.acquire().await })
        };
        tokio::task::yield_now().await;
        assert!(!cancelled.is_finished());
        cancelled.abort();
        let _ = cancelled.await;

        drop(held);
        let replacement = tokio::time::timeout(std::time::Duration::from_secs(1), gate.acquire())
            .await
            .expect("cancelling a waiter must not consume the released slot");
        assert_eq!(gate.active.load(Ordering::Acquire), 1);
        drop(replacement);
        assert_eq!(gate.active.load(Ordering::Acquire), 0);
    }

    #[tokio::test]
    async fn buffer_uncached_file_body_applies_range_and_detects_short_read() {
        let path = std::env::temp_dir().join(format!(
            "hj-buffer-range-{}-{}.bin",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let bytes = b"HJPC-metadata|page payload|container suffix";
        std::fs::write(&path, bytes).unwrap();
        let payload_start = b"HJPC-metadata|".len() as u64;
        let payload_len = b"page payload".len() as u64;

        let (body, truncated) = buffer_body(Body::File(hj_core::FileBody {
            path: path.clone(),
            file: None,
            len: bytes.len() as u64,
            range: Some((payload_start, payload_start + payload_len - 1)),
            cached: None,
        }))
        .await;
        assert!(!truncated);
        assert_eq!(&body[..], b"page payload");

        let (body, truncated) = buffer_body(Body::File(hj_core::FileBody {
            path: path.clone(),
            file: None,
            len: bytes.len() as u64,
            range: Some((bytes.len() as u64 - 3, bytes.len() as u64 + 10)),
            cached: None,
        }))
        .await;
        assert!(truncated);
        assert_eq!(&body[..], &bytes[bytes.len() - 3..]);

        let (body, truncated) = buffer_body(Body::File(hj_core::FileBody {
            path: path.clone(),
            file: None,
            len: bytes.len() as u64,
            range: None,
            cached: None,
        }))
        .await;
        assert!(!truncated);
        assert_eq!(&body[..], bytes);

        std::fs::write(&path, b"short").unwrap();
        let (body, truncated) = buffer_body(Body::File(hj_core::FileBody {
            path: path.clone(),
            file: None,
            len: bytes.len() as u64,
            range: None,
            cached: None,
        }))
        .await;
        assert!(truncated);
        assert_eq!(&body[..], b"short");

        // Grown file (= replaced under us): the growth PROBE flags it — the read
        // itself is bounded to the expected length, so the body holds the first
        // `len` bytes (immaterial: the caller discards bytes when truncated).
        let grown = [bytes.as_slice(), b"extra"].concat();
        std::fs::write(&path, &grown).unwrap();
        let (body, truncated) = buffer_body(Body::File(hj_core::FileBody {
            path: path.clone(),
            file: None,
            len: bytes.len() as u64,
            range: None,
            cached: None,
        }))
        .await;
        assert!(truncated);
        assert_eq!(&body[..], bytes);
        let _ = std::fs::remove_file(path);
    }

    /// The chunked read must hold its bounded-op shape on multi-chunk files:
    /// every chunk lands byte-exact and a whole-file read spanning several
    /// FILE_CHUNK ops is not flagged truncated.
    #[tokio::test]
    async fn buffer_uncached_file_body_spans_multiple_chunks() {
        let path = std::env::temp_dir().join(format!(
            "hj-buffer-chunks-{}-{}.bin",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let mut bytes = vec![0u8; FILE_CHUNK * 3 + 17];
        for (i, b) in bytes.iter_mut().enumerate() {
            *b = (i % 251) as u8;
        }
        std::fs::write(&path, &bytes).unwrap();

        let (body, truncated) = buffer_body(Body::File(hj_core::FileBody {
            path: path.clone(),
            file: None,
            len: bytes.len() as u64,
            range: None,
            cached: None,
        }))
        .await;
        assert!(!truncated);
        assert_eq!(&body[..], &bytes[..]);

        // Ranged read crossing a chunk boundary, on a PINNED fd.
        let start = FILE_CHUNK as u64 - 9;
        let end = 2 * FILE_CHUNK as u64 + 8;
        let (body, truncated) = buffer_body(Body::File(hj_core::FileBody {
            path: path.clone(),
            file: Some(std::fs::File::open(&path).unwrap()),
            len: bytes.len() as u64,
            range: Some((start, end)),
            cached: None,
        }))
        .await;
        assert!(!truncated);
        assert_eq!(&body[..], &bytes[start as usize..=end as usize]);
        let _ = std::fs::remove_file(path);
    }

    /// Validate the monoio→tokio→monoio round trip: a monoio task dispatches a
    /// request to the tokio side-runtime (which does real async work), and awaits
    /// the buffered response across the runtime boundary.
    #[test]
    fn cross_runtime_round_trip() {
        let bridge = spawn_bridge(1, |req: Request, _ctx: BridgeCtx| async move {
            tokio::time::sleep(std::time::Duration::from_millis(1)).await; // real tokio async hop
            let path = req.uri().path().to_string();
            hj_core::text_response(http::StatusCode::OK, format!("bridged {path}"))
        })
        .unwrap();
        let mut rt = crate::uring::build_core_runtime().unwrap();
        rt.block_on(async move {
            let req = http::Request::get("/hello")
                .body(hj_core::empty_incoming())
                .unwrap();
            let ctx = BridgeCtx {
                peer: "127.0.0.1:1".parse().unwrap(),
                local: "127.0.0.1:80".parse().unwrap(),
                proto: Proto::Http1,
                is_tls: false,
                direct_file_egress: true,
                peer_unix: false,
                client_auth_requested: false,
                sni: None,
                tls: None,
                request_generation: None,
                prepared_prefix: None,
                trace: None,
                lsapi_resume: None,
                response_budget: connection_response_budget(),
                tcp_fd: None,
            };
            let resp = bridge.dispatch(req, ctx).await.expect("bridged response");
            assert_eq!(resp.status, http::StatusCode::OK);
            match resp.body {
                BridgeBody::Full(b) => assert_eq!(&b[..], b"bridged /hello"),
                BridgeBody::Stream { .. } => panic!("small response must stay Full"),
                BridgeBody::File(_) => {
                    panic!("small response must not become File")
                }
            }
        });
    }

    /// (#344) Admission exhaustion reached from a MONOIO thread must shed 503
    /// after the bounded wait. The tokio-timer sleep this path used to poll
    /// there panicked ("no reactor running") and, with panic=abort, took the
    /// whole transport worker down under a connection flood.
    #[test]
    fn admission_shed_on_monoio_thread_does_not_panic() {
        let bridge =
            spawn_bridge_with_capacity(1, 1, |_req: Request, _ctx: BridgeCtx| async move {
                tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                hj_core::text_response(http::StatusCode::OK, "slow".to_string())
            })
            .unwrap();
        let mut rt = crate::uring::build_core_runtime().unwrap();
        rt.block_on(async move {
            let holder = {
                let bridge = bridge.clone();
                monoio::spawn(async move { bridge.dispatch(test_request(1), test_ctx()).await })
            };
            monoio::time::sleep(std::time::Duration::from_millis(50)).await;
            let start = std::time::Instant::now();
            let resp = bridge
                .dispatch(test_request(2), test_ctx())
                .await
                .expect("shed response");
            assert_eq!(resp.status, http::StatusCode::SERVICE_UNAVAILABLE);
            assert!(
                start.elapsed() >= std::time::Duration::from_millis(150),
                "shed fired before the bounded admission wait"
            );
            drop(holder);
        });
    }

    #[tokio::test]
    async fn admission_bounds_active_handlers_and_reuses_slots() {
        const LIMIT: usize = 3;
        const REQUESTS: usize = 12;
        let active = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let started = Arc::new(AtomicUsize::new(0));
        let gate = Arc::new(Semaphore::new(0));
        let bridge = spawn_on_current(LIMIT, {
            let active = active.clone();
            let peak = peak.clone();
            let started = started.clone();
            let gate = gate.clone();
            move |_req, _ctx| {
                let active = active.clone();
                let peak = peak.clone();
                let started = started.clone();
                let gate = gate.clone();
                async move {
                    let current = active.fetch_add(1, Ordering::SeqCst) + 1;
                    let _active = ActiveGuard(active);
                    peak.fetch_max(current, Ordering::SeqCst);
                    started.fetch_add(1, Ordering::SeqCst);
                    let _gate = gate.acquire().await.unwrap();
                    hj_core::text_response(http::StatusCode::OK, "done")
                }
            }
        });

        let mut requests = Vec::new();
        for sequence in 0..REQUESTS {
            let bridge = bridge.clone();
            requests.push(tokio::spawn(async move {
                bridge.dispatch(test_request(sequence), test_ctx()).await
            }));
        }

        wait_for_count(&started, LIMIT).await;
        tokio::task::yield_now().await;
        assert_eq!(started.load(Ordering::SeqCst), LIMIT);
        assert_eq!(active.load(Ordering::SeqCst), LIMIT);
        assert_eq!(peak.load(Ordering::SeqCst), LIMIT);

        gate.add_permits(REQUESTS);
        for request in requests {
            assert!(request.await.unwrap().is_some());
        }
        assert_eq!(started.load(Ordering::SeqCst), REQUESTS);
        assert_eq!(active.load(Ordering::SeqCst), 0);
        assert_eq!(peak.load(Ordering::SeqCst), LIMIT);
    }

    #[tokio::test]
    async fn shared_admission_caps_independent_transport_bridges_globally() {
        let active = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let started = Arc::new(AtomicUsize::new(0));
        let handlers = Arc::new(Semaphore::new(0));
        let admission = BridgeAdmission::fixed(2);
        let make_handler = || {
            let active = active.clone();
            let peak = peak.clone();
            let started = started.clone();
            let handlers = handlers.clone();
            move |_req, _ctx| {
                let active = active.clone();
                let peak = peak.clone();
                let started = started.clone();
                let handlers = handlers.clone();
                async move {
                    let current = active.fetch_add(1, Ordering::SeqCst) + 1;
                    let _active = ActiveGuard(active);
                    peak.fetch_max(current, Ordering::SeqCst);
                    started.fetch_add(1, Ordering::SeqCst);
                    let _handler = handlers.acquire().await.unwrap();
                    hj_core::text_response(http::StatusCode::OK, "done")
                }
            }
        };
        let http = spawn_on_current_with_admission(admission.clone(), make_handler());
        let https = spawn_on_current_with_admission(admission, make_handler());

        let first = tokio::spawn({
            let http = http.clone();
            async move { http.dispatch(test_request(1), test_ctx()).await }
        });
        let second = tokio::spawn({
            let https = https.clone();
            async move { https.dispatch(test_request(2), test_ctx()).await }
        });
        let third = tokio::spawn(async move { https.dispatch(test_request(3), test_ctx()).await });
        wait_for_count(&started, 2).await;
        tokio::task::yield_now().await;
        assert_eq!(peak.load(Ordering::SeqCst), 2);
        assert!(!third.is_finished());

        handlers.add_permits(3);
        assert!(first.await.unwrap().is_some());
        assert!(second.await.unwrap().is_some());
        assert!(third.await.unwrap().is_some());
        assert_eq!(started.load(Ordering::SeqCst), 3);
        assert_eq!(peak.load(Ordering::SeqCst), 2);
        assert_eq!(active.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn dropped_response_receivers_cancel_handlers_and_release_slots() {
        const LIMIT: usize = 2;
        const REQUESTS: usize = 6;
        let active = Arc::new(AtomicUsize::new(0));
        let started = Arc::new(AtomicUsize::new(0));
        let completed = Arc::new(AtomicUsize::new(0));
        let blocker = Arc::new(tokio::sync::Notify::new());
        let bridge = spawn_on_current(LIMIT, {
            let active = active.clone();
            let started = started.clone();
            let completed = completed.clone();
            let blocker = blocker.clone();
            move |_req, _ctx| {
                let active = active.clone();
                let started = started.clone();
                let completed = completed.clone();
                let blocker = blocker.clone();
                async move {
                    active.fetch_add(1, Ordering::SeqCst);
                    let _active = ActiveGuard(active);
                    started.fetch_add(1, Ordering::SeqCst);
                    blocker.notified().await;
                    completed.fetch_add(1, Ordering::SeqCst);
                    hj_core::text_response(http::StatusCode::OK, "unexpected")
                }
            }
        });

        let mut requests = Vec::new();
        for sequence in 0..REQUESTS {
            let bridge = bridge.clone();
            requests.push(tokio::spawn(async move {
                bridge.dispatch(test_request(sequence), test_ctx()).await
            }));
        }
        wait_for_count(&started, LIMIT).await;

        for request in &requests {
            request.abort();
        }
        for request in requests {
            let _ = request.await;
        }
        wait_for_count(&active, 0).await;
        tokio::task::yield_now().await;
        assert_eq!(started.load(Ordering::SeqCst), LIMIT);
        assert_eq!(completed.load(Ordering::SeqCst), 0);

        let replacement = {
            let bridge = bridge.clone();
            tokio::spawn(async move { bridge.dispatch(test_request(REQUESTS), test_ctx()).await })
        };
        wait_for_count(&started, LIMIT + 1).await;
        replacement.abort();
        let _ = replacement.await;
        wait_for_count(&active, 0).await;
        assert_eq!(completed.load(Ordering::SeqCst), 0);
    }

    use std::collections::VecDeque;
    use std::pin::Pin;
    use std::task::{Context, Poll};

    fn poll_once<F: std::future::Future>(future: Pin<&mut F>) -> Poll<F::Output> {
        let mut cx = Context::from_waker(std::task::Waker::noop());
        std::future::Future::poll(future, &mut cx)
    }

    /// A test stream body yielding preset data frames, then optionally one error.
    struct VecStream {
        frames: VecDeque<Bytes>,
        err_at_end: bool,
    }
    impl http_body::Body for VecStream {
        type Data = Bytes;
        type Error = hj_core::BoxError;
        fn poll_frame(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<Result<http_body::Frame<Bytes>, Self::Error>>> {
            if let Some(b) = self.frames.pop_front() {
                return Poll::Ready(Some(Ok(http_body::Frame::data(b))));
            }
            if self.err_at_end {
                self.err_at_end = false;
                return Poll::Ready(Some(Err("boom".into())));
            }
            Poll::Ready(None)
        }
    }

    fn stream_resp(chunks: Vec<Bytes>, err_at_end: bool, content_type: Option<&str>) -> Response {
        let body = Body::Stream(
            VecStream {
                frames: chunks.into(),
                err_at_end,
            }
            .boxed(),
        );
        let mut b = http::Response::builder().status(200);
        if let Some(ct) = content_type {
            b = b.header(http::header::CONTENT_TYPE, ct);
        }
        b.body(body).unwrap()
    }

    #[tokio::test]
    async fn dropping_a_dispatch_with_an_unobserved_reply_aborts_the_task() {
        let sent = Arc::new(AtomicUsize::new(0));
        let alive = Arc::new(AtomicUsize::new(0));
        let mut bridge = spawn_on_current(1, |_req, _ctx| async {
            hj_core::text_response(http::StatusCode::OK, "done")
        });
        bridge.spawn_req = {
            let regular = bridge.spawn_req.clone();
            let sent = sent.clone();
            let alive = alive.clone();
            Arc::new(move |req, rt| {
                if sent.load(Ordering::SeqCst) != 0 {
                    return regular(req, rt);
                }
                let sent = sent.clone();
                let alive = alive.clone();
                rt.spawn(async move {
                    let _permit = req.permit;
                    alive.fetch_add(1, Ordering::SeqCst);
                    let _active = ActiveGuard(alive);
                    assert!(req.resp.send(service_unavailable_resp()).is_ok());
                    sent.store(1, Ordering::SeqCst);
                    // A buffered reply has no stream receiver that could wake
                    // this task when the dispatch future drops.
                    std::future::pending::<()>().await;
                })
            })
        };
        let mut dispatch = Box::pin(bridge.dispatch(test_request(1), test_ctx()));
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(dispatch.as_mut().poll(&mut cx).is_pending());
        wait_for_count(&sent, 1).await;
        assert_eq!(alive.load(Ordering::SeqCst), 1);
        drop(dispatch);
        wait_for_count(&alive, 0).await;

        let response = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            bridge.dispatch(test_request(2), test_ctx()),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(response.status, http::StatusCode::OK);
    }

    #[tokio::test]
    async fn accepting_the_reply_detaches_the_bridge_task() {
        let (response, feed, _) = feed_resp(false, &[("content-type", "text/event-stream")]);
        let response = std::sync::Mutex::new(Some(response));
        let bridge = spawn_on_current(1, move |_req, _ctx| {
            std::future::ready(response.lock().unwrap().take().unwrap())
        });

        let response = bridge.dispatch(test_request(1), test_ctx()).await.unwrap();
        let BridgeBody::Stream { mut rx, .. } = response.body else {
            panic!("event streams are forwarded as they arrive");
        };
        feed.send(Bytes::from_static(b"event after head"))
            .await
            .unwrap();
        let chunk = tokio::time::timeout(std::time::Duration::from_secs(1), rx.recv())
            .await
            .unwrap()
            .unwrap()
            .data()
            .unwrap();
        assert_eq!(chunk, "event after head");
        drop(feed);
        assert!(rx.recv().await.is_none());
    }

    #[tokio::test]
    async fn idle_stream_disconnect_drops_upstream_and_releases_admission() {
        struct Idle(ActiveGuard);
        impl http_body::Body for Idle {
            type Data = Bytes;
            type Error = hj_core::BoxError;
            fn poll_frame(
                self: std::pin::Pin<&mut Self>,
                _: &mut std::task::Context<'_>,
            ) -> std::task::Poll<Option<Result<http_body::Frame<Bytes>, Self::Error>>> {
                let _ = &self.0;
                std::task::Poll::Pending
            }
        }
        let alive = Arc::new(AtomicUsize::new(0));
        let bridge = spawn_on_current(1, {
            let alive = alive.clone();
            move |_req, _ctx| {
                alive.fetch_add(1, Ordering::SeqCst);
                let guard = ActiveGuard(alive.clone());
                async move {
                    http::Response::builder()
                        .header("content-type", "text/event-stream")
                        .body(Body::Stream(Idle(guard).boxed()))
                        .unwrap()
                }
            }
        });
        let response = bridge.dispatch(test_request(1), test_ctx()).await.unwrap();
        assert_eq!(alive.load(Ordering::SeqCst), 1);
        drop(response);
        wait_for_count(&alive, 0).await;
        let next = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            bridge.dispatch(test_request(2), test_ctx()),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(next.status, http::StatusCode::OK);
        drop(next);
        wait_for_count(&alive, 0).await;
    }

    #[tokio::test]
    async fn streamed_queue_budget_follows_last_alias_and_refuses_oversized_frames() {
        let budget = Arc::new(hj_core::budget::BodyBufferBudget::new(12));
        let conn = one_connection(&budget);
        let (tx, mut rx) = mpsc::channel(8);
        send_frame(&tx, &conn, PulledFrame::Data(Bytes::from(vec![1; 8])))
            .await
            .unwrap();
        let data = rx.recv().await.unwrap().data().unwrap();
        let alias = data.slice(0..1);
        drop(data);
        assert_eq!(budget.in_flight(), 8);
        assert_eq!(conn.connection.in_flight(), 8);
        assert!(
            send_frame(&tx, &conn, PulledFrame::Data(Bytes::from(vec![2; 8])))
                .await
                .is_err()
        );
        drop(alias);
        assert_eq!(budget.in_flight(), 0);
        assert_eq!(conn.connection.in_flight(), 0);
        assert!(
            send_frame(&tx, &conn, PulledFrame::Data(Bytes::from(vec![3; 13])))
                .await
                .is_err()
        );
        send_frame(&tx, &conn, PulledFrame::Data(Bytes::from(vec![4; 12])))
            .await
            .unwrap();
        assert_eq!(budget.in_flight(), 12);
        drop(rx);
        assert_eq!(budget.in_flight(), 0);
        assert_eq!(conn.connection.in_flight(), 0);
    }

    #[tokio::test]
    async fn file_queue_wait_is_cancelled_when_client_disconnects() {
        let budget = Arc::new(hj_core::budget::BodyBufferBudget::new(4));
        let conn = one_connection(&budget);
        let (tx, rx) = mpsc::channel(1);
        let held = reserve_queue_bytes(&tx, &conn, 4).await.unwrap();
        let waiter = tokio::spawn({
            let conn = conn.clone();
            async move { reserve_queue_bytes(&tx, &conn, 4).await }
        });
        tokio::task::yield_now().await;
        assert!(!waiter.is_finished());
        drop(rx);
        assert!(
            tokio::time::timeout(std::time::Duration::from_secs(1), waiter)
                .await
                .unwrap()
                .unwrap()
                .is_none()
        );
        drop(held);
        assert_eq!(budget.in_flight(), 0);
        assert_eq!(conn.connection.in_flight(), 0);
        assert_eq!(conn.chunk_size(256 * 1024), 4);
    }

    struct Tracked(ActiveGuard);

    impl AsRef<[u8]> for Tracked {
        fn as_ref(&self) -> &[u8] {
            let _ = &self.0;
            b"overflow"
        }
    }

    fn tracked_stream(alive: &Arc<AtomicUsize>) -> hj_core::StreamBody {
        let frame = Bytes::from_owner(Tracked(ActiveGuard(alive.clone())));
        VecStream {
            frames: vec![frame].into(),
            err_at_end: false,
        }
        .boxed()
    }

    #[tokio::test]
    async fn stalled_stream_queue_leaves_the_next_frame_with_the_upstream() {
        for trailers in [false, true] {
            let budget = Arc::new(hj_core::budget::BodyBufferBudget::new(8));
            let conn = one_connection(&budget);
            let (tx, mut rx) = mpsc::channel(1);
            send_frame(&tx, &conn, PulledFrame::Data(Bytes::from(vec![0; 8])))
                .await
                .unwrap();
            let alive = Arc::new(AtomicUsize::new(1));
            let body = tracked_stream(&alive);
            let pump = tokio::spawn({
                let conn = conn.clone();
                async move { pump_stream(body, tx, &conn, None, trailers).await }
            });
            for _ in 0..16 {
                tokio::task::yield_now().await;
            }
            assert_eq!(
                alive.load(Ordering::SeqCst),
                1,
                "a full queue must not pull (and hold uncharged) the next upstream frame"
            );
            assert!(!pump.is_finished());
            drop(rx.recv().await.unwrap().data().unwrap());
            assert_eq!(&rx.recv().await.unwrap().data().unwrap()[..], b"overflow");
            assert!(rx.recv().await.is_none());
            pump.await.unwrap();
            assert_eq!(alive.load(Ordering::SeqCst), 0);
            assert_eq!(budget.in_flight(), 0);
            assert_eq!(budget.rejected(), 0);
        }
    }

    #[tokio::test]
    async fn stream_frame_refused_by_the_budget_is_released_and_aborts() {
        for trailers in [false, true] {
            let budget = Arc::new(hj_core::budget::BodyBufferBudget::new(8));
            let mut hog = hj_core::budget::BodyBufferLease::new(budget.clone());
            assert!(hog.reserve(8));
            let (tx, mut rx) = mpsc::channel(1);
            let alive = Arc::new(AtomicUsize::new(1));
            let conn = one_connection(&budget);
            tokio::time::timeout(
                std::time::Duration::from_secs(2),
                pump_stream(tracked_stream(&alive), tx, &conn, None, trailers),
            )
            .await
            .expect("a refused frame aborts instead of waiting for budget");
            assert_eq!(
                alive.load(Ordering::SeqCst),
                0,
                "the refused frame is freed"
            );
            assert!(rx.recv().await.unwrap().data().is_err());
            assert!(rx.recv().await.is_none());
            assert_eq!(budget.rejected(), 1);
            assert_eq!(
                conn.connection.in_flight(),
                0,
                "the refused frame's claim is freed"
            );
            drop(hog);
            assert_eq!(budget.in_flight(), 0);
        }
    }

    fn checksum(value: &'static str) -> http::HeaderMap {
        let mut fields = http::HeaderMap::new();
        fields.insert("x-checksum", http::HeaderValue::from_static(value));
        fields
    }

    /// What a body of `data` frames and `trailers` becomes on the channel.
    async fn pumped(
        data: &[&'static str],
        trailers: Option<http::HeaderMap>,
        remaining: Option<u64>,
        forward_trailers: bool,
    ) -> Vec<String> {
        use http_body_util::BodyExt;
        let budget = Arc::new(hj_core::budget::BodyBufferBudget::new(1 << 20));
        let conn = one_connection(&budget);
        let (tx, mut rx) = mpsc::channel(8);
        let body = VecStream {
            frames: data.iter().map(|data| Bytes::from(*data)).collect(),
            err_at_end: false,
        }
        .with_trailers(async move { trailers.map(Ok) })
        .boxed();
        pump_stream(body, tx, &conn, remaining, forward_trailers).await;
        let mut items = Vec::new();
        while let Some(item) = rx.recv().await {
            items.push(match item {
                StreamItem::Data(data) => String::from_utf8(data.to_vec()).unwrap(),
                StreamItem::Trailers(trailers) => {
                    assert!(budget.in_flight() > 0, "queued trailers are charged");
                    format!("trailers {:?}", trailers.fields["x-checksum"])
                }
                StreamItem::Abort => "abort".into(),
            });
        }
        assert_eq!(budget.in_flight(), 0);
        assert_eq!(conn.connection.in_flight(), 0);
        items
    }

    #[tokio::test]
    async fn a_stream_keeps_its_length_rules_with_and_without_trailers() {
        let sum = || Some(checksum("ok"));
        for (data, remaining, forwarded, plain) in [
            (
                &["ab", "", "cd"][..],
                Some(4),
                &["ab", "cd", "trailers \"ok\""][..],
                &["ab", "cd"][..],
            ),
            (
                &["ab", "cd"],
                None,
                &["ab", "cd", "trailers \"ok\""],
                &["ab", "cd"],
            ),
            // Short: never taken for a complete body.
            (&["ab"], Some(4), &["ab", "abort"], &["ab", "abort"]),
            // Long: cut at the length, or refused if the end must carry trailers.
            (&["ab", "cde"], Some(4), &["ab", "abort"], &["ab", "cd"]),
            (&["abcde"], Some(4), &["abort"], &["abcd"]),
            (&["a"], Some(0), &["abort"], &[]),
        ] {
            assert_eq!(pumped(data, sum(), remaining, true).await, forwarded);
            assert_eq!(pumped(data, sum(), remaining, false).await, plain);
        }
        assert_eq!(pumped(&["ab"], None, Some(2), true).await, ["ab"]);
        let mut forbidden = checksum("ok");
        forbidden.insert("content-length", http::HeaderValue::from_static("2"));
        assert_eq!(
            pumped(&["ab"], Some(forbidden), None, true).await,
            ["ab", "abort"]
        );
    }

    /// An idle stream holds a claim and no frame, so the streams one HTTP/2 or HTTP/3
    /// connection may open cannot exhaust its share while their backends say nothing.
    #[tokio::test]
    async fn idle_streams_leave_room_in_the_connections_share() {
        let budget = Arc::new(hj_core::budget::BodyBufferBudget::new(1 << 30));
        let conn = one_connection(&budget);
        let mut streams = Vec::new();
        for _ in 0..256 {
            let (feed, body) = hj_core::channel::Channel::new(1);
            let (tx, rx) = mpsc::channel(STREAM_CHANNEL_DEPTH);
            let conn = conn.clone();
            let pump =
                tokio::spawn(async move { pump_stream(body.boxed(), tx, &conn, None, true).await });
            streams.push((feed, rx, pump));
        }
        wait_for_in_flight(&conn.connection, 256 * FRAME_CLAIM).await;
        assert!(conn.connection.in_flight() <= CONNECTION_RESPONSE_MEM / 2);
        assert_eq!(budget.in_flight(), 0);
        for (feed, rx, pump) in streams {
            drop(rx);
            pump.await.unwrap();
            drop(feed);
        }
        assert_eq!(conn.connection.in_flight(), 0);
    }

    fn forward_full(body: Body, budget: &ResponseBudget) -> PendingReply {
        let (tx, rx) = reply_channel();
        let budget = budget.clone();
        tokio::spawn(async move { forward(http::Response::new(body), tx, &budget).await });
        rx
    }

    fn full_body(resp: BridgeResp) -> Bytes {
        match resp.body {
            BridgeBody::Full(b) => b,
            _ => panic!("a buffered body stays Full"),
        }
    }

    // A peer that withholds WINDOW_UPDATE keeps every queued body alive (held here):
    // fresh buffered bodies stop at the connection's share instead of pinning
    // 256 streams' worth.
    #[tokio::test]
    async fn withheld_window_full_bodies_stop_at_the_connection_share() {
        const STREAMS: usize = 256;
        const LEN: usize = 200 * 1024;
        let global = Arc::new(hj_core::budget::BodyBufferBudget::new(
            hj_core::budget::DEFAULT_BODY_BUFFER_MEM,
        ));
        let conn = one_connection(&global);
        let mut pending: VecDeque<_> = (0..STREAMS)
            .map(|_| forward_full(Body::Full(Bytes::from(vec![7; LEN])), &conn))
            .collect();
        let fits = (CONNECTION_RESPONSE_MEM / LEN as u64) as usize;
        wait_for_in_flight(&global, (STREAMS * LEN) as u64).await;
        let mut held = Vec::new();
        tokio::time::timeout(std::time::Duration::from_secs(20), async {
            while held.len() < fits {
                pending.retain_mut(|rx| match rx.try_recv() {
                    Ok(resp) => {
                        held.push(full_body(resp));
                        false
                    }
                    Err(_) => true,
                });
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        })
        .await
        .expect("the share's worth of bodies is delivered");
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(pending.iter_mut().all(|rx| rx.try_recv().is_err()));
        assert_eq!(held.len(), fits);
        assert_eq!(conn.connection.in_flight(), (fits * LEN) as u64);
        assert!(conn.connection.in_flight() <= CONNECTION_RESPONSE_MEM);

        held.pop();
        let next = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            pending.pop_front().unwrap(),
        )
        .await
        .expect("a drained body admits a waiting one")
        .unwrap();
        held.push(full_body(next));
        assert_eq!(conn.connection.in_flight(), (fits * LEN) as u64);

        drop(held);
        drop(pending);
        wait_for_in_flight(&global, 0).await;
        assert_eq!(conn.connection.in_flight(), 0);
        assert_eq!(global.rejected(), 0);
    }

    #[tokio::test]
    async fn a_pooled_body_is_charged_only_under_its_fresh_mark() {
        let global = Arc::new(hj_core::budget::BodyBufferBudget::new(
            hj_core::budget::DEFAULT_BODY_BUFFER_MEM,
        ));
        let conn = one_connection(&global);
        let pooled = || {
            let mut buf = hj_core::BODY_BUFS.take_buf(64 * 1024, hj_core::BODY_BUF_CAP);
            buf.resize(64 * 1024, 7);
            hj_core::BODY_BUFS.freeze(buf, hj_core::BODY_BUF_CAP)
        };
        let marked = |body: Bytes, mark: &Bytes| {
            let mut resp = http::Response::new(Body::Full(body));
            resp.extensions_mut().insert(hj_core::FreshBody::of(mark));
            resp
        };
        let send = |resp: http::Response<Body>| {
            let (tx, rx) = reply_channel();
            let conn = conn.clone();
            tokio::spawn(async move { forward(resp, tx, &conn).await });
            rx
        };

        let body = pooled();
        let fresh = full_body(send(marked(body.clone(), &body)).await.unwrap());
        drop(body);
        assert_eq!(
            global.in_flight(),
            64 * 1024,
            "a marked pooled body is charged"
        );
        drop(fresh);
        assert_eq!(global.in_flight(), 0);

        let (body, other) = (pooled(), Bytes::from(vec![0; 16]));
        let unmarked = full_body(
            send(http::Response::new(Body::Full(body.clone())))
                .await
                .unwrap(),
        );
        let stale = full_body(send(marked(body.clone(), &other)).await.unwrap());
        assert_eq!(
            global.in_flight(),
            0,
            "unmarked or swapped bytes pass uncharged"
        );
        drop((unmarked, stale, body));
    }

    #[tokio::test]
    async fn shared_and_small_full_bodies_are_not_charged() {
        let global = Arc::new(hj_core::budget::BodyBufferBudget::new(
            hj_core::budget::DEFAULT_BODY_BUFFER_MEM,
        ));
        let conn = one_connection(&global);
        let stored = Bytes::from(vec![1; 64 * 1024]);
        let cached = hj_core::FileBody {
            path: "/nonexistent".into(),
            file: None,
            len: stored.len() as u64,
            range: None,
            cached: Some(stored.clone()),
        };
        let mut held = Vec::new();
        for body in [
            Body::Full(stored.clone()),
            Body::File(cached),
            Body::Full(Bytes::from_static(&[2; 64 * 1024])),
            Body::Full(Bytes::from(vec![3; FULL_LEASE_MIN - 1])),
        ] {
            held.push(full_body(forward_full(body, &conn).await.unwrap()));
        }
        assert_eq!(global.in_flight(), 0);
        assert_eq!(conn.connection.in_flight(), 0);

        let fresh = full_body(
            forward_full(Body::Full(Bytes::from(vec![4; FULL_LEASE_MIN])), &conn)
                .await
                .unwrap(),
        );
        assert_eq!(conn.connection.in_flight(), FULL_LEASE_MIN as u64);
        assert_eq!(global.in_flight(), FULL_LEASE_MIN as u64);
        drop(fresh);
        assert_eq!(global.in_flight(), 0);
        assert_eq!(conn.connection.in_flight(), 0);
    }

    async fn forward(r: Response, tx: ReplyTo, budget: &ResponseBudget) {
        let after = &mut AfterReply::default();
        forward_response_with_budget(r, tx, false, budget, after).await;
    }

    #[tokio::test]
    async fn work_left_for_after_the_reply_never_waits_for_the_client() {
        let global = Arc::new(hj_core::budget::BodyBufferBudget::new(1024 * 1024));
        let conn = one_connection(&global);
        let ran = Arc::new(AtomicUsize::new(0));
        let work = || {
            let ran = ran.clone();
            AfterReply::of(move || {
                ran.fetch_add(1, Ordering::SeqCst);
            })
        };
        let page = || http::Response::new(Body::Full(Bytes::from(vec![1; 64 * 1024])));

        let mut after = work();
        let (tx, mut rx) = reply_channel();
        forward_response_with_budget(page(), tx, false, &conn, &mut after).await;
        assert!(rx.try_recv().is_ok(), "the reply is out first");
        assert_eq!(ran.load(Ordering::SeqCst), 0);
        after.run();
        after.run();
        assert_eq!(ran.load(Ordering::SeqCst), 1);

        let mut hog = conn.lease();
        let share = conn.connection_share(u64::MAX);
        assert!(hog.connection.reserve(share));
        let mut after = work();
        let (tx, mut rx) = reply_channel();
        {
            let mut blocked = std::pin::pin!(forward_response_with_budget(
                page(),
                tx,
                false,
                &conn,
                &mut after
            ));
            let wait = std::time::Duration::from_millis(20);
            assert!(tokio::time::timeout(wait, blocked.as_mut()).await.is_err());
            assert_eq!(ran.load(Ordering::SeqCst), 2);
            assert!(rx.try_recv().is_err());
            drop(hog);
            blocked.await;
        }
        assert!(rx.try_recv().is_ok());
        after.run();
        assert_eq!(ran.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn buffered_stream_body_is_charged_and_global_pressure_sheds() {
        let global = Arc::new(hj_core::budget::BodyBufferBudget::new(256 * 1024));
        let conn = one_connection(&global);
        let chunks = vec![Bytes::from(vec![5; 100 * 1024]); 2];
        let (tx, rx) = reply_channel();
        let task = tokio::spawn({
            let conn = conn.clone();
            async move { forward(stream_resp(chunks, false, None), tx, &conn).await }
        });
        let body = full_body(rx.await.unwrap());
        task.await.unwrap();
        assert_eq!(body.len(), 200 * 1024);
        assert_eq!(conn.connection.in_flight(), 200 * 1024);

        let shed = forward_full(Body::Full(Bytes::from(vec![6; 100 * 1024])), &conn)
            .await
            .unwrap();
        assert_eq!(shed.status, http::StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(global.rejected(), 1);
        drop(body);
        assert_eq!(global.in_flight(), 0);
        assert_eq!(conn.connection.in_flight(), 0);
    }

    const MIB: usize = 1024 * 1024;

    fn one_connection(global: &Arc<hj_core::budget::BodyBufferBudget>) -> ResponseBudget {
        ResponseBudget {
            global: global.clone(),
            connection: connection_response_budget(),
        }
    }

    fn temp_file(tag: &str, len: usize) -> std::path::PathBuf {
        let path =
            std::env::temp_dir().join(format!("httpjet-bridge-{tag}-{}.bin", std::process::id()));
        std::fs::write(&path, vec![0x5a; len]).unwrap();
        path
    }

    async fn start_file_stream(
        path: &std::path::Path,
        len: u64,
        budget: &ResponseBudget,
    ) -> (tokio::task::JoinHandle<()>, mpsc::Receiver<StreamItem>) {
        let response = http::Response::new(Body::File(hj_core::FileBody {
            path: path.to_path_buf(),
            file: None,
            len,
            range: None,
            cached: None,
        }));
        let (tx, rx) = reply_channel();
        let task = tokio::spawn({
            let budget = budget.clone();
            async move { forward(response, tx, &budget).await }
        });
        let BridgeBody::Stream {
            rx, len: Some(n), ..
        } = rx.await.unwrap().body
        else {
            panic!("a large uncached file must stream with its length");
        };
        assert_eq!(n, len);
        (task, rx)
    }

    async fn wait_for_in_flight(budget: &hj_core::budget::BodyBufferBudget, n: u64) {
        tokio::time::timeout(std::time::Duration::from_secs(20), async {
            while budget.in_flight() != n {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("in_flight stuck at {} (want {n})", budget.in_flight()));
    }

    async fn drain_len(mut rx: mpsc::Receiver<StreamItem>) -> usize {
        let mut total = 0;
        while let Some(chunk) = rx.recv().await {
            let chunk = chunk.data().expect("file stream must not abort");
            assert!(chunk.iter().all(|&b| b == 0x5a));
            total += chunk.len();
        }
        total
    }

    #[tokio::test]
    async fn stalled_file_streams_keep_the_body_budget_bounded() {
        const STREAMS: usize = 8;
        const LEN: usize = 12 * MIB;
        let path = temp_file("stalled-file", LEN);
        let budget = Arc::new(hj_core::budget::BodyBufferBudget::new(64 * MIB as u64));
        let mut streams = Vec::new();
        for _ in 0..STREAMS {
            let conn = one_connection(&budget);
            streams.push(start_file_stream(&path, LEN as u64, &conn).await);
        }
        for (_, rx) in &streams {
            while rx.len() < FILE_READ_AHEAD {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        }
        let pinned = budget.in_flight();
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert_eq!(budget.in_flight(), pinned, "undrained streams stop reading");
        assert!(
            pinned <= (STREAMS * FILE_READ_AHEAD * FILE_PIECE) as u64,
            "undrained file streams pinned {pinned} bytes"
        );
        assert_eq!(
            budget.rejected(),
            0,
            "a stream waiting on its queue is not a refusal"
        );
        let mut fresh = hj_core::budget::BodyBufferLease::new(budget.clone());
        assert!(fresh.reserve(64 * 1024), "unrelated bodies still fit");
        drop(fresh);

        let (first_task, first_rx) = streams.remove(0);
        assert_eq!(drain_len(first_rx).await, LEN);
        first_task.await.unwrap();
        for (task, rx) in streams {
            drop(rx);
            task.await.unwrap();
        }
        assert_eq!(budget.in_flight(), 0);
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn file_streams_waiting_on_an_exhausted_budget_wake_on_release() {
        const LEN: usize = 12 * MIB;
        let path = temp_file("budget-wait", LEN);
        let budget = Arc::new(hj_core::budget::BodyBufferBudget::new(
            2 * FILE_PIECE as u64,
        ));
        let (a_task, a_rx) = start_file_stream(&path, LEN as u64, &one_connection(&budget)).await;
        let (b_task, b_rx) = start_file_stream(&path, LEN as u64, &one_connection(&budget)).await;
        wait_for_in_flight(&budget, 2 * FILE_PIECE as u64).await;
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let (a, b) = tokio::time::timeout(std::time::Duration::from_secs(20), async {
            tokio::join!(drain_len(a_rx), drain_len(b_rx))
        })
        .await
        .expect("a waiter must wake when the budget is released");
        assert_eq!((a, b), (LEN, LEN));
        a_task.await.unwrap();
        b_task.await.unwrap();
        assert_eq!(budget.rejected(), 0, "waiting for budget is not a refusal");
        assert_eq!(budget.in_flight(), 0);
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn one_connections_stalled_streams_wait_on_its_own_share() {
        const STREAMS: usize =
            2 * CONNECTION_RESPONSE_MEM as usize / (FILE_READ_AHEAD * FILE_PIECE);
        const LEN: usize = 2 * MIB;
        let path = temp_file("conn-share", LEN);
        let budget = Arc::new(hj_core::budget::BodyBufferBudget::new(64 * MIB as u64));
        let stalled = one_connection(&budget);
        let mut streams = Vec::new();
        for _ in 0..STREAMS {
            streams.push(start_file_stream(&path, LEN as u64, &stalled).await);
        }
        // Together the streams ask for twice the share: it fills.
        let pinned = CONNECTION_RESPONSE_MEM;
        wait_for_in_flight(&stalled.connection, pinned).await;
        // A window-0 h2 sender still pulls one chunk per stream and holds it.
        let mut pulled = Vec::new();
        for (_, rx) in &mut streams {
            if let Ok(chunk) = rx.try_recv() {
                pulled.push(chunk.data().unwrap());
            }
        }
        assert!(!pulled.is_empty());
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert_eq!(
            stalled.connection.in_flight(),
            pinned,
            "the stalled streams stop at the connection's share"
        );
        assert_eq!(
            budget.in_flight(),
            pinned,
            "one connection pins no more than its share of the server-wide budget"
        );
        assert_eq!(
            budget.rejected(),
            0,
            "waiting on the share is not a refusal"
        );
        let mut fresh = hj_core::budget::BodyBufferLease::new(budget.clone());
        assert!(fresh.reserve(64 * 1024), "unrelated bodies still fit");
        drop(fresh);

        let (other_task, other_rx) =
            start_file_stream(&path, LEN as u64, &one_connection(&budget)).await;
        let drained = tokio::time::timeout(std::time::Duration::from_secs(20), drain_len(other_rx))
            .await
            .expect("another connection must not wait behind the stalled one");
        assert_eq!(drained, LEN);
        other_task.await.unwrap();
        assert_eq!(
            budget.in_flight(),
            pinned,
            "the stalled connection is untouched"
        );

        drop(pulled);
        for (task, rx) in streams {
            drop(rx);
            task.await.unwrap();
        }
        assert_eq!(budget.in_flight(), 0);
        assert_eq!(stalled.connection.in_flight(), 0);
        assert_eq!(budget.rejected(), 0);
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn draining_streams_never_reach_the_connection_share() {
        const STREAMS: usize = 8;
        const LEN: usize = 10 * MIB;
        let path = temp_file("conn-drain", LEN);
        let budget = Arc::new(hj_core::budget::BodyBufferBudget::new(
            hj_core::budget::DEFAULT_BODY_BUFFER_MEM,
        ));
        let conn = one_connection(&budget);
        let mut streams = Vec::new();
        for _ in 0..STREAMS {
            streams.push(start_file_stream(&path, LEN as u64, &conn).await);
        }
        let peak = Arc::new(AtomicU64::new(0));
        let mut drains = tokio::task::JoinSet::new();
        for (task, mut rx) in streams {
            let conn = conn.clone();
            let peak = peak.clone();
            drains.spawn(async move {
                let mut total = 0;
                // Like the h2 sender, hold one chunk (the one being written) at a time.
                let mut pending: Option<Bytes> = None;
                loop {
                    drop(pending.take());
                    let Some(chunk) = rx.recv().await else {
                        break;
                    };
                    let chunk = chunk.data().expect("file stream must not abort");
                    peak.fetch_max(conn.connection.in_flight(), Ordering::SeqCst);
                    total += chunk.len();
                    pending = Some(chunk);
                }
                task.await.unwrap();
                total
            });
        }
        let totals = tokio::time::timeout(std::time::Duration::from_secs(30), drains.join_all())
            .await
            .expect("draining streams complete");
        assert_eq!(totals, vec![LEN; STREAMS]);
        let peak = peak.load(Ordering::SeqCst);
        assert!(
            peak <= (STREAMS * (FILE_READ_AHEAD + 1) * FILE_PIECE) as u64
                && peak < CONNECTION_RESPONSE_MEM,
            "draining 1 MiB-chunk streams peaked at {peak} bytes of the connection share"
        );
        assert_eq!(conn.connection.in_flight(), 0);
        assert_eq!(budget.in_flight(), 0);
        let _ = std::fs::remove_file(path);
    }

    fn frames_stream(frames: Vec<Bytes>) -> hj_core::StreamBody {
        VecStream {
            frames: frames.into(),
            err_at_end: false,
        }
        .boxed()
    }

    #[tokio::test]
    async fn pump_body_yields_during_ready_empty_frames_and_reaches_eof() {
        let global = Arc::new(hj_core::budget::BodyBufferBudget::new(MIB as u64));
        let conn = one_connection(&global);
        let (tx, mut rx) = mpsc::channel(8);
        let mut frames = vec![Bytes::new(); READY_FRAME_YIELD_INTERVAL + 1];
        frames.push(Bytes::from_static(b"payload"));
        let mut pump = Box::pin(pump_stream(frames_stream(frames), tx, &conn, None, false));

        assert!(
            matches!(poll_once(pump.as_mut()), Poll::Pending),
            "a long ready empty run must yield before its payload"
        );
        pump.await;
        assert_eq!(rx.recv().await.unwrap().data().unwrap(), "payload");
        assert!(rx.recv().await.is_none());

        let (tx, mut rx) = mpsc::channel(8);
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            pump_stream(
                frames_stream(vec![Bytes::new(); 10_000]),
                tx,
                &conn,
                None,
                false,
            ),
        )
        .await
        .expect("a finite empty run reaches EOF");
        assert!(rx.recv().await.is_none());
        assert_eq!(conn.connection.in_flight(), 0);
        assert_eq!(global.in_flight(), 0);
    }

    fn connection_of(global: &Arc<hj_core::budget::BodyBufferBudget>, cap: u64) -> ResponseBudget {
        ResponseBudget {
            global: global.clone(),
            connection: Arc::new(hj_core::budget::BodyBufferBudget::new(cap)),
        }
    }

    #[tokio::test]
    async fn a_full_connection_share_leaves_the_next_frame_with_the_upstream() {
        let global = Arc::new(hj_core::budget::BodyBufferBudget::new(MIB as u64));
        let conn = connection_of(&global, FRAME_CLAIM);
        let (a_tx, mut a_rx) = mpsc::channel(8);
        send_frame(
            &a_tx,
            &conn,
            PulledFrame::Data(Bytes::from(vec![1; FRAME_CLAIM as usize])),
        )
        .await
        .unwrap();
        let alive = Arc::new(AtomicUsize::new(1));
        let (b_tx, mut b_rx) = mpsc::channel(8);
        let pump = tokio::spawn({
            let conn = conn.clone();
            let body = tracked_stream(&alive);
            async move { pump_stream(body, b_tx, &conn, None, false).await }
        });
        for _ in 0..16 {
            tokio::task::yield_now().await;
        }
        assert_eq!(
            alive.load(Ordering::SeqCst),
            1,
            "a stream on a full connection must not pull its next upstream frame"
        );
        drop(a_rx.recv().await.unwrap().data().unwrap());
        assert_eq!(&b_rx.recv().await.unwrap().data().unwrap()[..], b"overflow");
        assert!(b_rx.recv().await.is_none());
        pump.await.unwrap();
        assert_eq!(conn.connection.in_flight(), 0);
        assert_eq!(global.in_flight(), 0);
        assert_eq!(global.rejected(), 0);
    }

    #[tokio::test]
    async fn frames_larger_than_the_claim_are_charged_in_full_and_never_refused() {
        let global = Arc::new(hj_core::budget::BodyBufferBudget::new(4 * MIB as u64));
        let cap = 256 * 1024;
        let conn = connection_of(&global, cap);
        let (tx, mut rx) = mpsc::channel(8);
        let body = frames_stream(vec![
            Bytes::from(vec![1; 200 * 1024]),
            Bytes::from(vec![2; 200 * 1024]),
            Bytes::from(vec![3; 300 * 1024]),
        ]);
        let pump = tokio::spawn({
            let conn = conn.clone();
            async move { pump_stream(body, tx, &conn, None, false).await }
        });
        let first = rx.recv().await.unwrap().data().unwrap();
        for _ in 0..16 {
            tokio::task::yield_now().await;
        }
        assert_eq!(first.len(), 200 * 1024);
        assert_eq!(
            conn.connection.in_flight(),
            200 * 1024,
            "the second frame waits for its claim instead of being pulled"
        );
        drop(first);
        let second = rx.recv().await.unwrap().data().unwrap();
        assert_eq!(second.len(), 200 * 1024);
        drop(second);
        let third = rx.recv().await.unwrap().data().unwrap();
        assert_eq!(third.len(), 300 * 1024);
        assert_eq!(
            conn.connection.in_flight(),
            cap,
            "a frame beyond the whole share holds all of it"
        );
        assert_eq!(global.in_flight(), 300 * 1024);
        drop(third);
        assert!(rx.recv().await.is_none());
        pump.await.unwrap();
        assert_eq!(conn.connection.in_flight(), 0);
        assert_eq!(global.in_flight(), 0);
        assert_eq!(global.rejected(), 0);
    }

    #[tokio::test]
    async fn a_pulled_frame_waits_for_its_share_holding_no_claim() {
        let global = Arc::new(hj_core::budget::BodyBufferBudget::new(MIB as u64));
        let conn = connection_of(&global, 128 * 1024);
        let (a_tx, mut a_rx) = mpsc::channel(8);
        send_frame(
            &a_tx,
            &conn,
            PulledFrame::Data(Bytes::from(vec![1; 60 * 1024])),
        )
        .await
        .unwrap();
        let (b_tx, mut b_rx) = mpsc::channel(8);
        let pump = tokio::spawn({
            let conn = conn.clone();
            let body = frames_stream(vec![Bytes::from(vec![2; 100 * 1024])]);
            async move { pump_stream(body, b_tx, &conn, None, false).await }
        });
        for _ in 0..16 {
            tokio::task::yield_now().await;
        }
        assert!(
            b_rx.try_recv().is_err(),
            "the frame does not fit beside A's chunk"
        );
        assert_eq!(
            conn.connection.in_flight(),
            60 * 1024,
            "the waiting frame gave its claim back"
        );
        assert_eq!(
            global.in_flight(),
            160 * 1024,
            "the pulled frame stays charged server-wide"
        );
        drop(a_rx.recv().await.unwrap().data().unwrap());
        let b = b_rx.recv().await.unwrap().data().unwrap();
        assert_eq!(b.len(), 100 * 1024);
        assert_eq!(conn.connection.in_flight(), 100 * 1024);
        drop(b);
        assert!(b_rx.recv().await.is_none());
        pump.await.unwrap();
        assert_eq!(conn.connection.in_flight(), 0);
        assert_eq!(global.in_flight(), 0);
        assert_eq!(global.rejected(), 0);
    }

    #[tokio::test]
    async fn bridged_streams_charge_their_own_connections_share() {
        let bridge = spawn_on_current(4, |_req: Request, _ctx: BridgeCtx| async move {
            let body = frames_stream(vec![Bytes::from(vec![7; 1024])]);
            http::Response::builder()
                .header(http::header::CONTENT_TYPE, "text/event-stream")
                .body(Body::Stream(body))
                .unwrap()
        });
        let ctx = test_ctx();
        let other = test_ctx();
        assert!(Arc::ptr_eq(
            &ctx.response_budget,
            &ctx.clone().response_budget
        ));
        assert!(!Arc::ptr_eq(&ctx.response_budget, &other.response_budget));
        assert_eq!(ctx.response_budget.capacity(), CONNECTION_RESPONSE_MEM);
        let resp = bridge.dispatch(test_request(1), ctx.clone()).await.unwrap();
        let BridgeBody::Stream {
            mut rx, len: None, ..
        } = resp.body
        else {
            panic!("an event stream is forwarded incrementally");
        };
        let chunk = rx.recv().await.unwrap().data().unwrap();
        assert!(rx.recv().await.is_none());
        assert_eq!(ctx.response_budget.in_flight(), 1024);
        assert_eq!(other.response_budget.in_flight(), 0);
        drop(chunk);
        assert_eq!(ctx.response_budget.in_flight(), 0);
    }

    async fn run_forward(r: Response) -> BridgeResp {
        let (tx, rx) = reply_channel();
        forward_response(r, tx, false).await;
        rx.await.unwrap()
    }

    #[tokio::test]
    async fn h2_early_hints_suppression_survives_the_runtime_bridge() {
        let mut response = Response::new(Body::Full(Bytes::from_static(b"body")));
        response
            .extensions_mut()
            .insert(hj_core::SuppressH2EarlyHints);
        let reply = bridge_resp_to_response(run_forward(response).await);
        assert!(
            reply
                .extensions()
                .get::<hj_core::SuppressH2EarlyHints>()
                .is_some()
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn resident_ranges_keep_framing_and_do_not_buffer_internal_page_payloads() {
        let path = temp_file("nowait-framing", 0);
        std::fs::write(&path, b"prefixDATAend").unwrap();
        for status in [http::StatusCode::OK, http::StatusCode::PARTIAL_CONTENT] {
            let file = hj_core::FileBody {
                path: path.clone(),
                file: Some(std::fs::File::open(&path).unwrap()),
                len: 13,
                range: Some((6, 9)),
                cached: None,
            };
            let mut response = http::Response::builder()
                .status(status)
                .header(http::header::CONTENT_LENGTH, "13")
                .header(http::header::TRANSFER_ENCODING, "chunked")
                .body(Body::File(file))
                .unwrap();
            if status == http::StatusCode::PARTIAL_CONTENT {
                response.headers_mut().insert(
                    http::header::CONTENT_RANGE,
                    http::HeaderValue::from_static("bytes 6-9/13"),
                );
            }
            let reply = run_forward(response).await;
            assert_eq!(reply.status, status);
            assert!(!reply.headers.contains_key(http::header::TRANSFER_ENCODING));
            if status == http::StatusCode::PARTIAL_CONTENT {
                assert_eq!(reply.headers[http::header::CONTENT_RANGE], "bytes 6-9/13");
            }
            match reply.body {
                BridgeBody::Full(bytes) => {
                    assert_eq!(status, http::StatusCode::PARTIAL_CONTENT);
                    assert_eq!(reply.headers[http::header::CONTENT_LENGTH], "4");
                    assert_eq!(bytes, "DATA");
                }
                BridgeBody::Stream { mut rx, len, .. } => {
                    assert!(!reply.headers.contains_key(http::header::CONTENT_LENGTH));
                    assert_eq!(len, Some(4));
                    assert_eq!(rx.recv().await.unwrap().data().unwrap(), "DATA");
                    assert!(rx.recv().await.is_none());
                }
                _ => panic!("unexpected direct egress"),
            }
        }
        std::fs::remove_file(path).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn resident_ranges_use_the_pinned_file_and_release_every_speculative_lease() {
        let path = temp_file("nowait", 256);
        let mut file = hj_core::FileBody {
            path: path.clone(),
            file: Some(std::fs::File::open(&path).unwrap()),
            len: 256,
            range: Some((5, 36)),
            cached: None,
        };
        std::fs::remove_file(&path).unwrap();
        let global = Arc::new(hj_core::budget::BodyBufferBudget::new(32));
        let budget = connection_of(&global, 32);
        let mut held = budget.lease();
        assert!(held.global.reserve(1));
        assert!(resident_range(&file, &budget).is_none());
        assert_eq!(global.rejected(), 0);
        assert_eq!(budget.connection.in_flight(), 0);
        drop(held);

        // Some filesystems (including many tmpfs mounts) cannot do NOWAIT.
        // Exercise the fallback there, and verify lease lifetime on a hit.
        if let Some(body) = resident_range(&file, &budget) {
            assert_eq!(body.as_ref(), &[0x5a; 32]);
            assert_eq!(global.in_flight(), 32);
            let held = body.slice(1..);
            drop(body);
            assert_eq!(budget.connection.in_flight(), 32);
            drop(held);
        }
        assert_eq!(global.in_flight(), 0);
        assert_eq!(budget.connection.in_flight(), 0);
        file.len = 1024;
        file.range = Some((250, 260));
        assert!(
            resident_range(&file, &budget).is_none(),
            "short reads must fall back"
        );
        assert_eq!(global.in_flight(), 0);
        assert_eq!(budget.connection.in_flight(), 0);
        file.range = Some((5, 4));
        assert!(resident_range(&file, &budget).is_none());
        file.range = Some((u64::MAX, u64::MAX));
        assert!(resident_range(&file, &budget).is_none());
        file.range = Some((0, 7));
        file.file = None;
        assert!(resident_range(&file, &budget).is_none());
    }

    /// Forward a streamed response of `chunks` x 64 KiB that declares `declared` bytes,
    /// and collect what the transport would be given: (length, bytes received, aborted).
    async fn forward_declared(chunks: usize, declared: Option<u64>) -> (Option<u64>, u64, bool) {
        let frames = vec![Bytes::from(vec![b'x'; 64 * 1024]); chunks];
        let mut builder = http::Response::builder();
        if let Some(declared) = declared {
            builder = builder.header(http::header::CONTENT_LENGTH, declared);
        }
        let response = builder.body(Body::Stream(frames_stream(frames))).unwrap();
        let (tx, rx) = reply_channel();
        let forward = tokio::spawn(async move { forward_response(response, tx, false).await });
        let resp = rx.await.unwrap();
        assert!(
            !resp.headers.contains_key(http::header::CONTENT_LENGTH),
            "the transport frames the response from `len`, not from a copied header"
        );
        let BridgeBody::Stream { mut rx, len, .. } = resp.body else {
            panic!("a body over the threshold is streamed");
        };
        let (mut received, mut aborted) = (0u64, false);
        while let Some(item) = rx.recv().await {
            match item.data() {
                Ok(chunk) => received += chunk.len() as u64,
                Err(()) => aborted = true,
            }
        }
        forward.await.unwrap();
        (len, received, aborted)
    }

    /// A large streamed body keeps the length its backend declared, and the bytes sent
    /// are held to exactly that length.
    #[tokio::test]
    async fn a_large_stream_keeps_its_declared_length() {
        const CHUNK: u64 = 64 * 1024;
        // Exactly as declared.
        assert_eq!(
            forward_declared(8, Some(8 * CHUNK)).await,
            (Some(8 * CHUNK), 8 * CHUNK, false)
        );
        // The body ends short of what it declared: the response is aborted, never
        // finished as if complete.
        let (len, received, aborted) = forward_declared(8, Some(10 * CHUNK)).await;
        assert_eq!((len, received), (Some(10 * CHUNK), 8 * CHUNK));
        assert!(aborted, "a short body must abort the response");
        // The body runs past what it declared: nothing beyond the length is sent.
        assert_eq!(
            forward_declared(8, Some(6 * CHUNK + 100)).await,
            (Some(6 * CHUNK + 100), 6 * CHUNK + 100, false)
        );
        // No declared length: chunked, as before.
        assert_eq!(forward_declared(8, None).await, (None, 8 * CHUNK, false));
        // A length smaller than what was buffered before streaming began cannot be
        // honoured any more: chunked.
        assert_eq!(
            forward_declared(8, Some(CHUNK)).await,
            (None, 8 * CHUNK, false)
        );
    }

    async fn run_forward_direct(r: Response) -> BridgeResp {
        let (tx, rx) = reply_channel();
        forward_response(r, tx, true).await;
        rx.await.unwrap()
    }

    #[tokio::test]
    async fn direct_plain_h1_forwarding_preserves_pinned_file_and_range() {
        let path = std::env::temp_dir().join(format!(
            "httpjet-bridge-direct-file-{}.bin",
            std::process::id()
        ));
        std::fs::write(&path, b"0123456789").unwrap();
        let response = http::Response::new(Body::File(hj_core::FileBody {
            path: path.clone(),
            file: Some(std::fs::File::open(&path).unwrap()),
            len: 10,
            range: Some((2, 7)),
            cached: None,
        }));
        match run_forward_direct(response).await.body {
            BridgeBody::File(file) => {
                assert!(file.file.is_some(), "the selected inode must stay pinned");
                assert_eq!(file.range, Some((2, 7)));
            }
            _ => panic!("eligible plaintext H1 file must remain a file"),
        }
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn forwarding_preserves_completion_for_buffered_streamed_and_error_responses() {
        for (mut response, status) in [
            (
                http::Response::new(Body::Full(Bytes::from_static(b"full"))),
                200,
            ),
            (
                stream_resp(vec![Bytes::from_static(b"small")], false, None),
                200,
            ),
            (
                stream_resp(
                    vec![Bytes::from_static(b"event")],
                    false,
                    Some("text/event-stream"),
                ),
                200,
            ),
            (stream_resp(vec![], true, None), 502),
            (
                http::Response::new(Body::File(hj_core::FileBody {
                    path: "/nonexistent-httpjet-test/path".into(),
                    file: None,
                    len: 4,
                    range: None,
                    cached: None,
                })),
                502,
            ),
        ] {
            let events = Arc::new(std::sync::Mutex::new(Vec::new()));
            let copy = events.clone();
            response
                .extensions_mut()
                .insert(hj_core::ResponseCompletion::new(move |end| {
                    copy.lock().unwrap().push(end)
                }));
            let mut forwarded = run_forward(response).await;
            assert_eq!(forwarded.status.as_u16(), status);
            assert!(
                events.lock().unwrap().is_empty(),
                "bridge production is not transport completion"
            );
            forwarded
                .completion
                .take()
                .unwrap()
                .finish(hj_core::ResponseEnd::Complete);
            drop(forwarded);
            assert_eq!(
                *events.lock().unwrap(),
                vec![hj_core::ResponseEnd::Complete]
            );
        }
    }

    async fn drain(mut rx: mpsc::Receiver<StreamItem>) -> Result<Vec<u8>, ()> {
        let mut out = Vec::new();
        while let Some(item) = rx.recv().await {
            out.extend_from_slice(&item.data()?);
        }
        Ok(out)
    }

    #[tokio::test]
    async fn per_conn_bandwidth_extension_is_carried_into_bridge_resp() {
        let full = |bytes: bytes::Bytes| {
            http::Response::builder()
                .status(200)
                .body(Body::Full(bytes))
                .unwrap()
        };
        let mut r = full(Bytes::from_static(b"hello"));
        r.extensions_mut()
            .insert(crate::pipeline::PerConnBandwidth(1234));
        let out = run_forward(r).await;
        assert_eq!(out.bw_rate, Some(1234));

        let plain = full(Bytes::from_static(b"plain"));
        assert_eq!(run_forward(plain).await.bw_rate, None);
    }

    #[tokio::test]
    async fn small_stream_buffers_to_full_byte_identical() {
        let r = stream_resp(
            vec![Bytes::from_static(b"hello "), Bytes::from_static(b"world")],
            false,
            None,
        );
        match run_forward(r).await.body {
            BridgeBody::Full(b) => assert_eq!(&b[..], b"hello world"),
            BridgeBody::Stream { .. } => panic!("sub-threshold stream must buffer to Full"),
            BridgeBody::File(_) => {
                panic!("stream must not become File")
            }
        }
    }

    #[tokio::test]
    async fn forward_stream_yields_during_ready_empty_frames_and_reaches_eof() {
        let mut frames = vec![Bytes::new(); READY_FRAME_YIELD_INTERVAL + 1];
        frames.push(Bytes::from_static(b"payload"));
        let mut forward = Box::pin(run_forward(stream_resp(frames, false, None)));
        assert!(
            matches!(poll_once(forward.as_mut()), Poll::Pending),
            "a long ready empty run must yield before buffering its payload"
        );
        match forward.await.body {
            BridgeBody::Full(body) => assert_eq!(body, "payload"),
            _ => panic!("a sub-threshold payload stays buffered"),
        }

        let response = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            run_forward(stream_resp(vec![Bytes::new(); 10_000], false, None)),
        )
        .await
        .expect("a finite empty run reaches EOF");
        match response.body {
            BridgeBody::Full(body) => assert!(body.is_empty()),
            _ => panic!("an empty finite stream stays buffered"),
        }
    }

    #[tokio::test]
    async fn large_stream_switches_to_chunked_stream_with_prefix() {
        // First chunk already exceeds the threshold → switch; the accumulated prefix must
        // be delivered first, then the remainder, losslessly and in order.
        let big = Bytes::from(vec![b'a'; STREAM_THRESHOLD + 1]);
        let tail = Bytes::from_static(b"TAIL");
        let r = stream_resp(vec![big.clone(), tail.clone()], false, None);
        let resp = run_forward(r).await;
        match resp.body {
            BridgeBody::Stream { rx, len, .. } => {
                assert_eq!(
                    len, None,
                    "a switched Body::Stream is chunked (no Content-Length)"
                );
                let got = drain(rx).await.expect("clean stream");
                assert_eq!(got.len(), big.len() + tail.len());
                assert_eq!(&got[..big.len()], &big[..]);
                assert_eq!(&got[big.len()..], &tail[..]);
            }
            BridgeBody::Full(_) => panic!("over-threshold stream must switch to Stream"),
            BridgeBody::File(_) => {
                panic!("stream must not become File")
            }
        }
        // Framing headers are stripped on the streamed path.
        assert!(resp.headers.get(http::header::CONTENT_LENGTH).is_none());
    }

    /// A progressive body (a page-cache miss stored while it streams) sends its head with
    /// the first byte, while the backend is still writing.
    #[tokio::test]
    async fn progressive_stream_sends_its_head_with_the_first_byte() {
        struct ChanBody(mpsc::Receiver<Bytes>);
        impl http_body::Body for ChanBody {
            type Data = Bytes;
            type Error = hj_core::BoxError;
            fn poll_frame(
                mut self: std::pin::Pin<&mut Self>,
                cx: &mut std::task::Context<'_>,
            ) -> std::task::Poll<Option<Result<http_body::Frame<Bytes>, Self::Error>>> {
                self.0
                    .poll_recv(cx)
                    .map(|b| b.map(|b| Ok(http_body::Frame::data(b))))
            }
        }
        let (feed, body_rx) = mpsc::channel(4);
        let mut r = http::Response::builder()
            .status(200)
            .header(http::header::CONTENT_TYPE, "text/html")
            .body(Body::Stream(ChanBody(body_rx).boxed()))
            .unwrap();
        r.extensions_mut().insert(hj_compress::ProgressiveBody);
        let (tx, rx) = reply_channel();
        let pump = tokio::spawn(forward_response(r, tx, false));
        feed.send(Bytes::from_static(b"<head>")).await.unwrap();
        let resp = tokio::time::timeout(std::time::Duration::from_secs(5), rx)
            .await
            .expect("head is sent before the backend finishes")
            .unwrap();
        let BridgeBody::Stream { mut rx, len, .. } = resp.body else {
            panic!("a progressive body streams");
        };
        assert_eq!(len, None);
        assert_eq!(rx.recv().await.unwrap().data().unwrap(), "<head>");
        feed.send(Bytes::from_static(b"<body>")).await.unwrap();
        drop(feed);
        assert_eq!(drain(rx).await.unwrap(), b"<body>");
        pump.await.unwrap();
    }

    #[tokio::test]
    async fn sse_streams_immediately() {
        let r = stream_resp(
            vec![Bytes::from_static(b"data: 1\n\n")],
            false,
            Some("text/event-stream"),
        );
        match run_forward(r).await.body {
            BridgeBody::Stream { rx, len, .. } => {
                assert_eq!(len, None);
                assert_eq!(drain(rx).await.unwrap(), b"data: 1\n\n");
            }
            BridgeBody::Full(_) => panic!("SSE must stream immediately, not buffer"),
            BridgeBody::File(_) => panic!("SSE must not become File"),
        }
    }

    /// A backend body fed by the test, that records being dropped.
    struct FeedBody {
        rx: mpsc::Receiver<Bytes>,
        _dropped: Option<oneshot::Sender<()>>,
    }
    impl http_body::Body for FeedBody {
        type Data = Bytes;
        type Error = hj_core::BoxError;
        fn poll_frame(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Result<http_body::Frame<Bytes>, Self::Error>>> {
            self.rx
                .poll_recv(cx)
                .map(|b| b.map(|b| Ok(http_body::Frame::data(b))))
        }
    }

    fn feed_resp(
        proxied: bool,
        headers: &[(&str, &str)],
    ) -> (Response, mpsc::Sender<Bytes>, oneshot::Receiver<()>) {
        let (feed, rx) = mpsc::channel(4);
        let (dropped_tx, dropped_rx) = oneshot::channel();
        let mut b = http::Response::builder().status(200);
        for (k, v) in headers {
            b = b.header(*k, *v);
        }
        let mut r = b
            .body(Body::Stream(
                FeedBody {
                    rx,
                    _dropped: Some(dropped_tx),
                }
                .boxed(),
            ))
            .unwrap();
        if proxied {
            r.extensions_mut().insert(hj_core::ProxiedBody);
        }
        (r, feed, dropped_rx)
    }

    #[tokio::test]
    async fn sized_proxy_stall_streams_and_enforces_remaining_length() {
        for tail in [b"".as_slice(), b"efgh", b"efgh-extra"] {
            let (mut r, feed, _) = feed_resp(false, &[("content-length", "8")]);
            r.extensions_mut().insert(hj_compress::SizedProxyStream(8));
            let (tx, rx) = reply_channel();
            let task = tokio::spawn(forward_response(r, tx, false));
            feed.send(Bytes::from_static(b"abcd")).await.unwrap();
            let resp = tokio::time::timeout(std::time::Duration::from_secs(2), rx)
                .await
                .unwrap()
                .unwrap();
            let BridgeBody::Stream { mut rx, len, .. } = resp.body else {
                panic!("expected streaming");
            };
            assert_eq!(len, Some(8));
            assert_eq!(rx.recv().await.unwrap().data().unwrap().as_ref(), b"abcd");
            if !tail.is_empty() {
                feed.send(Bytes::copy_from_slice(tail)).await.unwrap();
            }
            drop(feed);
            let result = rx.recv().await.unwrap().data();
            if tail.is_empty() {
                assert!(result.is_err());
            } else {
                assert_eq!(result.unwrap().as_ref(), b"efgh");
            }
            task.await.unwrap();
        }
    }

    #[tokio::test]
    async fn sized_proxy_immediate_eof_keeps_precommit_errors() {
        for data in [b"abc".as_slice(), b"abcd", b"abcde"] {
            let (mut r, feed, _) = feed_resp(false, &[("content-length", "4")]);
            r.extensions_mut().insert(hj_compress::SizedProxyStream(4));
            feed.send(Bytes::copy_from_slice(data)).await.unwrap();
            drop(feed);
            let (tx, rx) = reply_channel();
            forward_response(r, tx, false).await;
            let resp = rx.await.unwrap();
            assert_eq!(
                resp.status.as_u16(),
                if data.len() == 4 { 200 } else { 502 }
            );
            assert!(matches!(resp.body, BridgeBody::Full(_)));
        }
    }

    /// #866: a proxied body of unknown length (TTS audio, ndjson) reaches the client
    /// frame by frame instead of being buffered to the threshold or EOF.
    #[tokio::test]
    async fn proxied_unknown_length_stream_is_forwarded_as_it_arrives() {
        let (r, feed, _dropped) = feed_resp(true, &[("content-type", "audio/ogg")]);
        let (tx, rx) = reply_channel();
        let pump = tokio::spawn(forward_response(r, tx, false));
        feed.send(Bytes::from_static(b"OggS-1")).await.unwrap();
        let resp = tokio::time::timeout(std::time::Duration::from_secs(5), rx)
            .await
            .expect("head is sent while the upstream is still producing")
            .unwrap();
        let BridgeBody::Stream { mut rx, len, .. } = resp.body else {
            panic!("a proxied unknown-length body streams");
        };
        assert_eq!(len, None);
        assert_eq!(rx.recv().await.unwrap().data().unwrap(), "OggS-1");
        feed.send(Bytes::from_static(b"OggS-2")).await.unwrap();
        assert_eq!(rx.recv().await.unwrap().data().unwrap(), "OggS-2");
        drop(feed);
        assert!(rx.recv().await.is_none());
        pump.await.unwrap();
    }

    /// #866: `X-Accel-Buffering: no` streams a proxied body even with a Content-Length.
    #[tokio::test]
    async fn proxied_accel_buffering_off_streams_despite_content_length() {
        let (r, feed, _dropped) = feed_resp(
            true,
            &[("content-length", "8"), ("x-accel-buffering", "no")],
        );
        let (tx, rx) = reply_channel();
        let pump = tokio::spawn(forward_response(r, tx, false));
        feed.send(Bytes::from_static(b"part")).await.unwrap();
        let resp = tokio::time::timeout(std::time::Duration::from_secs(5), rx)
            .await
            .expect("X-Accel-Buffering: no is honoured")
            .unwrap();
        assert!(matches!(resp.body, BridgeBody::Stream { .. }));
        drop(feed);
        pump.await.unwrap();
    }

    /// #866: a small proxied response WITH a Content-Length keeps the buffered,
    /// byte-identical `Full` path.
    #[tokio::test]
    async fn proxied_small_response_with_content_length_stays_full() {
        let mut r = stream_resp(vec![Bytes::from_static(b"hello")], false, None);
        r.headers_mut()
            .insert(http::header::CONTENT_LENGTH, http::HeaderValue::from(5));
        r.extensions_mut().insert(hj_core::ProxiedBody);
        let out = run_forward(r).await;
        assert_eq!(out.headers[http::header::CONTENT_LENGTH], "5");
        match out.body {
            BridgeBody::Full(b) => assert_eq!(&b[..], b"hello"),
            _ => panic!("a small proxied response with Content-Length must buffer"),
        }
    }

    /// #866: an unmarked (LSAPI-style) stream of unknown length still buffers: its
    /// head is not sent while the backend is still producing.
    #[tokio::test]
    async fn unmarked_lsapi_style_stream_still_buffers() {
        let (r, feed, _dropped) = feed_resp(false, &[("content-type", "text/html")]);
        let (tx, mut rx) = reply_channel();
        let pump = tokio::spawn(forward_response(r, tx, false));
        feed.send(Bytes::from_static(b"<html>")).await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(
            rx.try_recv().is_err(),
            "an LSAPI-style body must keep buffering until EOF or the threshold"
        );
        feed.send(Bytes::from_static(b"</html>")).await.unwrap();
        drop(feed);
        match rx.await.unwrap().body {
            BridgeBody::Full(b) => assert_eq!(&b[..], b"<html></html>"),
            _ => panic!("an LSAPI-style sub-threshold body buffers to Full"),
        }
        pump.await.unwrap();
    }

    /// #866: while buffering, a receiver that goes away (client disconnect / stream
    /// reset) drops the backend body at once, releasing whatever it holds.
    #[tokio::test]
    async fn buffering_stream_is_dropped_when_the_receiver_goes_away() {
        let (r, feed, dropped) = feed_resp(true, &[("content-length", "100000")]);
        let (tx, rx) = reply_channel();
        let pump = tokio::spawn(forward_response(r, tx, false));
        feed.send(Bytes::from_static(b"partial")).await.unwrap();
        drop(rx);
        let _ = tokio::time::timeout(std::time::Duration::from_secs(5), dropped)
            .await
            .expect("the backend body is dropped promptly");
        tokio::time::timeout(std::time::Duration::from_secs(5), pump)
            .await
            .expect("the forwarder returns")
            .unwrap();
        drop(feed);
    }

    /// #871: a 101 final response is never framed on H2/H3.
    #[test]
    fn switching_protocols_final_becomes_bad_gateway_off_h1() {
        let resp = |status| BridgeResp {
            suppress_h2_hints: false,
            completion: None,
            status,
            headers: http::HeaderMap::new(),
            shared_headers: None,
            body: BridgeBody::Full(Bytes::new()),
            bw_rate: None,
        };
        assert_eq!(
            no_upgrade_final(resp(http::StatusCode::SWITCHING_PROTOCOLS)).status,
            http::StatusCode::BAD_GATEWAY
        );
        assert_eq!(
            no_upgrade_final(resp(http::StatusCode::OK)).status,
            http::StatusCode::OK
        );
    }

    #[tokio::test]
    async fn error_before_threshold_is_a_clean_502() {
        let r = stream_resp(vec![Bytes::from_static(b"partial")], true, None);
        let resp = run_forward(r).await;
        assert_eq!(resp.status, http::StatusCode::BAD_GATEWAY);
        match resp.body {
            BridgeBody::Full(b) => assert_eq!(&b[..], b"upstream body truncated\n"),
            BridgeBody::Stream { .. } => panic!("pre-header error must be a buffered 502"),
            BridgeBody::File(_) => {
                panic!("stream error must not become File")
            }
        }
    }

    #[tokio::test]
    async fn error_after_switch_aborts_the_stream() {
        let big = Bytes::from(vec![b'x'; STREAM_THRESHOLD + 1]);
        let r = stream_resp(vec![big], true, None);
        match run_forward(r).await.body {
            BridgeBody::Stream { rx, .. } => {
                assert!(
                    drain(rx).await.is_err(),
                    "a mid-stream error must surface as an abort"
                );
            }
            BridgeBody::Full(_) => panic!("over-threshold stream must switch to Stream"),
            BridgeBody::File(_) => {
                panic!("stream must not become File")
            }
        }
    }

    #[tokio::test]
    async fn file_shorter_than_content_length_aborts() {
        // #48: forward_file streams a disk file under the Content-Length computed from an EARLIER
        // stat. If the file is shorter than that advertised length (truncated/replaced since the
        // stat), it MUST abort the stream rather than emit a clean short body under the wrong
        // Content-Length — a short body would desync H1 framing / enable request smuggling. This
        // locks in the short-read guard (the dangerous case of the ranged-disk-stream race).
        let path = std::env::temp_dir().join(format!("hj-bridge-trunc-{}.bin", std::process::id()));
        std::fs::write(&path, vec![b'a'; 4096]).unwrap(); // real file: 4096 bytes
        let f = hj_core::FileBody {
            path: path.clone(),
            file: None,
            len: 1 << 20, // advertised Content-Length: 1 MiB, far larger than the file
            range: None,
            cached: None,
        };
        let resp = http::Response::builder()
            .status(200)
            .body(Body::File(f))
            .unwrap();
        match run_forward(resp).await.body {
            BridgeBody::Stream { rx, len, .. } => {
                assert_eq!(
                    len,
                    Some(1 << 20),
                    "the advertised Content-Length is committed in the head"
                );
                assert!(
                    drain(rx).await.is_err(),
                    "#48: a file shorter than the advertised Content-Length must abort, not finish short"
                );
            }
            BridgeBody::Full(_) => panic!("an uncached Body::File must stream via forward_file"),
            BridgeBody::File(_) => {
                panic!("non-direct forwarding must stream files")
            }
        }
        let _ = std::fs::remove_file(&path);
    }

    /// (#777) A non-direct file stream keeps its known length through the
    /// rebuilt response the H2/H3 framers see.
    #[tokio::test]
    async fn bridged_file_stream_restates_content_length() {
        use http_body::Body as _;
        use http_body_util::BodyExt;
        let path = std::env::temp_dir().join(format!("hj-bridge-len-{}.bin", std::process::id()));
        std::fs::write(&path, vec![b'c'; 5000]).unwrap();
        let resp = http::Response::builder()
            .status(200)
            .header(http::header::CONTENT_LENGTH, "5000")
            .body(Body::File(hj_core::FileBody {
                path: path.clone(),
                file: None,
                len: 5000,
                range: None,
                cached: None,
            }))
            .unwrap();
        let rebuilt = bridge_resp_to_response(run_forward(resp).await);
        assert_eq!(rebuilt.headers()[http::header::CONTENT_LENGTH], "5000");
        let Body::Stream(body) = rebuilt.into_body() else {
            panic!("a large uncached file streams");
        };
        assert_eq!(body.size_hint().exact(), Some(5000));
        assert_eq!(body.collect().await.unwrap().to_bytes().len(), 5000);
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn file_matching_content_length_streams_cleanly() {
        // Control for the guard above: a file whose real size matches the advertised len streams
        // cleanly to completion (no spurious abort).
        let path = std::env::temp_dir().join(format!("hj-bridge-exact-{}.bin", std::process::id()));
        let data = vec![b'b'; 5000];
        std::fs::write(&path, &data).unwrap();
        let f = hj_core::FileBody {
            path: path.clone(),
            file: None,
            len: data.len() as u64,
            range: None,
            cached: None,
        };
        let resp = http::Response::builder()
            .status(200)
            .body(Body::File(f))
            .unwrap();
        match run_forward(resp).await.body {
            BridgeBody::Stream { rx, len, .. } => {
                assert_eq!(len, Some(data.len() as u64));
                assert_eq!(drain(rx).await.expect("clean stream"), data);
            }
            BridgeBody::Full(_) => panic!("an uncached Body::File must stream via forward_file"),
            BridgeBody::File(_) => {
                panic!("non-direct forwarding must stream files")
            }
        }
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn oversized_file_piece_returns_a_read_error() {
        let path = temp_file("oversize-piece", 16);
        let file = Arc::new(std::fs::File::open(&path).unwrap());
        std::fs::remove_file(&path).unwrap();
        let error = FilePiece::read(&file, 0, FILE_PIECE + 1)
            .await
            .err()
            .unwrap();
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    }

    #[tokio::test]
    async fn a_streamed_file_range_is_exact_and_reused_pieces_leak_nothing() {
        let path = temp_file("pieces", 0);
        let data: Vec<u8> = (0..FILE_PIECE * 3 + 777).map(|i| (i % 251) as u8).collect();
        std::fs::write(&path, &data).unwrap();
        let end = data.len() as u64 - 1;
        let whole = FILE_PIECE as u64;
        for (from, to) in [(0, end), (1, whole), (whole - 1, whole * 2), (end - 9, end)] {
            for handle in [None, Some(std::fs::File::open(&path).unwrap())] {
                let len = to - from + 1;
                let resp = http::Response::new(Body::File(hj_core::FileBody {
                    path: path.clone(),
                    file: handle,
                    len: data.len() as u64,
                    range: Some((from, to)),
                    cached: None,
                }));
                let (tx, reply) = reply_channel();
                let budget = one_connection(&Arc::new(hj_core::budget::BodyBufferBudget::new(
                    hj_core::budget::DEFAULT_BODY_BUFFER_MEM,
                )));
                let task = tokio::spawn(async move { forward(resp, tx, &budget).await });
                let BridgeBody::Stream {
                    rx, len: Some(n), ..
                } = reply.await.unwrap().body
                else {
                    panic!("an uncached file must stream with its length");
                };
                assert_eq!(n, len);
                let got = drain(rx).await.expect("clean stream");
                task.await.unwrap();
                assert!(got == data[from as usize..=to as usize], "{from}-{to}");
            }
        }
        let _ = std::fs::remove_file(&path);
    }

    #[derive(Default)]
    struct Woken(std::sync::atomic::AtomicBool);
    impl std::task::Wake for Woken {
        fn wake(self: Arc<Self>) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    /// A worker woken for a job that a sibling has taken must still be woken for the next one.
    #[test]
    fn a_job_sent_while_a_robbed_worker_parks_again_is_not_left_behind() {
        use std::task::Poll;
        const ROUNDS: usize = 20_000;
        let (tx, rx) = flume::bounded::<usize>(8);
        let wake = tokio::sync::Notify::new();
        let parked = AtomicUsize::new(0);
        let sent = AtomicUsize::new(0);
        let until = |counter: &AtomicUsize, round| {
            let mut spins = 0u32;
            while counter.load(Ordering::SeqCst) < round {
                spins += 1;
                if spins.is_multiple_of(1024) {
                    std::thread::yield_now();
                }
                std::hint::spin_loop();
            }
        };
        std::thread::scope(|threads| {
            threads.spawn(|| {
                for round in 1..=ROUNDS {
                    until(&parked, round);
                    tx.send(0).unwrap();
                    let stolen = rx.try_recv().is_ok();
                    for _ in 0..round % 64 {
                        std::hint::spin_loop();
                    }
                    if stolen {
                        tx.send(round).unwrap();
                    }
                    sent.store(round, Ordering::SeqCst);
                }
            });
            let mut left = 0;
            for round in 1..=ROUNDS {
                let woken = Arc::new(Woken::default());
                let waker = std::task::Waker::from(Arc::clone(&woken));
                let mut cx = std::task::Context::from_waker(&waker);
                'parked: while rx.try_recv().is_err() {
                    let notified = std::pin::pin!(wake.notified());
                    let mut next = std::pin::pin!(next_job(&rx, notified));
                    if next.as_mut().poll(&mut cx).is_ready() {
                        break;
                    }
                    parked.store(round, Ordering::SeqCst);
                    for spins in 1u32.. {
                        if spins.is_multiple_of(1024) {
                            std::thread::yield_now();
                        }
                        let all_sent = sent.load(Ordering::SeqCst) == round;
                        if woken.0.swap(false, Ordering::SeqCst) {
                            match next.as_mut().poll(&mut cx) {
                                Poll::Ready(Some(_)) => break 'parked,
                                Poll::Ready(None) => continue 'parked,
                                Poll::Pending => {}
                            }
                        } else if all_sent {
                            left += 1;
                            break 'parked;
                        }
                    }
                }
                until(&sent, round);
                while rx.try_recv().is_ok() {}
            }
            assert_eq!(left, 0, "jobs left in the queue of a parked worker");
        });
    }

    /// Passed on by each worker that finds nothing, one wakeup would keep a shard awake for ever.
    #[test]
    fn a_steal_wakeup_ends_at_the_worker_that_finds_nothing() {
        use std::task::{Context, Poll, Waker};
        let (_tx, rx) = flume::bounded::<usize>(1);
        let wake = tokio::sync::Notify::new();
        let worker = || async {
            let mut notified = std::pin::pin!(wake.notified());
            notified.as_mut().enable();
            next_job(&rx, notified).await
        };
        let (mut first, mut second) = (Box::pin(worker()), Box::pin(worker()));
        let woken = [0; 2].map(|_| Arc::new(Woken::default()));
        let wakers = woken.clone().map(Waker::from);
        let mut cx = wakers.each_ref().map(Context::from_waker);
        assert!(first.as_mut().poll(&mut cx[0]).is_pending());
        assert!(second.as_mut().poll(&mut cx[1]).is_pending());

        wake.notify_one();
        assert!(woken[0].0.load(Ordering::SeqCst));
        assert_eq!(first.as_mut().poll(&mut cx[0]), Poll::Ready(None));
        assert!(!woken[1].0.load(Ordering::SeqCst), "passed on without need");
        wake.notify_one();
        assert!(woken[1].0.load(Ordering::SeqCst));
        assert_eq!(second.as_mut().poll(&mut cx[1]), Poll::Ready(None));
    }

    #[tokio::test]
    async fn pooled_queue_depth_is_restored_on_rejection_and_dequeue() {
        let (tx, rx) = flume::bounded(1);
        let shard = WorkerShard {
            rx,
            queued: AtomicUsize::new(0),
            idle: AtomicUsize::new(0),
            steal_wake: Notify::new(),
            mask_bit: 0,
            masks: None,
        };
        let admission = BridgeAdmission::fixed(2);
        let create = |seq| BridgeReq {
            counted: false,
            req: test_request(seq),
            ctx: test_ctx(),
            resp: reply_channel().0,
            permit: admission.gate.try_acquire().unwrap(),
            body_budget: Arc::new(hj_core::budget::BodyBufferBudget::new(4096)),
        };
        assert!(shard.enqueue_or_return(&tx, create(1)).is_none());
        let pending = shard.enqueue_or_return(&tx, create(2)).expect("full shard");
        assert_eq!(pending.req.uri().path(), "/bridge-test/2");
        assert_eq!(admission.gate.active.load(Ordering::Acquire), 2);
        assert_eq!(shard.queued.load(Ordering::Relaxed), 1);
        let first = pop_ready(std::slice::from_ref(&shard), &mut 0).unwrap();
        assert_eq!(first.req.uri().path(), "/bridge-test/1");
        drop(first);
        assert_eq!(admission.gate.active.load(Ordering::Acquire), 1);
        let (closed, rx) = flume::bounded(1);
        drop(rx);
        let pending = shard
            .enqueue_or_return(&closed, pending)
            .expect("closed queue gives back the same job");
        assert_eq!(shard.queued.load(Ordering::Relaxed), 0);
        assert_eq!(admission.gate.active.load(Ordering::Acquire), 1);
        assert!(shard.enqueue_or_return(&tx, pending).is_none());
        let next = pop_ready(std::slice::from_ref(&shard), &mut 0).unwrap();
        assert_eq!(next.req.uri().path(), "/bridge-test/2");
        drop(next);
        assert_eq!(shard.queued.load(Ordering::Relaxed), 0);
        assert_eq!(admission.gate.active.load(Ordering::Acquire), 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pooled_bursts_leave_the_shards_and_permits_empty() {
        let bridge = spawn_pooled_on_current_with_budget(
            BridgeAdmission::fixed(256),
            Arc::new(hj_core::budget::BodyBufferBudget::new(65536)),
            |_, _| async {
                tokio::task::yield_now().await;
                hj_core::text_response(http::StatusCode::OK, "ok")
            },
        );
        let mut pending = tokio::task::JoinSet::new();
        for seq in 0..768 {
            let dispatcher = bridge.clone();
            pending.spawn(async move {
                dispatcher
                    .dispatch(test_request(seq), test_ctx())
                    .await
                    .unwrap()
                    .status
            });
        }
        let burst = tokio::time::timeout(std::time::Duration::from_secs(10), pending.join_all())
            .await
            .unwrap();
        assert_eq!(burst.len(), 768);
        assert!(burst.iter().all(|status| *status == http::StatusCode::OK));
        wait_for_count(&bridge.admission.active, 0).await;
        for shard in bridge.workers.as_ref().unwrap().shards.iter() {
            assert!(shard.rx.is_empty());
            assert_eq!(shard.queued.load(Ordering::Relaxed), 0);
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pooled_bridge_yields_before_taking_another_batch() {
        let runtime = tokio::runtime::Handle::current().metrics();
        let mut turn = BridgeTurn::Counted { taken: 0 };
        for before in [0, 1, 1] {
            for _ in before..BRIDGE_TURN {
                let mut start = Box::pin(turn.begin_bridge_job(&runtime));
                assert!(poll_once(start.as_mut()).is_ready());
            }
            let mut start = Box::pin(turn.begin_bridge_job(&runtime));
            assert!(poll_once(start.as_mut()).is_pending());
            start.await;
            assert!(matches!(turn, BridgeTurn::Counted { taken: 1 }));
        }
    }

    /// Requests that find every queue full run as tasks of their own. Workers whose queues are
    /// refilled all the time must not keep Tokio's threads from them.
    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn a_task_runs_while_the_queues_never_run_dry() {
        type Refill = Arc<std::sync::OnceLock<Box<dyn Fn() + Send + Sync>>>;
        let refill: Refill = Arc::default();
        let bridge = spawn_pooled_on_current_with_budget(
            BridgeAdmission::fixed(4),
            Arc::new(hj_core::budget::BodyBufferBudget::new(4096)),
            {
                let refill = Arc::clone(&refill);
                move |_, _| {
                    refill.get().unwrap()();
                    std::future::ready(hj_core::text_response(http::StatusCode::OK, "ok"))
                }
            },
        );
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let waiting = std::sync::Mutex::new(None);
        let handled = Arc::new(AtomicUsize::new(0));
        let _ = refill.set(Box::new({
            let (bridge, stop, handled) = (bridge.clone(), stop.clone(), handled.clone());
            move || {
                handled.fetch_add(1, Ordering::Relaxed);
                if stop.load(Ordering::Relaxed) {
                    return;
                }
                let (resp, rx) = reply_channel();
                *waiting.lock().unwrap() = Some(rx);
                let pool = bridge.workers.as_ref().unwrap();
                let job = BridgeReq {
                    counted: false,
                    req: test_request(0),
                    ctx: test_ctx(),
                    resp,
                    permit: bridge.admission.try_acquire().unwrap(),
                    body_budget: bridge.body_budget.clone(),
                };
                assert!(
                    pool.shards[0]
                        .enqueue_or_return(&pool.senders[0], job)
                        .is_none()
                );
            }
        }));
        refill.get().unwrap()();
        // The runtime's one thread is busy from here on: wait without its timer.
        while handled.load(Ordering::Relaxed) < 100 {
            std::thread::yield_now();
        }
        let (ran, task) = std::sync::mpsc::channel();
        tokio::spawn(async move { ran.send(()) });
        let ran = task.recv_timeout(std::time::Duration::from_secs(5));
        stop.store(true, Ordering::Relaxed);
        ran.expect("the task never ran");
    }

    #[tokio::test]
    async fn pooled_bridge_visits_the_next_backlogged_shard_before_reusing_one() {
        let bridge = spawn_pooled_on_current_with_budget(
            BridgeAdmission::fixed(3),
            Arc::new(hj_core::budget::BodyBufferBudget::new(4096)),
            |_, _| std::future::ready(hj_core::text_response(http::StatusCode::OK, "ok")),
        );
        let pool = bridge.workers.as_ref().unwrap();
        let mut pending = Vec::new();
        // Queue two jobs at home and one past an empty shard, before workers run.
        for (id, index) in [0, 0, 2].into_iter().enumerate() {
            let (resp, rx) = reply_channel();
            pending.push(rx);
            let job = BridgeReq {
                counted: false,
                req: test_request(id),
                ctx: test_ctx(),
                resp,
                permit: bridge.admission.try_acquire().unwrap(),
                body_budget: bridge.body_budget.clone(),
            };
            assert!(
                pool.shards[index]
                    .enqueue_or_return(&pool.senders[index], job)
                    .is_none()
            );
        }
        let mut next = 0;
        for id in [0, 2, 1] {
            let job = pop_ready(&pool.shards, &mut next).unwrap();
            assert_eq!(job.req.uri().path(), format!("/bridge-test/{id}"));
        }
        assert!(pop_ready(&pool.shards, &mut next).is_none());
        assert!(
            pool.shards
                .iter()
                .all(|s| s.queued.load(Ordering::Acquire) == 0)
        );
        assert_eq!(bridge.admission.active.load(Ordering::Acquire), 0);
    }

    #[tokio::test]
    async fn pooled_bridge_drops_handlers_after_its_last_handle_is_gone() {
        let (alive, mut released) = mpsc::channel::<()>(1);
        let bridge = spawn_pooled_on_current_with_budget(
            BridgeAdmission::fixed(3),
            Arc::new(hj_core::budget::BodyBufferBudget::new(4096)),
            move |_, _| {
                assert!(!alive.is_closed());
                std::future::ready(hj_core::text_response(http::StatusCode::OK, "ok"))
            },
        );
        let last = bridge.clone();
        drop(bridge);
        let response = last.dispatch(test_request(1), test_ctx()).await.unwrap();
        assert_eq!(response.status, http::StatusCode::OK);
        drop(last);
        assert_eq!(
            tokio::time::timeout(std::time::Duration::from_secs(2), released.recv())
                .await
                .expect("detached workers retained the listener's handler"),
            None
        );
    }

    #[tokio::test]
    async fn pooled_bridge_skips_cancelled_queued_work_and_releases_the_lease() {
        let starts = Arc::new(AtomicUsize::new(0));
        let bridge = spawn_pooled_on_current_with_budget(
            BridgeAdmission::fixed(4),
            Arc::new(hj_core::budget::BodyBufferBudget::new(4096)),
            {
                let starts = starts.clone();
                move |_, _| {
                    starts.fetch_add(1, Ordering::Relaxed);
                    std::future::ready(hj_core::text_response(http::StatusCode::OK, "ok"))
                }
            },
        );
        // On this current-thread runtime, no worker can dequeue until this task yields.
        let mut queued = Box::pin(bridge.dispatch(test_request(0), test_ctx()));
        assert!(poll_once(queued.as_mut()).is_pending());
        assert_eq!(bridge.admission.active.load(Ordering::Acquire), 1);
        drop(queued);
        wait_for_count(&bridge.admission.active, 0).await;
        assert_eq!(starts.load(Ordering::Relaxed), 0);
        assert!(
            bridge
                .workers
                .as_ref()
                .unwrap()
                .shards
                .iter()
                .all(|s| s.queued.load(Ordering::Acquire) == 0)
        );
        let response = bridge.dispatch(test_request(1), test_ctx()).await.unwrap();
        assert_eq!(response.status, http::StatusCode::OK);
        assert_eq!(starts.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn admitted_requests_can_finish_while_all_pooled_workers_are_busy() {
        // Grow the admission limit after creating a single persistent worker.
        // This also exercises the pool size differing from the current limit.
        let limit = Arc::new(AtomicUsize::new(1));
        let admission = BridgeAdmission::dynamic({
            let limit = limit.clone();
            move || limit.load(Ordering::Acquire)
        });
        let entered = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let bridge = spawn_pooled_on_current_with_budget(
            admission.clone(),
            Arc::new(hj_core::budget::BodyBufferBudget::new(4096)),
            {
                let entered = entered.clone();
                let release = release.clone();
                move |req: Request, _| {
                    let entered = entered.clone();
                    let release = release.clone();
                    async move {
                        if req.uri().path() == "/bridge-test/0" {
                            entered.notify_one();
                            release.notified().await;
                        }
                        hj_core::text_response(http::StatusCode::OK, "ok")
                    }
                }
            },
        );
        let slow = tokio::spawn({
            let bridge = bridge.clone();
            async move { bridge.dispatch(test_request(0), test_ctx()).await }
        });
        entered.notified().await;
        assert!(bridge.admission.try_acquire().is_none());
        limit.store(2, Ordering::Release);
        admission.limit_changed();
        let quick = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            bridge.dispatch(test_request(1), test_ctx()),
        )
        .await
        .expect("short response waited for the occupied worker")
        .unwrap();
        assert_eq!(quick.status, http::StatusCode::OK);
        assert!(!slow.is_finished());
        wait_for_count(&bridge.admission.active, 1).await;
        release.notify_one();
        assert_eq!(slow.await.unwrap().unwrap().status, http::StatusCode::OK);
        wait_for_count(&bridge.admission.active, 0).await;
    }

    #[tokio::test]
    async fn stalled_pool_releases_overflow_permits_on_cancellation_and_does_not_replay() {
        let limit = Arc::new(AtomicUsize::new(1));
        let admission = BridgeAdmission::dynamic({
            let limit = limit.clone();
            move || limit.load(Ordering::Acquire)
        });
        let started = Arc::new(AtomicUsize::new(0));
        let active = Arc::new(AtomicUsize::new(0));
        let release = Arc::new(Notify::new());
        let bridge = spawn_pooled_on_current_with_budget(
            admission.clone(),
            Arc::new(hj_core::budget::BodyBufferBudget::new(4096)),
            {
                let started = started.clone();
                let active = active.clone();
                let release = release.clone();
                move |_: Request, _| {
                    let started = started.clone();
                    let active = active.clone();
                    let release = release.clone();
                    async move {
                        started.fetch_add(1, Ordering::SeqCst);
                        active.fetch_add(1, Ordering::SeqCst);
                        let _guard = ActiveGuard(active);
                        release.notified().await;
                        hj_core::text_response(http::StatusCode::OK, "ok")
                    }
                }
            },
        );
        let send = |id| {
            let bridge = bridge.clone();
            tokio::spawn(async move { bridge.dispatch(test_request(id), test_ctx()).await })
        };
        let first = send(0);
        wait_for_count(&active, 1).await;
        limit.store(9, Ordering::Release);
        admission.limit_changed();
        let burst: Vec<_> = (1..=8).map(send).collect();
        wait_for_count(&active, 9).await;
        assert!(bridge.admission.try_acquire().is_none());
        for pending in burst {
            pending.abort();
            assert!(pending.await.is_err());
        }
        wait_for_count(&active, 1).await;
        wait_for_count(&bridge.admission.active, 1).await;
        assert!(!first.is_finished());
        release.notify_one();
        assert_eq!(first.await.unwrap().unwrap().status, http::StatusCode::OK);
        wait_for_count(&bridge.admission.active, 0).await;
        assert_eq!(started.load(Ordering::SeqCst), 9);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pooled_bridge_handles_requests_cancels_on_drop_and_releases_admission() {
        let entered = Arc::new(tokio::sync::Notify::new());
        let hold = Arc::new(tokio::sync::Notify::new());
        let active = Arc::new(AtomicUsize::new(0));
        let bridge = spawn_pooled_on_current_with_budget(
            BridgeAdmission::fixed(4),
            Arc::new(hj_core::budget::BodyBufferBudget::new(
                hj_core::budget::DEFAULT_BODY_BUFFER_MEM,
            )),
            {
                let entered = entered.clone();
                let hold = hold.clone();
                let active = active.clone();
                move |req: Request, _ctx: BridgeCtx| {
                    let entered = entered.clone();
                    let hold = hold.clone();
                    let active = active.clone();
                    async move {
                        if req.uri().path() == "/hang" {
                            active.fetch_add(1, Ordering::SeqCst);
                            let _guard = ActiveGuard(active);
                            entered.notify_one();
                            hold.notified().await;
                        }
                        hj_core::text_response(http::StatusCode::OK, "pooled-ok")
                    }
                }
            },
        );
        // Allow persistent workers to park on flume rendezvous recv_async.
        tokio::task::yield_now().await;

        for seq in 0..8 {
            let resp = bridge
                .dispatch(test_request(seq), test_ctx())
                .await
                .unwrap();
            assert_eq!(resp.status, http::StatusCode::OK);
        }
        // Sending the response wakes the receiver before the worker drops
        // its admission permit. Require bounded convergence on both paths.
        wait_for_count(&bridge.admission.active, 0).await;

        // Cancelling an in-flight pooled request via drop must release the worker and admission slot.
        let hang_req = http::Request::get("/hang")
            .body(hj_core::empty_incoming())
            .unwrap();
        let fut = tokio::spawn({
            let bridge = bridge.clone();
            async move { bridge.dispatch(hang_req, test_ctx()).await }
        });
        entered.notified().await;
        assert_eq!(active.load(Ordering::SeqCst), 1);
        fut.abort();
        let _ = fut.await;
        wait_for_count(&active, 0).await;
        wait_for_count(&bridge.admission.active, 0).await;
    }

    /// A pooled bridge whose workers are all parked. Request 0 is answered at once, any other
    /// one keeps its worker until the fixture is dropped.
    struct ParkedPool {
        pool: Arc<WorkerPool>,
        admission: BridgeAdmission,
        budget: Arc<hj_core::budget::BodyBufferBudget>,
        _bridge: Bridge,
    }

    impl ParkedPool {
        async fn start(workers: usize) -> Self {
            let admission = BridgeAdmission::fixed(workers);
            let budget = Arc::new(hj_core::budget::BodyBufferBudget::new(65536));
            let bridge = spawn_pooled_on_current_with_budget(
                admission.clone(),
                budget.clone(),
                |req: Request, _ctx: BridgeCtx| async move {
                    if req.uri().path() != "/bridge-test/0" {
                        std::future::pending::<()>().await;
                    }
                    hj_core::text_response(http::StatusCode::OK, "ok")
                },
            );
            let pool = bridge.workers.clone().expect("pooled");
            let this = Self {
                pool,
                admission,
                budget,
                _bridge: bridge,
            };
            this.settle(workers).await;
            this
        }

        async fn settle(&self, parked: usize) {
            let idle = |s: &WorkerShard| s.idle.load(Ordering::SeqCst);
            while self.pool.shards.iter().map(idle).sum::<usize>() != parked {
                tokio::task::yield_now().await;
            }
        }

        fn send(&self, shard: usize, seq: usize) -> PendingReply {
            let (resp, reply) = reply_channel();
            let job = BridgeReq {
                counted: false,
                req: test_request(seq),
                ctx: test_ctx(),
                resp,
                permit: self.admission.gate.try_acquire().unwrap(),
                body_budget: self.budget.clone(),
            };
            assert!(
                self.pool.shards[shard]
                    .enqueue_or_return(&self.pool.senders[shard], job)
                    .is_none()
            );
            reply
        }
    }

    async fn answered(leftover: PendingReply) {
        let reply = tokio::time::timeout(std::time::Duration::from_secs(2), leftover)
            .await
            .expect("a parked worker must take it")
            .unwrap();
        assert_eq!(reply.status, http::StatusCode::OK);
    }

    #[tokio::test]
    async fn a_ready_h2_page_wakes_a_parked_worker_even_after_cancellation() {
        let parked = ParkedPool::start(2).await;
        let submit = |seq| {
            let (resp, reply) = reply_channel();
            let job = BridgeReq {
                counted: false,
                req: rendered_request(seq),
                ctx: BridgeCtx {
                    proto: Proto::Http2,
                    ..test_ctx()
                },
                resp,
                permit: parked.admission.gate.try_acquire().unwrap(),
                body_budget: parked.budget.clone(),
            };
            assert!(parked.pool.enqueue_finish(job, 0).is_none());
            reply
        };
        // Both jobs arrive before a worker runs. The cancelled one must
        // release its permit and leave the second wakeup effective.
        drop(submit(1));
        answered(submit(0)).await;
        wait_for_count(&parked.admission.gate.active, 0).await;
        assert_eq!(parked.pool.finishing.taken.load(Ordering::Relaxed), 2);
        assert_eq!(parked.pool.finishing.jobs.queued.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn only_pages_beyond_the_parked_workers_count_as_waiting() {
        let parked = ParkedPool::start(2).await;
        let permits = BridgeAdmission::fixed(8);
        for seq in 0..3 {
            let job = BridgeReq {
                counted: false,
                req: rendered_request(seq),
                ctx: BridgeCtx {
                    proto: Proto::Http2,
                    ..test_ctx()
                },
                resp: reply_channel().0,
                permit: permits.gate.try_acquire().unwrap(),
                body_budget: parked.budget.clone(),
            };
            assert!(parked.pool.enqueue_finish(job, 0).is_none());
        }
        // No worker has run since: this test has not yielded.
        let counted: Vec<bool> = parked
            .pool
            .finishing
            .jobs
            .rx
            .try_iter()
            .map(|mut job| {
                parked.pool.finishing.jobs.taken();
                let counted = job.counted;
                Finishing::uncount(&mut job);
                counted
            })
            .collect();
        assert_eq!(counted, [false, false, true]);
    }

    #[test]
    fn a_quic_page_uses_its_own_wait_counter_through_rejection_and_shutdown() {
        assert!(!std::ptr::eq(waiting(true), waiting(false)));
        let (tx, rx) = flume::bounded(1);
        let queue = Finishing {
            jobs: WorkerShard {
                rx,
                queued: AtomicUsize::new(0),
                idle: AtomicUsize::new(0),
                steal_wake: tokio::sync::Notify::new(),
                mask_bit: 0,
                masks: None,
            },
            taken: AtomicUsize::new(0),
        };
        let admission = BridgeAdmission::fixed(4);
        let job = || BridgeReq {
            counted: false,
            req: rendered_request(0),
            ctx: BridgeCtx {
                proto: Proto::Http3,
                ..test_ctx()
            },
            resp: reply_channel().0,
            permit: admission.gate.try_acquire().unwrap(),
            body_budget: Arc::new(hj_core::budget::BodyBufferBudget::new(4096)),
        };
        let before = waiting(true).load(Ordering::Relaxed);
        assert!(queue.push(&tx, job(), 0).is_none());
        assert!(queue.push(&tx, job(), 0).is_some());
        assert_eq!(waiting(true).load(Ordering::Relaxed), before + 1);
        assert!(queue.pop().is_some());
        assert_eq!(waiting(true).load(Ordering::Relaxed), before);
        assert!(queue.push(&tx, job(), 0).is_none());
        drop(queue);
        assert_eq!(waiting(true).load(Ordering::Relaxed), before);
    }

    fn rendered_request(seq: usize) -> Request {
        let mut req = test_request(seq);
        req.extensions_mut()
            .insert(hj_lsapi::LsapiResume::new(hj_lsapi::LsapiOutcome::Done {
                response: hj_core::text_response(http::StatusCode::OK, "page"),
                elapsed: std::time::Duration::ZERO,
                acquire: std::time::Duration::ZERO,
            }));
        req
    }

    /// Requests that arrive while rendered pages wait are served after them, in order.
    #[tokio::test]
    async fn nothing_overtakes_a_rendered_page() {
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let limit = Arc::new(AtomicUsize::new(1));
        let admission = BridgeAdmission::dynamic({
            let limit = Arc::clone(&limit);
            move || limit.load(Ordering::Relaxed)
        });
        let bridge = spawn_pooled_on_current_with_budget(
            admission.clone(),
            Arc::new(hj_core::budget::BodyBufferBudget::new(65536)),
            {
                let seen = Arc::clone(&seen);
                move |req: Request, _| {
                    seen.lock().unwrap().push(req.uri().path().to_owned());
                    std::future::ready(hj_core::text_response(http::StatusCode::OK, "ok"))
                }
            },
        );
        // One worker, and from here on room for every job.
        limit.store(64, Ordering::Relaxed);
        admission.limit_changed();
        let mut replies = Vec::new();
        for seq in 0..6 {
            let req = if seq < 4 {
                rendered_request(seq)
            } else {
                test_request(seq)
            };
            replies.push(tokio::spawn({
                let bridge = bridge.clone();
                async move { bridge.dispatch(req, test_ctx()).await }
            }));
        }
        for reply in replies {
            assert_eq!(reply.await.unwrap().unwrap().status, http::StatusCode::OK);
        }
        let seen = seen.lock().unwrap();
        let sent: Vec<_> = (0..6).map(|seq| format!("/bridge-test/{seq}")).collect();
        assert_eq!(*seen, sent);
    }

    /// When every worker waits for a slow script, a rendered page does not wait with them.
    #[tokio::test]
    async fn a_rendered_page_passes_workers_that_all_wait() {
        let bridge = spawn_pooled_on_current_with_budget(
            BridgeAdmission::fixed(8),
            Arc::new(hj_core::budget::BodyBufferBudget::new(65536)),
            |req: Request, _| async move {
                if req.extensions().get::<hj_lsapi::LsapiResume>().is_none() {
                    std::future::pending::<()>().await;
                }
                hj_core::text_response(http::StatusCode::OK, "ok")
            },
        );
        // Eight workers, seven of them busy: the eighth takes the first page only.
        let _slow: Vec<_> = (0..7)
            .map(|seq| {
                let bridge = bridge.clone();
                tokio::spawn(async move { bridge.dispatch(test_request(seq), test_ctx()).await })
            })
            .collect();
        let page = bridge.dispatch(rendered_request(8), test_ctx());
        let page = tokio::time::timeout(std::time::Duration::from_secs(2), page).await;
        assert_eq!(page.unwrap().unwrap().status, http::StatusCode::OK);
    }

    /// Two serving cores can pick the same parked worker, so one job is left over and a
    /// sibling is woken for it. If that sibling gets a job of its own first, the leftover
    /// goes to the next parked worker instead of waiting for a script to finish.
    #[tokio::test]
    async fn a_steal_wakeup_is_handed_on_by_a_worker_that_got_its_own_job() {
        let fixture = ParkedPool::start(3).await;
        let _slow = fixture.send(0, 1);
        let leftover = fixture.send(0, 0);
        wake_spare_worker(&fixture.pool.shards, 0);
        let _also_slow = fixture.send(1, 2);
        answered(leftover).await;
    }

    /// Three parked workers each have a job coming when three others finish and take those
    /// jobs. Nobody was woken for a fourth, in the queue of a busy worker.
    #[tokio::test]
    async fn robbed_workers_look_at_every_queue_before_they_park_again() {
        let first = Arc::new(tokio::sync::Semaphore::new(0));
        let second = Arc::new(tokio::sync::Semaphore::new(0));
        let admission = BridgeAdmission::fixed(8);
        let budget = Arc::new(hj_core::budget::BodyBufferBudget::new(65536));
        let bridge = spawn_pooled_on_current_with_budget(admission.clone(), budget.clone(), {
            let (first, second) = (first.clone(), second.clone());
            move |req: Request, _ctx: BridgeCtx| {
                let (first, second) = (first.clone(), second.clone());
                async move {
                    match req.uri().path() {
                        "/bridge-test/0" => {}
                        "/bridge-test/1" => first.acquire().await.unwrap().forget(),
                        "/bridge-test/2" => second.acquire().await.unwrap().forget(),
                        _ => std::future::pending::<()>().await,
                    }
                    hj_core::text_response(http::StatusCode::OK, "ok")
                }
            }
        });
        let fixture = ParkedPool {
            pool: bridge.workers.clone().unwrap(),
            admission: admission.clone(),
            budget,
            _bridge: bridge.clone(),
        };
        fixture.settle(8).await;
        // Workers 3 and 7 stay busy. Workers 4, 5 and 6 get two jobs each.
        let mut held = vec![fixture.send(3, 9), fixture.send(7, 9)];
        held.extend((4..7).map(|shard| fixture.send(shard, 1)));
        fixture.settle(3).await;
        held.extend((4..7).map(|shard| fixture.send(shard, 2)));
        let active = || admission.gate.active.load(Ordering::SeqCst);
        first.add_permits(3);
        while active() != 5 {
            tokio::task::yield_now().await;
        }
        // Past the end of their turn, they yield between the second job and the next look.
        std::thread::sleep(std::time::Duration::from_millis(3));
        second.add_permits(3);
        while active() != 2 {
            tokio::task::yield_now().await;
        }

        BRIDGE_SHARD_RR.with(|c| c.set(0));
        let send = |seq| {
            let mut reply = Box::pin(bridge.dispatch(test_request(seq), test_ctx()));
            assert!(poll_once(reply.as_mut()).is_pending());
            reply
        };
        let _slow = [send(9), send(9), send(9)];
        let quick = send(0);
        let reply = tokio::time::timeout(std::time::Duration::from_secs(5), quick).await;
        assert!(reply.is_ok(), "a job waits beside parked workers");
    }

    /// The next parked worker can be one of the same shard.
    #[tokio::test]
    async fn a_steal_wakeup_is_handed_on_within_the_shard() {
        let fixture = ParkedPool::start(9).await;
        let mut held: Vec<_> = (1..8).map(|shard| fixture.send(shard, shard)).collect();
        fixture.settle(2).await;
        held.push(fixture.send(0, 8));
        let leftover = fixture.send(1, 0);
        wake_spare_worker(&fixture.pool.shards, 1);
        answered(leftover).await;
    }

    /// Waking reserves nothing, so two leftover jobs can both wake the same worker.
    #[tokio::test]
    async fn two_steal_wakeups_for_one_worker_reach_two_workers() {
        let fixture = ParkedPool::start(3).await;
        let _slow = fixture.send(0, 1);
        fixture.settle(2).await;
        let _also_slow = fixture.send(0, 2);
        wake_spare_worker(&fixture.pool.shards, 0);
        let leftover = fixture.send(0, 0);
        wake_spare_worker(&fixture.pool.shards, 0);
        answered(leftover).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn pooled_bridge_blocked_shard_does_not_starve_idle_siblings() {
        let entered = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let bridge = spawn_pooled_on_current_with_budget(
            BridgeAdmission::fixed(16),
            Arc::new(hj_core::budget::BodyBufferBudget::new(
                hj_core::budget::DEFAULT_BODY_BUFFER_MEM,
            )),
            {
                let entered = entered.clone();
                let release = release.clone();
                move |req: Request, _ctx: BridgeCtx| {
                    let entered = entered.clone();
                    let release = release.clone();
                    async move {
                        if req.uri().path() == "/block" {
                            entered.notify_one();
                            release.notified().await;
                        }
                        hj_core::text_response(http::StatusCode::OK, "ok")
                    }
                }
            },
        );
        tokio::task::yield_now().await;

        // Block one worker on /block.
        let block_req = http::Request::get("/block")
            .body(hj_core::empty_incoming())
            .unwrap();
        let blocked_fut = tokio::spawn({
            let bridge = bridge.clone();
            async move { bridge.dispatch(block_req, test_ctx()).await }
        });
        entered.notified().await;

        // Dispatch 8 independent requests while the first worker remains blocked:
        // idle-aware routing + sibling steal must serve all 8 in well under 200ms.
        let start = std::time::Instant::now();
        for seq in 0..8 {
            let resp = tokio::time::timeout(
                std::time::Duration::from_millis(200),
                bridge.dispatch(test_request(seq), test_ctx()),
            )
            .await
            .expect("sibling worker starved behind blocked shard")
            .unwrap();
            assert_eq!(resp.status, http::StatusCode::OK);
        }
        assert!(
            start.elapsed() < std::time::Duration::from_millis(200),
            "requests took {:?}",
            start.elapsed()
        );

        release.notify_one();
        let resp = blocked_fut.await.unwrap().unwrap();
        assert_eq!(resp.status, http::StatusCode::OK);
    }
}
