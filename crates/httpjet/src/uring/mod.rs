//! Pure-io_uring (monoio) thread-per-core transport.
//!
//! `serve` starts one monoio runtime per inherited/self-bound `SO_REUSEPORT` TCP listener. Plain
//! H1/h2c and TLS H1/H2 are framed on monoio and dispatch each request through a
//! bridge into the ambient tokio runtime, where the normal httpjet pipeline,
//! LSAPI/proxy/page-cache state, metrics, and reload logic live.
//!
//! Historical smoke entrypoints (`HJ_URING_*`) remain for isolated tests. Production
//! HTTP/3 is the quinn-proto driver in this module.

pub(crate) mod bridge;
pub(crate) mod codec;
pub(crate) mod connection_task;
pub(crate) mod directio;
#[cfg(test)]
mod generation_test;
mod h1_paths;
mod h1_write_buffers;
pub(crate) use h1_write_buffers::clear_pooled_response_buffers as clear_pooled_h1_response_buffers;
pub(crate) mod h3;
mod h3_wire;
pub(crate) mod idle_poll;
#[cfg(feature = "ktls")]
pub(crate) mod ktls;
pub(crate) mod ktls_policy;
pub(crate) mod monoio_lsapi;
pub(crate) mod proxy_protocol;
mod proxy_protocol_wire;
mod qpack;
pub(crate) mod request_body;
pub(crate) mod spread;
pub(crate) mod tls_placement;
#[cfg(test)]
mod tls_write_test;
mod unix_path;
pub(crate) mod worker_group;
mod write_watch;
pub(crate) use worker_group::WorkerGroup;

use std::io;
use std::net::SocketAddr;
use std::os::fd::AsRawFd;

use monoio::io::{AsyncReadRent, AsyncWriteRent, AsyncWriteRentExt};
use monoio::net::{TcpListener, TcpStream};
use socket2::{Domain, Protocol, Socket, Type};

use crate::serving_generation::{RequestGeneration, ServingView};
use crate::state::{H1ConnEnd, ServerState};
use bridge::{Bridge, BridgeCtx};
use codec::{
    BodyFraming, ChunkStep, ChunkedDecoder, MAX_REQUEST_HEADERS, RequestHeadProgress,
    chunked_accounted_bytes, classify_framing, head_has_bare_lf, request_head_progress,
    te_is_chunked,
};
use hj_core::{Proto, Recycled};
use std::sync::Arc;
use tokio_util::sync::CancellationToken;

pub(crate) struct ConnectionPermit {
    active: Arc<std::sync::atomic::AtomicU64>,
}

impl ConnectionPermit {
    pub(crate) fn try_acquire(active: Arc<std::sync::atomic::AtomicU64>, cap: u32) -> Option<Self> {
        use std::sync::atomic::Ordering;

        let mut current = active.load(Ordering::Relaxed);
        loop {
            if cap != 0 && current >= u64::from(cap) {
                return None;
            }
            let next = current.checked_add(1)?;
            match active.compare_exchange_weak(current, next, Ordering::Relaxed, Ordering::Relaxed)
            {
                Ok(_) => return Some(Self { active }),
                Err(next) => current = next,
            }
        }
    }
}

impl Drop for ConnectionPermit {
    fn drop(&mut self) {
        self.active
            .fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
    }
}

/// Per-listener accept-time options, resolved ONCE at spawn from THAT listener's
/// config entry. Never derived from a global scan over all listeners — one
/// listener's opt-in must not change another listener's accept protocol.
#[derive(Clone, Copy, Default)]
pub(crate) struct ListenerBinding {
    pub proxy_protocol: bool,
}

/// What each monoio connection handler needs to serve a request: the on-core
/// cache-hit fast path (`pipeline::fast_serve`, no runtime hop) plus the bridge to
/// the tokio side-runtime for everything the fast path declines (miss / dynamic).
/// `holder` follows compatible application generations, while retaining the
/// accepted connection's trust epoch. `listener_name` is the vhost routing key.
#[derive(Clone)]
pub(crate) struct CoreHandler {
    bridge: Bridge,
    holder: ServingView,
    listener_name: Arc<str>,
}

impl CoreHandler {
    fn pin_connection(&self) -> Self {
        Self {
            holder: self.holder.pin_connection(),
            ..self.clone()
        }
    }

    #[cfg(feature = "otel")]
    fn trace_request(
        &self,
        state: &ServerState,
        ctx: &BridgeCtx,
        req: &mut hj_core::Request,
    ) -> Option<crate::otel::RequestTrace> {
        if !crate::otel::enabled() {
            return None;
        }
        let direct_peer = !ctx.peer_unix
            && state
                .server
                .listeners
                .iter()
                .find(|l| l.name == self.listener_name.as_ref())
                .is_some_and(|l| !l.proxy_protocol);
        let parent = crate::otel::inbound_parent(req.headers_mut(), ctx.peer.ip(), direct_peer);
        let trace = crate::otel::RequestTrace::new(parent);
        req.extensions_mut()
            .insert(crate::otel::TransportContext(trace.context()));
        Some(trace)
    }

    async fn dispatch_h1(
        &self,
        state: &Arc<ServerState>,
        ctx: &BridgeCtx,
        mut req: hj_core::Request,
        upgrade: bool,
        skip_memo_probe: bool,
        reusable_head: Option<&mut H1RequestHeadCache>,
    ) -> Option<bridge::BridgeResp> {
        let mut prepared_prefix = None;
        let mut fast_trace = None;
        let mut lsapi_resume = None;
        let mut _open = None;
        if !upgrade {
            match self
                .fast_local(
                    state,
                    ctx,
                    &mut req,
                    skip_memo_probe,
                    hj_h2::server::StreamLoad::default(),
                    &mut prepared_prefix,
                    &mut fast_trace,
                )
                .await
            {
                Some(FastLocal::Response(response)) => {
                    state
                        .telemetry
                        .shard()
                        .h1_oncore
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    if let Some(cache) = reusable_head {
                        cache.store(req);
                    }
                    if !ctx.direct_file_egress
                        && matches!(response.body(), hj_core::Body::File(f) if f.cached.is_none())
                    {
                        return self
                            .bridge
                            .forward_fast_response(response, ctx.response_budget.clone())
                            .await;
                    }
                    return Some(bridge::fast_response(response, ctx.direct_file_egress).await);
                }
                Some(FastLocal::Executed(resume, open)) => {
                    _open = Some(open);
                    lsapi_resume = Some(resume);
                }
                None => {}
            }
        }
        // Only a request that crosses to the Tokio runtime carries its selected
        // generation. Keep it in the bridge sideband so ordinary misses do not
        // allocate and hash an `http::Extensions` map.
        state
            .telemetry
            .shard()
            .h1_bridged
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut ctx = ctx.clone();
        ctx.request_generation = Some(RequestGeneration(Arc::clone(state)));
        ctx.prepared_prefix = prepared_prefix;
        ctx.trace = fast_trace;
        ctx.lsapi_resume = lsapi_resume;
        #[cfg(feature = "otel")]
        crate::otel::execution_path(false);
        self.bridge.dispatch(req, ctx).await
    }

    #[cfg(feature = "otel")]
    async fn dispatch_h2(
        &self,
        ctx: &BridgeCtx,
        mut req: hj_core::Request,
        skip_memo_probe: bool,
        load: hj_h2::server::StreamLoad,
    ) -> hj_core::Response {
        let state = self.holder.load_full();
        #[cfg(feature = "otel")]
        let trace = self.trace_request(&state, ctx, &mut req);
        let future = async {
            let mut prepared_prefix = None;
            let mut fast_trace = None;
            let mut lsapi_resume = None;
            let mut _open = None;
            match self
                .fast_local(
                    &state,
                    ctx,
                    &mut req,
                    skip_memo_probe,
                    load,
                    &mut prepared_prefix,
                    &mut fast_trace,
                )
                .await
            {
                Some(FastLocal::Response(response)) => return response,
                Some(FastLocal::Executed(resume, open)) => {
                    _open = Some(open);
                    lsapi_resume = Some(resume);
                }
                None => {}
            }
            let mut ctx = ctx.clone();
            ctx.request_generation = Some(RequestGeneration(state));
            ctx.prepared_prefix = prepared_prefix;
            ctx.trace = fast_trace;
            ctx.lsapi_resume = lsapi_resume;
            #[cfg(feature = "otel")]
            crate::otel::execution_path(false);
            self.bridge.dispatch_response(req, ctx).await
        };
        #[cfg(feature = "otel")]
        if let Some(trace) = trace {
            let mut response = crate::otel::in_context(trace.context(), future).await;
            trace.response_head(response.status());
            trace.completion().attach(response.extensions_mut());
            return response;
        }
        future.await
    }

    /// Thread-local (`!Send`) on-core fast path for H1/H2: includes direct
    /// `monoio::net::UnixStream` LSAPI dispatch when page cache is off.
    #[allow(clippy::too_many_arguments)]
    async fn fast_local(
        &self,
        st: &Arc<ServerState>,
        ctx: &BridgeCtx,
        req: &mut hj_core::Request,
        skip_memo_probe: bool,
        load: hj_h2::server::StreamLoad,
        prepared_prefix: &mut Option<Recycled<bridge::PreparedPrefix>>,
        trace_out: &mut Option<hj_core::timing::Trace>,
    ) -> Option<FastLocal> {
        let trace = st.telemetry.start_path(ctx.proto);
        let mut served = hj_core::timing::Trace::scope(
            trace.clone(),
            Self::fast_local_for_listener(
                &self.listener_name,
                st,
                ctx,
                req,
                skip_memo_probe,
                load,
                prepared_prefix,
            ),
        )
        .await;
        if let Some(trace) = trace {
            trace.probed();
            if let Some(FastLocal::Response(response)) = &mut served {
                trace.attach(response);
            } else {
                *trace_out = Some(trace);
            }
        }
        served
    }

    /// [`Self::fast_local`] without the trace, for a protocol engine that has its own.
    pub(super) async fn fast_local_for_listener(
        listener_name: &str,
        st: &Arc<ServerState>,
        ctx: &BridgeCtx,
        req: &mut hj_core::Request,
        skip_memo_probe: bool,
        load: hj_h2::server::StreamLoad,
        prepared_prefix: &mut Option<Recycled<bridge::PreparedPrefix>>,
    ) -> Option<FastLocal> {
        let mut resume = None;
        let response = crate::pipeline::fast_serve_uring_local(
            st,
            listener_name,
            ctx,
            req,
            skip_memo_probe,
            load,
            &mut resume,
            prepared_prefix,
        )
        .await;
        if let Some(response) = response {
            #[cfg(feature = "otel")]
            crate::otel::execution_path(true);
            return Some(FastLocal::Response(hj_core::stamp_date(response)));
        }
        // A script request the on-core path already sent: the bridged dispatch finishes it.
        resume.map(|resume| FastLocal::Executed(resume, crate::pipeline::OpenPhp::enter()))
    }

    /// Synchronous (zero-LSAPI-I/O) on-core fast path for HTTP/3 and other
    /// protocol engines that already hold a pinned `ServerState` generation
    /// snapshot: serves static/cache/memo hits inline while offloading LSAPI
    /// scripts to the bridged Tokio pool so QUIC cores stay uncontended.
    pub(super) async fn fast_for_listener(
        listener_name: &str,
        st: &Arc<ServerState>,
        ctx: &BridgeCtx,
        req: &hj_core::Request,
        skip_memo_probe: bool,
    ) -> Option<hj_core::Response> {
        crate::pipeline::fast_serve_uring(st, listener_name, ctx, req, skip_memo_probe)
            .await
            .map(|response| {
                #[cfg(feature = "otel")]
                crate::otel::execution_path(true);
                hj_core::stamp_date(response)
            })
    }
}

/// Grace window for draining in-flight io_uring connections after the shutdown
/// signal: each per-core accept loop stops accepting, then waits up to this long
/// for live connections to finish (H1 closes idle keep-alives, H2 GOAWAYs + drains)
/// before the process exits. Mirrors the tokio path's bounded graceful shutdown.
pub(crate) const URING_DRAIN_GRACE: std::time::Duration = std::time::Duration::from_secs(15);

#[cfg(all(test, feature = "otel"))]
mod otel_test;
const WORKER_READY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

pub(super) type WorkerReadyTx = std::sync::mpsc::Sender<Result<(), String>>;

/// What the on-core fast path produced: a finished response, or a script request it
/// already sent, which the bridged dispatch finishes without sending it again. Its guard is
/// held until that is done.
pub(super) enum FastLocal {
    Response(hj_core::Response),
    Executed(hj_lsapi::LsapiResume, crate::pipeline::OpenPhp),
}

fn wait_for_worker_readiness_with_timeout(
    label: &str,
    workers: usize,
    ready: std::sync::mpsc::Receiver<Result<(), String>>,
    timeout: std::time::Duration,
) -> io::Result<()> {
    if workers == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{label}: no listener workers configured"),
        ));
    }
    let deadline = std::time::Instant::now() + timeout;
    for acknowledged in 0..workers {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        match ready.recv_timeout(remaining) {
            Ok(Ok(())) => {}
            Ok(Err(error)) => {
                return Err(io::Error::other(format!(
                    "{label}: worker startup failed: {error}"
                )));
            }
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!(
                        "{label}: only {acknowledged}/{workers} listener workers acknowledged readiness"
                    ),
                ));
            }
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                return Err(io::Error::other(format!(
                    "{label}: listener worker exited before readiness ({acknowledged}/{workers})"
                )));
            }
        }
    }
    Ok(())
}

pub(super) fn wait_for_worker_readiness(
    label: &str,
    workers: usize,
    ready: std::sync::mpsc::Receiver<Result<(), String>>,
) -> io::Result<()> {
    wait_for_worker_readiness_with_timeout(label, workers, ready, WORKER_READY_TIMEOUT)
}

/// (#1034) Once the shutdown signal arrives, how long a streamed response may wait on its
/// backend for the next chunk before it is ended (H1: close without the chunked
/// terminator; H2: RST_STREAM CANCEL; H3: stream reset). Without it one SSE or long-poll
/// body held its core — and so the successor's start — for the full
/// [`URING_DRAIN_GRACE`]. Two seconds is far beyond the gap between the chunks of a
/// progressively rendered page, while a cleanly drained core finishes in 0.1-0.5 s; a
/// response that keeps producing keeps the full grace. Also bounds a lingering close
/// still running when the signal arrives (#1036).
const SHUTDOWN_IDLE_GRACE: std::time::Duration = std::time::Duration::from_secs(2);

/// Resolves [`SHUTDOWN_IDLE_GRACE`] after the shutdown signal.
async fn shutdown_grace_elapsed(shutdown: &CancellationToken) {
    shutdown.cancelled().await;
    monoio::time::sleep(SHUTDOWN_IDLE_GRACE).await;
}

/// The next chunk of a streamed response body (`Ok(None)` at its end). After the shutdown
/// signal a body that waits [`SHUTDOWN_IDLE_GRACE`] for a chunk is abandoned with
/// `Err(())`; `stopping` latches the signal across calls (#1034).
async fn next_stream_chunk<T>(
    rx: &mut tokio::sync::mpsc::Receiver<T>,
    shutdown: &CancellationToken,
    stopping: &mut bool,
) -> Result<Option<T>, ()> {
    if !*stopping {
        monoio::select! {
            biased;
            item = rx.recv() => return Ok(item),
            _ = shutdown.cancelled() => *stopping = true,
        }
    }
    monoio::time::timeout(SHUTDOWN_IDLE_GRACE, rx.recv())
        .await
        .map_err(|_| ())
}

/// (#1036) A lingering close stops after this long even if the peer keeps sending.
const LINGER_TIME: std::time::Duration = std::time::Duration::from_secs(5);
/// (#1036) ... or once this many unread bytes were discarded. An over-cap Content-Length
/// is refused before any body byte is read, so the whole upload is still in flight; the
/// cap covers a typical overage (the regression test sends 10 MiB) while keeping a fast
/// sender from using the drain as a sink. Discarding is plain reads into one buffer.
const LINGER_MAX_BYTES: usize = 16 * 1024 * 1024;

thread_local! {
    static POOLED_READ_SCRATCH: std::cell::RefCell<Vec<Vec<u8>>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

struct PooledReadScratch(Vec<u8>);

impl PooledReadScratch {
    fn take(min_cap: usize) -> Self {
        let mut buf = POOLED_READ_SCRATCH
            .with(|cell| cell.borrow_mut().pop())
            .unwrap_or_default();
        if buf.capacity() < min_cap {
            buf.reserve(min_cap.saturating_sub(buf.len()));
        }
        Self(buf)
    }

    fn from_existing_or_pooled(buf: Vec<u8>) -> Self {
        if buf.capacity() == 0 {
            Self::take(0)
        } else {
            Self(buf)
        }
    }

    fn into_inner(mut self) -> Vec<u8> {
        std::mem::take(&mut self.0)
    }
}

impl std::ops::Deref for PooledReadScratch {
    type Target = Vec<u8>;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl std::ops::DerefMut for PooledReadScratch {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl Drop for PooledReadScratch {
    fn drop(&mut self) {
        let mut rs = std::mem::take(&mut self.0);
        if rs.capacity() <= INTAKE_RETAIN_CAP && rs.capacity() > 0 {
            rs.clear();
            let _ = POOLED_READ_SCRATCH.try_with(|cell| {
                let mut pool = cell.borrow_mut();
                if pool.len() < 32 {
                    pool.push(rs);
                }
            });
        }
    }
}

/// (#1036) Lingering close, as nginx `lingering_close` and Apache `ap_lingering_close`:
/// half-close, then discard input until the peer's EOF before the socket is dropped.
/// Closing with unread input makes the kernel answer with a RST, and a client still
/// sending its body (it reads only after its upload) then loses the response it has not
/// read yet: ECONNRESET, or a 502/520 behind a proxy. Bounded by [`LINGER_TIME`],
/// [`LINGER_MAX_BYTES`] and [`SHUTDOWN_IDLE_GRACE`] after the shutdown signal.
async fn lingering_close<S>(
    stream: &mut S,
    shutdown: &CancellationToken,
    progress: &mut SendProgress<'_>,
) where
    S: AsyncReadRent + AsyncWriteRent,
{
    let discard = async {
        if progress.close(stream).await.is_err() {
            return;
        }
        let deadline = std::time::Instant::now() + LINGER_TIME;
        let mut scratch = PooledReadScratch::take(8192);
        let mut discarded = 0usize;
        while discarded < LINGER_MAX_BYTES {
            match read_before_deadline(stream, Some(deadline), &mut scratch).await {
                Ok(n) if n > 0 => discarded += n,
                _ => break,
            }
        }
    };
    monoio::select! {
        _ = discard => {}
        _ = shutdown_grace_elapsed(shutdown) => {}
    }
}

/// End a connection after its last response, whichever path wrote it.
async fn close_after_response<S>(
    stream: &mut S,
    outcome: &WriteOutcome,
    input_drained: bool,
    shutdown: &CancellationToken,
    progress: &mut SendProgress<'_>,
) where
    S: AsyncReadRent + AsyncWriteRent,
{
    // Bytes already pipelined behind this request say more are in flight (#1036).
    if !outcome.failed && !input_drained {
        lingering_close(stream, shutdown, progress).await;
    } else if outcome.close_notified {
        let _ = stream.shutdown_transport().await;
    } else {
        let _ = progress.close(stream).await;
    }
}

/// Ship this worker thread's partial access chunks after traffic stops. The
/// transport-specific thread-local guards keep one ticker per worker.
/// Coalesce nearby retirements, keeping the existing trim check as a ceiling.
async fn access_chunk_flush_ticker(
    shutdown: CancellationToken,
    mut placement: Option<tls_placement::Placement>,
) {
    loop {
        let trim_tick = std::time::Duration::from_secs(2);
        let wait = crate::pipeline::fast_memo::next_expiry().map_or(trim_tick, |at| {
            at.saturating_duration_since(std::time::Instant::now())
                .clamp(std::time::Duration::from_millis(50), trim_tick)
        });
        monoio::select! {
            _ = shutdown.cancelled() => break,
            dirty = crate::pipeline::access_chunk_pending() => {
                if !dirty {
                    continue;
                }
                monoio::select! {
                    _ = shutdown.cancelled() => break,
                    _ = tls_placement::wait_for_flush(&mut placement) => {
                        crate::pipeline::flush_access_chunks();
                        crate::memtrim::collect_if_requested_on_thread();
                    }
                }
            }
            _ = monoio::time::sleep(wait) => {
                crate::memtrim::collect_if_requested_on_thread();
            }
        }
        if placement.as_mut().is_some_and(|p| !p.tick()) {
            placement = None;
        }
        crate::pipeline::reclaim_idle_memos().await;
    }
    crate::pipeline::flush_access_chunks();
    crate::memtrim::collect_if_requested_on_thread();
}

/// Per-core accept loop with graceful drain. Accepts until the shutdown signal,
/// then stops accepting and waits (bounded by [`URING_DRAIN_GRACE`]) for in-flight
/// connection tasks to complete. `on_accept` builds the (owned, `'static`) handler
/// future for each connection; an in-flight counter (single-thread `Rc<Cell>`, +1
/// at spawn, −1 when the handler future resolves) drives the drain wait.
async fn accept_drain_loop<F, Fut>(
    core_idx: usize,
    listener: TcpListener,
    shutdown: CancellationToken,
    secure: bool,
    core: CoreHandler,
    mut accept_stopped: worker_group::AcceptRetirement,
    raced: Option<flume::Receiver<std::net::TcpStream>>,
    spread: Option<spread::Place>,
    mut on_accept: F,
) where
    F: FnMut(TcpStream, SocketAddr) -> Fut,
    Fut: std::future::Future<Output = ()> + 'static,
{
    // Local per-core in-flight count keeps THIS core's runtime alive until its own
    // connections finish (so block_on doesn't return and drop the runtime mid-response).
    // The connections ALSO bump the shared `active_conns` gauge that main()'s shutdown
    // loop waits on before draining lsphp — so the io_uring path gets the SAME
    // drain-then-teardown ordering as the tokio path (no lsphp pulled out from under an
    // in-flight request).
    let inflight = std::rc::Rc::new(std::cell::Cell::new(0usize));
    // (#349) One access-chunk flush ticker per WORKER THREAD (several accept
    // loops share a thread): ships this thread's partially-filled access-log
    // chunks at latency bound even when traffic stops mid-chunk. It sleeps only
    // while a chunk is pending — an idle core is never woken by it.
    thread_local! {
        static CHUNK_TICKER: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }
    if !CHUNK_TICKER.with(|t| t.replace(true)) {
        let placement = if secure {
            tls_placement::Placement::for_tls(core_idx)
        } else {
            None
        };
        monoio::spawn(access_chunk_flush_ticker(shutdown.clone(), placement));
    }
    // Configure TCP_NODELAY, SO_KEEPALIVE (+ idle/interval), and TCP_USER_TIMEOUT
    // once on the listening socket so the Linux kernel copies them into every
    // accepted socket via `sk_clone_lock` (5 fewer setsockopt syscalls per conn).
    // Falls back to per-connection setup if any setsockopt fails, and re-applies
    // TCP_USER_TIMEOUT per connection only when SIGHUP changes it.
    let initial_user_timeout = tcp_user_timeout(&core.holder.load());
    let listener_opts_ok = configure_listener_tcp_options(
        std::os::fd::AsRawFd::as_raw_fd(&listener),
        initial_user_timeout,
    );
    // (#334) One armed multishot SQE yields every inbound connection (no accept
    // submission per conn; peer addr via getpeername since multishot CQEs carry
    // no sockaddr). A terminal CQE re-arms once; if arming fails the loop falls
    // back to single-shot accept permanently. `--no-multishot-accept` disables.
    let mut multi = if MULTISHOT_ACCEPT.load(std::sync::atomic::Ordering::Relaxed) {
        listener.accept_multi().ok()
    } else {
        None
    };
    use std::ops::ControlFlow;
    let mut admit = |stream: TcpStream, peer: SocketAddr, held: Option<spread::Held>| {
        // Publication precedes the per-core shutdown wake. A socket can
        // win that race even with a biased select. Transfer it before
        // taking a permit, starting TLS or polling any request bytes.
        let Some(state) = core.holder.load_for_accept() else {
            transfer_accepted(&accept_stopped, stream);
            return ControlFlow::Break(());
        };
        let cap = state.server.tuning.max_connections;
        let active_conns = state.metrics.active_conns.clone();
        let Some(permit) = ConnectionPermit::try_acquire(active_conns, cap) else {
            tracing::debug!(
                core = core_idx,
                secure,
                limit = cap,
                "uring connection cap reached; rejecting"
            );
            return ControlFlow::Continue(());
        };
        if !listener_opts_ok {
            // Disable Nagle, mirroring the tokio accept path (server.rs). monoio
            // leaves TCP_NODELAY OFF by default, which stalls h1 request/response on
            // mid-size bodies behind the peer's ~40 ms delayed ACK. The option is
            // TCP-level and persists across the kTLS TCP_ULP upgrade on this fd.
            let _ = stream.set_nodelay(true);
            // Keepalive persists across an h1->WebSocket upgrade (same fd), so a
            // relay whose client peer silently vanishes is reaped instead of parking
            // its read forever.
            let _ = stream.set_tcp_keepalive(
                Some(hj_proxy::PROXY_KEEPALIVE_IDLE),
                Some(hj_proxy::PROXY_KEEPALIVE_INTERVAL),
                None,
            );
            let _ = stream.set_tcp_user_timeout(Some(tcp_user_timeout(&state)));
        } else {
            let want_timeout = tcp_user_timeout(&state);
            if want_timeout != initial_user_timeout {
                let _ = stream.set_tcp_user_timeout(Some(want_timeout));
            }
        }
        let fut = on_accept(stream, peer);
        connection_task::spawn(connection_task::track(fut, &inflight, permit, held));
        ControlFlow::Continue(())
    };
    // Only with the multishot accept: receiving a passed-on socket ends the wait for an
    // accept, and a single-shot accept that ends that way loses its connection.
    if let Some(place) = &spread
        && multi.is_some()
    {
        place.open();
    }
    let mut shutdown_fut = std::pin::pin!(shutdown.cancelled());
    'accepting: loop {
        crate::memtrim::collect_if_requested_on_thread();
        if multi.is_none()
            && let Some(place) = &spread
        {
            for moved in place.close() {
                if let Ok(stream) = TcpStream::from_std(moved.stream)
                    && admit(stream, moved.peer, Some(moved.held)).is_break()
                {
                    break 'accepting;
                }
            }
        }
        // The default multishot path does not allocate a cancellation handle
        // per accepted connection; only the single-shot fallback needs one.
        let single_canceller = std::cell::RefCell::new(None);
        let mut next = std::pin::pin!(async {
            if let Some(queued) = &raced {
                if let Ok(stream) = queued.try_recv() {
                    let peer = stream.peer_addr()?;
                    stream.set_nonblocking(true)?;
                    return TcpStream::from_std(stream).map(|stream| (stream, peer));
                }
            }
            loop {
                match multi.as_mut() {
                    Some(stream) => match stream.next().await {
                        Some(Ok(conn)) => match conn.peer_addr() {
                            Ok(peer) => return Ok((conn, peer)),
                            Err(e) => {
                                tracing::debug!(core = core_idx, secure, error = %e, "uring multishot accept: getpeername failed; dropping conn");
                                continue;
                            }
                        },
                        Some(Err(e)) => return Err(e),
                        None => {
                            multi = listener.accept_multi().ok();
                            if multi.is_none() {
                                tracing::warn!(
                                    core = core_idx,
                                    secure,
                                    "uring multishot accept: re-arm failed; falling back to single-shot"
                                );
                                return Err(io::ErrorKind::Interrupted.into());
                            }
                            continue;
                        }
                    },
                    None => {
                        let canceller = monoio::io::Canceller::new();
                        let cancel_handle = canceller.handle();
                        *single_canceller.borrow_mut() = Some(canceller);
                        return listener.cancelable_accept(cancel_handle).await;
                    }
                }
            }
        });
        monoio::select! {
            biased;
            _ = shutdown_fut.as_mut() => {
                let pending = single_canceller.borrow_mut().take();
                if let Some(canceller) = pending {
                    // Keep the accept future alive through cancellation. Dropping
                    // it would leave kernel completion/descriptor cleanup pending
                    // while the successor starts consuming this accept queue.
                    canceller.cancel();
                    if let Ok((stream, _)) = next.await {
                        transfer_accepted(&accept_stopped, stream);
                    }
                }
                break;
            },
            moved = async {
                match &spread {
                    Some(place) => place.next().await,
                    None => std::future::pending().await,
                }
            } => match TcpStream::from_std(moved.stream) {
                Ok(stream) => {
                    if admit(stream, moved.peer, Some(moved.held)).is_break() {
                        break;
                    }
                }
                Err(error) => {
                    tracing::debug!(core = core_idx, secure, %error, "uring accept: cannot adopt a passed-on socket");
                }
            },
            accepted = &mut next => {
                match accepted {
                    Ok((stream, peer)) => {
                        let (stream, held) = match &spread {
                            Some(place) => match place.keep_or_move(stream, peer) {
                                Ok(Some((stream, held))) => (stream, Some(held)),
                                Ok(None) => continue,
                                Err(error) => {
                                    tracing::debug!(core = core_idx, secure, %error, "uring accept: socket lost on its way to another worker");
                                    continue;
                                }
                            },
                            None => (stream, None),
                        };
                        if admit(stream, peer, held).is_break() {
                            break;
                        }
                    }
                    Err(e) => {
                        tracing::debug!(core = core_idx, secure, error = %e, "uring accept failed");
                        accept_error_backoff(&e).await;
                    }
                }
            }
        }
    }
    // Stop the kernel accept SQE before waiting on existing responses. Merely
    // breaking the user-space loop leaves a multishot accept armed throughout
    // the drain, consuming connections from a socket a successor may inherit.
    if let Some(accepts) = multi.as_mut() {
        accepts.cancel();
        while let Some(completion) = accepts.next().await {
            if let Ok(stream) = completion {
                transfer_accepted(&accept_stopped, stream);
            }
        }
    }
    drop(multi);
    drop(listener);
    if let Some(place) = &spread {
        for moved in place.close() {
            accept_stopped.transfer(moved.stream);
        }
    }
    if let Some(queued) = raced {
        for stream in queued.try_iter() {
            accept_stopped.transfer(stream);
        }
    }
    accept_stopped.cancel();
    tracing::info!(
        core = core_idx,
        secure,
        in_flight = inflight.get(),
        "uring core: shutdown signalled — draining in-flight connections"
    );
    let start = std::time::Instant::now();
    // Acknowledged requests (--ack-first-paths) have no connection left but run on the
    // cores: the runtime keeps turning until they have finished too.
    let busy = || inflight.get() > 0 || crate::pipeline::ack_first::local_in_flight() > 0;
    while busy() && start.elapsed() < URING_DRAIN_GRACE {
        monoio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    if busy() {
        tracing::warn!(
            core = core_idx,
            secure,
            remaining = inflight.get(),
            ack_first_in_flight = crate::pipeline::ack_first::local_in_flight(),
            "uring core: drain grace elapsed; closing the connections still open"
        );
    } else {
        tracing::info!(core = core_idx, secure, "uring core: drained cleanly");
    }
    connection_task::abandon_tasks().await;
    // The flush ticker stopped with the shutdown signal, but connections answered
    // fast-path requests while draining: ship their buffered access lines.
    crate::pipeline::flush_access_chunks();
}

/// A resource error (EMFILE/ENFILE/ENOBUFS/ENOMEM) persists while the connection
/// waits in the backlog; resubmitting at once would spin the serving core (#685).
async fn accept_error_backoff(e: &io::Error) {
    if !accept_error_is_transient(e) {
        monoio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
}

fn accept_error_is_transient(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::ConnectionAborted
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::Interrupted
            | io::ErrorKind::WouldBlock
    )
}

fn transfer_accepted(retirement: &worker_group::AcceptRetirement, stream: TcpStream) {
    use std::os::fd::{FromRawFd, IntoRawFd};
    // No read/write operation has been issued on a just-accepted stream. Taking
    // its sole fd owner detaches it from this monoio runtime before thread transfer.
    let stream = unsafe { std::net::TcpStream::from_raw_fd(stream.into_raw_fd()) };
    retirement.transfer(stream);
}

/// Spawn the io_uring plaintext-HTTP transport: a cross-runtime bridge on the
/// CURRENT tokio runtime (each request loads the live `ServerState` generation
/// from `holder`, so SIGHUP reloads are honored) + one pinned-core monoio
/// io_uring runtime per worker, each adopting its own `SO_REUSEPORT` socket. The
/// returned group owns the monoio threads and stops/joins them on drop; success
/// means every core has acknowledged readiness, but none accepts traffic until
/// the caller activates the group. Shared by `serve` (full
/// state) and the `serve_uring` smoke hook (minimal state).
pub(crate) fn spawn_uring_http(
    holder: impl Into<ServingView>,
    listener_name: Arc<str>,
    http_addr: SocketAddr,
    workers: usize,
    inherited: Option<Vec<std::net::TcpListener>>,
    admission: bridge::BridgeAdmission,
    binding: ListenerBinding,
) -> anyhow::Result<WorkerGroup> {
    let holder = holder.into();
    let shutdown = holder.load().shutdown.clone();
    let active_conns = holder.load().metrics.active_conns.clone();
    let bridge = build_pipeline_bridge(holder.clone(), listener_name.clone(), admission);
    let core = CoreHandler {
        bridge,
        holder,
        listener_name,
    };
    // Adopt the systemd socket-activation fds (one SO_REUSEPORT socket per worker,
    // bound as root by the .socket unit) when present — the process runs as `nobody`
    // and CANNOT self-bind privileged :80/:443. One monoio core per inherited fd;
    // self-bind workers-many only when there is no activation (alt-port/manual runs).
    let listeners = uring_listeners(inherited, http_addr, workers)?;
    let worker_count = listeners.len();
    let (ready_tx, ready_rx) = std::sync::mpsc::channel();
    let mut group = WorkerGroup::for_tcp_epoch(
        &shutdown,
        core.holder.trust_epoch(),
        worker_group::TcpListenerId {
            name: core.listener_name.clone(),
            tls: false,
        },
    );
    let places = spread::places(worker_count, listeners_steered(http_addr, worker_count));
    for (core_i, (std_listener, spread)) in listeners.into_iter().zip(places).enumerate() {
        let core = core.clone();
        let active_conns = active_conns.clone();
        let ready = ready_tx.clone();
        let activation = group.activation_gate();
        let accept_stopped = group.register_acceptor(&std_listener)?;
        group.spawn(
            std::thread::Builder::new()
                .name(format!("hj-uring-{core_i}"))
                .stack_size(crate::RUNTIME_THREAD_STACK_BYTES),
            move |shutdown| {
                if let Some(cpu) = place_serving_thread(core_i, worker_count) {
                    steer_listener(&std_listener, http_addr, cpu, worker_count);
                }
                per_core_bridged(
                    core_i,
                    std_listener,
                    http_addr,
                    core,
                    shutdown,
                    active_conns,
                    ready,
                    activation,
                    binding,
                    accept_stopped,
                    spread,
                )
            },
        )?;
    }
    drop(ready_tx);
    wait_for_worker_readiness("HTTP", worker_count, ready_rx)?;
    Ok(group)
}

/// (#296) Kill switch for per-core thread pinning (`--no-core-pinning`).
pub(crate) static H2_WEBSOCKETS: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

pub(crate) static CORE_PINNING: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(true);

/// Kill switch for listener CPU steering (`--no-cpu-steering`).
pub(crate) static CPU_STEERING: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(true);

/// (#334) Kill switch for multishot accept (`--no-multishot-accept`): the
/// accept loops then submit one single-shot accept SQE per connection.
pub(crate) static MULTISHOT_ACCEPT: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(true);

/// (#330) Ring-setup mode for every monoio runtime this transport builds
/// (`--uring-ring legacy|coop|defer`).
pub(crate) const RING_LEGACY: u8 = 0;
pub(crate) const RING_COOP: u8 = 1;
pub(crate) const RING_DEFER: u8 = 2;
pub(crate) static RING_MODE: std::sync::atomic::AtomicU8 =
    std::sync::atomic::AtomicU8::new(RING_COOP);

/// (#330) Build a per-core monoio io_uring runtime with the configured ring
/// setup. `coop` (default) = COOP_TASKRUN (completion task work runs on the
/// thread's own kernel transitions instead of via IPI — monoio re-enters the
/// kernel every park, so the work is never starved) + SUBMIT_ALL (an early
/// failed SQE no longer stops the batch), at monoio's default ring size.
/// `defer` additionally sets SINGLE_ISSUER + DEFER_TASKRUN (experiment-only:
/// completions then run ONLY inside this thread's enter; monoio's cross-thread
/// waker is eventfd-based so no foreign thread touches the ring, but this
/// stays opt-in until soaked). A kernel or rlimit that rejects the flagged
/// build falls back to a plain default ring (warned once) so ring tuning can
/// never cost availability.
///
/// RING SIZE NEVER MOVES (#345): ring memory is charged against
/// RLIMIT_MEMLOCK for an unprivileged user — prod runs as nobody under the
/// unit's 8 MiB LimitMEMLOCK, where ~20 4096-entry rings (~400 KiB each)
/// BANKRUPT the budget and a late runtime fails to build at all. That was the
/// 2026-08-27 deploy crash-loop: the bridge runtime died at startup, cache
/// hits kept serving (on-core fast path) while every bridged request 502'd,
/// and readiness then took the process down. The build below therefore always
/// uses monoio's default 1024 entries.
/// H3-specific core runtime builder: honors `HJ_H3_RING=defer` to test
/// `IORING_SETUP_DEFER_TASKRUN` independently of TCP rings (coupled with
/// `IORING_SQ_TASKRUN` handling in `monoio::buf_ring::reap_completions`).
pub(crate) fn build_h3_core_runtime()
-> std::io::Result<monoio::Runtime<monoio::time::TimeDriver<monoio::IoUringDriver>>> {
    if std::env::var("HJ_H3_RING").is_ok_and(|v| v.eq_ignore_ascii_case("defer")) {
        if let Ok(rt) = monoio::RuntimeBuilder::<monoio::IoUringDriver>::new()
            .uring_builder(flagged_ring(true))
            .enable_timer()
            .build()
        {
            return Ok(rt);
        }
    }
    build_core_runtime()
}

/// The setup of a serving ring. Without TASKRUN_FLAG the kernel does not say that completions wait
/// for the next `io_uring_enter`, and `monoio::buf_ring::reap_completions` never fetches them.
fn flagged_ring(defer: bool) -> io_uring::Builder {
    let mut urb = io_uring::IoUring::builder();
    urb.setup_single_issuer()
        .setup_coop_taskrun()
        .setup_taskrun_flag()
        .setup_submit_all();
    if defer {
        urb.setup_defer_taskrun();
    }
    urb
}

pub(crate) fn build_core_runtime()
-> std::io::Result<monoio::Runtime<monoio::time::TimeDriver<monoio::IoUringDriver>>> {
    let mode = RING_MODE.load(std::sync::atomic::Ordering::Relaxed);
    if mode == RING_DEFER {
        if let Ok(rt) = monoio::RuntimeBuilder::<monoio::IoUringDriver>::new()
            .uring_builder(flagged_ring(true))
            .enable_timer()
            .build()
        {
            return Ok(rt);
        }
    }
    if mode != RING_LEGACY {
        match monoio::RuntimeBuilder::<monoio::IoUringDriver>::new()
            .uring_builder(flagged_ring(false))
            .enable_timer()
            .build()
        {
            Ok(rt) => return Ok(rt),
            Err(error) => {
                static WARNED: std::sync::Once = std::sync::Once::new();
                WARNED.call_once(|| {
                    tracing::warn!(%error, mode, "uring: flagged ring build rejected; using plain default rings");
                });
            }
        }
    }
    monoio::RuntimeBuilder::<monoio::IoUringDriver>::new()
        .enable_timer()
        .build()
}

/// The CPUs this process may run on. `main` captures it before any transport
/// thread pins itself, because threads inherit their creator's mask.
pub(crate) fn allowed_cpus() -> &'static [usize] {
    static CPUS: std::sync::OnceLock<Vec<usize>> = std::sync::OnceLock::new();
    CPUS.get_or_init(|| {
        // SAFETY: a zeroed cpu_set_t is a valid empty mask, sized as passed;
        // pid 0 reads the calling thread's mask. CPU_ISSET indexes stay below
        // CPU_SETSIZE.
        unsafe {
            let mut set: libc::cpu_set_t = std::mem::zeroed();
            if libc::sched_getaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &mut set) != 0 {
                return Vec::new();
            }
            (0..libc::CPU_SETSIZE as usize)
                .filter(|&cpu| libc::CPU_ISSET(cpu, &set))
                .collect()
        }
    })
}

/// The HPACK table size advertised to clients.
static H2_HEADER_TABLE_SIZE: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(4096);

/// `--h2-header-table-size`, set once at startup.
pub(crate) fn set_h2_header_table_size(size: u32) {
    H2_HEADER_TABLE_SIZE.store(size, std::sync::atomic::Ordering::Relaxed);
}

fn h2_header_table_size() -> u32 {
    H2_HEADER_TABLE_SIZE.load(std::sync::atomic::Ordering::Relaxed)
}

/// The scheduler slice a serving thread runs with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ServingSlice {
    /// 7/8 of the slice the kernel gave the thread. Any shorter one lets it preempt a PHP
    /// worker; a much shorter one would also cut its own turn when the CPUs are saturated.
    BelowKernel,
    /// The kernel's own.
    Kernel,
    /// This one (the kernel keeps it within 100 us to 100 ms).
    Fixed(std::time::Duration),
}

impl ServingSlice {
    /// `HJ_SERVING_SLICE_US`: microseconds, or 0 for the kernel's own slice.
    fn parse(value: Option<&str>) -> Self {
        let value = value.unwrap_or_default().trim();
        if value.is_empty() {
            return Self::BelowKernel;
        }
        match value.parse::<u32>() {
            Ok(0) => Self::Kernel,
            Ok(us) => Self::Fixed(std::time::Duration::from_micros(us.into())),
            Err(_) => {
                tracing::warn!(value, "HJ_SERVING_SLICE_US is not a number; ignored");
                Self::BelowKernel
            }
        }
    }

    fn configured() -> Self {
        static SLICE: std::sync::OnceLock<ServingSlice> = std::sync::OnceLock::new();
        *SLICE.get_or_init(|| Self::parse(std::env::var("HJ_SERVING_SLICE_US").ok().as_deref()))
    }
}

/// Give the calling thread `slice` as its scheduler slice, keeping its policy and nice value,
/// and return the one it asked for (`None`: left alone). A waking thread preempts one with a
/// longer slice, so a serving thread need not wait for a PHP worker on its CPU to use up the
/// default (2-3 ms). Its share of the CPU is unchanged.
fn set_thread_slice(slice: ServingSlice) -> std::io::Result<Option<std::time::Duration>> {
    if slice == ServingSlice::Kernel {
        return Ok(None);
    }
    let Some(attr) = thread_slice_attr()? else {
        return Ok(None);
    };
    let nanos = match slice {
        ServingSlice::Fixed(slice) => slice.as_nanos() as u64,
        _ => attr.sched_runtime / 8 * 7,
    };
    if nanos == 0 {
        return Ok(None);
    }
    write_thread_slice(attr, nanos)?;
    Ok(Some(std::time::Duration::from_nanos(nanos)))
}

/// `HJ_PIPELINE_SLICE_US`: the slice of the pipeline runtime's workers in microseconds, 0 for the
/// kernel's own. Unset, 15/16 of the kernel's: short enough to preempt a PHP worker, long enough
/// for a serving thread (7/8) to preempt them.
fn pipeline_slice(value: Option<&str>, kernel: u64) -> u64 {
    let value = value.unwrap_or_default().trim();
    match value.parse::<u32>() {
        Ok(us) => u64::from(us) * 1000,
        Err(_) => {
            if !value.is_empty() {
                tracing::warn!(value, "HJ_PIPELINE_SLICE_US is not a number; ignored");
            }
            kernel / 16 * 15
        }
    }
}

/// Give a worker of the pipeline runtime its slice, once per thread. For the runtime's park hook:
/// only workers park, while blocking threads run the start hook too, and `block_in_place` can
/// make any thread a worker later on.
pub(crate) fn place_pipeline_worker() {
    thread_local! {
        static PLACED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }
    static VALUE: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
    if PLACED.replace(true) {
        return;
    }
    let value = VALUE.get_or_init(|| std::env::var("HJ_PIPELINE_SLICE_US").ok());
    let placed = thread_slice_attr().and_then(|attr| {
        let Some(attr) = attr else { return Ok(()) };
        match pipeline_slice(value.as_deref(), attr.sched_runtime) {
            0 => Ok(()),
            nanos => write_thread_slice(attr, nanos),
        }
    });
    if let Err(error) = placed {
        tracing::debug!(%error, "pipeline worker keeps the kernel's scheduler slice");
    }
}

/// The calling thread's scheduling attributes, if its policy has a slice (in
/// `sched_runtime`; kernels before 6.12 report 0).
fn thread_slice_attr() -> std::io::Result<Option<libc::sched_attr>> {
    let size = std::mem::size_of::<libc::sched_attr>() as libc::c_uint;
    // SAFETY: `sched_attr` is plain integers, for which zero is valid; the call names the
    // calling thread (pid 0) and passes a live struct with its own size.
    let attr = unsafe {
        let mut attr: libc::sched_attr = std::mem::zeroed();
        if libc::syscall(libc::SYS_sched_getattr, 0, &raw mut attr, size, 0) != 0 {
            return Err(std::io::Error::last_os_error());
        }
        attr
    };
    let has_slice = matches!(
        attr.sched_policy as i32,
        libc::SCHED_OTHER | libc::SCHED_BATCH
    );
    Ok(has_slice.then_some(attr))
}

/// Set the calling thread's slice in `attr`, as read from it; 0 is the kernel's own.
fn write_thread_slice(mut attr: libc::sched_attr, nanos: u64) -> std::io::Result<()> {
    attr.sched_runtime = nanos;
    // SAFETY: the call names the calling thread (pid 0) and reads a live struct whose size
    // field the kernel filled in.
    if unsafe { libc::syscall(libc::SYS_sched_setattr, 0, &raw const attr, 0) } != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// The CPUs and slice of a thread nothing has been set for, read before any serving thread
/// is placed.
pub(crate) struct ThreadDefaults {
    cpus: Option<rustix::thread::CpuSet>,
    slice: Option<u64>,
}

impl ThreadDefaults {
    pub(crate) fn of_this_thread() -> Self {
        Self {
            cpus: rustix::thread::sched_getaffinity(None).ok(),
            slice: thread_slice_attr().ok().flatten().map(|a| a.sched_runtime),
        }
    }

    /// Give the calling thread the defaults back. A thread inherits its creator's CPU and
    /// slice, and the pipeline runtime starts a blocking thread from whichever thread asks
    /// for one: a pinned serving thread's helpers would all share that thread's CPU.
    pub(crate) fn restore(&self) {
        if let Some(cpus) = &self.cpus
            && rustix::thread::sched_getaffinity(None).is_ok_and(|now| now != *cpus)
            && let Err(error) = rustix::thread::sched_setaffinity(None, cpus)
        {
            tracing::debug!(%error, "thread keeps its creator's CPU");
        }
        if let Some(slice) = self.slice
            && let Ok(Some(attr)) = thread_slice_attr()
            && attr.sched_runtime != slice
            && let Err(error) = write_thread_slice(attr, 0)
        {
            tracing::debug!(%error, "thread keeps its creator's scheduler slice");
        }
    }
}

/// Scheduling of the CALLING serving thread: its slice, then its CPU
/// ([`maybe_pin_core_thread`], whose result this returns).
pub(crate) fn place_serving_thread(core: usize, workers: usize) -> Option<usize> {
    match set_thread_slice(ServingSlice::configured()) {
        Ok(slice) => tracing::debug!(core, ?slice, "uring: scheduler slice"),
        Err(error) => tracing::debug!(core, %error, "uring: scheduler slice unchanged"),
    }
    maybe_pin_core_thread(core, workers)
}

/// (#296) Pin the CALLING per-core transport thread to the `core`-th CPU this
/// process may run on, returning that CPU — only when the worker count equals
/// the allowed CPU count, so each runtime owns exactly one core (any other
/// shape and the kernel's own placement beats a partial pin). Gives the
/// per-core io_uring state + SO_REUSEPORT socket L1/L2 locality and stops
/// migration stalls. HISTORY: the per-core single-thread RUNTIME change was
/// reverted for uneven keepalive distribution — pinning keeps today's runtime
/// model but makes any placement unevenness permanent, hence the self-gating
/// condition, the `--no-core-pinning` kill switch, and the pre-registered p99
/// watch in the campaign notes.
fn maybe_pin_core_thread(core: usize, workers: usize) -> Option<usize> {
    if !CORE_PINNING.load(std::sync::atomic::Ordering::Relaxed) {
        return None;
    }
    let cpus = allowed_cpus();
    if workers != cpus.len() {
        return None;
    }
    let cpu = *cpus.get(core)?;
    // SAFETY: a zeroed cpu_set_t is a valid empty mask; CPU_SET stays in
    // bounds (allowed_cpus() only yields CPUs below CPU_SETSIZE); pid 0
    // targets the calling thread.
    unsafe {
        let mut set: libc::cpu_set_t = std::mem::zeroed();
        libc::CPU_SET(cpu, &mut set);
        if libc::sched_setaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &set) != 0 {
            tracing::warn!(
                core,
                cpu,
                "uring: sched_setaffinity failed; running unpinned"
            );
            return None;
        }
    }
    Some(cpu)
}

/// A network interface's receive fan-out: how many CPUs can run the receive
/// softirq for its packets.
#[derive(Debug, Clone, PartialEq, Eq)]
struct RxFanout {
    interface: String,
    /// Hardware receive queues (RSS).
    queues: usize,
    /// CPUs enabled in the queues' `rps_cpus` masks (RPS), 0 when it is off.
    rps_cpus: usize,
}

/// The receive fan-out of every device-backed interface that is not down, read from
/// `sys_net` (`/sys/class/net`). Virtual interfaces (loopback, tunnels, bridges, veth)
/// have no `device` link: loopback delivers on the sender's CPU, and the others do not
/// decide where a NIC's packets are processed.
fn physical_rx_fanouts(sys_net: &std::path::Path) -> Vec<RxFanout> {
    let Ok(interfaces) = std::fs::read_dir(sys_net) else {
        return Vec::new();
    };
    let mut fanouts = Vec::new();
    for entry in interfaces.flatten() {
        let path = entry.path();
        if !path.join("device").exists() {
            continue;
        }
        let down = std::fs::read_to_string(path.join("operstate"))
            .is_ok_and(|state| state.trim() == "down");
        if down {
            continue;
        }
        let mut queues = 0;
        let mut rps_mask: Vec<u8> = Vec::new();
        if let Ok(entries) = std::fs::read_dir(path.join("queues")) {
            for queue in entries.flatten() {
                if !queue.file_name().to_string_lossy().starts_with("rx-") {
                    continue;
                }
                queues += 1;
                // `rps_cpus` is a hex CPU mask, words separated by commas. The union
                // over the queues is the set of CPUs RPS can use for this interface.
                let mask =
                    std::fs::read_to_string(queue.path().join("rps_cpus")).unwrap_or_default();
                let digits: Vec<u8> = mask
                    .trim()
                    .bytes()
                    .rev()
                    .filter_map(|byte| (byte as char).to_digit(16).map(|digit| digit as u8))
                    .collect();
                if rps_mask.len() < digits.len() {
                    rps_mask.resize(digits.len(), 0);
                }
                for (slot, digit) in rps_mask.iter_mut().zip(digits) {
                    *slot |= digit;
                }
            }
        }
        fanouts.push(RxFanout {
            interface: entry.file_name().to_string_lossy().into_owned(),
            queues,
            rps_cpus: rps_mask
                .iter()
                .map(|digit| digit.count_ones() as usize)
                .sum(),
        });
    }
    fanouts.sort_by(|a, b| a.interface.cmp(&b.interface));
    fanouts
}

/// Why steering `workers` listeners would concentrate connections, if it would.
///
/// A steered reuseport group hands a connection to the listener whose CPU ran the
/// SYN's receive softirq, and falls back to the hash only when NO listener matches.
/// Every pinned worker has a listener, so one always matches: if an interface's
/// packets are processed on fewer CPUs than there are workers, only that many
/// workers ever accept its connections and the rest idle. Hash placement spreads
/// them over all workers instead.
fn steering_concentrates(workers: usize, fanouts: &[RxFanout]) -> Option<String> {
    if fanouts.is_empty() {
        return Some("no device-backed network interface is visible".into());
    }
    fanouts
        .iter()
        .find(|fanout| fanout.queues < workers && fanout.rps_cpus < workers)
        .map(|fanout| {
            format!(
                "{} processes receives on {} CPU(s) ({} queue(s), RPS over {}) for {} workers",
                fanout.interface,
                fanout.queues.max(fanout.rps_cpus),
                fanout.queues,
                fanout.rps_cpus,
                workers
            )
        })
}

/// Whether steering is safe for a group of `workers` listeners on this host, decided
/// (and logged) once per group size.
fn steering_keeps_spread(workers: usize) -> bool {
    static DECISIONS: std::sync::Mutex<Vec<(usize, bool)>> = std::sync::Mutex::new(Vec::new());
    let mut decisions = DECISIONS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some((_, keeps)) = decisions.iter().find(|(size, _)| *size == workers) {
        return *keeps;
    }
    let reason = steering_concentrates(
        workers,
        &physical_rx_fanouts(std::path::Path::new("/sys/class/net")),
    );
    if let Some(reason) = &reason {
        tracing::info!(
            %reason,
            "uring: listener CPU steering off, connections placed by hash"
        );
    }
    decisions.push((workers, reason.is_none()));
    reason.is_none()
}

/// Ask the kernel to hand this listener the connections whose SYN was
/// processed on `cpu` (Linux 6.1+ reuseport selection; older kernels ignore
/// it). With RSS or RPS spreading flows over the pinned workers' CPUs, every
/// connection then lives on the core that receives its packets: no
/// cross-core wakeup per request. Only connection placement changes, so it is
/// safe for TCP. UDP stays on reuseport hashing: a datagram flow must never move.
///
/// Skipped when the host's receive fan-out does not reach all `workers` CPUs (see
/// [`steering_concentrates`]): steering would then leave workers without connections.
/// True when `SO_INCOMING_CPU` steering should be skipped for `addr`: on loopback
/// binds (`127.0.0.1` / `::1`), the SYN softirq runs on the client thread's CPU,
/// piling every connection from a single-threaded benchmark client onto one worker.
#[inline]
pub(crate) fn should_skip_steering_for_addr(addr: SocketAddr) -> bool {
    addr.ip().is_loopback()
}

/// Whether [`steer_listener`] places the connections of this group's listeners: only a
/// worker with a CPU of its own is steered to (see [`maybe_pin_core_thread`]).
fn listeners_steered(addr: SocketAddr, workers: usize) -> bool {
    use std::sync::atomic::Ordering::Relaxed;
    CORE_PINNING.load(Relaxed)
        && workers == allowed_cpus().len()
        && !should_skip_steering_for_addr(addr)
        && CPU_STEERING.load(Relaxed)
        && steering_keeps_spread(workers)
}

pub(crate) fn steer_listener(
    listener: &impl std::os::fd::AsRawFd,
    addr: SocketAddr,
    cpu: usize,
    workers: usize,
) {
    if should_skip_steering_for_addr(addr)
        || !CPU_STEERING.load(std::sync::atomic::Ordering::Relaxed)
        || !steering_keeps_spread(workers)
    {
        return;
    }
    let Ok(cpu) = libc::c_int::try_from(cpu) else {
        return;
    };
    // SAFETY: the descriptor is an open socket borrowed from the caller; the
    // option value is a c_int of the length passed.
    let rc = unsafe {
        libc::setsockopt(
            listener.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_INCOMING_CPU,
            std::ptr::from_ref(&cpu).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        static WARNED: std::sync::Once = std::sync::Once::new();
        let error = io::Error::last_os_error();
        WARNED.call_once(
            || tracing::warn!(%error, "uring: SO_INCOMING_CPU rejected; hash placement"),
        );
    }
}

/// The per-core listener set for an io_uring transport: the inherited
/// socket-activation fds when present (kernel SO_REUSEPORT fan-out, already bound),
/// else `workers` freshly self-bound SO_REUSEPORT sockets.
fn uring_listeners(
    inherited: Option<Vec<std::net::TcpListener>>,
    addr: SocketAddr,
    workers: usize,
) -> io::Result<Vec<std::net::TcpListener>> {
    match inherited {
        Some(v) if !v.is_empty() => Ok(v),
        _ => (0..workers.max(1))
            .map(|_| reuseport_std_listener(addr))
            .collect(),
    }
}

/// Build the cross-runtime pipeline bridge on the CURRENT tokio runtime: each
/// request loads the live `ServerState` generation from `holder` (SIGHUP-safe) and
/// runs `pipeline::handle` with the per-connection context (peer/TLS/mTLS/SNI).
/// Shared by the plaintext (`spawn_uring_http`) and TLS (`spawn_uring_https`) paths.
fn build_pipeline_bridge(
    holder: impl Into<ServingView>,
    listener_name: Arc<str>,
    admission: bridge::BridgeAdmission,
) -> Bridge {
    // Capture THIS (current) tokio runtime so the cache's background maintenance tasks
    // (variant-fill / SWR refresh) — which the on-core fast path triggers from a monoio
    // thread with no tokio reactor — spawn onto it instead of panicking.
    crate::lscache::set_pipeline_runtime(tokio::runtime::Handle::current());
    // Same hazard class for hj-h2's file-body streaming: its chunks are pulled on the
    // monoio connection threads, so plant the tokio runtime its blocking reads run on.
    hj_h2::server::set_io_handle(tokio::runtime::Handle::current());
    // The pipeline only reads the name; share the Arc instead of re-allocating a String
    // for every bridged request (the closure runs concurrently across tokio workers).
    let lname = listener_name;
    let view = holder.into();
    let body_budget = view.load_full().body_budget.clone();
    bridge::spawn_pooled_on_current_with_budget(
        admission,
        body_budget,
        move |mut req, mut ctx: BridgeCtx| {
            let state = ctx
                .request_generation
                .take()
                .map(|snapshot| snapshot.0)
                .unwrap_or_else(|| view.load_full());
            let lname = lname.clone();
            async move {
                state.telemetry.dequeued_at(ctx.queued_at.take(), ctx.proto);
                if !req.extensions().is_empty() {
                    state.telemetry.dequeued(&mut req, ctx.proto);
                }
                if ctx.proto == Proto::Http3 {
                    crate::pipeline::h3_pages::dequeue(&mut req);
                }
                let sample = ctx.trace.take().or_else(|| {
                    if req.extensions().is_empty() {
                        None
                    } else {
                        req.extensions_mut().remove::<hj_core::timing::Trace>()
                    }
                });
                if let Some(t) = &sample {
                    t.dequeued();
                }
                let mut response = hj_core::timing::Trace::scope(sample.clone(), async move {
                    // H1 already calls the same helper before bridging so it can retain
                    // its historical refusal/connection semantics. H2/H3 arrive here
                    // as one lease-backed full body; a second H1 pass is a no-op after
                    // successful decoding removed Content-Encoding. Keep the decoder
                    // future out of the common bridge task entirely: its codec state is
                    // large, while an allocation on the explicitly encoded path is both
                    // bounded and negligible beside decompression.
                    let policy = state.request_decompression;
                    let mut req = if request_body::needs_bridged_decompression(&req, policy) {
                        match Box::pin(request_body::finish_bridged_request(
                            req,
                            &state.body_budget,
                            state.serve_config.max_req_body_size,
                            policy,
                        ))
                        .await
                        {
                            Ok(req) => req,
                            Err(status) => {
                                let mut response = http::Response::new(hj_core::Body::Empty);
                                *response.status_mut() = status;
                                return hj_core::stamp_date(response);
                            }
                        }
                    } else {
                        req
                    };
                    if let Some(resp) = crate::pipeline::try_finish_rendered_prefix(
                        &state,
                        ctx.proto,
                        &req,
                        &mut ctx.prepared_prefix,
                        &mut ctx.lsapi_resume,
                    ) {
                        return hj_core::stamp_date(resp);
                    }
                    if let Some(resume) = ctx.lsapi_resume.take() {
                        req.extensions_mut().insert(resume);
                    }
                    // Stamp Date (insert-if-absent) on EVERY bridged response (H1/H2/H3): the uring
                    // writers + native h2/h3 encoders don't add it and the cache strips the stored
                    // one. Mirrors the tokio service boundary (server::stamp_date) so the two
                    // transports never disagree on whether Date is present (RFC 9110 §6.6.1).
                    let resp = crate::pipeline::handle_with_prefix(
                        state,
                        &lname,
                        ctx.peer.ip(),
                        ctx.local,
                        ctx.peer.port(),
                        ctx.is_tls,
                        ctx.peer_unix,
                        ctx.client_auth_requested,
                        ctx.tls,
                        ctx.proto,
                        ctx.sni.as_deref(),
                        req,
                        ctx.prepared_prefix,
                    )
                    .await;
                    hj_core::stamp_date(resp)
                })
                .await;
                if let Some(t) = sample {
                    t.attach(&mut response);
                }
                response
            }
        },
    )
}

pub(crate) fn pipeline_admission(
    holder: Arc<arc_swap::ArcSwap<ServerState>>,
) -> bridge::BridgeAdmission {
    bridge::BridgeAdmission::dynamic(move || {
        bridge::capacity_for_connection_limit(holder.load().server.tuning.max_connections)
    })
}

/// A TLS listener's client-certificate policy (its `clientVerify`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum ClientAuth {
    /// `clientVerify` 0 (or `--no-mtls`): no certificate is requested.
    #[default]
    None,
    /// 1 and 3: a certificate is requested and validated when presented; a peer
    /// without one is still served.
    Optional,
    /// 2: an external peer that presents no certificate is refused.
    Required,
}

impl ClientAuth {
    pub(crate) fn from_client_verify(client_verify: u8) -> Self {
        match client_verify {
            0 => ClientAuth::None,
            2 => ClientAuth::Required,
            _ => ClientAuth::Optional,
        }
    }

    pub(crate) fn for_listener(listener: &hj_core::config::Listener) -> Self {
        Self::from_client_verify(listener.tls.as_ref().map_or(0, |tls| tls.client_verify))
    }

    pub(crate) fn required(self) -> bool {
        self == ClientAuth::Required
    }

    /// A listener that asks for a certificate lets only a presented one vouch for
    /// forwarded client identity, whether or not it refuses peers without one.
    pub(crate) fn requested(self) -> bool {
        self != ClientAuth::None
    }
}

/// Spawn the io_uring HTTP/3 transport on `https_addr` (UDP): per-core monoio runtimes
/// driving quinn-proto, each dispatching requests through the SAME pipeline bridge as the
/// H1/H2 paths. This is the sole production H3 transport.
/// Must be called from within the ambient tokio runtime (the bridge receiver runs there).
pub(crate) fn spawn_uring_h3(
    holder: impl Into<ServingView>,
    listener_name: Arc<str>,
    https_addr: SocketAddr,
    workers: usize,
    rustls_cfg: Arc<rustls::ServerConfig>,
    client_auth: ClientAuth,
    inherited: Option<Vec<std::net::UdpSocket>>,
    admission: bridge::BridgeAdmission,
) -> anyhow::Result<(WorkerGroup, h3::QuicReloadHandle)> {
    let holder = holder.into();
    let shutdown = holder.load().shutdown.clone();
    let runtime = {
        let st = holder.load();
        let active_conns = st.metrics.active_conns.clone();
        drop(st);
        let serving_view = holder.clone();
        let config_holder = serving_view.clone();
        h3::H3RuntimeConfig::new(
            move || {
                let state = config_holder.load();
                (
                    h3::H3RequestConfig::new(
                        h3::H3RequestLimits::new(
                            state.serve_config.max_req_header_size,
                            state.serve_config.max_req_body_size,
                        ),
                        state.serve_config.header_read_timeout,
                    )
                    .with_body_ceiling(state.serve_config.request_body_ceiling),
                    state.server.tuning.max_connections,
                )
            },
            active_conns,
            // (#236 residual) process-lifetime budget shared with H1/H2/LSAPI.
            {
                let b = holder.load();
                b.body_budget.clone()
            },
        )
        .with_serving_view(serving_view)
        .with_request_engine(listener_name.clone())
    };
    let bridge = build_pipeline_bridge(holder, listener_name, admission);
    let group = h3::serve_h3_pipeline(
        https_addr,
        workers,
        rustls_cfg,
        bridge,
        client_auth,
        runtime,
        inherited,
        shutdown,
    )?;
    Ok(group)
}

/// Spawn the io_uring TLS-HTTP transport on `https_addr`: one pinned-core monoio
/// runtime per worker, each adopting its own `SO_REUSEPORT` socket and terminating
/// TLS (rustls over monoio via monoio-rustls). After the handshake, ALPN selects
/// H1 vs H2 and the connection is served over the encrypted stream through the same
/// pipeline bridge. mTLS (clientVerify=2) is enforced at the application layer
/// exactly as the tokio path: a non-internal peer presenting no client cert is
/// refused post-handshake.
/// Returns a prepared group; call `activate` before expecting any handshake.
pub(crate) fn spawn_uring_https(
    holder: impl Into<ServingView>,
    listener_name: Arc<str>,
    https_addr: SocketAddr,
    workers: usize,
    tls_config: Arc<rustls::ServerConfig>,
    client_auth: ClientAuth,
    ktls_template: Option<Arc<hj_tls::KtlsConfigTemplate>>,
    inherited: Option<Vec<std::net::TcpListener>>,
    admission: bridge::BridgeAdmission,
    binding: ListenerBinding,
) -> anyhow::Result<WorkerGroup> {
    let holder = holder.into();
    let shutdown = holder.load().shutdown.clone();
    let active_conns = holder.load().metrics.active_conns.clone();
    let bridge = build_pipeline_bridge(holder.clone(), listener_name.clone(), admission);
    let core = CoreHandler {
        bridge,
        holder,
        listener_name,
    };
    let listeners = uring_listeners(inherited, https_addr, workers)?;
    let worker_count = listeners.len();
    let (ready_tx, ready_rx) = std::sync::mpsc::channel();
    let mut group = WorkerGroup::for_tcp_epoch(
        &shutdown,
        core.holder.trust_epoch(),
        worker_group::TcpListenerId {
            name: core.listener_name.clone(),
            tls: true,
        },
    );
    let places = spread::places(worker_count, listeners_steered(https_addr, worker_count));
    for (core_i, (std_listener, spread)) in listeners.into_iter().zip(places).enumerate() {
        let core = core.clone();
        let active_conns = active_conns.clone();
        let acceptor =
            monoio_rustls::TlsAcceptor::from(tls_config.clone()).with_owned_ciphertext_writes(true);
        let ktls_template = ktls_template.clone();
        let ready = ready_tx.clone();
        let activation = group.activation_gate();
        let accept_stopped = group.register_acceptor(&std_listener)?;
        group.spawn(
            std::thread::Builder::new()
                .name(format!("hj-uring-tls-{core_i}"))
                .stack_size(crate::RUNTIME_THREAD_STACK_BYTES),
            move |shutdown| {
                if let Some(cpu) = place_serving_thread(core_i, worker_count) {
                    steer_listener(&std_listener, https_addr, cpu, worker_count);
                }
                per_core_https(
                    core_i,
                    std_listener,
                    https_addr,
                    core,
                    acceptor,
                    client_auth,
                    ktls_template,
                    shutdown,
                    active_conns,
                    ready,
                    activation,
                    binding,
                    accept_stopped,
                    spread,
                )
            },
        )?;
    }
    drop(ready_tx);
    wait_for_worker_readiness("HTTPS", worker_count, ready_rx)?;
    Ok(group)
}

/// Per-core `!Send` shutdown handle bridged once from the server-wide parent
/// `CancellationToken`. Avoids acquiring `tokio_util::sync::CancellationToken`'s
/// global `std::sync::Mutex` across all serving cores on every HTTP/1.1 request
/// (`is_cancelled()`) and idle keep-alive poll (`cancelled()`), while exposing an
/// unshared per-core `CancellationToken` (via `Deref` / `token()`) for H2/H3.
struct CoreShutdownInner {
    cancelled: std::cell::Cell<bool>,
    waiters: std::cell::RefCell<Vec<Option<std::task::Waker>>>,
    free: std::cell::RefCell<Vec<usize>>,
    token: CancellationToken,
}

impl CoreShutdownInner {
    fn cancel_local(&self) {
        if self.cancelled.replace(true) {
            return;
        }
        self.token.cancel();
        let to_wake: Vec<std::task::Waker> =
            self.waiters.borrow_mut().drain(..).flatten().collect();
        self.free.borrow_mut().clear();
        for waker in to_wake {
            waker.wake();
        }
    }
}

#[derive(Clone)]
pub(crate) struct CoreShutdown(std::rc::Rc<CoreShutdownInner>);

impl CoreShutdown {
    pub(crate) fn from_parent(parent: CancellationToken) -> Self {
        let already = parent.is_cancelled();
        let token = CancellationToken::new();
        if already {
            token.cancel();
        }
        let local = Self(std::rc::Rc::new(CoreShutdownInner {
            cancelled: std::cell::Cell::new(already),
            waiters: std::cell::RefCell::new(Vec::new()),
            free: std::cell::RefCell::new(Vec::new()),
            token,
        }));
        if !already {
            let weak = std::rc::Rc::downgrade(&local.0);
            monoio::spawn(async move {
                parent.cancelled().await;
                #[cfg(test)]
                if let Some(gate) = generation_test::HOLD_RETIREMENT.get() {
                    // Bound teardown if an assertion fails before the gate opens.
                    let _ =
                        monoio::time::timeout(std::time::Duration::from_secs(2), gate.cancelled())
                            .await;
                }
                if let Some(inner) = weak.upgrade() {
                    inner.cancel_local();
                }
            });
        }
        local
    }

    #[inline]
    pub(crate) fn is_cancelled(&self) -> bool {
        self.0.cancelled.get()
    }

    #[inline]
    pub(crate) fn cancelled(&self) -> CoreShutdownFuture {
        CoreShutdownFuture {
            inner: std::rc::Rc::clone(&self.0),
            slot: None,
            cached_waker: None,
        }
    }

    #[inline]
    pub(crate) fn token(&self) -> CancellationToken {
        self.0.token.clone()
    }
}

impl From<CancellationToken> for CoreShutdown {
    fn from(parent: CancellationToken) -> Self {
        Self::from_parent(parent)
    }
}

impl std::ops::Deref for CoreShutdown {
    type Target = CancellationToken;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.0.token
    }
}

pub(crate) struct CoreShutdownFuture {
    inner: std::rc::Rc<CoreShutdownInner>,
    slot: Option<usize>,
    cached_waker: Option<std::task::Waker>,
}

impl std::future::Future for CoreShutdownFuture {
    type Output = ();

    #[inline]
    fn poll(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<()> {
        if self.inner.cancelled.get() {
            return std::task::Poll::Ready(());
        }
        if self.slot.is_some()
            && self
                .cached_waker
                .as_ref()
                .is_some_and(|w| w.will_wake(cx.waker()))
        {
            return std::task::Poll::Pending;
        }
        let waker = cx.waker().clone();
        if let Some(slot) = self.slot {
            if let Some(entry) = self.inner.waiters.borrow_mut().get_mut(slot) {
                *entry = Some(waker.clone());
            }
            self.cached_waker = Some(waker);
            return std::task::Poll::Pending;
        }
        let slot = if let Some(free_slot) = self.inner.free.borrow_mut().pop() {
            if let Some(entry) = self.inner.waiters.borrow_mut().get_mut(free_slot) {
                *entry = Some(waker.clone());
            }
            free_slot
        } else {
            let mut waiters = self.inner.waiters.borrow_mut();
            let idx = waiters.len();
            waiters.push(Some(waker.clone()));
            idx
        };
        self.slot = Some(slot);
        self.cached_waker = Some(waker);
        std::task::Poll::Pending
    }
}

impl Drop for CoreShutdownFuture {
    fn drop(&mut self) {
        if let Some(slot) = self.slot.take()
            && !self.inner.cancelled.get()
        {
            let mut waiters = self.inner.waiters.borrow_mut();
            if let Some(entry) = waiters.get_mut(slot) {
                *entry = None;
                self.inner.free.borrow_mut().push(slot);
            }
        }
    }
}

/// Hot mimalloc size-class range pinned on every serving worker thread (HTTPS,
/// plaintext HTTP, and HTTP/3). Covers small `8..=56 B` control/extension slabs,
/// QUIC/H2/H1 header slabs, TLS records (16 KiB + 22 B), and medium H2/H3/body
/// buffers (up to 64 KiB) so `MIMALLOC_PURGE_DELAY=0` never purges active pages.
pub(crate) const WORKER_PIN_MIN_CLASS: usize = 8;
pub(crate) const WORKER_PIN_MAX_CLASS: usize = 64 * 1024;

fn per_core_https(
    core_idx: usize,
    std_listener: std::net::TcpListener,
    local: SocketAddr,
    core: CoreHandler,
    acceptor: monoio_rustls::TlsAcceptor,
    client_auth: ClientAuth,
    ktls_template: Option<Arc<hj_tls::KtlsConfigTemplate>>,
    shutdown: CancellationToken,
    _active_conns: Arc<std::sync::atomic::AtomicU64>,
    ready: WorkerReadyTx,
    activation: worker_group::ActivationGate,
    binding: ListenerBinding,
    accept_stopped: worker_group::AcceptRetirement,
    spread: Option<spread::Place>,
) {
    let _pinned_classes =
        crate::memtrim::pin_size_classes(WORKER_PIN_MIN_CLASS, WORKER_PIN_MAX_CLASS);
    let _pinned_burst = crate::memtrim::worker_burst_pins(crate::memtrim::Transport::Tls);
    hj_compress::prewarm_gzip_ctx(hj_compress::Levels::default().gzip);
    let mut rt = match build_core_runtime() {
        Ok(runtime) => runtime,
        Err(error) => {
            let _ = ready.send(Err(format!("build monoio runtime: {error}")));
            return;
        }
    };
    rt.block_on(async move {
        directio::init_tcp_buf_ring();
        let listener = match TcpListener::from_std(std_listener) {
            Ok(l) => l,
            Err(e) => {
                directio::clear_tcp_buf_ring();
                let _ = ready.send(Err(format!("adopt listener: {e}")));
                tracing::error!(core = core_idx, error = %e, "uring tls: adopt reuseport listener failed");
                return;
            }
        };
        if ready.send(Ok(())).is_err() || !activation.wait().await {
            activation.retire_unstarted(accept_stopped, monoio::time::sleep(URING_DRAIN_GRACE)).await;
            directio::clear_tcp_buf_ring();
            return;
        }
        tracing::info!(core = core_idx, "uring tls: per-core runtime serving (H1/H2 over TLS → real pipeline)");
        let core_shutdown = CoreShutdown::from_parent(shutdown);
        accept_drain_loop(core_idx, listener, core_shutdown.token(), true, core.clone(), accept_stopped, activation.raced_connections(), spread, move |stream, peer| {
            let local = connection_local_addr(&stream, local);
            handle_tls_bridged(stream, peer, local, core.pin_connection(), acceptor.clone(), client_auth, ktls_template.clone(), core_shutdown.clone(), binding)
        })
        .await;
        directio::clear_tcp_buf_ring();
    });
}

/// Terminate TLS on a monoio io_uring connection, enforce mTLS, then serve H1/H2
/// (by ALPN) over the encrypted stream via the bridge. The connection metadata
/// (SNI, ALPN proto, SSL_* params, client-cert presence) is borrowed from the
/// rustls `ServerConnection`. Any decrypted post-handshake plaintext becomes the
/// handler prefix, while the TLS adapter and its raw-ciphertext read-ahead stay
/// intact across the direct-write I/O wrapper transition.
async fn handle_tls_bridged(
    mut stream: TcpStream,
    mut peer: SocketAddr,
    local: SocketAddr,
    core: CoreHandler,
    acceptor: monoio_rustls::TlsAcceptor,
    client_auth: ClientAuth,
    ktls_template: Option<Arc<hj_tls::KtlsConfigTemplate>>,
    shutdown: impl Into<CoreShutdown>,
    binding: ListenerBinding,
) {
    let shutdown: CoreShutdown = shutdown.into();
    let tcp_fd = std::os::fd::AsRawFd::as_raw_fd(&stream);
    // For the kTLS path we need this connection's OWN config carrying a per-connection
    // KeyLog (the only way to recover the raw traffic secrets for a later KeyUpdate rekey).
    // Build it per connection; non-kTLS reuses the shared acceptor.
    #[cfg(feature = "ktls")]
    let (acceptor, conn_key_log) = match &ktls_template {
        Some(t) => {
            let kl = Arc::new(ktls::ConnKeyLog::default());
            match t.server_config_with_key_log(kl.clone()) {
                Ok(cfg) => (
                    monoio_rustls::TlsAcceptor::from(cfg).with_owned_ciphertext_writes(true),
                    Some(kl),
                ),
                Err(e) => {
                    tracing::warn!(error = %e, %peer, "uring ktls: per-connection config build failed; closing");
                    return;
                }
            }
        }
        None => (acceptor, None),
    };
    #[cfg(not(feature = "ktls"))]
    let _ = &ktls_template;

    let state = core.holder.load();
    // (Tier 2) PROXY protocol: read the header from the raw stream and override the
    // peer address before the TLS handshake. Fail-closed: no header = close.
    if binding.proxy_protocol {
        if !state
            .router
            .proxy_sender_allowed(&core.listener_name, peer.ip())
        {
            tracing::debug!(%peer, "proxy_protocol: unauthorized transport peer; closing");
            return;
        }
        let header = monoio::select! {
            header = proxy_protocol::reader::read_and_strip(
                &mut stream,
                state.serve_config.header_read_timeout,
            ) => header,
            _ = shutdown.cancelled() => return,
        };
        match header {
            Ok(Some(h)) => {
                if let Some(src) = h.src {
                    tracing::debug!(real_peer = %src, "proxy_protocol: peer overridden");
                    peer = src;
                } else {
                    tracing::debug!(%peer, "proxy_protocol: peer preserved by LOCAL/UNKNOWN");
                }
            }
            _ => {
                tracing::debug!(%peer, "proxy_protocol: missing/malformed header; closing");
                return;
            }
        }
    }
    let handshake_timeout = state.serve_config.header_read_timeout;
    let handshake = async {
        match handshake_timeout {
            Some(d) => match monoio::time::timeout(d, acceptor.accept(stream)).await {
                Ok(Ok(t)) => Some(t),
                Ok(Err(e)) => {
                    tracing::debug!(error = %e, %peer, "uring tls: handshake rejected");
                    None
                }
                Err(_) => {
                    tracing::debug!(%peer, "uring tls: handshake timed out");
                    None
                }
            },
            None => match acceptor.accept(stream).await {
                Ok(t) => Some(t),
                Err(e) => {
                    tracing::debug!(error = %e, %peer, "uring tls: handshake rejected");
                    None
                }
            },
        }
    };
    // (#1034) No request exists before the handshake completes: the shutdown signal
    // closes the connection instead of letting a silent peer hold the drain.
    let mut tls = monoio::select! {
        tls = handshake => match tls {
            Some(tls) => tls,
            None => return,
        },
        _ = shutdown.cancelled() => {
            tracing::debug!(%peer, "uring tls: shutdown before the handshake completed; closing");
            return;
        }
    };
    let sni: Option<Arc<str>> = tls.session().server_name().map(Arc::from);
    let proto = match tls.session().alpn_protocol() {
        Some(b"h2") => Proto::Http2,
        _ => Proto::Http1,
    };
    let has_client_cert = tls
        .session()
        .peer_certificates()
        .is_some_and(|c| !c.is_empty());
    // Full-vs-resumed split sizes the resumption win the client-verify
    // `NoServerSessions` posture forfeits (every CF-cycled origin connection is a
    // full handshake today). Counted once, at handshake completion.
    {
        use std::sync::atomic::Ordering;
        let m = core.holder.load();
        match tls.session().handshake_kind() {
            Some(rustls::HandshakeKind::Resumed) => {
                m.metrics
                    .tls_handshakes_resumed
                    .fetch_add(1, Ordering::Relaxed);
            }
            Some(kind) => {
                if kind == rustls::HandshakeKind::FullWithHelloRetryRequest {
                    m.metrics
                        .tls_handshakes_hello_retry
                        .fetch_add(1, Ordering::Relaxed);
                }
                m.metrics
                    .tls_handshakes_full
                    .fetch_add(1, Ordering::Relaxed);
            }
            None => {}
        }
    }
    let tls_params = hj_tls::tls_params_from_conn(tls.session());
    // Application-layer mTLS (clientVerify=2): refuse a non-internal peer that
    // presented no valid client cert — mirrors server.rs::mtls_refused exactly.
    // Client-auth listeners never resume sessions (hj-tls listener_session_storage),
    // so `peer_certificates` is always this handshake's own verifier verdict.
    if client_auth.required() && !has_client_cert && !hj_core::is_trusted_internal_peer(peer.ip()) {
        tracing::debug!(%peer, "uring tls: mTLS required, no client cert from non-internal peer; refusing");
        return;
    }
    // Drain any plaintext the client pipelined with the final handshake flight so it
    // is not lost when the stream is reconstructed (the prefix is handed to the
    // H1/H2 serve loop). Reads the already-decrypted buffer; no socket I/O.
    let mut prefix: Vec<u8> = Vec::new();
    {
        use std::io::Read;
        let mut reader = tls.session_mut().reader();
        let mut buf = [0u8; 8192];
        loop {
            match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => prefix.extend_from_slice(&buf[..n]),
                Err(_) => break, // WouldBlock = no buffered plaintext
            }
        }
    }
    let ctx = BridgeCtx {
        peer,
        local,
        proto,
        is_tls: true,
        direct_file_egress: false,
        peer_unix: false,
        client_auth_requested: client_auth.requested(),
        sni,
        tls: tls_params,
        request_generation: None,
        prepared_prefix: None,
        queued_at: None,
        trace: None,
        lsapi_resume: None,
        response_budget: bridge::connection_response_budget(),
        tcp_fd: Some(tcp_fd),
    };

    // kTLS path: upgrade the socket to kernel-TLS and serve plaintext over the RAW fd
    // (kernel encrypts/decrypts). `prefix` carries the post-handshake plaintext we drained,
    // so the kernel RX resumes at the correct record sequence. TLS 1.3 only (different key
    // schedule + no KeyUpdate on 1.2 ⇒ a 1.2 connection just falls through to userspace).
    #[cfg(feature = "ktls")]
    if let Some(kl) = conn_key_log {
        let is_tls13 = tls.session().protocol_version() == Some(rustls::ProtocolVersion::TLSv1_3);
        let suite = tls.session().negotiated_cipher_suite();
        if is_tls13 {
            // The kernel resumes at rustls's record sequence, so every record the
            // adapter already read must be decrypted here first; a buffered partial
            // record can only be finished in userspace.
            let drained = match tls.drain_received(&mut prefix) {
                Ok(drained) => drained,
                Err(e) => {
                    tracing::debug!(error = %e, %peer, "uring ktls: post-handshake records rejected");
                    return;
                }
            };
            match (drained, kl.secrets(), suite) {
                (false, _, _) => {
                    tracing::debug!(%peer, "uring ktls: partial record buffered; serving via userspace TLS")
                }
                (true, Some((rx, tx)), Some(suite)) => {
                    // kTLS needs ownership of the raw socket and rustls connection to
                    // extract traffic secrets. Keep this destructive split confined to
                    // the committed kernel-TLS path; every userspace fallback retains
                    // the adapter's raw-ciphertext read-ahead via `map_io` below.
                    let (io, session) = tls.into_parts();
                    use std::os::fd::AsRawFd;
                    let fd = io.as_raw_fd();
                    // Read the true post-handshake record sequence for each direction (tickets
                    // already emitted advance TX; drained pipelined app-data advances RX) so the
                    // kernel keys are programmed at the right sequence. Consumes `session` —
                    // only on the committed kTLS path (the userspace fallback never extracts).
                    let (rx_seq, tx_seq) = match session.dangerous_extract_secrets() {
                        // A KeyUpdate processed during the handshake leaves rustls on keys
                        // the key log never recorded; the split already consumed the
                        // session, so close rather than program the kernel wrongly (#717).
                        Ok(s)
                            if ![(&s.rx.1, &rx), (&s.tx.1, &tx)]
                                .iter()
                                .all(|(cur, logged)| {
                                    ktls::traffic_key_iv(cur).is_some_and(|(k, iv)| {
                                        ktls::secret_derives(suite, logged, k, iv)
                                    })
                                }) =>
                        {
                            tracing::debug!(%peer, "uring ktls: traffic keys rotated during handshake; closing");
                            return;
                        }
                        Ok(s) => (s.rx.0, s.tx.0),
                        Err(e) => {
                            tracing::warn!(error = %e, %peer, "uring ktls: secret extraction failed; closing");
                            return;
                        }
                    };
                    match ktls::into_ktls_stream(io, suite, rx, rx_seq, tx, tx_seq) {
                        Ok(ks) => {
                            match proto {
                                Proto::Http2 => {
                                    // Route every H2 write through KtlsWriteHalf so its
                                    // rekey gate serializes TX submission with a peer
                                    // KeyUpdate. The direct-fd writev shortcut bypasses
                                    // that gate and must not be used on kTLS streams.
                                    serve_h2_bridged(
                                        ks,
                                        prefix,
                                        ctx,
                                        core,
                                        shutdown.token(),
                                        None,
                                        None,
                                    )
                                    .await
                                }
                                _ => {
                                    let mut ktls_ctx = ctx;
                                    ktls_ctx.direct_file_egress = true;
                                    handle_h1_bridged(
                                        ks,
                                        prefix,
                                        ktls_ctx,
                                        core,
                                        shutdown,
                                        Some(fd),
                                    )
                                    .await
                                }
                            }
                            return;
                        }
                        // `io` was consumed by the upgrade attempt — cannot fall back to
                        // userspace, so close (a TLS client must never get plaintext).
                        Err(e) => {
                            tracing::warn!(error = %e, %peer, fd, "uring ktls: fd upgrade failed; closing connection");
                            return;
                        }
                    }
                }
                // 1.3 but the KeyLog didn't capture both secrets (should not happen): fall
                // through to the userspace path with the intact io+session.
                _ => {
                    tracing::debug!(%peer, "uring ktls: secrets unavailable; serving via userspace TLS")
                }
            }
        }
        // else: TLS 1.2 ⇒ userspace path below (io+session still intact).
    }

    // Use direct socket writes for bulk ciphertext. Rustls still encodes and
    // encrypts every record. Mapping the I/O in place preserves ciphertext
    // that the adapter may have read beyond the final handshake record.
    // Both read through a multishot `IORING_OP_RECV` and `ProvidedBufRing`, H2 while its core
    // is not busy. H2 uses `DirectWriteSocket` (256 KiB TLS buffer limit); H1 uses
    // `H1DirectWriteSocket` (`FixedFd`, small writes batched on the ring, 68 KiB limit).
    match proto {
        Proto::Http2 => {
            let progress = hj_h2::server::WireProgress::default();
            let mut stream =
                tls.map_io(|io| directio::DirectWriteSocket::new(io, progress.clone()));
            stream.enable_owned_ciphertext_writes();
            stream.session_mut().set_buffer_limit(Some(256 * 1024));
            serve_h2_bridged(
                stream,
                prefix,
                ctx,
                core,
                shutdown.token(),
                None,
                Some(progress),
            )
            .await
        }
        _ => {
            let mut stream = tls.map_io(directio::H1DirectWriteSocket::new);
            stream.enable_owned_ciphertext_writes();
            stream.session_mut().set_buffer_limit(Some(68 * 1024));
            handle_h1_bridged(stream, prefix, ctx, core, shutdown, None).await
        }
    }
}

fn per_core_bridged(
    core_idx: usize,
    std_listener: std::net::TcpListener,
    local: SocketAddr,
    core: CoreHandler,
    shutdown: CancellationToken,
    _active_conns: Arc<std::sync::atomic::AtomicU64>,
    ready: WorkerReadyTx,
    activation: worker_group::ActivationGate,
    binding: ListenerBinding,
    accept_stopped: worker_group::AcceptRetirement,
    spread: Option<spread::Place>,
) {
    let _pinned_classes =
        crate::memtrim::pin_size_classes(WORKER_PIN_MIN_CLASS, WORKER_PIN_MAX_CLASS);
    let _pinned_burst = crate::memtrim::worker_burst_pins(crate::memtrim::Transport::Plain);
    hj_compress::prewarm_gzip_ctx(hj_compress::Levels::default().gzip);
    let mut rt = match build_core_runtime() {
        Ok(runtime) => runtime,
        Err(error) => {
            let _ = ready.send(Err(format!("build monoio runtime: {error}")));
            return;
        }
    };
    rt.block_on(async move {
        let listener = match TcpListener::from_std(std_listener) {
            Ok(l) => l,
            Err(e) => {
                let _ = ready.send(Err(format!("adopt listener: {e}")));
                tracing::error!(core = core_idx, error = %e, "uring serve: adopt reuseport listener failed");
                return;
            }
        };
        if ready.send(Ok(())).is_err() || !activation.wait().await {
            activation.retire_unstarted(accept_stopped, monoio::time::sleep(URING_DRAIN_GRACE)).await;
            return;
        }
        tracing::info!(core = core_idx, "uring serve: per-core runtime serving (H1/h2c → real pipeline)");
        directio::init_tcp_buf_ring();
        let core_shutdown = CoreShutdown::from_parent(shutdown);
        accept_drain_loop(core_idx, listener, core_shutdown.token(), false, core.clone(), accept_stopped, activation.raced_connections(), spread, move |stream, peer| {
            let local = connection_local_addr(&stream, local);
            handle_tcp_conn_bridged(
                stream,
                peer,
                local,
                core.pin_connection(),
                core_shutdown.clone(),
                binding,
            )
        })
        .await;
        directio::clear_tcp_buf_ring();
    });
}

/// Intake-buffer capacity a keep-alive connection may keep between requests.
const INTAKE_RETAIN_CAP: usize = 256 * 1024;

/// Right-size `acc` once a request body has been extracted from it. `drain` keeps the
/// body's peak capacity, which the body budget no longer charges; a client that always
/// pipelines a byte of its next request would otherwise pin it for the connection's life.
fn release_intake_capacity(acc: &mut Vec<u8>) {
    if acc.capacity() > INTAKE_RETAIN_CAP {
        let mut kept = Vec::with_capacity(acc.len().max(8192));
        kept.extend_from_slice(acc);
        *acc = kept;
    }
}

/// Only move the buffered prefix of a large incomplete body. Keeping the
/// parsed head can double a power-of-two allocation and make extraction
/// shift the entire payload. Never compact a complete, pipelined message.
fn start_fixed_body(acc: &mut Vec<u8>, head: usize, len: usize, compact: bool) -> usize {
    if compact && head <= acc.len() && acc.len() - head < len {
        acc.drain(..head);
        0
    } else {
        head
    }
}

/// Remove a fixed-length request from the keep-alive accumulator without allocating a
/// second body-sized buffer. The body keeps `acc`'s existing allocation; only bytes for a
/// pipelined successor, when present, move into the replacement accumulator.
fn take_fixed_body(acc: &mut Vec<u8>, head_len: usize, body_len: usize) -> Vec<u8> {
    debug_assert!(head_len.saturating_add(body_len) <= acc.len());
    acc.drain(..head_len);
    if body_len == 0 {
        release_intake_capacity(acc);
        return Vec::new();
    }
    let pipelined = acc.split_off(body_len);
    let body = std::mem::replace(acc, pipelined);
    release_intake_capacity(acc);
    body
}

/// The accepted socket's own address when the listener is bound to a wildcard:
/// SERVER_ADDR / `%{SERVER_ADDR}` must name the interface the client reached
/// (as LiteSpeed reports it), never `0.0.0.0` / `::`.
fn connection_local_addr(stream: &TcpStream, bound: SocketAddr) -> SocketAddr {
    if !bound.ip().is_unspecified() {
        return bound;
    }
    stream
        .local_addr()
        .map(|a| SocketAddr::new(a.ip().to_canonical(), a.port()))
        .unwrap_or(bound)
}

/// h2c prior-knowledge connection preface (RFC 7540 §3.4). No HTTP/1.1 request
/// line can collide with it, so a prefix match is a safe protocol discriminator.
const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// Append directly into `Vec<u8>`'s spare capacity without an intermediate scratch buffer.
struct AppendReadBuf(Vec<u8>);

unsafe impl monoio::buf::IoBufMut for AppendReadBuf {
    fn write_ptr(&mut self) -> *mut u8 {
        // SAFETY: `len() <= capacity()`, so `add(len())` stays within the Vec's allocation.
        unsafe { self.0.as_mut_ptr().add(self.0.len()) }
    }

    fn bytes_total(&mut self) -> usize {
        self.0.capacity().saturating_sub(self.0.len())
    }

    unsafe fn set_init(&mut self, pos: usize) {
        let next = self.0.len().saturating_add(pos).min(self.0.capacity());
        // SAFETY: caller guarantees `pos` bytes starting at `write_ptr()` were initialized.
        unsafe { self.0.set_len(next) };
    }
}

async fn read_append_timeout<S>(
    stream: &mut S,
    timeout: Option<std::time::Duration>,
    acc: &mut Vec<u8>,
) -> io::Result<usize>
where
    S: monoio::io::AsyncReadRent,
{
    if acc.capacity().saturating_sub(acc.len()) < 256 {
        acc.reserve(8192);
    }
    let buf = AppendReadBuf(std::mem::take(acc));
    match timeout {
        Some(d) if d < std::time::Duration::from_secs(1) => {
            match monoio::time::timeout(d, stream.read(buf)).await {
                Ok((Ok(n), AppendReadBuf(b))) => {
                    *acc = b;
                    Ok(n)
                }
                Ok((Err(e), _)) => Err(e),
                Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, "read timed out")),
            }
        }
        Some(d) => {
            let mut deadline: Option<write_watch::Deadline> = None;
            let mut read_fut = std::pin::pin!(stream.read(buf));
            let res = std::future::poll_fn(|cx| {
                if let std::task::Poll::Ready(out) = read_fut.as_mut().poll(cx) {
                    return std::task::Poll::Ready(Ok(out));
                }
                let dl = deadline.get_or_insert_with(|| {
                    write_watch::Deadline::new(write_watch::coarse_now() + d)
                });
                if dl.expired() {
                    return std::task::Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "read timed out",
                    )));
                }
                dl.arm(cx.waker());
                std::task::Poll::Pending
            })
            .await;
            match res {
                Ok((Ok(n), AppendReadBuf(b))) => {
                    *acc = b;
                    Ok(n)
                }
                Ok((Err(e), _)) => Err(e),
                Err(e) => Err(e),
            }
        }
        None => {
            let (res, AppendReadBuf(b)) = stream.read(buf).await;
            *acc = b;
            res
        }
    }
}

/// Shared plaintext connection preface sniffer: handles optional PROXY protocol
/// stripping and reads Request #1 directly into `acc` without an extra scratch copy.
async fn sniff_plain_conn<S>(
    stream: &mut S,
    mut peer: SocketAddr,
    core: &CoreHandler,
    shutdown: &CoreShutdown,
    binding: ListenerBinding,
) -> Option<(bool, SocketAddr, Vec<u8>)>
where
    S: monoio::io::AsyncReadRent + 'static,
{
    let state = core.holder.load();
    let header_read_timeout = state.serve_config.header_read_timeout;
    let request_start = std::time::Instant::now();
    // (Tier 2) PROXY protocol on a PLAINTEXT listener: strip the header (fail-closed)
    // and override the peer BEFORE the H1/h2c discriminator reads the first bytes.
    if binding.proxy_protocol {
        if !state
            .router
            .proxy_sender_allowed(&core.listener_name, peer.ip())
        {
            tracing::debug!(%peer, "proxy_protocol: unauthorized transport peer; closing");
            return None;
        }
        let header = monoio::select! {
            header = proxy_protocol::reader::read_and_strip(stream, header_read_timeout) => header,
            _ = shutdown.cancelled() => return None,
        };
        match header {
            Ok(Some(h)) => {
                if let Some(src) = h.src {
                    tracing::debug!(real_peer = %src, "proxy_protocol: peer overridden");
                    peer = src;
                } else {
                    tracing::debug!(%peer, "proxy_protocol: peer preserved by LOCAL/UNKNOWN");
                }
            }
            _ => {
                tracing::debug!(%peer, "proxy_protocol: missing/malformed header; closing");
                return None;
            }
        }
    }
    let mut acc = PooledReadScratch::take(8192);
    let is_h2 = loop {
        let n = acc.len().min(H2_PREFACE.len());
        if acc[..n] != H2_PREFACE[..n] {
            break false; // diverged from the preface → HTTP/1.x
        }
        if acc.len() >= H2_PREFACE.len() {
            break true; // full preface matched → h2c prior knowledge
        }
        let elapsed = request_start.elapsed();
        let remaining = header_read_timeout.map(|d| d.saturating_sub(elapsed));
        if let Some(r) = remaining
            && r.is_zero()
        {
            tracing::debug!(%peer, "uring h1: preface read timed out");
            return None;
        }
        // (#1034) Nothing has been requested yet; the shutdown signal closes.
        let read = monoio::select! {
            read = read_append_timeout(stream, remaining, &mut acc) => read,
            _ = shutdown.cancelled() => return None,
        };
        match read {
            Ok(n) if n > 0 => {}
            _ => return None,
        }
    };
    Some((is_h2, peer, acc.into_inner()))
}

/// Plaintext TCP (:80) connection entry: sniffs H1 vs h2c directly into `acc`
/// and then wraps the TCP socket in `H1DirectWriteSocket` / `DirectWriteSocket`
/// for direct nonblocking writes, `ProvidedBufRing` multishot reads, and fixed fds.
async fn handle_tcp_conn_bridged(
    mut stream: TcpStream,
    peer: SocketAddr,
    local: SocketAddr,
    core: CoreHandler,
    shutdown: CoreShutdown,
    binding: ListenerBinding,
) {
    let Some((is_h2, peer, acc)) =
        sniff_plain_conn(&mut stream, peer, &core, &shutdown, binding).await
    else {
        return;
    };
    let tcp_fd = Some(stream.as_raw_fd());
    if is_h2 {
        let mut ctx = BridgeCtx::plain(peer, local, Proto::Http2);
        ctx.tcp_fd = tcp_fd;
        let progress = hj_h2::server::WireProgress::default();
        let stream = directio::DirectWriteSocket::new(stream, progress.clone());
        serve_h2_bridged(
            stream,
            acc,
            ctx,
            core,
            shutdown.token(),
            None,
            Some(progress),
        )
        .await;
    } else {
        let mut ctx = BridgeCtx::plain(peer, local, Proto::Http1);
        ctx.tcp_fd = tcp_fd;
        let stream = directio::H1DirectWriteSocket::new(stream);
        handle_h1_bridged(stream, acc, ctx, core, shutdown, tcp_fd).await;
    }
}

/// Sniff H1 vs the h2c prior-knowledge preface on a plaintext connection, then
/// route both through the bridge to the real pipeline. Generic over the stream
/// so the UDS listener reuses it verbatim (keeping `UnixStream` unwrapped).
async fn handle_conn_bridged<S>(
    mut stream: S,
    peer: SocketAddr,
    local: SocketAddr,
    core: CoreHandler,
    shutdown: impl Into<CoreShutdown>,
    binding: ListenerBinding,
    peer_unix: bool,
) where
    S: monoio::io::AsyncReadRent
        + monoio::io::AsyncWriteRent
        + monoio::io::Splitable
        + AsRawFd
        + 'static,
    S::OwnedRead: monoio::io::AsyncReadRent + 'static,
    S::OwnedWrite: monoio::io::AsyncWriteRent + 'static,
{
    let shutdown: CoreShutdown = shutdown.into();
    let Some((is_h2, peer, acc)) =
        sniff_plain_conn(&mut stream, peer, &core, &shutdown, binding).await
    else {
        return;
    };
    let tcp_fd = (!peer_unix).then(|| stream.as_raw_fd());
    if is_h2 {
        let mut ctx = if peer_unix {
            BridgeCtx::unix(local, Proto::Http2)
        } else {
            BridgeCtx::plain(peer, local, Proto::Http2)
        };
        ctx.tcp_fd = tcp_fd;
        serve_h2_bridged(stream, acc, ctx, core, shutdown.token(), None, None).await;
    } else {
        let mut ctx = if peer_unix {
            BridgeCtx::unix(local, Proto::Http1)
        } else {
            BridgeCtx::plain(peer, local, Proto::Http1)
        };
        ctx.tcp_fd = tcp_fd;
        handle_h1_bridged(stream, acc, ctx, core, shutdown, tcp_fd).await;
    }
}

/// Idle floor for keep-alive and h2 connections: Cloudflare keeps pooled origin connections
/// well past a short `keepAliveTimeout`, so an unpadded idle wait closes them almost at once.
const IDLE_FLOOR: std::time::Duration = std::time::Duration::from_secs(90);

/// (#486) Idle window for a connection whose peer presented a VERIFIED client certificate
/// (in prod only Cloudflare's authenticated-origin-pull cert). Cloudflare never resumes TLS to
/// the origin, so each reconnect is a full TCP + TLS + mTLS handshake before PHP starts; at the
/// 90 s floor our timer closed the connections it would have reused. Set once at startup from
/// `--trusted-proxy-idle-secs`; 0 keeps the normal floor.
static TRUSTED_PROXY_IDLE_SECS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
/// Above this many open connections the certified window falls back to the normal floor, so a
/// connection surge can't pin unbounded idle state.
static TRUSTED_PROXY_IDLE_MAX_CONNS: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(u64::MAX);

pub(crate) fn configure_trusted_proxy_idle(secs: u64, max_conns: u64) {
    // The window becomes a timer deadline; an absurd value would overflow `Instant` (#677).
    const MAX_SECS: u64 = 100 * 365 * 24 * 3600;
    TRUSTED_PROXY_IDLE_SECS.store(secs.min(MAX_SECS), std::sync::atomic::Ordering::Relaxed);
    TRUSTED_PROXY_IDLE_MAX_CONNS.store(max_conns, std::sync::atomic::Ordering::Relaxed);
}

pub(crate) fn trusted_proxy_idle_secs() -> u64 {
    TRUSTED_PROXY_IDLE_SECS.load(std::sync::atomic::Ordering::Relaxed)
}

/// The idle window for this connection: the configured keep-alive padded to [`IDLE_FLOOR`],
/// raised to the trusted-proxy window for a certified peer while the connection count allows.
fn conn_idle_timeout(state: &ServerState, ctx: &BridgeCtx) -> Option<std::time::Duration> {
    let certified = ctx
        .tls
        .as_ref()
        .and_then(|t| t.client_cert.as_ref())
        .is_some_and(|c| c.verified);
    if !certified {
        return Some(
            state
                .serve_config
                .keep_alive_timeout
                .map_or(IDLE_FLOOR, |t| t.max(IDLE_FLOOR)),
        );
    }
    use std::sync::atomic::Ordering;
    idle_window(
        state.serve_config.keep_alive_timeout,
        true,
        state.metrics.active_conns.load(Ordering::Relaxed),
        TRUSTED_PROXY_IDLE_SECS.load(Ordering::Relaxed),
        TRUSTED_PROXY_IDLE_MAX_CONNS.load(Ordering::Relaxed),
    )
}

fn idle_window(
    keep_alive: Option<std::time::Duration>,
    certified: bool,
    active_conns: u64,
    trusted_secs: u64,
    trusted_max_conns: u64,
) -> Option<std::time::Duration> {
    let floor = keep_alive.map_or(IDLE_FLOOR, |t| t.max(IDLE_FLOOR));
    if certified && trusted_secs > 0 && active_conns <= trusted_max_conns {
        Some(floor.max(std::time::Duration::from_secs(trusted_secs)))
    } else {
        Some(floor)
    }
}

/// Serve an H2 connection over `stream` (plaintext or TLS) via the bridge: a
/// per-stream service closure dispatches each request to the real pipeline with a
/// clone of the connection `ctx`. `prefix` seeds the h2 preface bytes already read.
async fn serve_h2_bridged<S>(
    stream: S,
    prefix: Vec<u8>,
    ctx: BridgeCtx,
    core: CoreHandler,
    shutdown: CancellationToken,
    ktls_fd: Option<i32>,
    progress: Option<hj_h2::server::WireProgress>,
) where
    S: monoio::io::AsyncReadRent + monoio::io::AsyncWriteRent + monoio::io::Splitable + 'static,
    S::OwnedRead: monoio::io::AsyncReadRent + 'static,
    S::OwnedWrite: monoio::io::AsyncWriteRent + 'static,
{
    let state = core.holder.load();
    let mut h2_cfg = hj_h2::server::Config::default();
    h2_cfg.websocket_connect = H2_WEBSOCKETS.load(std::sync::atomic::Ordering::Relaxed);
    // A rewrite can select an H2 target without any named processors, and
    // a compatible reload can add one on this connection. The receiver
    // dispatches only gRPC POSTs early. The current route checks the backend.
    h2_cfg.rpc_streaming = true;
    h2_cfg.header_table_size = h2_header_table_size();
    h2_cfg.conn_idle_timeout = conn_idle_timeout(&state, &ctx);
    h2_cfg.preface_timeout = state.serve_config.header_read_timeout;
    h2_cfg.frame_read_timeout = state.serve_config.header_read_timeout;
    h2_cfg.request_body_timeout = state.serve_config.header_read_timeout;
    h2_cfg.request_body_ceiling = state.serve_config.request_body_ceiling;
    h2_cfg.send_stall_timeout = state.serve_config.header_read_timeout;
    h2_cfg.wire_progress = progress;
    h2_cfg.tcp_fd = ctx.tcp_fd;
    h2_cfg.shutdown_idle_stream_timeout = Some(SHUTDOWN_IDLE_GRACE);
    h2_cfg.header_list_size = state.serve_config.max_req_header_size as u32;
    h2_cfg.max_request_body = state.serve_config.max_req_body_size;
    // (#236 residual) share the server-wide buffered-body cap with H1/H3/LSAPI.
    h2_cfg.body_budget = Some(state.body_budget.clone());
    // (Tier 2) Per-connection egress pacing (h2 streams share one pipe, so the
    // rate is connection-wide here; the per-context override is an H1 refinement).
    h2_cfg.bandwidth_limit = state.serve_config.bandwidth_limit;
    // Keep H2 bulk DATA batches aligned to 4 x 16 KiB TLS records (64 KiB - framing
    // headroom <= 65,536 B) so 64 KiB responses never spill a 5th tiny 58 B TLS record.
    h2_cfg.reserve_tls_framing = true;
    // h2c to an mTLS-gated vhost: refuse a body-carrying request from its head, as the H1
    // transport does, instead of buffering the body the pipeline gate then discards. Only
    // a non-exempt plaintext peer on a server with a gated vhost gets the hook at all.
    if !ctx.is_tls
        && !ctx.peer_unix
        && !state.mtls_required_vhosts.is_empty()
        && !hj_core::is_trusted_internal_peer(ctx.peer.ip())
    {
        let holder = core.holder.clone();
        let listener = core.listener_name.clone();
        let (peer_ip, proto) = (ctx.peer.ip(), ctx.proto);
        h2_cfg.early_reject = Some(hj_h2::server::EarlyReject(Arc::new(
            move |head: &hj_h2::server::RequestHead<'_>| {
                h2c_mtls_redirect(&holder.load_full(), &listener, peer_ip, proto, head)
            },
        )));
    }

    // Each stream holds one reference to the connection's dispatch state.
    // Fast responses borrow the TLS and peer metadata. Only the bridged
    // request needs its own context to carry the selected application snapshot.
    let dispatch = Arc::new((core, ctx));
    let h2_memo_probed_miss = Arc::new(std::sync::atomic::AtomicBool::new(false));
    if crate::pipeline::fast_memo::ENABLED.load(std::sync::atomic::Ordering::Relaxed) {
        let probe_dispatch = Arc::clone(&dispatch);
        let replay_metrics = dispatch.0.holder.load().telemetry.clone();
        h2_cfg.replay_observer = Some(hj_h2::server::ReplayObserver(Arc::new(
            move |start, len| replay_metrics.replay_path(hj_core::Proto::Http2, start, len),
        )));
        let probe_miss_flag = Arc::clone(&h2_memo_probed_miss);
        h2_cfg.borrowed_memo_probe = Some(hj_h2::server::BorrowedMemoProbe(Arc::new(
            move |head, visit| {
                let (core, ctx) = probe_dispatch.as_ref();
                // A declined read-only probe grants nothing. Use a lock-free
                // Guard (`load()`) to avoid an atomic Arc clone+drop per stream.
                let state = core.holder.load();
                let outcome = crate::pipeline::probe_borrowed_h2_memo(
                    &state,
                    &core.listener_name,
                    ctx.peer.ip(),
                    ctx.is_tls,
                    ctx.client_auth_requested,
                    ctx.peer_unix,
                    ctx.proto,
                    ctx.tls.as_ref(),
                    head.template_id,
                    head.method,
                    head.uri,
                    head.headers,
                    head.now,
                    visit,
                );
                // Only skip the second memo probe when `MEMO` was actually probed
                // and missed; declines (e.g. `If-None-Match` 304s, redirects,
                // bandwidth-capped or hint-suppressed responses) must still probe
                // `fast_memo` inside `fast_serve_inner`. Avoid touching the heap
                // `Arc<AtomicBool>` on hits or bypasses.
                if outcome == crate::pipeline::BorrowedMemoOutcome::Missed {
                    probe_miss_flag.store(true, std::sync::atomic::Ordering::Relaxed);
                }
                outcome == crate::pipeline::BorrowedMemoOutcome::Hit
            },
        )));
        let commit_dispatch = Arc::clone(&dispatch);
        h2_cfg.borrowed_memo_batch_commit = Some(hj_h2::server::BorrowedMemoBatchCommit(Arc::new(
            move |template_id, now, extra_count| {
                let (core, ctx) = commit_dispatch.as_ref();
                let state = core.holder.load();
                if extra_count == 0 {
                    crate::pipeline::h2_memo_batch_eligible(&state, template_id)
                } else {
                    crate::pipeline::commit_borrowed_h2_memo_batch(
                        &state,
                        ctx.peer.ip(),
                        template_id,
                        now,
                        extra_count,
                    );
                    true
                }
            },
        )));
    }
    let h2_state_cache = std::rc::Rc::new(std::cell::RefCell::new(dispatch.0.holder.local_cache()));
    #[allow(unused_mut)]
    let service = move |mut req: hj_core::Request, load| {
        let dispatch = Arc::clone(&dispatch);
        // Single-threaded monoio connection: plain Relaxed load avoids `xchg`
        // on streams that didn't miss `borrowed_memo_probe`.
        let skip_memo_probe = if h2_memo_probed_miss.load(std::sync::atomic::Ordering::Relaxed) {
            h2_memo_probed_miss.store(false, std::sync::atomic::Ordering::Relaxed);
            true
        } else {
            false
        };
        #[cfg(feature = "otel")]
        {
            let _ = &h2_state_cache;
            async move {
                let (core, ctx) = dispatch.as_ref();
                core.dispatch_h2(ctx, req, skip_memo_probe, load).await
            }
        }
        #[cfg(not(feature = "otel"))]
        {
            let state_cache = std::rc::Rc::clone(&h2_state_cache);
            async move {
                let (core, ctx) = dispatch.as_ref();
                let state = Arc::clone(state_cache.borrow_mut().get(&core.holder));
                let mut prepared_prefix = None;
                let mut fast_trace = None;
                let mut lsapi_resume = None;
                let mut _open = None;
                match core
                    .fast_local(
                        &state,
                        ctx,
                        &mut req,
                        skip_memo_probe,
                        load,
                        &mut prepared_prefix,
                        &mut fast_trace,
                    )
                    .await
                {
                    Some(FastLocal::Response(response)) => return response,
                    Some(FastLocal::Executed(resume, open)) => {
                        _open = Some(open);
                        lsapi_resume = Some(resume);
                    }
                    None => {}
                }
                let mut ctx = ctx.clone();
                ctx.request_generation = Some(RequestGeneration(state));
                ctx.prepared_prefix = prepared_prefix;
                ctx.trace = fast_trace;
                ctx.lsapi_resume = lsapi_resume;
                core.bridge.dispatch_response(req, ctx).await
            }
        }
    };
    // `ktls_fd` (Some only for a kTLS connection) lets the h2 flush writev plaintext directly
    // from the OutQueue to the kernel-TLS socket (zero-copy); None ⇒ the coalesce path.
    if let Err(e) = hj_h2::server::serve_local_with_stream_load(
        stream,
        prefix,
        service,
        h2_cfg,
        Some(shutdown),
        ktls_fd,
    )
    .await
    {
        tracing::debug!(error = %e, "uring serve: h2 connection ended");
    }
}

/// The plaintext mTLS-gate redirect for an h2c request head, as a bodiless response: hj-h2
/// sends it before accepting any DATA. The request the pipeline would see carries
/// `:authority` as its Host header, so the probe does too.
fn h2c_mtls_redirect(
    state: &Arc<ServerState>,
    listener: &str,
    peer_ip: std::net::IpAddr,
    proto: Proto,
    head: &hj_h2::server::RequestHead<'_>,
) -> Option<(http::StatusCode, http::HeaderMap)> {
    let mut probe = http::Request::new(hj_core::empty_incoming());
    *probe.method_mut() = head.method.clone();
    *probe.uri_mut() = head.uri.clone();
    *probe.headers_mut() = head.headers.clone();
    if let Some(authority) = head.authority {
        probe
            .headers_mut()
            .insert(http::header::HOST, authority.clone());
    }
    let response = crate::pipeline::plaintext_mtls_redirect(
        state, listener, peer_ip, proto, &mut probe, true,
    )?;
    let (parts, _) = hj_core::stamp_date(response).into_parts();
    Some((parts.status, parts.headers))
}

/// LiteSpeed `maxKeepAliveReq`: the keep-alive connection closes once it has SERVED `max`
/// requests; `0` and `1` both disable keep-alive (OLS stores `max - 1`, #902). `served` is
/// 1-based (incremented before the check), so `max == N` serves exactly N requests then
/// closes on the Nth response.
fn keepalive_exhausted(served: u32, max: u32) -> bool {
    served >= max.max(1)
}

/// Records why an HTTP/1 connection ended, once, when its serve loop returns. A path
/// that sets no cause counts as `other`, so the causes always add up to the connections.
struct H1EndGuard {
    ends: Arc<crate::state::H1ConnEnds>,
    cause: std::cell::Cell<H1ConnEnd>,
}

impl H1EndGuard {
    fn new(core: &CoreHandler) -> Self {
        Self {
            ends: core.holder.load().metrics.h1_conn_ends.clone(),
            cause: std::cell::Cell::new(H1ConnEnd::Other),
        }
    }

    fn set(&self, cause: H1ConnEnd) {
        self.cause.set(cause);
    }
}

impl Drop for H1EndGuard {
    fn drop(&mut self) {
        self.ends.record(self.cause.get());
    }
}

/// Real HTTP/1.1 over io_uring (plaintext or TLS stream) dispatched to the pipeline
/// via the bridge: parse the full request (method/uri/headers/body),
/// `bridge.dispatch`, then write the real response. Keep-alive loop; pipelining via
/// the retained buffer. `acc` is seeded with the bytes the protocol sniffer / TLS
/// handshake already surfaced. `ctx` carries the per-connection peer/TLS metadata.
async fn handle_h1_bridged<S>(
    mut stream: S,
    acc: Vec<u8>,
    ctx: BridgeCtx,
    core: CoreHandler,
    shutdown: impl Into<CoreShutdown>,
    sendfile_fd: Option<std::os::fd::RawFd>,
) where
    S: monoio::io::AsyncReadRent + monoio::io::AsyncWriteRent + monoio::io::Splitable + 'static,
    S::OwnedRead: monoio::io::AsyncReadRent + 'static,
    S::OwnedWrite: monoio::io::AsyncWriteRent + 'static,
{
    let shutdown: CoreShutdown = shutdown.into();
    // Requests served on this keep-alive connection (LiteSpeed maxKeepAliveReq enforcement).
    let mut served: u32 = 0;
    let end = H1EndGuard::new(&core);
    struct PooledResponseBuffers(h1_write_buffers::ResponseBuffers);
    impl std::ops::Deref for PooledResponseBuffers {
        type Target = h1_write_buffers::ResponseBuffers;
        fn deref(&self) -> &Self::Target {
            &self.0
        }
    }
    impl std::ops::DerefMut for PooledResponseBuffers {
        fn deref_mut(&mut self) -> &mut Self::Target {
            &mut self.0
        }
    }
    impl Drop for PooledResponseBuffers {
        fn drop(&mut self) {
            let rb = std::mem::take(&mut self.0);
            rb.return_to_pool();
        }
    }
    let mut acc = PooledReadScratch::from_existing_or_pooled(acc);
    let mut read_scratch = PooledReadScratch::take(0);
    let mut response_buffers =
        PooledResponseBuffers(h1_write_buffers::ResponseBuffers::take_pooled());
    response_buffers.send_slot.tcp_fd = ctx.tcp_fd;
    let reuse_heads = cfg!(any(target_arch = "x86_64", target_arch = "aarch64"));
    // Tracing is selected at startup. A replay bypasses trace_request, so
    // keep the full path for every connection that has an active exporter.
    #[cfg(feature = "otel")]
    let reuse_heads = reuse_heads && !crate::otel::enabled();
    let mut head_cache = H1RequestHeadCache::default();
    let mut read_slot = write_watch::Slot::default();
    // (Tier 2) One bucket per CONNECTION — pacing must not reset per response. Rebuilt
    // inside the loop only when a response carries a different rate (context override or
    // a post-reload tuning change).
    let mut local_state = core.holder.local_cache();
    let (
        mut cached_gen,
        mut keep_alive_timeout,
        mut max_head,
        mut max_body,
        mut max_keepalive,
        mut default_bw_rate,
        mut request_body_ceiling,
        mut header_read_timeout,
        mut throttle,
    ) = {
        let init_state = local_state.get(&core.holder);
        let sc = &init_state.serve_config;
        (
            init_state.generation,
            conn_idle_timeout(&init_state, &ctx),
            sc.max_req_header_size.max(8192),
            sc.max_req_body_size,
            sc.max_keepalive_requests,
            sc.bandwidth_limit,
            sc.request_body_ceiling,
            sc.header_read_timeout,
            hj_http::BandwidthThrottle::new(sc.bandwidth_limit),
        )
    };
    // Pin `shutdown.cancelled()` ONCE per connection so idle keep-alive turns
    // do not acquire/release `tokio::sync::Notify`'s global cross-core mutex twice
    // per HTTP/1.1 request (~700–800k/s lock ops across cores).
    let mut shutdown_fut = std::pin::pin!(shutdown.cancelled());
    loop {
        // Graceful drain: at a clean request boundary (no buffered bytes = idle
        // keep-alive), wait for either the next request OR the shutdown signal — on
        // shutdown, close the idle connection promptly instead of holding it open.
        // Mid-request reads below are NOT interruptible, so an in-flight request always
        // finishes. (A read cancelled here is harmless: we close immediately, so the
        // non-cancel-safe TLS read buffer is never touched again.)
        if acc.is_empty() {
            // (audit M2) One huge upload used to pin its peak `acc` capacity on this
            // keep-alive connection forever; hand it back at the request boundary.
            if acc.capacity() > INTAKE_RETAIN_CAP {
                *acc = POOLED_READ_SCRATCH
                    .with(|cell| cell.borrow_mut().pop())
                    .unwrap_or_else(|| Vec::with_capacity(8192));
            }
            // (#303) Same proxy-padding floor the H2 idle window applies: CF's edge
            // keeps idle origin connections well past a 5s keepAliveTimeout, and an
            // unpadded H1 idle wait closes them almost immediately (constant
            // reconnect + TLS-handshake churn). H2 has padded to >=90s for a while.
            monoio::select! {
                biased;
                res = read_timeout_slot(&mut stream, keep_alive_timeout, &mut read_scratch, &mut read_slot) => {
                    match res {
                        Ok(n) if n > 0 => {
                            read_scratch.truncate(n);
                            std::mem::swap(&mut acc, &mut read_scratch);
                            if stream.stages_borrowed_slices() {
                                let _ = stream.drain_staged_read(&mut acc);
                            }
                        }
                        Ok(_) => {
                            core.holder.load().metrics.h1_peer_closes.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            end.set(if served == 0 {
                                H1ConnEnd::NoRequest
                            } else {
                                H1ConnEnd::PeerEof
                            });
                            return;
                        }
                        Err(e) if e.kind() == io::ErrorKind::TimedOut => {
                            core.holder.load().metrics.h1_idle_closes.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                            end.set(H1ConnEnd::Idle);
                            return;
                        }
                        Err(_) => {
                            end.set(H1ConnEnd::IoError);
                            return;
                        }
                    }
                }
                _ = shutdown_fut.as_mut() => {
                    let _ = stream.shutdown().await;
                    end.set(H1ConnEnd::Shutdown);
                    return;
                }
            }
        }
        // Select the request's generation only after idle waiting has received
        // bytes. Use the connection-local epoch cache so steady-state H1
        // requests avoid `ArcSwap` hazard-pointer atomics on every turn.
        let state_guard = local_state.get(&core.holder);
        if state_guard.generation != cached_gen {
            cached_gen = state_guard.generation;
            let sc = &state_guard.serve_config;
            keep_alive_timeout = conn_idle_timeout(&state_guard, &ctx);
            max_head = sc.max_req_header_size.max(8192);
            max_body = sc.max_req_body_size;
            max_keepalive = sc.max_keepalive_requests;
            default_bw_rate = sc.bandwidth_limit;
            request_body_ceiling = sc.request_body_ceiling;
            header_read_timeout = sc.header_read_timeout;
        }
        // Ultra-fast warm keep-alive memo path: when `acc` matches the cached
        // wire head and a warm `H1MemoHint` is present while keep-alive holds,
        // probe `H1MemoHint` borrowing `entry.parsed` IN PLACE — avoiding 224B
        // of `Method + Uri + HeaderMap` stack/heap moves (`take` + `store_parts`)
        // and `ParsedReq` construction on every warm HTTP/1.1 request.
        enum H1WarmHit {
            Wire(Vec<u8>),
            Full(h1_write_buffers::FullResponse),
            Fallback(Arc<http::HeaderMap>, bytes::Bytes),
        }
        let mut pre_skipped_memo = false;
        let mut pre_warm_hit: Option<(usize, H1WarmHit)> = None;
        let mut replay = None;
        let can_stage_tls = stream.stages_borrowed_slices();
        if can_stage_tls
            && reuse_heads
            && default_bw_rate == 0
            && throttle.is_none()
            && !shutdown.is_cancelled()
            && crate::pipeline::fast_memo::ENABLED.load(std::sync::atomic::Ordering::Relaxed)
        {
            // Zero-copy TLS H1 fast path + pipelined record coalescing: stage up to 16
            // warm memo responses straight into `rustls` from borrowed `ResponseBuffers` /
            // `Bytes` slices without moving `Vec<u8>` rentals, then flush the coalesced
            // TLS record(s) in a single `flush_staged().await`. Single responses up to
            // 66 KiB (`head + body <= 67_584`, matching rustls's 68 KiB write buffer limit)
            // stage zero-copy; any unstageable first hit is captured directly into
            // `pre_warm_hit` so it is never re-probed or double-counted.
            let mut read_off = 0usize;
            let mut staged_bytes = 0usize;
            let mut staged_count = 0u32;
            let mut stage_err = false;
            // A hit the probe already charged (throttle, counters, access log) but
            // that did not fit this batch: served after the flush, never re-probed.
            let mut deferred_hit: Option<(usize, H1WarmHit)> = None;
            // A batch contains at most 16 requests. The sampler selects at
            // most one in this span, even across adjacent sample blocks.
            let mut batch_sample = None;
            let batch_now = write_watch::coarse_now();
            while staged_count < 16
                && staged_bytes < 49_152
                && !keepalive_exhausted(served.saturating_add(staged_count + 1), max_keepalive)
            {
                let Some(rem_acc) = acc.get(read_off..) else {
                    break;
                };
                if rem_acc.is_empty() {
                    break;
                }
                let Some((head_len, method_ref, uri_ref, headers_ref, memo_slot)) =
                    head_cache.borrow_warm_memo(rem_acc, max_head)
                else {
                    break;
                };
                let mut staged_this = false;
                let mut stop_batch = false;
                let started = hj_core::timing::probe_start();
                let outcome = crate::pipeline::probe_borrowed_h1_memo_with_hint(
                    &state_guard,
                    &core.listener_name,
                    ctx.peer.ip(),
                    ctx.is_tls,
                    ctx.client_auth_requested,
                    ctx.peer_unix,
                    ctx.tls.as_ref(),
                    method_ref,
                    uri_ref,
                    headers_ref,
                    batch_now,
                    Some(memo_slot),
                    &mut |headers_arc, body, date_override| {
                        replay = state_guard.telemetry.borrowed_path(
                            hj_core::Proto::Http1,
                            started,
                            body.len(),
                        );
                        let date_bytes = date_override.map(http::HeaderValue::as_bytes);
                        if body.len() <= 15360
                            && let Some(wire) = response_buffers.borrow_shared_wire_with_date(
                                headers_arc,
                                body,
                                date_bytes,
                            )
                        {
                            if staged_bytes > 0 && staged_bytes + wire.len() > 57_344 {
                                let mut shared_headers = Arc::clone(headers_arc);
                                if let Some(new_date) = date_override {
                                    Arc::make_mut(&mut shared_headers)
                                        .insert(http::header::DATE, new_date.clone());
                                }
                                deferred_hit = Some((
                                    head_len,
                                    H1WarmHit::Fallback(shared_headers, body.clone()),
                                ));
                                stop_batch = true;
                                return;
                            }
                            let slices = [io::IoSlice::new(wire)];
                            match stream.stage_borrowed_slices(&slices) {
                                Ok(n) if n == wire.len() => {
                                    staged_bytes += n;
                                    staged_this = true;
                                }
                                _ => stage_err = true,
                            }
                            return;
                        }
                        if staged_bytes == 0
                            && let Some(head) = response_buffers.borrow_shared_head_with_date(
                                headers_arc,
                                body.len(),
                                date_bytes,
                            )
                            && head.len().saturating_add(body.len()) <= 67_584
                        {
                            let want = head.len() + body.len();
                            let slices = [io::IoSlice::new(head), io::IoSlice::new(body)];
                            match stream.stage_borrowed_slices(&slices) {
                                Ok(n) if n == want => {
                                    staged_bytes += n;
                                    staged_this = true;
                                    return;
                                }
                                Ok(0) => {
                                    // Pending post-handshake records (e.g. NewSessionTicket)
                                    // left no room for an atomic stage; fall through to
                                    // `pre_warm_hit` which flushes cleanly.
                                }
                                Ok(_) | Err(_) => {
                                    stage_err = true;
                                    return;
                                }
                            }
                        }
                        if staged_count == 0 {
                            if body.len() <= 15360 {
                                if let Some(wire) = response_buffers.take_shared_wire_with_date(
                                    headers_arc,
                                    body,
                                    date_bytes,
                                ) {
                                    pre_warm_hit = Some((head_len, H1WarmHit::Wire(wire)));
                                    stop_batch = true;
                                    return;
                                }
                            } else if let Some(head) = response_buffers.take_shared_head_with_date(
                                headers_arc,
                                body.len(),
                                date_bytes,
                            ) && let Ok(full) = response_buffers.full(head, body.clone())
                            {
                                pre_warm_hit = Some((head_len, H1WarmHit::Full(full)));
                                stop_batch = true;
                                return;
                            }
                            let mut shared_headers = Arc::clone(headers_arc);
                            if let Some(new_date) = date_override {
                                Arc::make_mut(&mut shared_headers)
                                    .insert(http::header::DATE, new_date.clone());
                            }
                            pre_warm_hit =
                                Some((head_len, H1WarmHit::Fallback(shared_headers, body.clone())));
                        } else {
                            let mut shared_headers = Arc::clone(headers_arc);
                            if let Some(new_date) = date_override {
                                Arc::make_mut(&mut shared_headers)
                                    .insert(http::header::DATE, new_date.clone());
                            }
                            deferred_hit =
                                Some((head_len, H1WarmHit::Fallback(shared_headers, body.clone())));
                        }
                        stop_batch = true;
                    },
                );
                if staged_count == 0 && outcome == crate::pipeline::BorrowedMemoOutcome::Missed {
                    pre_skipped_memo = true;
                }
                if stage_err {
                    break;
                }
                if staged_this {
                    if replay.is_some() {
                        batch_sample = replay.take();
                    }
                    read_off += head_len;
                    staged_count += 1;
                } else {
                    let _ = stop_batch;
                    break;
                }
            }
            if stage_err {
                let _ = state_guard;
                response_buffers.invalidate_after_wire_error();
                end.set(H1ConnEnd::IoError);
                return;
            }
            if staged_count > 0 {
                served = served.saturating_add(staged_count);
                if read_off == acc.len() {
                    acc.clear();
                } else {
                    acc.drain(..read_off);
                }
                let _ = state_guard;
                let mut send_slot = std::mem::take(&mut response_buffers.send_slot);
                let mut progress = SendProgress::with_slot(header_read_timeout, &mut send_slot);
                progress.counted = batch_sample;
                let flush_res = progress.flush_staged(&mut stream, staged_bytes).await;
                progress.finish_replay(flush_res.is_ok());
                response_buffers.send_slot = send_slot;
                if flush_res.is_err() {
                    response_buffers.invalidate_after_wire_error();
                    end.set(H1ConnEnd::IoError);
                    return;
                }
                match deferred_hit {
                    // `acc` now starts at the deferred request; serve it below.
                    Some(hit) => pre_warm_hit = Some(hit),
                    None => continue,
                }
            }
        } else if !can_stage_tls
            && reuse_heads
            && default_bw_rate == 0
            && throttle.is_none()
            && !shutdown.is_cancelled()
            && crate::pipeline::fast_memo::ENABLED.load(std::sync::atomic::Ordering::Relaxed)
            && head_cache.has_pipelined_after_active(&acc, max_head)
        {
            // Plaintext H1 pipelined write coalescing: when 2+ warm-memo requests
            // already sit in `acc`, pack up to 16 small (`<= 15 KiB`) responses
            // into one pooled `Vec<u8>` and send them in a single `write_all`.
            let mut read_off = 0usize;
            let mut staged_count = 0u32;
            let mut coalesced = h1_write_buffers::take_batch();
            let mut deferred_hit: Option<(usize, H1WarmHit)> = None;
            // A batch contains at most 16 requests. The sampler selects at
            // most one in this span, even across adjacent sample blocks.
            let mut batch_sample = None;
            let batch_now = write_watch::coarse_now();
            while staged_count < 16
                && coalesced.len() < 49_152
                && !keepalive_exhausted(served.saturating_add(staged_count + 1), max_keepalive)
            {
                let Some(rem_acc) = acc.get(read_off..) else {
                    break;
                };
                if rem_acc.is_empty() {
                    break;
                }
                let Some((head_len, method_ref, uri_ref, headers_ref, memo_slot)) =
                    head_cache.borrow_warm_memo(rem_acc, max_head)
                else {
                    break;
                };
                let mut staged_this = false;
                let started = hj_core::timing::probe_start();
                let outcome = crate::pipeline::probe_borrowed_h1_memo_with_hint(
                    &state_guard,
                    &core.listener_name,
                    ctx.peer.ip(),
                    ctx.is_tls,
                    ctx.client_auth_requested,
                    ctx.peer_unix,
                    ctx.tls.as_ref(),
                    method_ref,
                    uri_ref,
                    headers_ref,
                    batch_now,
                    Some(memo_slot),
                    &mut |headers_arc, body, date_override| {
                        replay = state_guard.telemetry.borrowed_path(
                            hj_core::Proto::Http1,
                            started,
                            body.len(),
                        );
                        let date_bytes = date_override.map(http::HeaderValue::as_bytes);
                        if body.len() <= 15360
                            && let Some(wire) = response_buffers.borrow_shared_wire_with_date(
                                headers_arc,
                                body,
                                date_bytes,
                            )
                        {
                            let cur_len = coalesced.len();
                            if cur_len == 0
                                || cur_len + wire.len() <= h1_write_buffers::BATCH_CAPACITY
                            {
                                if cur_len == 0 {
                                    coalesced.reserve(
                                        wire.len()
                                            .saturating_mul(4)
                                            .min(h1_write_buffers::BATCH_CAPACITY),
                                    );
                                }
                                coalesced.extend_from_slice(wire);
                                staged_this = true;
                                return;
                            }
                        }
                        let mut shared_headers = Arc::clone(headers_arc);
                        if let Some(new_date) = date_override {
                            Arc::make_mut(&mut shared_headers)
                                .insert(http::header::DATE, new_date.clone());
                        }
                        let hit = (head_len, H1WarmHit::Fallback(shared_headers, body.clone()));
                        if staged_count == 0 {
                            pre_warm_hit = Some(hit);
                        } else {
                            deferred_hit = Some(hit);
                        }
                    },
                );
                if staged_count == 0 && outcome == crate::pipeline::BorrowedMemoOutcome::Missed {
                    pre_skipped_memo = true;
                }
                if staged_this {
                    if replay.is_some() {
                        batch_sample = replay.take();
                    }
                    read_off += head_len;
                    staged_count += 1;
                } else {
                    break;
                }
            }
            if staged_count > 0 {
                served = served.saturating_add(staged_count);
                if read_off == acc.len() {
                    acc.clear();
                } else {
                    acc.drain(..read_off);
                }
                let _ = state_guard;
                let mut send_slot = std::mem::take(&mut response_buffers.send_slot);
                let mut progress = SendProgress::with_slot(header_read_timeout, &mut send_slot);
                progress.counted = batch_sample;
                let write_res = progress.write_all(&mut stream, coalesced).await;
                progress.finish_replay(write_res.is_ok());
                response_buffers.send_slot = send_slot;
                match write_res {
                    Ok(returned) => h1_write_buffers::recycle_batch(returned),
                    Err(_) => {
                        response_buffers.invalidate_after_wire_error();
                        end.set(H1ConnEnd::IoError);
                        return;
                    }
                }
                match deferred_hit {
                    Some(hit) => pre_warm_hit = Some(hit),
                    None => continue,
                }
            } else {
                h1_write_buffers::recycle_batch(coalesced);
            }
        }
        let warm_hit_to_serve = if let Some(hit) = pre_warm_hit {
            Some(hit)
        } else if !pre_skipped_memo
            && reuse_heads
            && default_bw_rate == 0
            && throttle.is_none()
            && !keepalive_exhausted(served.saturating_add(1), max_keepalive)
            && !shutdown.is_cancelled()
            && crate::pipeline::fast_memo::ENABLED.load(std::sync::atomic::Ordering::Relaxed)
            && let Some((head_len, method_ref, uri_ref, headers_ref, memo_slot)) =
                head_cache.borrow_warm_memo(&acc, max_head)
        {
            let mut warm_hit: Option<H1WarmHit> = None;
            let started = hj_core::timing::probe_start();
            let outcome = crate::pipeline::probe_borrowed_h1_memo_with_hint(
                &state_guard,
                &core.listener_name,
                ctx.peer.ip(),
                ctx.is_tls,
                ctx.client_auth_requested,
                ctx.peer_unix,
                ctx.tls.as_ref(),
                method_ref,
                uri_ref,
                headers_ref,
                write_watch::coarse_now(),
                Some(memo_slot),
                &mut |headers_arc, body, date_override| {
                    replay = state_guard.telemetry.borrowed_path(
                        hj_core::Proto::Http1,
                        started,
                        body.len(),
                    );
                    if body.len() <= 15360 {
                        if let Some(wire) = response_buffers.take_shared_wire_with_date(
                            headers_arc,
                            body,
                            date_override.map(http::HeaderValue::as_bytes),
                        ) {
                            warm_hit = Some(H1WarmHit::Wire(wire));
                            return;
                        }
                    } else if let Some(head) = response_buffers.take_shared_head_with_date(
                        headers_arc,
                        body.len(),
                        date_override.map(http::HeaderValue::as_bytes),
                    ) && let Ok(full) = response_buffers.full(head, body.clone())
                    {
                        warm_hit = Some(H1WarmHit::Full(full));
                        return;
                    }
                    let mut shared_headers = Arc::clone(headers_arc);
                    if let Some(new_date) = date_override {
                        Arc::make_mut(&mut shared_headers)
                            .insert(http::header::DATE, new_date.clone());
                    }
                    warm_hit = Some(H1WarmHit::Fallback(shared_headers, body.clone()));
                },
            );
            pre_skipped_memo = outcome == crate::pipeline::BorrowedMemoOutcome::Missed;
            warm_hit.map(|hit| (head_len, hit))
        } else {
            None
        };
        if let Some((head_len, warm_hit)) = warm_hit_to_serve {
            served = served.saturating_add(1);
            if head_len == acc.len() {
                acc.clear();
            } else {
                acc.drain(..head_len);
            }
            let _ = state_guard;
            match warm_hit {
                H1WarmHit::Wire(wire) => {
                    let mut send_slot = std::mem::take(&mut response_buffers.send_slot);
                    let mut progress = SendProgress::with_slot(header_read_timeout, &mut send_slot);
                    progress.counted = replay;
                    let write_res = progress.write_all(&mut stream, wire).await;
                    progress.finish_replay(write_res.is_ok());
                    response_buffers.send_slot = send_slot;
                    match write_res {
                        Ok(wire) => {
                            response_buffers.recycle_shared_wire_fast(wire);
                            continue;
                        }
                        Err(_) => {
                            response_buffers.invalidate_after_wire_error();
                            end.set(H1ConnEnd::IoError);
                            return;
                        }
                    }
                }
                H1WarmHit::Full(full) => {
                    let mut send_slot = std::mem::take(&mut response_buffers.send_slot);
                    let mut progress = SendProgress::with_slot(header_read_timeout, &mut send_slot);
                    progress.counted = replay;
                    let write_res = progress.write_full(&mut stream, full).await;
                    progress.finish_replay(write_res.is_ok());
                    response_buffers.send_slot = send_slot;
                    match write_res {
                        Ok(returned) => {
                            response_buffers.recycle_full_shared_head_fast(returned);
                            continue;
                        }
                        Err(_) => {
                            response_buffers.invalidate_after_wire_error();
                            end.set(H1ConnEnd::IoError);
                            return;
                        }
                    }
                }
                H1WarmHit::Fallback(shared_headers, body) => {
                    let mut keep_alive_resp = true;
                    if shutdown.is_cancelled() {
                        keep_alive_resp = false;
                    }
                    let resp = bridge::BridgeResp {
                        suppress_h2_hints: false,
                        status: http::StatusCode::OK,
                        headers: http::HeaderMap::new(),
                        shared_headers: Some(shared_headers),
                        body: bridge::BridgeBody::Full(body),
                        bw_rate: None,
                        completion: replay,
                    };
                    let outcome = write_h1_response_reusing_with_close(
                        &mut stream,
                        resp,
                        false,
                        keep_alive_resp,
                        false,
                        !keep_alive_resp && acc.is_empty(),
                        &mut throttle,
                        sendfile_fd,
                        header_read_timeout,
                        &shutdown,
                        &mut response_buffers,
                    )
                    .await;
                    if outcome.close {
                        end.set(if outcome.failed {
                            H1ConnEnd::IoError
                        } else if shutdown.is_cancelled() {
                            H1ConnEnd::Shutdown
                        } else {
                            H1ConnEnd::ResponseClose
                        });
                        close_after_response(
                            &mut stream,
                            &outcome,
                            acc.is_empty(),
                            &shutdown,
                            &mut SendProgress::with_slot(
                                header_read_timeout,
                                &mut response_buffers.send_slot,
                            ),
                        )
                        .await;
                        return;
                    }
                    continue;
                }
            }
        }
        // Parse a complete request head (drops the borrow before mutating `acc`).
        let mut request_start: Option<std::time::Instant> = None;
        let mut reused_head = false;
        let parsed = loop {
            let step: ParsedReq = if reuse_heads
                && let Some(parsed) = head_cache.take(&acc, max_head)
            {
                reused_head = true;
                parsed
            } else {
                let mut headers = [const { std::mem::MaybeUninit::<httparse::Header<'_>>::uninit() };
                    MAX_REQUEST_HEADERS];
                let mut req = httparse::Request::new(&mut []);
                match request_head_progress(
                    req.parse_with_uninit_headers(&acc, &mut headers),
                    acc.len(),
                    max_head,
                ) {
                    RequestHeadProgress::Complete(head_len)
                        if head_has_bare_lf(&acc[..head_len]) =>
                    {
                        ParsedReq::Bad
                    }
                    RequestHeadProgress::Complete(head_len) => materialize_head(&req, head_len),
                    RequestHeadProgress::Partial => ParsedReq::Partial,
                    RequestHeadProgress::TooLarge => ParsedReq::HeadersTooLarge,
                    RequestHeadProgress::Bad => ParsedReq::Bad,
                }
            };
            match step {
                ParsedReq::Done {
                    method,
                    uri,
                    headers,
                    head_len,
                    framing,
                    keep_alive,
                    expect_continue,
                    http10,
                    has_upgrade,
                } => {
                    break (
                        method,
                        uri,
                        headers,
                        head_len,
                        framing,
                        keep_alive,
                        expect_continue,
                        http10,
                        has_upgrade,
                    );
                }
                ParsedReq::Bad => {
                    // (#233) An unparsable head (bad method/target/header token) used to
                    // close the connection with zero response bytes: clients see "empty
                    // reply", Cloudflare retries against the peer, and nothing reaches the
                    // access log because the funnel is never entered. Answer 400 + close
                    // like every sibling refusal path (and hyper/LiteSpeed) instead.
                    end.set(H1ConnEnd::Refused);
                    write_status_close(
                        &mut stream,
                        &mut response_buffers.send_slot,
                        400,
                        "Bad Request",
                        &shutdown,
                    )
                    .await;
                    return;
                }
                ParsedReq::HeadersTooLarge => {
                    end.set(H1ConnEnd::Refused);
                    write_status_close(
                        &mut stream,
                        &mut response_buffers.send_slot,
                        431,
                        "Request Header Fields Too Large",
                        &shutdown,
                    )
                    .await;
                    return;
                }
                ParsedReq::MethodNotAllowed => {
                    end.set(H1ConnEnd::Refused);
                    write_status_close(
                        &mut stream,
                        &mut response_buffers.send_slot,
                        405,
                        "Method Not Allowed",
                        &shutdown,
                    )
                    .await;
                    return;
                }
                ParsedReq::Partial => {
                    if acc.len() > max_head {
                        end.set(H1ConnEnd::Refused);
                        write_status_close(
                            &mut stream,
                            &mut response_buffers.send_slot,
                            431,
                            "Request Header Fields Too Large",
                            &shutdown,
                        )
                        .await;
                        return;
                    }
                    let started = *request_start.get_or_insert_with(std::time::Instant::now);
                    let elapsed = started.elapsed();
                    let remaining = header_read_timeout.map(|d| d.saturating_sub(elapsed));
                    if let Some(r) = remaining {
                        if r.is_zero() {
                            tracing::debug!(%ctx.peer, "uring h1: header read timed out");
                            end.set(H1ConnEnd::RequestTimeout);
                            return;
                        }
                    }
                    // (#1034) A request still arriving when shutdown is signalled has not
                    // been processed; closing it lets the drain finish promptly.
                    let read = monoio::select! {
                        read = read_timeout(&mut stream, remaining, &mut read_scratch) => read,
                        _ = shutdown.cancelled() => {
                            end.set(H1ConnEnd::Shutdown);
                            return;
                        }
                    };
                    match read {
                        Ok(n) if n > 0 => acc.extend_from_slice(&read_scratch[..n]),
                        Err(e) if e.kind() == io::ErrorKind::TimedOut => {
                            end.set(H1ConnEnd::RequestTimeout);
                            return;
                        }
                        Ok(_) => {
                            end.set(H1ConnEnd::Truncated);
                            return;
                        }
                        Err(_) => {
                            end.set(H1ConnEnd::IoError);
                            return;
                        }
                    }
                }
            }
        };
        let (
            method,
            mut uri,
            mut headers,
            head_len,
            framing,
            mut keep_alive,
            expect_continue,
            http10,
            has_upgrade,
        ) = parsed;
        let mut displaced_hint = None;
        let retain_head = reused_head
            || (reuse_heads
                && head_len <= 1024
                && matches!(framing, BodyFraming::Length(0))
                && keep_alive
                && !expect_continue
                && !http10
                && !has_upgrade
                && (method == http::Method::GET || method == http::Method::HEAD)
                && uri.authority().is_none()
                && !headers.contains_key(http::header::AUTHORIZATION)
                && !headers.contains_key(http::header::PROXY_AUTHORIZATION)
                && !headers.contains_key(http::header::CONTENT_ENCODING)
                && {
                    let (retained, displaced) = head_cache.prepare(&acc[..head_len]);
                    displaced_hint = displaced;
                    retained
                });
        if displaced_hint.is_some() {
            crate::pipeline::flush_h1_memo_hint(&displaced_hint);
        }
        if !retain_head
            && let Some(slot) = head_cache.memo_slot_mut()
            && slot.is_some()
        {
            crate::pipeline::flush_h1_memo_hint(slot);
        }
        // Lazily initialized only when a body actually requires another socket read
        // (avoids an Instant::now() vDSO call on every bodiless GET/HEAD request).
        let mut body_deadline: Option<Option<H1BodyDeadline>> = None;
        // maxKeepAliveReq: once this connection has served the configured number of requests,
        // signal close on this (final) response so the client opens a fresh connection.
        let client_close = !keep_alive;
        served = served.saturating_add(1);
        let keepalive_cap = keepalive_exhausted(served, max_keepalive);
        if keepalive_cap {
            keep_alive = false;
        }
        // Synchronous borrowed H1 memo fast path: probe `fast_memo` directly
        // from the parsed head before `finish_body`, `http::Request`, `Response`,
        // `Extensions`, `BridgeResp`, and `Arc<ServerState>` cloning.
        let mut skip_memo_probe = pre_skipped_memo;
        if !skip_memo_probe
            && !http10
            && !has_upgrade
            && !expect_continue
            && matches!(framing, BodyFraming::Length(0))
            && method == http::Method::GET
            && crate::pipeline::fast_memo::ENABLED.load(std::sync::atomic::Ordering::Relaxed)
        {
            enum H1BorrowedHit {
                Wire(Vec<u8>),
                Full(h1_write_buffers::FullResponse),
                Fallback(Arc<http::HeaderMap>, bytes::Bytes),
            }
            let mut h1_hit: Option<H1BorrowedHit> = None;
            let try_shared_wire = keep_alive
                && default_bw_rate == 0
                && throttle.is_none()
                && !shutdown.is_cancelled();
            let hint_slot = if retain_head {
                head_cache.memo_slot_mut()
            } else {
                None
            };
            let started = hj_core::timing::probe_start();
            let outcome = crate::pipeline::probe_borrowed_h1_memo_with_hint(
                &state_guard,
                &core.listener_name,
                ctx.peer.ip(),
                ctx.is_tls,
                ctx.client_auth_requested,
                ctx.peer_unix,
                ctx.tls.as_ref(),
                &method,
                &uri,
                &headers,
                write_watch::coarse_now(),
                hint_slot,
                &mut |headers_arc, body, date_override| {
                    replay = state_guard.telemetry.borrowed_path(
                        hj_core::Proto::Http1,
                        started,
                        body.len(),
                    );
                    if try_shared_wire {
                        if body.len() <= 15360 {
                            if let Some(wire) = response_buffers.take_shared_wire_with_date(
                                headers_arc,
                                body,
                                date_override.map(http::HeaderValue::as_bytes),
                            ) {
                                h1_hit = Some(H1BorrowedHit::Wire(wire));
                                return;
                            }
                        } else if let Some(head) = response_buffers.take_shared_head_with_date(
                            headers_arc,
                            body.len(),
                            date_override.map(http::HeaderValue::as_bytes),
                        ) && let Ok(full) = response_buffers.full(head, body.clone())
                        {
                            h1_hit = Some(H1BorrowedHit::Full(full));
                            return;
                        }
                    }
                    let mut shared_headers = Arc::clone(headers_arc);
                    if let Some(new_date) = date_override {
                        Arc::make_mut(&mut shared_headers)
                            .insert(http::header::DATE, new_date.clone());
                    }
                    h1_hit = Some(H1BorrowedHit::Fallback(shared_headers, body.clone()));
                },
            );
            skip_memo_probe = outcome == crate::pipeline::BorrowedMemoOutcome::Missed;
            if let Some(h1_hit) = h1_hit {
                if !retain_head && reuse_heads && try_shared_wire && head_len == acc.len() {
                    head_cache.related.remember(&acc, &uri, &headers);
                }
                if head_len == acc.len() {
                    acc.clear();
                } else {
                    acc.drain(..head_len);
                }
                if retain_head && keep_alive {
                    head_cache.store_parts(method, uri, headers);
                }
                let _ = state_guard;
                match h1_hit {
                    H1BorrowedHit::Wire(wire) => {
                        let mut send_slot = std::mem::take(&mut response_buffers.send_slot);
                        let mut progress =
                            SendProgress::with_slot(header_read_timeout, &mut send_slot);
                        progress.counted = replay;
                        let write_res = progress.write_all(&mut stream, wire).await;
                        progress.finish_replay(write_res.is_ok());
                        response_buffers.send_slot = send_slot;
                        match write_res {
                            Ok(wire) => {
                                response_buffers.recycle_shared_wire_fast(wire);
                                continue;
                            }
                            Err(_) => {
                                response_buffers.invalidate_after_wire_error();
                                end.set(H1ConnEnd::IoError);
                                return;
                            }
                        }
                    }
                    H1BorrowedHit::Full(full) => {
                        let mut send_slot = std::mem::take(&mut response_buffers.send_slot);
                        let mut progress =
                            SendProgress::with_slot(header_read_timeout, &mut send_slot);
                        progress.counted = replay;
                        let write_res = progress.write_full(&mut stream, full).await;
                        progress.finish_replay(write_res.is_ok());
                        response_buffers.send_slot = send_slot;
                        match write_res {
                            Ok(returned) => {
                                response_buffers.recycle_full_shared_head_fast(returned);
                                continue;
                            }
                            Err(_) => {
                                response_buffers.invalidate_after_wire_error();
                                end.set(H1ConnEnd::IoError);
                                return;
                            }
                        }
                    }
                    H1BorrowedHit::Fallback(shared_headers, body) => {
                        if throttle
                            .as_ref()
                            .is_none_or(|t| t.rate_bps() != default_bw_rate)
                        {
                            throttle = hj_http::BandwidthThrottle::new(default_bw_rate);
                        }
                        if keep_alive && shutdown.is_cancelled() {
                            keep_alive = false;
                        }
                        let resp = bridge::BridgeResp {
                            suppress_h2_hints: false,
                            status: http::StatusCode::OK,
                            headers: http::HeaderMap::new(),
                            shared_headers: Some(shared_headers),
                            body: bridge::BridgeBody::Full(body),
                            bw_rate: None,
                            completion: replay,
                        };
                        let outcome = write_h1_response_reusing_with_close(
                            &mut stream,
                            resp,
                            false,
                            keep_alive,
                            false,
                            !keep_alive && acc.is_empty(),
                            &mut throttle,
                            sendfile_fd,
                            header_read_timeout,
                            &shutdown,
                            &mut response_buffers,
                        )
                        .await;
                        if outcome.close {
                            end.set(if outcome.failed {
                                H1ConnEnd::IoError
                            } else if client_close {
                                H1ConnEnd::ClientClose
                            } else if keepalive_cap {
                                H1ConnEnd::KeepaliveCap
                            } else if shutdown.is_cancelled() {
                                H1ConnEnd::Shutdown
                            } else {
                                H1ConnEnd::ResponseClose
                            });
                            close_after_response(
                                &mut stream,
                                &outcome,
                                acc.is_empty(),
                                &shutdown,
                                &mut SendProgress::with_slot(
                                    header_read_timeout,
                                    &mut response_buffers.send_slot,
                                ),
                            )
                            .await;
                            return;
                        }
                        continue;
                    }
                }
            }
        }
        let state = Arc::clone(&state_guard);
        let _ = state_guard;
        // A plaintext request the mTLS gate will refuse is answered from its head:
        // reserving body budget, sending 100 Continue or reading the body first would
        // spend all three on a request that is redirected regardless. The body stays
        // unread, so the connection closes after the redirect.
        let carries_body = match framing {
            BodyFraming::Length(len) => len > 0 && len <= max_body,
            BodyFraming::Chunked => true,
            BodyFraming::Reject => false,
        };
        if carries_body && !ctx.is_tls && !state.mtls_required_vhosts.is_empty() {
            let mut probe = http::Request::new(hj_core::empty_incoming());
            *probe.method_mut() = method.clone();
            *probe.uri_mut() = uri;
            *probe.version_mut() = http::Version::HTTP_11;
            *probe.headers_mut() = headers;
            if http10 {
                probe.extensions_mut().insert(hj_core::Http10Request);
            }
            let refused = crate::pipeline::plaintext_mtls_redirect(
                &state,
                &core.listener_name,
                ctx.peer.ip(),
                ctx.proto,
                &mut probe,
                false,
            );
            let (parts, _) = probe.into_parts();
            uri = parts.uri;
            headers = parts.headers;
            if let Some(response) = refused {
                let response = bridge::fast_response(hj_core::stamp_date(response), false).await;
                let outcome = write_h1_response_reusing_with_close(
                    &mut stream,
                    response,
                    method == http::Method::HEAD,
                    false,
                    http10,
                    false,
                    &mut throttle,
                    None,
                    header_read_timeout,
                    &shutdown,
                    &mut response_buffers,
                )
                .await;
                if !outcome.failed {
                    lingering_close(
                        &mut stream,
                        &shutdown,
                        &mut SendProgress::with_slot(
                            header_read_timeout,
                            &mut response_buffers.send_slot,
                        ),
                    )
                    .await;
                }
                end.set(if outcome.failed {
                    H1ConnEnd::IoError
                } else {
                    H1ConnEnd::Refused
                });
                return;
            }
        }
        // The reservation follows the allocation into dispatch, including body
        // frames retained by a backend writer after the response completes.
        let mut body_lease: Option<hj_core::budget::BodyBufferLease> = None;
        let mut request_trailers = None;
        let mut trailer_lease = None;
        let body_bytes: Vec<u8> = match framing {
            BodyFraming::Reject => {
                end.set(H1ConnEnd::Refused);
                write_status_close(
                    &mut stream,
                    &mut response_buffers.send_slot,
                    400,
                    "Bad Request",
                    &shutdown,
                )
                .await;
                return;
            }
            BodyFraming::Length(content_length) => {
                // Bound buffered request-body memory: reject an oversized declared length
                // up front (413) instead of reading gigabytes into `acc`.
                if content_length > max_body {
                    end.set(H1ConnEnd::Refused);
                    write_status_close(
                        &mut stream,
                        &mut response_buffers.send_slot,
                        413,
                        "Payload Too Large",
                        &shutdown,
                    )
                    .await;
                    return;
                }
                // (security #263) Reserve INCREMENTALLY: only the first 64 KiB is
                // committed before any byte arrives. Reserving the whole declared
                // length up front let ~6 slow connections pin the entire server-wide
                // budget and 503 every POST/upload server-wide.
                const UPFRONT_RESERVE: u64 = 64 * 1024;
                let mut reserved: u64 = 0;
                let mut ensure_reserved =
                    |lease: &mut Option<hj_core::budget::BodyBufferLease>, buffered: u64| -> bool {
                        if buffered <= reserved {
                            return true;
                        }
                        let ok = lease
                            .get_or_insert_with(|| {
                                hj_core::budget::BodyBufferLease::new(state.body_budget.clone())
                            })
                            .reserve(buffered - reserved);
                        if ok {
                            reserved = buffered;
                        }
                        ok
                    };
                if content_length > 0 {
                    let upfront = (content_length as u64).min(UPFRONT_RESERVE);
                    if !ensure_reserved(&mut body_lease, upfront) {
                        // Server capacity, not client error — same status collect_to_cap uses.
                        tracing::debug!(%ctx.peer, "uring h1: body buffer budget exhausted");
                        release_refused_body(&mut body_lease, &mut acc);
                        end.set(H1ConnEnd::Overload);
                        write_status_close(
                            &mut stream,
                            &mut response_buffers.send_slot,
                            503,
                            "Service Unavailable",
                            &shutdown,
                        )
                        .await;
                        return;
                    }
                }
                let head_len = if content_length >= 64 * 1024 {
                    start_fixed_body(
                        &mut acc,
                        head_len,
                        content_length,
                        hj_core::upload::enabled(),
                    )
                } else {
                    head_len
                };
                let total = head_len.saturating_add(content_length);
                // Send the interim 100 only if we still need to wait for body bytes (a
                // client that already streamed the body doesn't need it).
                if expect_continue && content_length > 0 && acc.len() < total {
                    if write_continue(&mut stream).await.is_err() {
                        end.set(H1ConnEnd::IoError);
                        return;
                    }
                }
                while acc.len() < total {
                    let dl = body_deadline.get_or_insert_with(|| {
                        H1BodyDeadline::start(header_read_timeout, request_body_ceiling, acc.len())
                    });
                    match read_before_deadline(
                        &mut stream,
                        dl.as_ref().map(|d| d.deadline),
                        &mut read_scratch,
                    )
                    .await
                    {
                        Ok(n) if n > 0 => {
                            // Reserve for the arriving payload before growing
                            // the accumulator. Exclude pipelined successor bytes.
                            let buffered =
                                acc.len()
                                    .saturating_add(n)
                                    .saturating_sub(head_len)
                                    .min(content_length) as u64;
                            if !ensure_reserved(&mut body_lease, buffered) {
                                tracing::debug!(
                                    %ctx.peer,
                                    "uring h1: body buffer budget exhausted mid-body"
                                );
                                release_refused_body(&mut body_lease, &mut acc);
                                end.set(H1ConnEnd::Overload);
                                write_status_close(
                                    &mut stream,
                                    &mut response_buffers.send_slot,
                                    503,
                                    "Service Unavailable",
                                    &shutdown,
                                )
                                .await;
                                return;
                            }
                            hj_core::upload::append(&mut acc, &read_scratch[..n]);
                            if let Some(deadline) = dl.as_mut() {
                                deadline.received(acc.len());
                            }
                        }
                        Ok(_) => {
                            end.set(H1ConnEnd::Truncated);
                            return;
                        }
                        Err(e) if e.kind() == io::ErrorKind::TimedOut => {
                            end.set(H1ConnEnd::RequestTimeout);
                            return;
                        }
                        Err(_) => {
                            end.set(H1ConnEnd::IoError);
                            return;
                        }
                    }
                }
                take_fixed_body(&mut acc, head_len, content_length)
            }
            BodyFraming::Chunked => {
                // Decode the chunked body framing so the keep-alive buffer stays aligned
                // (a missed TE here = body loss + request smuggling). The decoder is a
                // resumable cursor over `acc`; we read more only when it asks.
                let mut dec = ChunkedDecoder::new(head_len);
                dec.max_body = max_body;
                dec.max_trailers = max_head;
                dec.max_raw = max_body.saturating_add(1 << 20);
                // A chunked request always carries a body; honor Expect before draining it.
                if expect_continue {
                    if write_continue(&mut stream).await.is_err() {
                        end.set(H1ConnEnd::IoError);
                        return;
                    }
                }
                // Reserve incrementally AS BYTES DECODE (never trust the client's framing
                // to pre-declare anything). The DECODED payload lives in `dec.body` while
                // the RAW chunk stream stays buffered in `acc` until the final drain, so
                // both are real heap: charging only the decoded copy let every uploading
                // connection under-count the server-wide ledger by ~1x its body.
                let mut accounted: u64 = 0;
                let end = loop {
                    let step = dec.advance(&acc);
                    let buffered = chunked_accounted_bytes(dec.body.len(), acc.len(), head_len)
                        .saturating_add(dec.trailer_charge() as u64);
                    if buffered > accounted {
                        let ok = body_lease
                            .get_or_insert_with(|| {
                                hj_core::budget::BodyBufferLease::new(state.body_budget.clone())
                            })
                            .reserve(buffered - accounted);
                        if !ok {
                            tracing::debug!(%ctx.peer, "uring h1: body buffer budget exhausted");
                            release_refused_body(&mut body_lease, &mut acc);
                            dec.body = Vec::new();
                            end.set(H1ConnEnd::Overload);
                            write_status_close(
                                &mut stream,
                                &mut response_buffers.send_slot,
                                503,
                                "Service Unavailable",
                                &shutdown,
                            )
                            .await;
                            return;
                        }
                        accounted = buffered;
                    }
                    match step {
                        ChunkStep::Done(end) => break end,
                        ChunkStep::Bad if dec.trailers_too_large => {
                            release_refused_body(&mut body_lease, &mut acc);
                            dec.body = Vec::new();
                            dec.trailers = None;
                            end.set(H1ConnEnd::Refused);
                            write_status_close(
                                &mut stream,
                                &mut response_buffers.send_slot,
                                431,
                                "Request Header Fields Too Large",
                                &shutdown,
                            )
                            .await;
                            return;
                        }
                        ChunkStep::Bad if dec.too_large => {
                            release_refused_body(&mut body_lease, &mut acc);
                            dec.body = Vec::new();
                            end.set(H1ConnEnd::Refused);
                            write_status_close(
                                &mut stream,
                                &mut response_buffers.send_slot,
                                413,
                                "Payload Too Large",
                                &shutdown,
                            )
                            .await;
                            return;
                        }
                        ChunkStep::Bad => {
                            release_refused_body(&mut body_lease, &mut acc);
                            dec.body = Vec::new();
                            end.set(H1ConnEnd::Refused);
                            write_status_close(
                                &mut stream,
                                &mut response_buffers.send_slot,
                                400,
                                "Bad Request",
                                &shutdown,
                            )
                            .await;
                            return;
                        }
                        ChunkStep::NeedMore => {
                            let dl = body_deadline.get_or_insert_with(|| {
                                H1BodyDeadline::start(
                                    header_read_timeout,
                                    request_body_ceiling,
                                    acc.len(),
                                )
                            });
                            match read_before_deadline(
                                &mut stream,
                                dl.as_ref().map(|d| d.deadline),
                                &mut read_scratch,
                            )
                            .await
                            {
                                Ok(n) if n > 0 => {
                                    acc.extend_from_slice(&read_scratch[..n]);
                                    if let Some(deadline) = dl.as_mut() {
                                        deadline.received(acc.len());
                                    }
                                }
                                Ok(_) => {
                                    end.set(H1ConnEnd::Truncated);
                                    return;
                                }
                                Err(e) if e.kind() == io::ErrorKind::TimedOut => {
                                    end.set(H1ConnEnd::RequestTimeout);
                                    return;
                                }
                                Err(_) => {
                                    end.set(H1ConnEnd::IoError);
                                    return;
                                }
                            }
                        }
                    }
                };
                let bb = std::mem::take(&mut dec.body);
                let metadata = dec.trailer_charge() as u64;
                request_trailers = dec.trailers.take();
                if metadata != 0 {
                    trailer_lease = body_lease
                        .as_mut()
                        .and_then(|lease| lease.split_off(metadata));
                    if trailer_lease.is_none() {
                        write_status_close(
                            &mut stream,
                            &mut response_buffers.send_slot,
                            503,
                            "Service Unavailable",
                            &shutdown,
                        )
                        .await;
                        return;
                    }
                }
                acc.drain(..end);
                release_intake_capacity(&mut acc);
                // Right-size the lease: the raw chunk framing drained above was charged
                // alongside the decoded body, but only the decoded copy (`bb`) lives on
                // (any pipelined bytes beyond `end` are re-charged by their own request).
                let excess = accounted
                    .saturating_sub(bb.len() as u64)
                    .saturating_sub(metadata);
                if excess > 0 {
                    if let Some(lease) = body_lease.as_mut() {
                        lease.release(excess);
                    }
                }
                // Transfer-Encoding was stripped; hand the backend an explicit length so
                // CONTENT_LENGTH/$_SERVER and LSAPI framing are correct.
                // classify_framing already rejected TE+CL, so no CL exists to shadow.
                if let Ok(v) = http::HeaderValue::from_str(&bb.len().to_string()) {
                    headers.insert(http::header::CONTENT_LENGTH, v);
                }
                bb
            }
        };

        let mut buffered_upload = None;
        let (decode_tried, body_bytes) = if body_bytes.is_empty()
            && body_lease.is_none()
            && !headers.contains_key(http::header::CONTENT_ENCODING)
        {
            (false, bytes::Bytes::new())
        } else if !state.fastcgi.is_empty()
            && !body_bytes.is_empty()
            && request_trailers.is_none()
            && !headers.contains_key(http::header::CONTENT_ENCODING)
            && !headers
                .get_all(http::header::CONTENT_TYPE)
                .iter()
                .any(|field| {
                    field
                        .as_bytes()
                        .trim_ascii_start()
                        .get(..10)
                        .is_some_and(|s| s.eq_ignore_ascii_case(b"multipart/"))
                })
            && let Some(lease) = body_lease.take()
        {
            let (bytes, proof) = hj_core::upload::BufferedUpload::finish(lease, body_bytes);
            buffered_upload = Some(proof);
            (false, bytes)
        } else {
            let decode_tried = request_body::finish_body_decodes(
                &headers,
                &body_bytes,
                state.request_decompression,
            );
            match request_body::finish_body(
                &mut headers,
                body_bytes,
                body_lease,
                &state.body_budget,
                max_body,
                state.request_decompression,
            )
            .await
            {
                Ok(bytes) => (decode_tried, bytes),
                Err(status) => {
                    end.set(H1ConnEnd::Refused);
                    write_status_close(
                        &mut stream,
                        &mut response_buffers.send_slot,
                        status.as_u16(),
                        status.canonical_reason().unwrap_or("Bad Request"),
                        &shutdown,
                    )
                    .await;
                    return;
                }
            }
        };
        let body: hj_core::IncomingBody = if body_bytes.is_empty() {
            hj_core::empty_incoming()
        } else {
            use http_body_util::BodyExt;
            http_body_util::Full::new(body_bytes)
                .map_err(|n| match n {})
                .boxed()
        };
        let trailer_names = request_trailers
            .as_ref()
            .map(|trailers| trailers.keys().cloned().collect());
        let body = match request_trailers {
            Some(trailers) => {
                hj_core::body::with_leased_incoming_trailers(body, *trailers, trailer_lease)
            }
            None => body,
        };
        // (#277) Direct construction — the Method/Uri/HeaderMap were fully
        // validated + materialized ONCE at intake (an httparse-accepted-but-
        // Uri-rejected target answered 400+close there, preserving #233), so
        // the builder's per-header revalidation loop and its late error path
        // have nothing left to do.
        let mut req = http::Request::new(body);
        *req.method_mut() = method.clone();
        *req.uri_mut() = uri;
        *req.version_mut() = http::Version::HTTP_11;
        *req.headers_mut() = headers;
        if let Some(upload) = buffered_upload {
            req.extensions_mut().insert(upload);
        }
        if let Some(names) = trailer_names {
            req.extensions_mut()
                .insert(hj_core::body::RequestTrailers(names));
        }
        if decode_tried {
            req.extensions_mut().insert(request_body::DecodeTried);
        }
        if http10 {
            req.extensions_mut().insert(hj_core::Http10Request);
            // RFC 9110 §7.8: a server MUST ignore Upgrade in an HTTP/1.0 request, and a
            // 101 would be a 1xx the client must never see (§15.2). Dropping the field
            // keeps the pipeline and any proxied upstream from attempting the switch.
            req.headers_mut().remove(http::header::UPGRADE);
        }
        let mut upgrade_ready = None;
        if !http10 && has_upgrade && hj_proxy::is_websocket_upgrade(req.headers()) {
            let (upgrade, ready) = bridge::UringUpgradeRequest::channel();
            req.extensions_mut().insert(upgrade);
            upgrade_ready = Some(ready);
        }
        #[cfg(feature = "otel")]
        let mut trace = core.trace_request(&state, &ctx, &mut req);
        let dispatch = core.dispatch_h1(
            &state,
            &ctx,
            req,
            upgrade_ready.is_some(),
            skip_memo_probe,
            (retain_head && keep_alive).then_some(&mut head_cache),
        );
        #[cfg(feature = "otel")]
        let response = match &trace {
            Some(trace) => crate::otel::in_context(trace.context(), dispatch).await,
            None => dispatch.await,
        };
        #[cfg(not(feature = "otel"))]
        let response = dispatch.await;
        let Some(resp) = response else {
            // The pipeline's runtime is gone: the server is going down.
            end.set(H1ConnEnd::Shutdown);
            return;
        };
        #[cfg(feature = "otel")]
        if let Some(trace) = &trace {
            trace.response_head(resp.status);
        }
        if resp.status == http::StatusCode::SWITCHING_PROTOCOLS {
            let Some(mut ready) = upgrade_ready else {
                end.set(H1ConnEnd::Other);
                write_status_close(
                    &mut stream,
                    &mut response_buffers.send_slot,
                    502,
                    "Bad Gateway",
                    &shutdown,
                )
                .await;
                return;
            };
            let Some(upgrade) = ready.recv().await else {
                end.set(H1ConnEnd::Other);
                write_status_close(
                    &mut stream,
                    &mut response_buffers.send_slot,
                    502,
                    "Bad Gateway",
                    &shutdown,
                )
                .await;
                return;
            };
            let head = serialize_h1_upgrade_response(resp.status, &resp.headers);
            let (written, _) = stream.write_all(head).await;
            if written.is_err() {
                end.set(H1ConnEnd::IoError);
                return;
            }
            #[cfg(feature = "otel")]
            if let Some(trace) = trace.take() {
                trace.finish("upgraded");
            }
            end.set(H1ConnEnd::Upgrade);
            relay_h1_upgrade(stream, std::mem::take(&mut acc), upgrade, &shutdown).await;
            return;
        }
        let is_head = method == http::Method::HEAD;
        // Full → paced 64 KiB slices when a rate is configured, else one vectored
        // head/body write; Stream → head then drained (paced) chunks. A context
        // bandwidthLimit wins over the connection-wide tuning rate.
        let want_rate = resp.bw_rate.unwrap_or(default_bw_rate);
        if throttle.as_ref().is_none_or(|t| t.rate_bps() != want_rate) {
            throttle = hj_http::BandwidthThrottle::new(want_rate);
        }
        // H1's GOAWAY: a response finished during the drain tells the client not to reuse
        // the connection we are about to close.
        if keep_alive && shutdown.is_cancelled() {
            keep_alive = false;
        }
        let write_sample = state
            .telemetry
            .shard()
            .phase_h1_write
            .sample()
            .then(std::time::Instant::now);
        let outcome = write_h1_response_reusing_with_close(
            &mut stream,
            resp,
            is_head,
            keep_alive,
            http10,
            !keep_alive && acc.is_empty(),
            &mut throttle,
            sendfile_fd,
            header_read_timeout,
            &shutdown,
            &mut response_buffers,
        )
        .await;
        if let Some(t0) = write_sample {
            state.telemetry.shard().phase_h1_write.record(t0.elapsed());
        }
        #[cfg(feature = "otel")]
        if let Some(trace) = trace.take() {
            trace.finish(if outcome.failed { "error" } else { "complete" });
        }
        if outcome.close {
            end.set(if outcome.failed {
                H1ConnEnd::IoError
            } else if client_close {
                H1ConnEnd::ClientClose
            } else if keepalive_cap {
                H1ConnEnd::KeepaliveCap
            } else if shutdown.is_cancelled() {
                H1ConnEnd::Shutdown
            } else {
                H1ConnEnd::ResponseClose
            });
            close_after_response(
                &mut stream,
                &outcome,
                acc.is_empty(),
                &shutdown,
                &mut SendProgress::with_slot(header_read_timeout, &mut response_buffers.send_slot),
            )
            .await;
            return;
        }
    }
}

const H1_HEAD_CACHE_SLOTS: usize = 4;

type WarmHead<'a> = (
    usize,
    &'a http::Method,
    &'a http::Uri,
    &'a http::HeaderMap,
    &'a mut Option<crate::pipeline::H1MemoHint>,
);

/// 4-slot per-connection keep-alive request-head cache: allows clients
/// alternating up to 4 URLs on one keep-alive connection to stay on the
/// zero-parse `H1MemoHint` fast path without thrashing.
struct H1RequestHeadCache {
    last_hashes: [u64; H1_HEAD_CACHE_SLOTS],
    last_hash_next: usize,
    entries: [Option<Box<H1RequestHeadEntry>>; H1_HEAD_CACHE_SLOTS],
    active: usize,
    next_evict: usize,
    related: h1_paths::Related,
}

impl Default for H1RequestHeadCache {
    fn default() -> Self {
        Self {
            last_hashes: [0; H1_HEAD_CACHE_SLOTS],
            last_hash_next: 0,
            entries: [const { None }; H1_HEAD_CACHE_SLOTS],
            active: 0,
            next_evict: 0,
            related: h1_paths::Related::default(),
        }
    }
}

struct H1RequestHeadEntry {
    wire: Box<[u8]>,
    parsed: Option<(http::Method, http::Uri, http::HeaderMap)>,
    memo: Option<crate::pipeline::H1MemoHint>,
}

impl Drop for H1RequestHeadCache {
    fn drop(&mut self) {
        for slot in &mut self.entries {
            if let Some(entry) = slot.as_deref_mut()
                && entry.memo.is_some()
            {
                crate::pipeline::flush_h1_memo_hint(&entry.memo);
            }
        }
    }
}

impl H1RequestHeadCache {
    #[inline]
    fn has_pipelined_after_active(&self, input: &[u8], max_head: usize) -> bool {
        if let Some(entry) = self.entries[self.active].as_deref() {
            let len = entry.wire.len();
            len < input.len() && len <= max_head && entry.memo.is_some()
        } else {
            false
        }
    }

    fn borrow_warm_memo(&mut self, input: &[u8], max_head: usize) -> Option<WarmHead<'_>> {
        // Fast path: check active slot directly before scanning remaining slots.
        let active = self.active;
        let idx = if let Some(entry) = self.entries[active].as_deref()
            && entry.wire.len() <= max_head
            && entry.memo.is_some()
            && input.starts_with(&entry.wire)
            && entry
                .parsed
                .as_ref()
                .is_some_and(|(m, _, _)| *m == http::Method::GET)
        {
            active
        } else if let Some(shared) = self.related.lookup(input, max_head) {
            return Some(shared);
        } else {
            let mut matched = None;
            for offset in 1..H1_HEAD_CACHE_SLOTS {
                let idx = (active + offset) & (H1_HEAD_CACHE_SLOTS - 1);
                if let Some(entry) = self.entries[idx].as_deref()
                    && entry.wire.len() <= max_head
                    && entry.memo.is_some()
                    && input.starts_with(&entry.wire)
                    && entry
                        .parsed
                        .as_ref()
                        .is_some_and(|(m, _, _)| *m == http::Method::GET)
                {
                    matched = Some(idx);
                    break;
                }
            }
            let idx = matched?;
            self.active = idx;
            idx
        };
        let entry = self.entries[idx].as_deref_mut()?;
        let wire_len = entry.wire.len();
        let (method, uri, headers) = entry.parsed.as_ref()?;
        Some((wire_len, method, uri, headers, &mut entry.memo))
    }

    fn take(&mut self, input: &[u8], max_head: usize) -> Option<ParsedReq> {
        let active = self.active;
        let idx = if let Some(entry) = self.entries[active].as_deref()
            && entry.wire.len() <= max_head
            && entry.parsed.is_some()
            && input.starts_with(&entry.wire)
        {
            active
        } else {
            let mut matched = None;
            for offset in 1..H1_HEAD_CACHE_SLOTS {
                let idx = (active + offset) & (H1_HEAD_CACHE_SLOTS - 1);
                if let Some(entry) = self.entries[idx].as_deref()
                    && entry.wire.len() <= max_head
                    && entry.parsed.is_some()
                    && input.starts_with(&entry.wire)
                {
                    matched = Some(idx);
                    break;
                }
            }
            let idx = matched?;
            self.active = idx;
            idx
        };
        let entry = self.entries[idx].as_deref_mut()?;
        let wire_len = entry.wire.len();
        let (method, uri, headers) = entry.parsed.take()?;
        Some(ParsedReq::Done {
            method,
            uri,
            headers,
            head_len: wire_len,
            framing: BodyFraming::Length(0),
            keep_alive: true,
            expect_continue: false,
            http10: false,
            has_upgrade: false,
        })
    }

    fn prepare(&mut self, wire: &[u8]) -> (bool, Option<crate::pipeline::H1MemoHint>) {
        for offset in 0..H1_HEAD_CACHE_SLOTS {
            let idx = (self.active + offset) & (H1_HEAD_CACHE_SLOTS - 1);
            if let Some(entry) = self.entries[idx].as_deref()
                && entry.wire.as_ref() == wire
            {
                self.active = idx;
                return (true, None);
            }
        }
        use std::hash::Hasher;
        let mut hasher = rustc_hash::FxHasher::default();
        hasher.write(wire);
        let hash = hasher.finish() | 1;
        let repeated = self.last_hashes.contains(&hash);
        if !repeated {
            let hidx = self.last_hash_next & (H1_HEAD_CACHE_SLOTS - 1);
            self.last_hash_next = self.last_hash_next.wrapping_add(1);
            self.last_hashes[hidx] = hash;
        }
        let mut displaced = None;
        if repeated {
            let idx = self
                .entries
                .iter()
                .position(Option::is_none)
                .unwrap_or_else(|| {
                    let i = self.next_evict & (H1_HEAD_CACHE_SLOTS - 1);
                    self.next_evict = self.next_evict.wrapping_add(1);
                    i
                });
            displaced = self.entries[idx].take().and_then(|e| e.memo);
            self.entries[idx] = Some(Box::new(H1RequestHeadEntry {
                wire: wire.into(),
                parsed: None,
                memo: None,
            }));
            self.active = idx;
        }
        (repeated, displaced)
    }

    fn memo_slot_mut(&mut self) -> Option<&mut Option<crate::pipeline::H1MemoHint>> {
        self.entries[self.active]
            .as_deref_mut()
            .map(|entry| &mut entry.memo)
    }

    fn store(&mut self, request: hj_core::Request) {
        if let Some(entry) = self.entries[self.active].as_deref_mut() {
            let parts = request.into_parts().0;
            entry.parsed = Some((parts.method, parts.uri, parts.headers));
        }
    }

    fn store_parts(&mut self, method: http::Method, uri: http::Uri, headers: http::HeaderMap) {
        if let Some(entry) = self.entries[self.active].as_deref_mut() {
            entry.parsed = Some((method, uri, headers));
        }
    }
}

enum ParsedReq {
    Done {
        method: http::Method,
        uri: http::Uri,
        headers: http::HeaderMap,
        head_len: usize,
        framing: BodyFraming,
        keep_alive: bool,
        expect_continue: bool,
        /// The request line said HTTP/1.0: no 1xx interim responses and no
        /// Transfer-Encoding may be sent back (RFC 9110 §15.2, RFC 9112 §6.1).
        http10: bool,
        /// Request carried an `Upgrade` header (gates `is_websocket_upgrade`).
        has_upgrade: bool,
    },
    Partial,
    Bad,
    /// CONNECT: refused before dispatch (no tunneling).
    MethodNotAllowed,
    /// Configured byte cap or `MAX_REQUEST_HEADERS` field slots exceeded — answer 431.
    HeadersTooLarge,
}

/// (#277) Materialize a completed `httparse::Request` head ONCE into typed
/// `Method`/`Uri`/`HeaderMap` plus the framing/keep-alive/expect decisions.
/// The old intake built method/path Strings and a `Vec<(HeaderName,
/// HeaderValue)>`, then re-inserted every header through `Request::builder`
/// (which re-validated each name/value and re-parsed the URI); this builds the
/// pre-sized map and parses the URI a single time. An httparse-accepted-but-
/// `http::Uri`-rejected target returns `Bad` here (answered 400+close), exactly
/// as the builder's late URI error did (#233); dup-Host and TE/CL smuggling
/// shapes still resolve to `BodyFraming::Reject` via the unchanged
/// `classify_framing`. Pure over the parsed head so it can be tested directly.
fn materialize_head(req: &httparse::Request<'_, '_>, head_len: usize) -> ParsedReq {
    let method = match http::Method::from_bytes(req.method.unwrap_or("GET").as_bytes()) {
        Ok(m) => m,
        Err(_) => return ParsedReq::Bad,
    };
    if method == http::Method::CONNECT {
        return ParsedReq::MethodNotAllowed;
    }
    let raw_target = req.path.unwrap_or("/");
    // http::Uri silently drops a fragment; h2/h3 reject one, so H1 must too.
    if raw_target.contains('#') {
        return ParsedReq::Bad;
    }
    let Some((uri, target_authority)) = raw_target
        .parse::<http::Uri>()
        .ok()
        .and_then(|uri| request_target(&method, raw_target, uri))
    else {
        return ParsedReq::Bad;
    };
    let mut host_value: Option<&[u8]> = None;
    let mut hdr_map = http::HeaderMap::with_capacity(req.headers.len());
    let mut cl_inline: [&[u8]; 2] = [&[], &[]];
    let mut cl_inline_len = 0usize;
    let mut cl_overflow: Vec<&[u8]> = Vec::new();
    let mut chunked = false;
    let mut te_other = false;
    let mut host_count = 0usize;
    let mut cookie_count = 0usize;
    let mut conn_close = req.version == Some(0);
    // RFC 9112 §9.6: once any `close` option is present the connection closes, whatever
    // else the Connection field(s) carry.
    let mut close_option = false;
    // RFC 7231 §5.1.1: honor `Expect: 100-continue` (HTTP/1.1 only) by
    // sending an interim 100 before reading the body, so a client that
    // withholds the body pending it isn't stalled to the header timeout.
    let mut expect_continue = false;
    let mut has_upgrade = false;
    for h in req.headers.iter() {
        let Ok(n) = http::HeaderName::from_bytes(h.name.as_bytes()) else {
            continue;
        };
        if n == http::header::EXPECT {
            expect_continue = req.version == Some(1) && expect_is_100_continue(h.value);
        } else if n == http::header::UPGRADE {
            has_upgrade = true;
        } else if n == http::header::CONTENT_LENGTH {
            if let Some(slot) = cl_inline.get_mut(cl_inline_len) {
                *slot = h.value;
                cl_inline_len += 1;
            } else {
                cl_overflow.push(h.value);
            }
        } else if n == http::header::TRANSFER_ENCODING {
            // We frame the body ourselves; Transfer-Encoding is hop-by-hop and
            // is never forwarded downstream. Only a lone `chunked` is framable
            // here — any other coding (or a non-final/compound TE) we cannot
            // length-frame, so flag it for rejection rather than guess.
            if te_is_chunked(h.value) && !chunked {
                chunked = true;
            } else {
                te_other = true;
            }
            continue;
        } else if n == http::header::HOST {
            host_count += 1;
            host_value.get_or_insert(h.value);
        } else if n == http::header::CONNECTION {
            // RFC 7230 §6.1: Connection is a comma-separated token list
            // (e.g. `close, Upgrade`). Match each token, not the whole
            // value — a whole-value compare misses `close` in a multi-token
            // header and mis-frames keep-alive.
            for tok in h.value.split(|&b| b == b',') {
                let tok = tok.trim_ascii();
                if tok.eq_ignore_ascii_case(b"close") {
                    close_option = true;
                    conn_close = true;
                } else if tok.eq_ignore_ascii_case(b"keep-alive") && !close_option {
                    conn_close = false;
                }
            }
        }
        if let Ok(v) = http::HeaderValue::from_bytes(h.value) {
            // Identical duplicate CL lines (the only duplicates the framing
            // check accepts) are forwarded as ONE so a lenient upstream cannot
            // re-parse two lines differently; conflicting duplicates are
            // rejected by the framing check regardless of what lands here.
            if n == http::header::CONTENT_LENGTH
                && hdr_map.contains_key(http::header::CONTENT_LENGTH)
            {
                continue;
            }
            if n == http::header::COOKIE {
                cookie_count += 1;
            }
            hdr_map.append(n, v);
        }
    }
    // One Cookie view for every consumer, as on H2/H3: lsphp builds `$_COOKIE` from a
    // last-wins header slot, while the cache key would parse a joined view (#671).
    if cookie_count > 1 {
        hj_core::coalesce_cookie_crumbs(&mut hdr_map);
    }
    // RFC 7230 §3.3.3: reject smuggling-prone framing — both TE and CL present,
    // a non-chunked/compound TE, a non-numeric/overflowing CL, or conflicting
    // duplicate CL values. (A malformed/duplicate CL silently coerced to a length
    // would frame the body short and leak the trailing bytes as the next request.)
    // Decided by `codec::classify_framing` so the served path and the fuzzers agree.
    if let Some(authority) = &target_authority {
        // RFC 9112 §3.2.2: an absolute-form target's authority replaces any Host, so
        // routing, cache keys and backends all see the one authority.
        match http::HeaderValue::from_str(authority) {
            Ok(value) => {
                hdr_map.insert(http::header::HOST, value);
            }
            Err(_) => return ParsedReq::Bad,
        }
    } else {
        match host_value {
            Some(value) => {
                if !std::str::from_utf8(value).is_ok_and(hj_core::valid_http_authority) {
                    return ParsedReq::Bad;
                }
            }
            // RFC 9112 §3.2: an HTTP/1.1 request without Host is malformed.
            None if req.version == Some(1) => return ParsedReq::Bad,
            None => {}
        }
    }
    let framing = if host_count > 1 {
        // RFC 9112 §3.2: a request with multiple Host lines is malformed
        // (MUST reject or replace). Routing, foreign-host protection and
        // cache keys read only the first while hj-proxy forwards BOTH —
        // so reject rather than forward the ambiguity.
        BodyFraming::Reject
    } else if req.version == Some(0) && (chunked || te_other) {
        // RFC 9112 §6.1: Transfer-Encoding in an HTTP/1.0 message means faulty framing
        // (a 1.0 intermediary would not have decoded it), so never decode-and-reuse (#669).
        BodyFraming::Reject
    } else {
        let cl_iter = cl_inline
            .get(..cl_inline_len)
            .unwrap_or(&[])
            .iter()
            .copied()
            .chain(cl_overflow.iter().copied());
        classify_framing(cl_iter, chunked, te_other)
    };
    ParsedReq::Done {
        method,
        uri,
        headers: hdr_map,
        head_len,
        framing,
        keep_alive: !conn_close,
        expect_continue,
        http10: req.version == Some(0),
        has_upgrade,
    }
}

/// RFC 9112 §3.2 request-target forms for an origin server. Returns the origin-form URI
/// and, for absolute-form, the authority that replaces Host. Authority-form (CONNECT
/// only) and asterisk-form outside OPTIONS are refused.
fn request_target(
    method: &http::Method,
    raw: &str,
    uri: http::Uri,
) -> Option<(http::Uri, Option<String>)> {
    if raw == "*" {
        return (method == http::Method::OPTIONS).then_some((uri, None));
    }
    // A network-path target (`//host/path`) parses as a path with no authority, so it would
    // reach rewrite, cache keys and scripts verbatim (#587); HTTP/3 already refuses it.
    if is_network_path(raw) {
        return None;
    }
    if raw.starts_with('/') {
        return (uri.scheme().is_none() && uri.authority().is_none()).then_some((uri, None));
    }
    let scheme = uri.scheme_str()?;
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return None;
    }
    let authority = uri.authority()?.as_str().to_owned();
    if !hj_core::valid_http_authority(&authority) {
        return None;
    }
    let path = if uri.path().is_empty() {
        "/"
    } else {
        uri.path()
    };
    if is_network_path(path) {
        return None;
    }
    let origin = match uri.query() {
        Some(query) => format!("{path}?{query}"),
        None => path.to_owned(),
    };
    Some((origin.parse().ok()?, Some(authority)))
}

/// `//host` and `/\host`: browsers read both as a reference to another host when a
/// script echoes the target into a `Location`.
fn is_network_path(path: &str) -> bool {
    path.starts_with("//") || path.starts_with("/\\")
}

#[cfg(test)]
mod request_target_tests {
    use super::*;

    fn target(raw: &str) -> Option<(http::Uri, Option<String>)> {
        let uri = raw.parse().ok()?;
        request_target(&http::Method::GET, raw, uri)
    }

    /// Regression (#587, HTTP/1 half): a network-path target carries its own authority but
    /// `http::Uri` reports none, so it must be refused instead of dispatched as a path.
    #[test]
    fn network_path_target_is_refused() {
        for raw in [
            "//evil.example/x",
            "//evil.example",
            "///x",
            "/\\evil.example/x",
        ] {
            assert!(target(raw).is_none(), "{raw} must be refused");
        }
    }

    #[test]
    fn absolute_target_with_a_network_path_is_refused() {
        assert!(target("http://example.test//evil.example/x").is_none());
        assert!(target("https://example.test//evil.example/x?q=1").is_none());
        assert!(target("http://example.test///x").is_none());
    }

    #[test]
    fn origin_absolute_and_inner_double_slash_targets_are_accepted() {
        let (uri, authority) = target("/a//b?q").expect("inner double slash is a path");
        assert_eq!(uri.path(), "/a//b");
        assert_eq!(uri.query(), Some("q"));
        assert!(authority.is_none());
        let (uri, authority) = target("http://good.example/x").expect("absolute-form is accepted");
        assert_eq!(uri.path(), "/x");
        assert_eq!(authority.as_deref(), Some("good.example"));
        assert!(target("*").is_none(), "asterisk-form is OPTIONS only");
    }
}

// The pure request-framing primitives (`BodyFraming`, `classify_framing`,
// `ChunkedDecoder`, `te_is_chunked`, `resolve_content_length`, `parse_chunk_size`)
// live in `codec.rs` — synchronous and fuzz-reachable via the crate `lib.rs`. Imported above.

/// A refused request's buffered body and its budget reservation are released before the
/// lingering close, which can outlive the refusal by seconds while it discards input.
fn release_refused_body(lease: &mut Option<hj_core::budget::BodyBufferLease>, acc: &mut Vec<u8>) {
    lease.take();
    *acc = Vec::new();
}

/// How long a refusal waits for room behind earlier responses the client left unread.
#[cfg(not(test))]
const REFUSAL_SEND_WINDOW: std::time::Duration = std::time::Duration::from_secs(60);
#[cfg(test)]
const REFUSAL_SEND_WINDOW: std::time::Duration = std::time::Duration::from_millis(400);

/// Write a minimal status line + `Connection: close` and close the connection with a
/// lingering close: these refusals usually leave request bytes unread (#1036).
/// Used to refuse a smuggling-prone / unframable request without dispatching it.
async fn write_status_close<S>(
    stream: &mut S,
    slot: &mut write_watch::Slot,
    status: u16,
    reason: &str,
    shutdown: &CancellationToken,
) where
    S: AsyncReadRent + AsyncWriteRent,
{
    let head =
        format!("HTTP/1.1 {status} {reason}\r\nconnection: close\r\ncontent-length: 0\r\n\r\n");
    let mut progress = SendProgress::with_slot(Some(REFUSAL_SEND_WINDOW), slot);
    if progress.write_all(stream, head.into_bytes()).await.is_err() {
        return;
    }
    lingering_close(stream, shutdown, &mut progress).await;
}

/// An `Expect` header value requests `100-continue` (token, case-insensitive, OWS-trimmed).
fn expect_is_100_continue(value: &[u8]) -> bool {
    value.trim_ascii().eq_ignore_ascii_case(b"100-continue")
}

/// Write an interim `100 Continue` (RFC 7231 §5.1.1) without closing — the body read
/// and final response follow on the same connection.
const H1_CONTINUE: &[u8] = b"HTTP/1.1 100 Continue\r\n\r\n";
async fn write_continue<S>(stream: &mut S) -> io::Result<()>
where
    S: AsyncWriteRent,
{
    stream.write_all(H1_CONTINUE.to_vec()).await.0.map(|_| ())
}

/// Hop-by-hop response headers the io_uring H1 writer manages itself and must NOT
/// forward verbatim from a backend (RFC 7230 §6.1 + the framing headers we re-emit).
/// `HeaderName::as_str()` is always lowercase.
fn is_hop_by_hop_response(n: &http::HeaderName) -> bool {
    matches!(
        n.as_str(),
        "connection"
            | "keep-alive"
            | "transfer-encoding"
            | "upgrade"
            | "te"
            | "trailer"
            | "proxy-connection"
            | "proxy-authenticate"
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum H1ResponseFraming {
    ContentLength(u64),
    Chunked,
    None,
}

fn declared_response_length(headers: &http::HeaderMap) -> Option<u64> {
    let mut declared = None;
    for value in headers.get_all(http::header::CONTENT_LENGTH) {
        let parsed = value.to_str().ok()?.trim().parse::<u64>().ok()?;
        if declared.is_some_and(|prior| prior != parsed) {
            return None;
        }
        declared = Some(parsed);
    }
    declared
}

fn h1_response_framing(
    status: http::StatusCode,
    headers: &http::HeaderMap,
    known_len: Option<u64>,
    is_head: bool,
) -> H1ResponseFraming {
    if status.is_informational() || status == http::StatusCode::NO_CONTENT {
        return H1ResponseFraming::None;
    }
    if status == http::StatusCode::RESET_CONTENT {
        return H1ResponseFraming::ContentLength(0);
    }
    // RFC 9110 §8.6: a 304/HEAD Content-Length must equal the 200's length, so
    // only a handler-declared length (or a real HEAD body) may be advertised.
    if status == http::StatusCode::NOT_MODIFIED {
        return declared_response_length(headers)
            .map_or(H1ResponseFraming::None, H1ResponseFraming::ContentLength);
    }
    if is_head {
        return declared_response_length(headers)
            .or(known_len)
            .map_or(H1ResponseFraming::None, H1ResponseFraming::ContentLength);
    }
    known_len.map_or(H1ResponseFraming::Chunked, H1ResponseFraming::ContentLength)
}

/// Serialize an HTTP/1.1 response head. Buffered response bodies are written separately with
/// `writev`, so a large `Bytes` body is not copied into a head-plus-body allocation. Header
/// values are written as raw bytes (a non-visible-ASCII value is valid in an `HeaderValue` and
/// must not be silently dropped). Hop-by-hop + the backend's own content-length are stripped;
/// the transport emits status-appropriate framing itself.
/// Decimal digits appended in place — the per-response head serializer used to pay two
/// `format!` heap temporaries for exactly these numbers.
#[inline]
fn push_u64_decimal(out: &mut Vec<u8>, v: u64) {
    let mut tmp = [0u8; 20];
    let mut i = tmp.len();
    let mut v = v;
    loop {
        i -= 1;
        tmp[i] = b'0' + (v % 10) as u8;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    out.extend_from_slice(&tmp[i..]);
}

/// Lowercase hex digits appended in place (chunked-transfer size prefixes).
#[inline]
fn push_u64_hex(out: &mut Vec<u8>, v: u64) {
    let mut tmp = [0u8; 16];
    let mut i = tmp.len();
    let mut v = v;
    loop {
        i -= 1;
        tmp[i] = b"0123456789abcdef"[(v & 0xF) as usize];
        v >>= 4;
        if v == 0 {
            break;
        }
    }
    out.extend_from_slice(&tmp[i..]);
}

/// Status line bytes ("HTTP/1.1 <code> <reason>\r\n") appended without format! temporaries.
#[inline]
fn push_h1_status_line(out: &mut Vec<u8>, status: http::StatusCode, reason: &str) {
    if status == http::StatusCode::OK {
        out.extend_from_slice(b"HTTP/1.1 200 OK\r\n");
        return;
    }
    if status == http::StatusCode::NOT_MODIFIED {
        out.extend_from_slice(b"HTTP/1.1 304 Not Modified\r\n");
        return;
    }
    if status == http::StatusCode::NOT_FOUND {
        out.extend_from_slice(b"HTTP/1.1 404 Not Found\r\n");
        return;
    }
    out.extend_from_slice(b"HTTP/1.1 ");
    push_u64_decimal(out, status.as_u16() as u64);
    out.push(b' ');
    out.extend_from_slice(reason.as_bytes());
    out.extend_from_slice(b"\r\n");
}

/// Status line plus the framing and connection lines an H1 head adds beyond the
/// response's own headers (a 20-digit content-length at most).
const H1_HEAD_FIXED_BYTES: usize = 128;

/// One exactly sized head buffer: growing from a fixed guess reallocated a large header
/// set (1.6 KiB on the forum) through three size classes per response, and under
/// `MIMALLOC_PURGE_DELAY=0` those sparsely used classes re-faulted their pages.
fn h1_head_capacity(headers: &http::HeaderMap) -> usize {
    H1_HEAD_FIXED_BYTES
        + headers
            .iter()
            .map(|(n, v)| n.as_str().len() + v.len() + 4)
            .sum::<usize>()
}

pub(crate) fn serialize_h1_response_head(
    status: http::StatusCode,
    headers: &http::HeaderMap,
    body_len: usize,
    is_head: bool,
    keep_alive: bool,
) -> Vec<u8> {
    let mut out = Vec::new();
    serialize_h1_response_head_into(&mut out, status, headers, body_len, is_head, keep_alive);
    out
}

fn serialize_h1_response_head_into(
    out: &mut Vec<u8>,
    status: http::StatusCode,
    headers: &http::HeaderMap,
    body_len: usize,
    is_head: bool,
    keep_alive: bool,
) {
    out.clear();
    append_h1_response_head_into(out, status, headers, body_len, is_head, keep_alive);
}

fn append_h1_response_head_into(
    out: &mut Vec<u8>,
    status: http::StatusCode,
    headers: &http::HeaderMap,
    body_len: usize,
    is_head: bool,
    keep_alive: bool,
) {
    // An empty buffered HEAD body is the handler dropping the payload, not a
    // zero-length representation.
    let known_len = (!is_head || body_len > 0).then_some(body_len as u64);
    let framing = h1_response_framing(status, headers, known_len, is_head);
    append_h1_head_framed(out, status, headers, framing, keep_alive);
}

fn append_h1_head_framed(
    out: &mut Vec<u8>,
    status: http::StatusCode,
    headers: &http::HeaderMap,
    framing: H1ResponseFraming,
    keep_alive: bool,
) {
    let heuristic = H1_HEAD_FIXED_BYTES + headers.len() * 64;
    if out.capacity() - out.len() < heuristic {
        out.reserve(h1_head_capacity(headers));
    }
    let reason = status.canonical_reason().unwrap_or("");
    push_h1_status_line(out, status, reason);
    for (n, v) in headers.iter() {
        if n == http::header::CONTENT_LENGTH || is_hop_by_hop_response(n) {
            continue;
        }
        out.extend_from_slice(n.as_str().as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(v.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    match framing {
        H1ResponseFraming::ContentLength(n) => {
            out.extend_from_slice(b"content-length: ");
            push_u64_decimal(out, n);
            out.extend_from_slice(b"\r\n");
        }
        H1ResponseFraming::Chunked => out.extend_from_slice(b"transfer-encoding: chunked\r\n"),
        H1ResponseFraming::None => {}
    }
    out.extend_from_slice(if keep_alive {
        b"connection: keep-alive\r\n\r\n"
    } else {
        b"connection: close\r\n\r\n"
    });
}

fn serialize_h1_upgrade_response(status: http::StatusCode, headers: &http::HeaderMap) -> Vec<u8> {
    let reason = status.canonical_reason().unwrap_or("");
    let mut out = Vec::with_capacity(256);
    push_h1_status_line(&mut out, status, reason);
    let mut has_connection = false;
    let mut has_upgrade = false;
    for (name, value) in headers {
        if name == http::header::CONTENT_LENGTH
            || name == http::header::TRANSFER_ENCODING
            || name.as_str() == "keep-alive"
            || name.as_str() == "proxy-connection"
        {
            continue;
        }
        has_connection |= name == http::header::CONNECTION;
        has_upgrade |= name == http::header::UPGRADE;
        out.extend_from_slice(name.as_str().as_bytes());
        out.extend_from_slice(b": ");
        out.extend_from_slice(value.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    if !has_upgrade {
        out.extend_from_slice(b"upgrade: websocket\r\n");
    }
    if !has_connection {
        out.extend_from_slice(b"connection: upgrade\r\n");
    }
    out.extend_from_slice(b"\r\n");
    out
}

async fn relay_h1_upgrade<S>(
    stream: S,
    prefix: Vec<u8>,
    upgrade: bridge::UringUpgradeIo,
    shutdown: &CancellationToken,
) where
    S: monoio::io::AsyncReadRent + monoio::io::AsyncWriteRent + monoio::io::Splitable + 'static,
    S::OwnedRead: monoio::io::AsyncReadRent + 'static,
    S::OwnedWrite: monoio::io::AsyncWriteRent + 'static,
{
    let (mut reader, mut writer) = stream.into_split();
    let bridge::UringUpgradeIo {
        to_upstream,
        mut from_upstream,
    } = upgrade;
    // Each direction returns true on a clean EOF (half-close), false on an error. Like
    // copy_bidirectional, a clean EOF closes the opposite write half (dropping the
    // sender is the upstream-side EOF signal) and the other direction keeps relaying
    // for a bounded drain; an error ends the relay (#805).
    let to_upstream = async move {
        if !prefix.is_empty() && to_upstream.send(bytes::Bytes::from(prefix)).await.is_err() {
            return false;
        }
        let clean = loop {
            let (result, buffer) = reader.read(vec![0u8; 16 * 1024]).await;
            let Ok(read) = result else { break false };
            if read == 0 {
                break true;
            }
            if to_upstream
                .send(bytes::Bytes::copy_from_slice(&buffer[..read]))
                .await
                .is_err()
            {
                break false;
            }
        };
        drop(to_upstream);
        clean
    };
    let from_upstream = async move {
        while let Some(item) = from_upstream.recv().await {
            let Ok(bytes) = item else { return false };
            let (result, _) = writer.write_all(bytes.to_vec()).await;
            if result.is_err() {
                return false;
            }
        }
        writer.shutdown().await.is_ok()
    };
    let mut to_upstream = std::pin::pin!(to_upstream);
    let mut from_upstream = std::pin::pin!(from_upstream);
    // An established relay has no request boundary to stop at, so without the shutdown arm it
    // holds the whole drain grace on every restart — and a client that vanished with no
    // FIN/RST would hold it even after keepalive reaps the socket, because the read has
    // already returned.
    let client_closed_first = monoio::select! {
        clean = &mut to_upstream => {
            if !clean {
                return;
            }
            true
        }
        clean = &mut from_upstream => {
            if !clean {
                return;
            }
            false
        }
        _ = shutdown.cancelled() => return,
    };
    let drain = crate::pipeline::UPGRADE_HALF_CLOSE_DRAIN;
    if client_closed_first {
        monoio::select! {
            _ = monoio::time::timeout(drain, from_upstream) => {}
            _ = shutdown.cancelled() => {}
        }
    } else {
        monoio::select! {
            _ = monoio::time::timeout(drain, to_upstream) => {}
            _ = shutdown.cancelled() => {}
        }
    }
}

/// Write a `BridgeResp` to the H1 wire. `Full` gathers the head and body in one vectored write;
/// `Stream` writes the head then drains chunks. Returns true if the connection must close
/// (write error, no keep-alive, or a mid-stream abort that desynced framing).

/// Append an interim `103 Early Hints` response carrying the backend's
/// preload/preconnect `Link` headers directly into `out`. Returns `true` if
/// any hints were written.
fn append_103_early_hints(out: &mut Vec<u8>, headers: &http::HeaderMap) -> bool {
    let mut wrote_header = false;
    for v in headers.get_all(http::header::LINK).iter() {
        if !hj_h2::server::is_early_hint_link(v) {
            continue;
        }
        if !wrote_header {
            out.extend_from_slice(b"HTTP/1.1 103 Early Hints\r\n");
            wrote_header = true;
        }
        out.extend_from_slice(b"Link: ");
        out.extend_from_slice(v.as_bytes());
        out.extend_from_slice(b"\r\n");
    }
    if wrote_header {
        out.extend_from_slice(b"\r\n");
    }
    wrote_header
}

/// Serialize an interim `103 Early Hints` response carrying the backend's
/// preload/preconnect `Link` headers, or `None` when there are none. HTTP/1.1
/// parity with hj-h2's h2 emitter.
fn build_103_early_hints(headers: &http::HeaderMap) -> Option<Vec<u8>> {
    let mut interim = Vec::new();
    if append_103_early_hints(&mut interim, headers) {
        Some(interim)
    } else {
        None
    }
}

/// The final response head, preceded by its interim 103 when there is one.
fn with_interim(interim: Option<Vec<u8>>, head: Vec<u8>) -> Vec<u8> {
    match interim {
        Some(mut wire) => {
            wire.extend_from_slice(&head);
            wire
        }
        None => head,
    }
}

#[cfg(test)]
mod steering_tests {
    use super::*;

    /// A sysfs-shaped fixture: `(interface, device-backed, operstate, [rps_cpus per rx queue])`.
    fn sys_net(tag: &str, interfaces: &[(&str, bool, &str, &[&str])]) -> std::path::PathBuf {
        let root = std::env::temp_dir().join(format!("hj-steer-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        for (name, device, state, queues) in interfaces {
            let dir = root.join(name);
            std::fs::create_dir_all(dir.join("queues")).unwrap();
            if *device {
                std::fs::create_dir_all(dir.join("device")).unwrap();
            }
            std::fs::write(dir.join("operstate"), format!("{state}\n")).unwrap();
            for (index, mask) in queues.iter().enumerate() {
                let queue = dir.join("queues").join(format!("rx-{index}"));
                std::fs::create_dir_all(&queue).unwrap();
                std::fs::write(queue.join("rps_cpus"), format!("{mask}\n")).unwrap();
            }
            std::fs::create_dir_all(dir.join("queues").join("tx-0")).unwrap();
        }
        root
    }

    #[test]
    fn only_device_backed_interfaces_that_are_not_down_count() {
        let root = sys_net(
            "filter",
            &[
                ("ens3", true, "up", &["00", "00"]),
                ("wg0", false, "unknown", &["0"]),
                ("lo", false, "unknown", &["0"]),
                ("eth9", true, "down", &["0"]),
            ],
        );
        assert_eq!(
            physical_rx_fanouts(&root),
            vec![RxFanout {
                interface: "ens3".into(),
                queues: 2,
                rps_cpus: 0
            }]
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn rps_masks_are_joined_across_queues_and_words() {
        // Two queues: CPUs 0-3 and CPUs 4-7 plus CPU 32 in the second word.
        let root = sys_net("rps", &[("eth0", true, "up", &["0f", "00000001,000000f0"])]);
        let fanouts = physical_rx_fanouts(&root);
        assert_eq!(fanouts.len(), 1);
        assert_eq!((fanouts[0].queues, fanouts[0].rps_cpus), (2, 9));
        std::fs::remove_dir_all(root).unwrap();
    }

    /// (#1226) Fewer receive CPUs than workers: a steered group would hand every
    /// connection to the same few listeners.
    #[test]
    fn steering_is_refused_when_receives_cannot_reach_every_worker() {
        let nic = |queues, rps_cpus| RxFanout {
            interface: "eth0".into(),
            queues,
            rps_cpus,
        };
        assert_eq!(steering_concentrates(8, &[nic(8, 0)]), None);
        assert_eq!(steering_concentrates(4, &[nic(8, 0)]), None);
        assert_eq!(
            steering_concentrates(4, &[nic(1, 4)]),
            None,
            "RPS covers the workers"
        );
        assert!(steering_concentrates(4, &[nic(2, 0)]).is_some());
        assert!(steering_concentrates(8, &[nic(1, 2)]).is_some());
        assert!(
            steering_concentrates(4, &[nic(4, 0), nic(1, 0)]).is_some(),
            "one narrow interface is enough to concentrate its connections"
        );
        assert!(
            steering_concentrates(2, &[]).is_some(),
            "nothing known: keep the hash"
        );
    }
}

#[cfg(test)]
mod idle_window_tests {
    use super::*;
    use std::time::Duration;

    /// Regression (#605): a missing keep-alive timeout still bounds idle connections.
    #[test]
    fn missing_keep_alive_timeout_still_has_the_idle_floor() {
        assert_eq!(idle_window(None, false, 0, 0, u64::MAX), Some(IDLE_FLOOR));
        assert_eq!(
            idle_window(None, true, 0, 300, 6000),
            Some(Duration::from_secs(300))
        );
    }

    #[test]
    fn certified_peers_get_the_trusted_window_until_the_connection_cap() {
        let ka = Some(Duration::from_secs(5));
        // Everyone keeps the 90 s floor by default.
        assert_eq!(idle_window(ka, true, 10, 0, 6000), Some(IDLE_FLOOR));
        // Uncertified peers never get the longer window.
        assert_eq!(idle_window(ka, false, 10, 300, 6000), Some(IDLE_FLOOR));
        assert_eq!(
            idle_window(ka, true, 10, 300, 6000),
            Some(Duration::from_secs(300))
        );
        // A connection surge falls back to the floor.
        assert_eq!(idle_window(ka, true, 6001, 300, 6000), Some(IDLE_FLOOR));
        // A window shorter than the floor never lowers it.
        assert_eq!(idle_window(ka, true, 10, 30, 6000), Some(IDLE_FLOOR));
    }
}

#[cfg(test)]
mod early_hints_tests {
    use super::*;

    #[test]
    fn build_103_includes_only_preload_and_preconnect_links() {
        let mut h = http::HeaderMap::new();
        h.insert(
            http::header::LINK,
            http::HeaderValue::from_static("</a.css>; rel=preload"),
        );
        h.append(
            http::header::LINK,
            http::HeaderValue::from_static("</b.js>; rel=\"preconnect\""),
        );
        h.append(
            http::header::LINK,
            http::HeaderValue::from_static("<https://x/>; rel=canonical"),
        );
        let out = build_103_early_hints(&h).expect("interim response");
        let text = String::from_utf8(out).unwrap();
        assert!(text.starts_with("HTTP/1.1 103 Early Hints\r\n"));
        assert!(text.contains("Link: </a.css>; rel=preload\r\n"));
        assert!(text.contains("preconnect"));
        assert!(!text.contains("canonical"), "non-hint relations stay out");
    }

    #[test]
    fn build_103_is_none_without_hint_links() {
        let mut h = http::HeaderMap::new();
        h.insert(
            http::header::LINK,
            http::HeaderValue::from_static("<https://x/>; rel=canonical"),
        );
        assert!(build_103_early_hints(&h).is_none());
    }

    /// Every write the H1 response writer issued, in order.
    #[derive(Default)]
    struct Writes(Vec<Vec<u8>>);

    impl AsyncWriteRent for Writes {
        async fn write<T: monoio::buf::IoBuf>(&mut self, buf: T) -> monoio::BufResult<usize, T> {
            // SAFETY: an IoBuf guarantees `bytes_init` initialized bytes at `read_ptr`.
            let bytes = unsafe { std::slice::from_raw_parts(buf.read_ptr(), buf.bytes_init()) };
            self.0.push(bytes.to_vec());
            (Ok(bytes.len()), buf)
        }

        async fn writev<T: monoio::buf::IoVecBuf>(
            &mut self,
            buf: T,
        ) -> monoio::BufResult<usize, T> {
            let mut write = Vec::new();
            for index in 0..buf.read_iovec_len() {
                // SAFETY: an IoVecBuf guarantees `read_iovec_len` valid iovecs over
                // initialized bytes at `read_iovec_ptr`.
                let slice = unsafe {
                    let iov = &*buf.read_iovec_ptr().add(index);
                    std::slice::from_raw_parts(iov.iov_base as *const u8, iov.iov_len)
                };
                write.extend_from_slice(slice);
            }
            let len = write.len();
            self.0.push(write);
            (Ok(len), buf)
        }

        async fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }

        async fn shutdown(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn hinted_headers() -> http::HeaderMap {
        let mut headers = http::HeaderMap::new();
        headers.insert(
            http::header::LINK,
            http::HeaderValue::from_static("</a.css>; rel=preload; as=style"),
        );
        headers
    }

    fn writes_for(body: bridge::BridgeBody, http10: bool) -> Vec<Vec<u8>> {
        let response = bridge::BridgeResp {
            suppress_h2_hints: false,
            completion: None,
            status: http::StatusCode::OK,
            headers: hinted_headers(),
            shared_headers: None,
            body,
            bw_rate: None,
        };
        let mut runtime = build_core_runtime().unwrap();
        runtime.block_on(async move {
            let mut writes = Writes::default();
            let outcome = write_h1_response(
                &mut writes,
                response,
                false,
                true,
                http10,
                &mut None,
                None,
                None,
                &CancellationToken::new(),
            )
            .await;
            assert!(!outcome.failed);
            writes.0
        })
    }

    /// Regression (#975): the 103 goes out in the same write as the final head, and the
    /// byte stream is exactly the interim response followed by the final response.
    #[test]
    fn h1_early_hints_share_the_final_head_write() {
        let interim = build_103_early_hints(&hinted_headers()).unwrap();
        let head =
            serialize_h1_response_head(http::StatusCode::OK, &hinted_headers(), 4, false, true);
        let writes = writes_for(
            bridge::BridgeBody::Full(bytes::Bytes::from_static(b"body")),
            false,
        );
        assert_eq!(writes.len(), 1, "103, head and body leave in one write");
        assert_eq!(writes[0], [&interim[..], &head[..], b"body"].concat());

        let (tx, rx) = tokio::sync::mpsc::channel(1);
        tx.try_send(Ok(bytes::Bytes::from_static(b"chunk")))
            .unwrap();
        drop(tx);
        let writes = writes_for(bridge::BridgeBody::Stream { rx, len: Some(5) }, false);
        let head = serialize_h1_stream_head(
            http::StatusCode::OK,
            &hinted_headers(),
            Some(5),
            false,
            true,
        );
        assert_eq!(writes[0], [&interim[..], &head[..]].concat());
        assert_eq!(
            writes.concat(),
            [&interim[..], &head[..], b"chunk"].concat()
        );

        let path =
            std::env::temp_dir().join(format!("httpjet-early-hints-{}.bin", std::process::id()));
        std::fs::write(&path, b"file").unwrap();
        let writes = writes_for(
            bridge::BridgeBody::File(hj_core::FileBody {
                path: path.clone(),
                file: Some(std::fs::File::open(&path).unwrap()),
                len: 4,
                range: None,
                cached: None,
            }),
            false,
        );
        let _ = std::fs::remove_file(&path);
        let head = serialize_h1_stream_head(
            http::StatusCode::OK,
            &hinted_headers(),
            Some(4),
            false,
            true,
        );
        assert_eq!(writes[0], [&interim[..], &head[..]].concat());
        assert_eq!(writes.concat(), [&interim[..], &head[..], b"file"].concat());
    }

    #[test]
    fn h1_early_hints_are_never_sent_to_http10() {
        let writes = writes_for(
            bridge::BridgeBody::Full(bytes::Bytes::from_static(b"body")),
            true,
        );
        let wire = writes.concat();
        assert!(wire.starts_with(b"HTTP/1.1 200 OK\r\n"));
        assert!(!String::from_utf8_lossy(&wire).contains(" 103 "));
    }
}

/// Bytes an H1 response must deliver per send-progress window while its writes are
/// blocked on the client (~273 B/s at 60 s, the H2/H3 rule). Without it any byte of
/// progress restarted the write timers, so a reader draining a few bytes per interval
/// pinned its connection permit, and the upstream or PHP worker of a streamed body.
const H1_SEND_MIN_PROGRESS: u64 = 16 * 1024;

/// Most bytes one write call may report at once: a userspace-TLS write returns only
/// after flushing every record rustls accepted (its 64 KiB buffer limit), so progress
/// inside that call is invisible until it completes.
const H1_WRITE_PROGRESS_GRAIN: u64 = 64 * 1024;

/// Read buffer for a file body that cannot `sendfile` (a unix-socket peer, or a
/// descriptor/filesystem `sendfile` refuses). One buffer per response, reused per
/// chunk: a slow reader holds at most this much heap.
const H1_FILE_READ_CHUNK: usize = 256 * 1024;

/// One H1 response's send-progress clock, shared by the Full, File and Stream paths.
/// Only time spent blocked writing to the client counts: bandwidth-throttle sleeps and
/// waits on a streaming backend happen between writes, so neither a configured rate
/// nor a slow backend can trip it. `window: None` (`connTimeout` disarmed) never fires.
struct SendProgress<'a> {
    window: Option<std::time::Duration>,
    blocked: std::time::Duration,
    progressed: u64,
    slot: Option<&'a mut write_watch::Slot>,
    /// A response whose owner wants to know how many bytes were written for it (the
    /// access line of a large body): every write this tracker sees is reported.
    counted: Option<hj_core::ResponseCompletion>,
}

impl<'a> SendProgress<'a> {
    fn finish_replay(&mut self, success: bool) {
        if let Some(done) = self.counted.take() {
            done.finish(if success {
                hj_core::ResponseEnd::Complete
            } else {
                hj_core::ResponseEnd::Error
            });
        }
    }
    #[cfg(test)]
    fn new(window: Option<std::time::Duration>) -> Self {
        Self {
            window,
            blocked: std::time::Duration::ZERO,
            progressed: 0,
            slot: None,
            counted: None,
        }
    }

    fn with_slot(window: Option<std::time::Duration>, slot: &'a mut write_watch::Slot) -> Self {
        Self {
            window,
            blocked: std::time::Duration::ZERO,
            progressed: 0,
            slot: Some(slot),
            counted: None,
        }
    }

    /// How long a write of `len` bytes may stay blocked: the rest of this window, plus
    /// one window for each further [`H1_SEND_MIN_PROGRESS`] the call could report.
    fn budget(&self, len: usize) -> Option<std::time::Duration> {
        let window = self.window?;
        let owed = H1_SEND_MIN_PROGRESS - self.progressed;
        let reportable = (len as u64).min(H1_WRITE_PROGRESS_GRAIN);
        let extra = (reportable.saturating_sub(owed) / H1_SEND_MIN_PROGRESS) as u32;
        Some(window.saturating_sub(self.blocked) + window.saturating_mul(extra))
    }

    /// Account one write attempt that moved `sent` bytes after `blocked` waiting. Each
    /// [`H1_SEND_MIN_PROGRESS`] earns one window back; credit never banks past zero.
    fn record(&mut self, sent: usize, blocked: std::time::Duration) -> io::Result<()> {
        if let Some(counted) = &self.counted {
            if sent > 0 {
                counted.mark_written();
            }
            counted.add_sent(sent as u64);
        }
        let Some(window) = self.window else {
            return Ok(());
        };
        self.progressed = self.progressed.saturating_add(sent as u64);
        self.blocked = self.blocked.saturating_add(blocked);
        let earned = self.progressed / H1_SEND_MIN_PROGRESS;
        if earned > 0 {
            self.progressed %= H1_SEND_MIN_PROGRESS;
            self.blocked = self
                .blocked
                .saturating_sub(window.saturating_mul(earned.min(u64::from(u32::MAX)) as u32));
        }
        if self.blocked >= window {
            return Err(send_progress_timeout());
        }
        Ok(())
    }

    /// Run one write of `len` bytes under its [`Self::budget`], watched by the core's
    /// [`write_watch`] sweeper rather than a timer of its own. Every write is bounded:
    /// even a small one can block on a client that left earlier responses unread or
    /// shrank its receive window.
    async fn flush_staged<S: monoio::io::AsyncWriteRent>(
        &mut self,
        stream: &mut S,
        staged_len: usize,
    ) -> io::Result<()> {
        let (res, blocked) = self.timed(staged_len, stream.flush_staged()).await?;
        res?;
        self.record(staged_len, blocked)
    }

    /// Half-close the stream. TLS writes a `close_notify` first, which waits for room in
    /// the send buffer like any other write.
    async fn close<S: AsyncWriteRent>(&mut self, stream: &mut S) -> io::Result<()> {
        self.timed(1, stream.shutdown()).await?.0
    }

    async fn timed<F: std::future::Future>(
        &mut self,
        len: usize,
        write: F,
    ) -> io::Result<(F::Output, std::time::Duration)> {
        let trace = self
            .counted
            .as_ref()
            .and_then(hj_core::ResponseCompletion::trace);
        let write = hj_core::timing::Trace::pending(trace, hj_core::timing::Wait::Socket, write);
        let Some(budget) = self.budget(len) else {
            return Ok((write.await, std::time::Duration::ZERO));
        };
        let mut write = std::pin::pin!(write);
        let window = self.window.unwrap_or(budget);
        if let Some(slot) = self.slot.as_deref_mut() {
            let mut started: Option<std::time::Instant> = None;
            let mut watch = SendWatch::new(budget, window);
            return std::future::poll_fn(|cx| {
                if let Some(s) = started.as_mut()
                    && watch.stalled(slot, s, cx.waker())
                {
                    return std::task::Poll::Ready(Err(send_progress_timeout()));
                }
                match write.as_mut().poll(cx) {
                    std::task::Poll::Ready(out) => {
                        let elapsed = started.map_or(std::time::Duration::ZERO, |s| {
                            if budget >= std::time::Duration::from_secs(1) {
                                write_watch::coarse_now().saturating_duration_since(s)
                            } else {
                                s.elapsed()
                            }
                        });
                        std::task::Poll::Ready(Ok((out, elapsed)))
                    }
                    std::task::Poll::Pending => {
                        let s = started.get_or_insert_with(|| {
                            if budget >= std::time::Duration::from_secs(1) {
                                write_watch::coarse_now()
                            } else {
                                std::time::Instant::now()
                            }
                        });
                        if watch.stalled(slot, s, cx.waker()) {
                            return std::task::Poll::Ready(Err(send_progress_timeout()));
                        }
                        std::task::Poll::Pending
                    }
                }
            })
            .await;
        }
        let mut state: Option<(std::time::Instant, write_watch::Deadline)> = None;
        std::future::poll_fn(|cx| {
            if let Some((_, ref deadline)) = state
                && deadline.expired()
            {
                return std::task::Poll::Ready(Err(send_progress_timeout()));
            }
            match write.as_mut().poll(cx) {
                std::task::Poll::Ready(out) => {
                    let elapsed =
                        state
                            .as_ref()
                            .map_or(std::time::Duration::ZERO, |(started, _)| {
                                if budget >= std::time::Duration::from_secs(1) {
                                    write_watch::coarse_now().saturating_duration_since(*started)
                                } else {
                                    started.elapsed()
                                }
                            });
                    std::task::Poll::Ready(Ok((out, elapsed)))
                }
                std::task::Poll::Pending => {
                    let (_, deadline) = state.get_or_insert_with(|| {
                        let started = if budget >= std::time::Duration::from_secs(1) {
                            write_watch::coarse_now()
                        } else {
                            std::time::Instant::now()
                        };
                        (started, write_watch::Deadline::new(started + budget))
                    });
                    deadline.arm(cx.waker());
                    std::task::Poll::Pending
                }
            }
        })
        .await
    }

    /// `write_all` under the progress rule; hands the buffer back for reuse.
    async fn write_all<S, B>(&mut self, stream: &mut S, mut buf: B) -> io::Result<B>
    where
        S: AsyncWriteRent,
        B: monoio::buf::IoBuf,
    {
        let len = buf.bytes_init();
        let mut written = 0;
        while written < len {
            let ((result, slice), blocked) = self
                .timed(len - written, stream.write(buf.slice(written..len)))
                .await?;
            buf = slice.into_inner();
            let n = match result {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => 0,
                Err(e) => return Err(e),
            };
            written += n;
            self.record(n, blocked)?;
        }
        Ok(buf)
    }

    /// One vectored `write_all` of `parts` under the progress rule.
    async fn write_vectored<S>(
        &mut self,
        stream: &mut S,
        parts: Vec<bytes::Bytes>,
    ) -> io::Result<()>
    where
        S: AsyncWriteRent,
    {
        let mut buffer = hj_h2::owned_iovec::OwnedIoVec::from_bytes(parts)?;
        while !buffer.is_empty() {
            let ((result, returned), blocked) = self
                .timed(buffer.remaining(), stream.writev(buffer))
                .await?;
            buffer = returned;
            let n = match result {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(n) => n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => 0,
                Err(e) => return Err(e),
            };
            buffer.consume(n)?;
            self.record(n, blocked)?;
        }
        Ok(())
    }

    /// Return the entire owned head/body buffer only after every write completed.
    async fn write_full<S>(
        &mut self,
        stream: &mut S,
        mut buffer: h1_write_buffers::FullResponse,
    ) -> io::Result<h1_write_buffers::FullResponse>
    where
        S: AsyncWriteRent,
    {
        while buffer.remaining() != 0 {
            let ((result, returned), blocked) = self
                .timed(buffer.remaining(), stream.writev(buffer))
                .await?;
            buffer = returned;
            let n = match result {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(n) => n,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => 0,
                Err(error) => return Err(error),
            };
            buffer.consume(n)?;
            self.record(n, blocked)?;
        }
        Ok(buffer)
    }
}

/// One blocked H1 write under its [`SendProgress::budget`]. The write itself reports
/// nothing until a third of the socket's send buffer has drained, which a slow reader of
/// a large buffer may not manage in time, so what the peer acknowledged counts as well.
/// The first sample waits for a write that is stuck, so an ordinary one costs no system
/// call; the budget runs from there.
struct SendWatch {
    budget: std::time::Duration,
    /// Bytes to acknowledge in one budget, at [`H1_SEND_MIN_PROGRESS`] a window.
    owed: u64,
    sampled: bool,
    acked: Option<u64>,
}

impl SendWatch {
    fn new(budget: std::time::Duration, window: std::time::Duration) -> Self {
        let owed = u128::from(H1_SEND_MIN_PROGRESS) * budget.as_nanos() / window.as_nanos().max(1);
        Self {
            budget,
            owed: (owed as u64).max(1),
            sampled: false,
            acked: None,
        }
    }

    /// Whether the write that blocked at `started` is out of time. A peer that kept
    /// reading restarts the clock.
    fn stalled(
        &mut self,
        slot: &mut write_watch::Slot,
        started: &mut std::time::Instant,
        waker: &std::task::Waker,
    ) -> bool {
        if !self.sampled {
            if !slot.poll_send_timeout(*started, self.budget / 16, waker) {
                return false;
            }
            self.sampled = true;
            self.acked = slot.bytes_acked();
            if self.acked.is_some() {
                *started = std::time::Instant::now();
            }
        }
        if !slot.poll_send_timeout(*started, self.budget, waker) {
            return false;
        }
        let acked = slot.bytes_acked();
        let drained = self
            .acked
            .zip(acked)
            .map_or(0, |(then, now)| now.saturating_sub(then));
        if drained < self.owed {
            return true;
        }
        self.acked = acked;
        *started = std::time::Instant::now();
        slot.poll_send_timeout(*started, self.budget, waker)
    }
}

fn send_progress_timeout() -> io::Error {
    io::Error::new(
        io::ErrorKind::TimedOut,
        "response send fell below the minimum progress rate",
    )
}

struct WriteOutcome {
    close: bool,
    failed: bool,
    close_notified: bool,
}
impl WriteOutcome {
    fn new(failed: bool, keep_alive: bool) -> Self {
        Self {
            close: failed || !keep_alive,
            failed,
            close_notified: false,
        }
    }
    fn with_close_notified(mut self, close_notified: bool) -> Self {
        self.close_notified = close_notified;
        self
    }
}

#[cfg(test)]
async fn write_h1_response<S>(
    stream: &mut S,
    resp: bridge::BridgeResp,
    is_head: bool,
    keep_alive: bool,
    http10: bool,
    throttle: &mut Option<hj_http::BandwidthThrottle>,
    sendfile_fd: Option<std::os::fd::RawFd>,
    send_window: Option<std::time::Duration>,
    shutdown: &CancellationToken,
) -> WriteOutcome
where
    S: AsyncWriteRent,
{
    let mut buffers = h1_write_buffers::ResponseBuffers::default();
    write_h1_response_reusing_with_close(
        stream,
        resp,
        is_head,
        keep_alive,
        http10,
        false,
        throttle,
        sendfile_fd,
        send_window,
        shutdown,
        &mut buffers,
    )
    .await
}

/// Stage `slices` (`<= 4` slices) into a `stages_borrowed_slices()` TLS stream
/// and flush the encrypted records. Handles legal rustls short writes (e.g.
/// pending post-handshake records or a 64 KiB buffer limit) by flushing staged
/// ciphertext and looping over the remaining slice suffix instead of aborting
/// the connection.
async fn stage_and_flush_borrowed_slices<S: AsyncWriteRent>(
    stream: &mut S,
    progress: &mut SendProgress<'_>,
    slices: &[&[u8]],
    total_len: usize,
    coalesce_close_notify: bool,
) -> io::Result<()> {
    let mut slice_idx = 0usize;
    let mut slice_off = 0usize;
    let mut remaining = total_len;
    let mut zero_in_a_row = 0u8;
    while remaining > 0 {
        let mut io_buf = [io::IoSlice::new(&[]); 4];
        let mut count = 0usize;
        for (i, s) in slices.iter().enumerate().skip(slice_idx) {
            let start = if i == slice_idx { slice_off } else { 0 };
            if start < s.len() {
                io_buf[count] = io::IoSlice::new(&s[start..]);
                count += 1;
            }
        }
        if count == 0 {
            break;
        }
        let n = stream.stage_borrowed_slices(&io_buf[..count])?;
        if n == 0 {
            zero_in_a_row += 1;
            if zero_in_a_row > 1 {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "tls stage_borrowed_slices made no progress after flush",
                ));
            }
            progress.flush_staged(stream, 1).await?;
            continue;
        }
        zero_in_a_row = 0;
        let mut adv = n;
        while adv > 0 && slice_idx < slices.len() {
            let avail = slices[slice_idx].len().saturating_sub(slice_off);
            if adv < avail {
                slice_off += adv;
                adv = 0;
            } else {
                adv -= avail;
                slice_idx += 1;
                slice_off = 0;
            }
        }
        remaining = remaining.saturating_sub(n);
        if remaining == 0 && coalesce_close_notify {
            stream.stage_close_notify();
        }
        progress.flush_staged(stream, n).await?;
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
async fn write_h1_response_reusing<S>(
    stream: &mut S,
    resp: bridge::BridgeResp,
    is_head: bool,
    keep_alive: bool,
    http10: bool,
    throttle: &mut Option<hj_http::BandwidthThrottle>,
    sendfile_fd: Option<std::os::fd::RawFd>,
    send_window: Option<std::time::Duration>,
    shutdown: &CancellationToken,
    buffers: &mut h1_write_buffers::ResponseBuffers,
) -> WriteOutcome
where
    S: AsyncWriteRent,
{
    write_h1_response_reusing_with_close(
        stream,
        resp,
        is_head,
        keep_alive,
        http10,
        false,
        throttle,
        sendfile_fd,
        send_window,
        shutdown,
        buffers,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn write_h1_response_reusing_with_close<S>(
    stream: &mut S,
    mut resp: bridge::BridgeResp,
    is_head: bool,
    keep_alive: bool,
    http10: bool,
    coalesce_close: bool,
    throttle: &mut Option<hj_http::BandwidthThrottle>,
    sendfile_fd: Option<std::os::fd::RawFd>,
    send_window: Option<std::time::Duration>,
    shutdown: &CancellationToken,
    buffers: &mut h1_write_buffers::ResponseBuffers,
) -> WriteOutcome
where
    S: AsyncWriteRent,
{
    let completion = resp.completion.take();
    let mut send_slot = std::mem::take(&mut buffers.send_slot);
    let mut progress = SendProgress::with_slot(send_window, &mut send_slot);
    progress.counted = completion.clone();
    // (Tier 2) 103 Early Hints over HTTP/1.1 — parity with the h2 emitter: the backend's
    // preload/preconnect Link headers go out as an interim response ahead of the final
    // head, in the same write (the final response is already complete). Upgrades (101)
    // never reach here, and an HTTP/1.0 client must never see a 1xx (RFC 9110 §15.2; #608).
    let emit_103 = !http10 && resp.status.is_success();
    let outcome = match resp.body {
        bridge::BridgeBody::Full(body) => {
            let body_forbidden = hj_core::response_body_forbidden(is_head, resp.status);
            let mut close_notified = false;
            let result = if throttle.is_none() {
                let hdrs = resp.shared_headers.as_deref().unwrap_or(&resp.headers);
                const SMALL_RESPONSE_LIMIT: usize = 15360;
                let share = resp.shared_headers.as_ref().filter(|_| {
                    !is_head && keep_alive && !http10 && resp.status == http::StatusCode::OK
                });
                if !body_forbidden
                    && !body.is_empty()
                    && body.len() <= SMALL_RESPONSE_LIMIT
                    && let Some(headers_arc) = share
                    && let Some(wire) = buffers.take_shared_wire(headers_arc, &body)
                {
                    match progress.write_all(stream, wire).await {
                        Ok(wire) => {
                            buffers.recycle_shared_wire_fast(wire);
                            Ok(())
                        }
                        Err(error) => {
                            buffers.invalidate_after_wire_error();
                            Err(error)
                        }
                    }
                } else {
                    let mut head = if let Some(head) =
                        share.and_then(|h| buffers.take_shared_head(h, body.len()))
                    {
                        head
                    } else {
                        let mut head = buffers.take_head();
                        head.clear();
                        let est = 512 + hdrs.len() * 64;
                        let need = if !stream.stages_borrowed_slices()
                            && !body_forbidden
                            && !body.is_empty()
                            && est.saturating_add(body.len()) <= SMALL_RESPONSE_LIMIT
                        {
                            est + body.len()
                        } else {
                            est
                        };
                        if head.capacity() < need {
                            head.reserve(need);
                        }
                        if emit_103 {
                            append_103_early_hints(&mut head, hdrs);
                        }
                        append_h1_response_head_into(
                            &mut head,
                            resp.status,
                            hdrs,
                            body.len(),
                            is_head,
                            keep_alive,
                        );
                        head
                    };
                    let head_len = head.len();
                    let wire_len = if body_forbidden {
                        head_len
                    } else {
                        head_len.saturating_add(body.len())
                    };
                    let small = wire_len <= SMALL_RESPONSE_LIMIT;
                    // Zero-copy TLS path for dynamic/PHP/cache-miss responses (and >15 KiB
                    // shared responses up to 66 KiB): stage head + body directly into rustls
                    // without copying body into `head` or allocating `FullResponse` iovecs.
                    // Small shareable responses still prime `shared_wire` on the first hit.
                    let prime_shared_wire = share.is_some() && small && !body_forbidden;
                    if stream.stages_borrowed_slices() && !prime_shared_wire && wire_len <= 67_584 {
                        let body_len = body.len();
                        let flush_res = if body_forbidden || body.is_empty() {
                            stage_and_flush_borrowed_slices(
                                stream,
                                &mut progress,
                                &[&head],
                                wire_len,
                                coalesce_close,
                            )
                            .await
                        } else {
                            stage_and_flush_borrowed_slices(
                                stream,
                                &mut progress,
                                &[&head, &body],
                                wire_len,
                                coalesce_close,
                            )
                            .await
                        };
                        if flush_res.is_ok() {
                            close_notified = coalesce_close;
                            if let Some(headers_arc) = share {
                                buffers.recycle_shared_head(head, head_len, headers_arc, body_len);
                            } else {
                                buffers.recycle_head(head);
                            }
                        }
                        flush_res
                    } else if body_forbidden || body.is_empty() || small {
                        if !body_forbidden && !body.is_empty() {
                            head.extend_from_slice(&body);
                        }
                        match progress.write_all(stream, head).await {
                            Ok(wire) => {
                                if let Some(headers_arc) = share.filter(|_| small) {
                                    if !body_forbidden {
                                        buffers.recycle_shared_wire(
                                            wire,
                                            head_len,
                                            headers_arc,
                                            &body,
                                        );
                                    } else {
                                        buffers.recycle_shared_head(
                                            wire,
                                            head_len,
                                            headers_arc,
                                            body.len(),
                                        );
                                    }
                                } else {
                                    buffers.recycle_head(wire);
                                }
                                Ok(())
                            }
                            Err(error) => Err(error),
                        }
                    } else {
                        let body_len = body.len();
                        match buffers.full(head, body) {
                            Ok(buffer) => match progress.write_full(stream, buffer).await {
                                Ok(buffer) => {
                                    if let Some(headers_arc) = share {
                                        buffers.recycle_full_shared_head(
                                            buffer,
                                            headers_arc,
                                            body_len,
                                        );
                                    } else {
                                        buffers.recycle_full(buffer);
                                    }
                                    Ok(())
                                }
                                Err(error) => Err(error),
                            },
                            Err(error) => Err(error),
                        }
                    }
                }
            } else {
                let hdrs = resp.shared_headers.as_deref().unwrap_or(&resp.headers);
                let interim = emit_103.then(|| build_103_early_hints(hdrs)).flatten();
                let head = with_interim(
                    interim,
                    serialize_h1_response_head(resp.status, hdrs, body.len(), is_head, keep_alive),
                );
                if body_forbidden || body.is_empty() {
                    progress.write_all(stream, head).await.map(drop)
                } else if let Some(t) = throttle.as_mut() {
                    paced_h1_body(stream, head, body, t, &mut progress).await
                } else {
                    progress
                        .write_vectored(stream, vec![bytes::Bytes::from(head), body])
                        .await
                }
            };
            WriteOutcome::new(result.is_err(), keep_alive).with_close_notified(close_notified)
        }
        bridge::BridgeBody::File(file) => {
            let result = write_h1_file(
                stream,
                buffers,
                emit_103,
                resp.status,
                &resp.headers,
                file,
                is_head,
                keep_alive,
                throttle,
                sendfile_fd,
                &mut progress,
            )
            .await;
            WriteOutcome::new(result.is_err(), keep_alive)
        }
        bridge::BridgeBody::Frames { rx, len } => {
            write_h1_frames(
                stream,
                buffers,
                emit_103,
                resp.status,
                &resp.headers,
                rx,
                len,
                is_head,
                keep_alive,
                http10,
                throttle,
                &mut progress,
                shutdown,
            )
            .await
        }
        bridge::BridgeBody::Stream { rx, len } => {
            write_h1_stream(
                stream,
                buffers,
                emit_103,
                resp.status,
                &resp.headers,
                rx,
                len,
                is_head,
                keep_alive,
                http10,
                throttle,
                &mut progress,
                shutdown,
            )
            .await
        }
    };
    if let Some(completion) = completion {
        completion.finish(if outcome.failed {
            hj_core::ResponseEnd::Error
        } else {
            hj_core::ResponseEnd::Complete
        });
    }
    drop(progress);
    buffers.send_slot = send_slot;
    outcome
}

/// Send a pinned file/range over plain TCP or TLS 1.3 kTLS H1. `sendfile(2)` is attempted in
/// bounded chunks; unsupported descriptor/filesystem combinations fall back at
/// the exact current offset to monoio positional reads, preserving correctness
/// even after a partial zero-copy transfer.
async fn write_h1_file<S>(
    stream: &mut S,
    buffers: &mut h1_write_buffers::ResponseBuffers,
    emit_103: bool,
    status: http::StatusCode,
    headers: &http::HeaderMap,
    mut body: hj_core::FileBody,
    is_head: bool,
    keep_alive: bool,
    throttle: &mut Option<hj_http::BandwidthThrottle>,
    sendfile_fd: Option<std::os::fd::RawFd>,
    progress: &mut SendProgress<'_>,
) -> io::Result<()>
where
    S: AsyncWriteRent,
{
    use monoio::buf::{IoBuf, IoBufMut};
    use std::os::fd::BorrowedFd;

    let (start, len) = body.range.map_or((0, body.len), |(start, end)| {
        (start, end.saturating_sub(start) + 1)
    });
    let framing = h1_response_framing(status, headers, Some(len), is_head);
    let (head, _) = stream_response_head(buffers, emit_103, status, headers, framing, keep_alive);
    buffers.recycle_stream_head(progress.write_all(stream, head).await?);
    if hj_core::response_body_forbidden(is_head, status) || len == 0 {
        return Ok(());
    }

    let file = match body.file.take() {
        Some(file) => monoio::fs::File::from_std(file)?,
        None => monoio::fs::File::open(&body.path).await?,
    };
    let mut offset = start;
    let end = start
        .checked_add(len)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "file range overflow"))?;
    let mut use_sendfile = sendfile_fd.is_some_and(enable_nonblocking_sendfile);
    // Reserve each interval exactly once. Short writes, EAGAIN and switching
    // to read_at keep the unused part of the reservation until offset catches up.
    let mut paid_until = start;
    const CHUNK: usize = 1024 * 1024;
    struct PooledFileBuf(Vec<u8>);
    impl Drop for PooledFileBuf {
        fn drop(&mut self) {
            let buf = std::mem::take(&mut self.0);
            if buf.capacity() > 0 {
                hj_core::BODY_BUFS.give_buf(buf, hj_core::BODY_BUF_CAP);
            }
        }
    }
    let mut read_buf = PooledFileBuf(Vec::new());

    while offset < end {
        let want = if let Some(bucket) = throttle.as_mut() {
            if offset == paid_until {
                let count = (end - offset).min(bucket.rate_bps()).min(64 * 1024);
                let wait = bucket.acquire(count);
                if wait > 0 {
                    monoio::time::sleep(std::time::Duration::from_micros(wait)).await;
                }
                paid_until += count;
            }
            (paid_until - offset) as usize
        } else {
            (end - offset).min(CHUNK as u64) as usize
        };
        if use_sendfile && let Some(out_fd) = sendfile_fd {
            // SAFETY: the connection owns `out_fd` for this entire response and
            // the file object owns its descriptor until the loop completes.
            let sent = rustix::fs::sendfile(
                unsafe { BorrowedFd::borrow_raw(out_fd) },
                unsafe { BorrowedFd::borrow_raw(file.as_raw_fd()) },
                Some(&mut offset),
                want,
            );
            match sent {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "sendfile reached EOF before Content-Length",
                    ));
                }
                Ok(written) => {
                    observe_h1_sendfile(written);
                    progress.record(written, std::time::Duration::ZERO)?;
                    continue;
                }
                Err(error) if error == rustix::io::Errno::INTR => continue,
                Err(error) if error == rustix::io::Errno::AGAIN => {
                    // Wait for kernel socket send buffer space via io_uring `PollAdd(POLLOUT)`
                    // bounded by the send-stall deadline instead of exponential timer sleeps.
                    let (poll_res, blocked) = progress
                        .timed(0, monoio::buf_ring::poll_writable_fd(out_fd))
                        .await?;
                    match poll_res {
                        Ok(()) => {
                            if blocked.is_zero() {
                                // Guard against a kTLS/low-watermark edge case where POLLOUT
                                // fires immediately while sendfile still needs a full record.
                                let started = std::time::Instant::now();
                                monoio::time::sleep(std::time::Duration::from_micros(100)).await;
                                progress.record(0, started.elapsed())?;
                            } else {
                                progress.record(0, blocked)?;
                            }
                        }
                        Err(_) => {
                            let started = std::time::Instant::now();
                            monoio::time::sleep(std::time::Duration::from_millis(1)).await;
                            progress.record(0, started.elapsed())?;
                        }
                    }
                    continue;
                }
                Err(
                    rustix::io::Errno::INVAL
                    | rustix::io::Errno::NOSYS
                    | rustix::io::Errno::OPNOTSUPP,
                ) => {
                    use_sendfile = false;
                    continue;
                }
                Err(error) => return Err(io::Error::from_raw_os_error(error.raw_os_error())),
            }
        }

        let want = want.min(H1_FILE_READ_CHUNK);
        if read_buf.0.capacity() < want {
            let prev = std::mem::take(&mut read_buf.0);
            if prev.capacity() > 0 {
                hj_core::BODY_BUFS.give_buf(prev, hj_core::BODY_BUF_CAP);
            }
            read_buf.0 = hj_core::BODY_BUFS.take_buf(want, want);
        }
        let buf = std::mem::take(&mut read_buf.0);
        let (read, buffer) = file.read_at(buf.slice_mut(0..want), offset).await;
        read_buf.0 = buffer.into_inner();
        let read = read?;
        if read == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "file reached EOF before Content-Length",
            ));
        }
        let buf = std::mem::take(&mut read_buf.0);
        read_buf.0 = progress
            .write_all(stream, buf.slice(..read))
            .await?
            .into_inner();
        read_buf.0.clear();
        offset += read as u64;
    }
    Ok(())
}

#[cfg(test)]
mod send_progress_tests {
    use super::*;
    use std::time::{Duration, Instant};

    const WINDOW: Duration = Duration::from_millis(200);

    #[test]
    fn progress_below_the_floor_fails_at_one_window_and_credit_never_banks() {
        let window = Duration::from_secs(60);
        let mut p = SendProgress::new(Some(window));
        p.record(1000, Duration::from_secs(30)).unwrap();
        assert!(p.record(1000, Duration::from_secs(30)).is_err());

        let mut p = SendProgress::new(Some(window));
        p.record(8 * 1024, Duration::from_secs(50)).unwrap();
        p.record(8 * 1024, Duration::from_secs(5)).unwrap();
        p.record(100, Duration::from_secs(59))
            .expect("16 KiB within the window starts a fresh one");

        let mut p = SendProgress::new(Some(window));
        p.record(1 << 20, Duration::ZERO).unwrap();
        assert!(
            p.record(0, window).is_err(),
            "a fast burst must not bank credit for a later stall"
        );

        let mut p = SendProgress::new(None);
        assert_eq!(p.budget(1 << 20), None);
        p.record(0, Duration::from_secs(1 << 20)).unwrap();
    }

    #[test]
    fn one_write_may_wait_for_the_windows_its_reportable_bytes_earn() {
        let window = Duration::from_secs(60);
        let p = SendProgress::new(Some(window));
        assert_eq!(p.budget(100), Some(window));
        assert_eq!(p.budget(16 * 1024), Some(window));
        assert_eq!(p.budget(64 * 1024), Some(window * 4));
        assert_eq!(
            p.budget(1 << 20),
            Some(window * 4),
            "capped at the TLS grain"
        );

        let mut p = SendProgress::new(Some(window));
        p.record(64 * 1024, window * 7 / 2)
            .expect("64 KiB in 3.5 windows is above 16 KiB per window");
        assert_eq!(p.blocked, Duration::ZERO);
        assert_eq!(p.budget(100), Some(window));
    }

    /// TLS ends with a `close_notify` record, which a full send buffer holds up like any
    /// other write.
    #[test]
    fn a_close_that_cannot_be_sent_is_bounded() {
        struct Stuck;
        impl AsyncWriteRent for Stuck {
            async fn write<T: monoio::buf::IoBuf>(
                &mut self,
                buf: T,
            ) -> monoio::BufResult<usize, T> {
                (Ok(buf.bytes_init()), buf)
            }
            async fn writev<T: monoio::buf::IoVecBuf>(
                &mut self,
                buf: T,
            ) -> monoio::BufResult<usize, T> {
                (Ok(0), buf)
            }
            async fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
            async fn shutdown(&mut self) -> io::Result<()> {
                std::future::pending().await
            }
        }
        impl AsyncReadRent for Stuck {
            async fn read<T: monoio::buf::IoBufMut>(
                &mut self,
                buf: T,
            ) -> monoio::BufResult<usize, T> {
                (Ok(0), buf)
            }
            async fn readv<T: monoio::buf::IoVecBufMut>(
                &mut self,
                buf: T,
            ) -> monoio::BufResult<usize, T> {
                (Ok(0), buf)
            }
        }
        build_core_runtime().unwrap().block_on(async {
            for input_drained in [true, false] {
                let mut slot = write_watch::Slot::default();
                let closed = monoio::time::timeout(
                    WINDOW * 10,
                    close_after_response(
                        &mut Stuck,
                        &WriteOutcome::new(false, false),
                        input_drained,
                        &CancellationToken::new(),
                        &mut SendProgress::with_slot(Some(WINDOW), &mut slot),
                    ),
                )
                .await;
                assert!(closed.is_ok(), "input_drained={input_drained}");
            }
        });
    }

    /// A write into a large send buffer reports nothing until about a third of it has
    /// drained. A client that reads all along, only not that fast, is not stalled; one
    /// that reads nothing is cut off as before.
    #[test]
    fn a_client_draining_a_large_send_buffer_is_not_cut_off() {
        use std::io::Read;
        use std::os::fd::AsRawFd;
        let window = Duration::from_millis(150);
        let run = |reads: bool| {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            socket2::SockRef::from(&listener)
                .set_send_buffer_size(3 << 20)
                .unwrap();
            listener.set_nonblocking(true).unwrap();
            let addr = listener.local_addr().unwrap();
            let (done, stop) = std::sync::mpsc::channel::<()>();
            let client = std::thread::spawn(move || {
                let mut stream = std::net::TcpStream::connect(addr).unwrap();
                let mut chunk = vec![0; 32 * 1024];
                while stop.recv_timeout(Duration::from_millis(40))
                    == Err(std::sync::mpsc::RecvTimeoutError::Timeout)
                {
                    if reads && stream.read_exact(&mut chunk).is_err() {
                        break;
                    }
                }
            });
            let mut runtime = build_core_runtime().unwrap();
            let result = runtime.block_on(async {
                let listener = TcpListener::from_std(listener).unwrap();
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut slot = write_watch::Slot::default();
                slot.tcp_fd = Some(stream.as_raw_fd());
                let mut progress = SendProgress::with_slot(Some(window), &mut slot);
                monoio::time::timeout(
                    window * 14,
                    progress.write_all(&mut stream, vec![b'x'; 64 << 20]),
                )
                .await
            });
            drop(done);
            client.join().unwrap();
            result.map(|sent| sent.map(|_| ()))
        };
        // write_watch keeps one sweeper per thread, for the thread's one runtime.
        let (reading, silent) = std::thread::scope(|scope| {
            let reading = scope.spawn(|| run(true));
            let silent = scope.spawn(|| run(false));
            (reading.join().unwrap(), silent.join().unwrap())
        });
        assert!(reading.is_err(), "still sending when the test ends");
        let silent = silent.expect("cut off before the test ends");
        assert_eq!(silent.unwrap_err().kind(), io::ErrorKind::TimedOut);
    }

    /// A refusal waits behind earlier responses for as long as the client keeps reading them.
    #[test]
    fn a_refusal_reaches_a_client_that_is_still_reading_earlier_responses() {
        use std::io::{Read, Write};
        use std::os::fd::AsRawFd;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        socket2::SockRef::from(&listener)
            .set_send_buffer_size(1 << 20)
            .unwrap();
        // Room must take longer than the send window to open, which a buffer capped by
        // net.core.wmem_max would not show.
        if socket2::SockRef::from(&listener)
            .send_buffer_size()
            .unwrap()
            < 2 << 20
        {
            eprintln!("skipped: net.core.wmem_max is below 1 MiB");
            return;
        }
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap();
        let client = std::thread::spawn(move || {
            // A small receive buffer: with a large one the kernel reports a slow reader's
            // progress in steps longer than the test's send window.
            let socket =
                socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None).unwrap();
            socket.set_recv_buffer_size(64 * 1024).unwrap();
            socket.connect(&addr.into()).unwrap();
            let mut stream = std::net::TcpStream::from(socket);
            let mut chunk = vec![0; 32 * 1024];
            let slow_until = std::time::Instant::now() + Duration::from_secs(2);
            let mut tail = Vec::new();
            loop {
                let slow = std::time::Instant::now() < slow_until;
                if slow {
                    std::thread::sleep(Duration::from_millis(40));
                }
                match stream.read(&mut chunk) {
                    Ok(0) | Err(_) => return tail,
                    Ok(n) => {
                        tail.extend_from_slice(&chunk[..n]);
                        let excess = tail.len().saturating_sub(256);
                        tail.drain(..excess);
                    }
                }
            }
        });
        let mut runtime = build_core_runtime().unwrap();
        runtime.block_on(async {
            let listener = TcpListener::from_std(listener).unwrap();
            let (mut stream, _) = listener.accept().await.unwrap();
            // SAFETY: the descriptor stays open in `stream` and is not closed here.
            let mut raw = std::mem::ManuallyDrop::new(unsafe {
                <std::net::TcpStream as std::os::fd::FromRawFd>::from_raw_fd(stream.as_raw_fd())
            });
            raw.set_nonblocking(true).unwrap();
            let earlier = vec![b'x'; 64 * 1024];
            while raw.write(&earlier).is_ok() {}
            let mut slot = write_watch::Slot::default();
            slot.tcp_fd = Some(stream.as_raw_fd());
            write_status_close(
                &mut stream,
                &mut slot,
                400,
                "Bad Request",
                &CancellationToken::new(),
            )
            .await;
        });
        // Closes the socket also when the refusal was given up.
        drop(runtime);
        let tail = String::from_utf8(client.join().unwrap()).unwrap();
        assert!(
            tail.contains("HTTP/1.1 400 Bad Request\r\n"),
            "the refusal never arrived"
        );
    }

    /// Accepts at most `per_write` bytes per call, after `delay`: a reader that drains
    /// the socket at a fixed slow rate.
    struct Trickle {
        per_write: usize,
        delay: Duration,
        wire: Vec<u8>,
    }

    impl Trickle {
        fn new(per_write: usize, delay: Duration) -> Self {
            Self {
                per_write,
                delay,
                wire: Vec::new(),
            }
        }
    }

    impl AsyncWriteRent for Trickle {
        async fn write<T: monoio::buf::IoBuf>(&mut self, buf: T) -> monoio::BufResult<usize, T> {
            monoio::time::sleep(self.delay).await;
            let n = buf.bytes_init().min(self.per_write);
            // SAFETY: an IoBuf guarantees `bytes_init` initialized bytes at `read_ptr`,
            // and `n` never exceeds that.
            let bytes = unsafe { std::slice::from_raw_parts(buf.read_ptr(), n) };
            self.wire.extend_from_slice(bytes);
            (Ok(n), buf)
        }

        async fn writev<T: monoio::buf::IoVecBuf>(
            &mut self,
            buf: T,
        ) -> monoio::BufResult<usize, T> {
            monoio::time::sleep(self.delay).await;
            let mut n = 0;
            for index in 0..buf.read_iovec_len() {
                // SAFETY: an IoVecBuf guarantees `read_iovec_len` valid iovecs over
                // initialized bytes at `read_iovec_ptr`.
                let slice = unsafe {
                    let iov = &*buf.read_iovec_ptr().add(index);
                    std::slice::from_raw_parts(iov.iov_base as *const u8, iov.iov_len)
                };
                let take = slice.len().min(self.per_write - n);
                self.wire.extend_from_slice(&slice[..take]);
                n += take;
                if n == self.per_write {
                    break;
                }
            }
            (Ok(n), buf)
        }

        async fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }

        async fn shutdown(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    const BODY_LEN: usize = 256 * 1024;

    fn temp_file(tag: &str) -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!(
            "httpjet-send-progress-{tag}-{}.bin",
            std::process::id()
        ));
        std::fs::write(&path, vec![b'f'; BODY_LEN]).unwrap();
        path
    }

    /// Every body shape the H1 writer serves, each `BODY_LEN` bytes.
    fn bodies(file: &std::path::Path) -> Vec<(&'static str, bridge::BridgeBody)> {
        let stream = |len: Option<u64>| {
            let (tx, rx) = tokio::sync::mpsc::channel(BODY_LEN / 8192);
            for _ in 0..BODY_LEN / 8192 {
                tx.try_send(Ok(bytes::Bytes::from(vec![b's'; 8192])))
                    .unwrap();
            }
            bridge::BridgeBody::Stream { rx, len }
        };
        vec![
            (
                "full",
                bridge::BridgeBody::Full(bytes::Bytes::from(vec![b'b'; BODY_LEN])),
            ),
            ("stream", stream(Some(BODY_LEN as u64))),
            ("chunked", stream(None)),
            (
                "file",
                bridge::BridgeBody::File(hj_core::FileBody {
                    path: file.to_path_buf(),
                    file: Some(std::fs::File::open(file).unwrap()),
                    len: BODY_LEN as u64,
                    range: None,
                    cached: None,
                }),
            ),
        ]
    }

    /// Write one response through `writer` under `WINDOW`, bounded by a deadline long
    /// enough for any correct outcome. Returns (failed, elapsed, writer).
    fn send<W: AsyncWriteRent>(
        mut writer: W,
        body: bridge::BridgeBody,
        throttle: Option<hj_http::BandwidthThrottle>,
    ) -> (bool, Duration, W) {
        let response = bridge::BridgeResp {
            suppress_h2_hints: false,
            completion: None,
            status: http::StatusCode::OK,
            headers: http::HeaderMap::new(),
            shared_headers: None,
            body,
            bw_rate: None,
        };
        let mut runtime = build_core_runtime().unwrap();
        runtime.block_on(async move {
            let mut throttle = throttle;
            let started = Instant::now();
            let outcome = monoio::time::timeout(
                Duration::from_secs(5),
                write_h1_response(
                    &mut writer,
                    response,
                    false,
                    true,
                    false,
                    &mut throttle,
                    None,
                    Some(WINDOW),
                    &CancellationToken::new(),
                ),
            )
            .await
            .expect("the response must finish or fail, never hang");
            (outcome.failed, started.elapsed(), writer)
        })
    }

    #[test]
    fn a_reader_below_the_minimum_rate_is_cut_off_for_every_body_shape() {
        let file = temp_file("slow");
        for (shape, body) in bodies(&file) {
            // ~5 KiB per 200 ms window, a third of the floor (and slower under load).
            let (failed, elapsed, writer) =
                send(Trickle::new(256, Duration::from_millis(10)), body, None);
            assert!(failed, "{shape}: a trickling reader must fail the response");
            assert!(
                elapsed < Duration::from_secs(2),
                "{shape}: cut off after one window, not after the whole body ({elapsed:?})"
            );
            assert!(writer.wire.len() < BODY_LEN, "{shape}");
        }
        let _ = std::fs::remove_file(file);
    }

    #[test]
    fn a_reader_above_the_minimum_rate_receives_every_body_shape() {
        let file = temp_file("fast");
        for (shape, body) in bodies(&file) {
            // ~160 KiB per 200 ms window: ten times the floor.
            let (failed, _, writer) =
                send(Trickle::new(8192, Duration::from_millis(10)), body, None);
            assert!(!failed, "{shape}: a reader above the floor must be served");
            assert!(writer.wire.len() >= BODY_LEN, "{shape}");
        }
        let _ = std::fs::remove_file(file);
    }

    #[test]
    fn throttle_sleeps_and_backend_waits_do_not_count_against_the_window() {
        // Pacing 768 KiB at 512 KiB/s sleeps ~1 s, five windows, with an instant reader.
        let body = bridge::BridgeBody::Full(bytes::Bytes::from(vec![b'p'; 768 * 1024]));
        let (failed, elapsed, _) = send(
            Trickle::new(usize::MAX, Duration::ZERO),
            body,
            hj_http::BandwidthThrottle::new(512 * 1024),
        );
        assert!(
            !failed,
            "a configured bandwidth limit must not trip the rule"
        );
        assert!(
            elapsed >= WINDOW * 2,
            "the throttle really paced ({elapsed:?})"
        );

        // A backend that pauses longer than the window between chunks.
        let (tx, rx) = tokio::sync::mpsc::channel(1);
        let producer = std::thread::spawn(move || {
            for _ in 0..3 {
                std::thread::sleep(WINDOW + Duration::from_millis(100));
                tx.blocking_send(Ok(bytes::Bytes::from_static(b"event")))
                    .unwrap();
            }
        });
        let (failed, _, writer) = send(
            Trickle::new(usize::MAX, Duration::ZERO),
            bridge::BridgeBody::Stream { rx, len: None },
            None,
        );
        producer.join().unwrap();
        assert!(!failed, "a slow backend must not trip the client rule");
        assert!(writer.wire.ends_with(b"0\r\n\r\n"));
    }

    /// Records each write call's length.
    #[derive(Default)]
    struct WriteSizes(Vec<usize>);

    impl AsyncWriteRent for WriteSizes {
        async fn write<T: monoio::buf::IoBuf>(&mut self, buf: T) -> monoio::BufResult<usize, T> {
            let n = buf.bytes_init();
            self.0.push(n);
            (Ok(n), buf)
        }

        async fn writev<T: monoio::buf::IoVecBuf>(
            &mut self,
            buf: T,
        ) -> monoio::BufResult<usize, T> {
            let n = (0..buf.read_iovec_len())
                // SAFETY: an IoVecBuf guarantees `read_iovec_len` valid iovecs.
                .map(|index| unsafe { (*buf.read_iovec_ptr().add(index)).iov_len })
                .sum();
            self.0.push(n);
            (Ok(n), buf)
        }

        async fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }

        async fn shutdown(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn file_fallback_reads_into_one_bounded_buffer() {
        let path = std::env::temp_dir().join(format!(
            "httpjet-send-progress-fallback-{}.bin",
            std::process::id()
        ));
        let len = 3 * H1_FILE_READ_CHUNK + 123;
        std::fs::write(&path, vec![b'x'; len]).unwrap();
        let body = bridge::BridgeBody::File(hj_core::FileBody {
            path: path.clone(),
            file: Some(std::fs::File::open(&path).unwrap()),
            len: len as u64,
            range: None,
            cached: None,
        });
        let (failed, _, writes) = send(WriteSizes::default(), body, None);
        let _ = std::fs::remove_file(path);
        assert!(!failed);
        let body_writes = &writes.0[1..];
        assert_eq!(body_writes.iter().sum::<usize>(), len);
        assert!(
            body_writes.iter().all(|&n| n <= H1_FILE_READ_CHUNK),
            "no fallback chunk may exceed the bounded read buffer: {body_writes:?}"
        );
    }

    /// A small complete response is bounded too: a client that reads nothing and
    /// shrinks its receive window can leave even a 60 KiB write unable to finish
    /// (fb8bdd8 wrote these with no deadline at all).
    #[test]
    fn a_small_response_to_a_reader_that_never_reads_fails_after_its_windows() {
        use socket2::{Domain, Socket, Type};

        let response = |len: usize| bridge::BridgeResp {
            suppress_h2_hints: false,
            completion: None,
            status: http::StatusCode::OK,
            headers: http::HeaderMap::new(),
            shared_headers: None,
            body: bridge::BridgeBody::Full(bytes::Bytes::from(vec![b'x'; len])),
            bw_rate: None,
        };
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        socket2::SockRef::from(&listener)
            .set_send_buffer_size(4 * 1024)
            .unwrap();
        let address = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
        let client = std::thread::spawn(move || {
            let socket = Socket::new(Domain::IPV4, Type::STREAM, None).unwrap();
            socket.set_recv_buffer_size(4 * 1024).unwrap();
            socket.connect(&address.into()).unwrap();
            // Read nothing; hold the connection open until the server gives up.
            let _ = done_rx.recv_timeout(Duration::from_secs(10));
            drop(socket);
        });
        let mut runtime = build_core_runtime().unwrap();
        let (failed, elapsed) = runtime.block_on(async move {
            let listener = TcpListener::from_std(listener).unwrap();
            let (mut socket, _) = listener.accept().await.unwrap();
            let started = Instant::now();
            let outcome = monoio::time::timeout(
                Duration::from_secs(5),
                write_h1_response(
                    &mut socket,
                    response(60 * 1024),
                    false,
                    true,
                    false,
                    &mut None,
                    None,
                    Some(WINDOW),
                    &CancellationToken::new(),
                ),
            )
            .await
            .expect("a small response must not wait on a client that never reads");
            (outcome.failed, started.elapsed())
        });
        let _ = done_tx.send(());
        client.join().unwrap();
        assert!(failed, "a reader that never reads must fail the response");
        assert!(elapsed < Duration::from_secs(2), "{elapsed:?}");
    }

    #[test]
    fn sendfile_to_a_stalled_reader_fails_after_one_window() {
        use std::io::Read;

        let path = std::env::temp_dir().join(format!(
            "httpjet-send-progress-sendfile-{}.bin",
            std::process::id()
        ));
        let len = 64 * 1024 * 1024;
        std::fs::File::create(&path).unwrap().set_len(len).unwrap();
        let response = bridge::BridgeResp {
            suppress_h2_hints: false,
            completion: None,
            status: http::StatusCode::OK,
            headers: http::HeaderMap::new(),
            shared_headers: None,
            body: bridge::BridgeBody::File(hj_core::FileBody {
                path: path.clone(),
                file: Some(std::fs::File::open(&path).unwrap()),
                len,
                range: None,
                cached: None,
            }),
            bw_rate: None,
        };
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        // Accepted sockets inherit the small send buffer, so the reader stalls quickly.
        socket2::SockRef::from(&listener)
            .set_send_buffer_size(16 * 1024)
            .unwrap();
        let address = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let (done_tx, done_rx) = std::sync::mpsc::channel::<()>();
        let client = std::thread::spawn(move || {
            let socket = Socket::new(Domain::IPV4, Type::STREAM, None).unwrap();
            socket.set_recv_buffer_size(16 * 1024).unwrap();
            socket.connect(&address.into()).unwrap();
            let mut socket: std::net::TcpStream = socket.into();
            let mut byte = [0u8; 1];
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                socket.read_exact(&mut byte).unwrap();
                head.push(byte[0]);
            }
            // Stop reading but hold the connection open until the server gives up.
            let _ = done_rx.recv_timeout(Duration::from_secs(10));
        });
        let mut runtime = build_core_runtime().unwrap();
        let (failed, elapsed) = runtime.block_on(async move {
            let listener = TcpListener::from_std(listener).unwrap();
            let (mut socket, _) = listener.accept().await.unwrap();
            let fd = socket.as_raw_fd();
            let started = Instant::now();
            let outcome = monoio::time::timeout(
                Duration::from_secs(5),
                write_h1_response(
                    &mut socket,
                    response,
                    false,
                    false,
                    false,
                    &mut None,
                    Some(fd),
                    Some(WINDOW),
                    &CancellationToken::new(),
                ),
            )
            .await
            .expect("a stalled sendfile must fail within the window, not the old 60 s");
            (outcome.failed, started.elapsed())
        });
        let _ = done_tx.send(());
        client.join().unwrap();
        let _ = std::fs::remove_file(path);
        assert!(failed, "a stalled reader must fail the file response");
        assert!(elapsed < Duration::from_secs(2), "{elapsed:?}");
    }
}

#[cfg(test)]
static H1_SENDFILE_BYTES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

#[inline]
fn observe_h1_sendfile(written: usize) {
    #[cfg(test)]
    H1_SENDFILE_BYTES.fetch_add(written as u64, std::sync::atomic::Ordering::Relaxed);
    #[cfg(not(test))]
    let _ = written;
}

/// `sendfile(2)` itself is synchronous. Monoio may own a blocking socket fd,
/// which would pin the entire thread-per-core worker when a client stops
/// reading. Switch the shared file description to nonblocking before the first
/// call; monoio's socket operations and the direct-write wrapper already
/// support this mode.
fn enable_nonblocking_sendfile(fd: std::os::fd::RawFd) -> bool {
    // SAFETY: `fd` is the live connection descriptor and both fcntl operations
    // only inspect/update its status flags.
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFL);
        flags >= 0
            && (flags & libc::O_NONBLOCK != 0
                || libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) == 0)
    }
}

/// (Tier 2) Throttled full-body write: the head goes out immediately, then the body in
/// 64 KiB slices, each gated by the token bucket (acquire → sleep the returned µs).
async fn paced_h1_body<S>(
    stream: &mut S,
    head: Vec<u8>,
    body: bytes::Bytes,
    throttle: &mut hj_http::BandwidthThrottle,
    progress: &mut SendProgress<'_>,
) -> io::Result<()>
where
    S: AsyncWriteRent,
{
    progress.write_all(stream, head).await?;
    const SLICE: usize = 64 * 1024;
    let mut off = 0usize;
    while off < body.len() {
        let end = (off + SLICE).min(body.len());
        let chunk = body.slice(off..end);
        let wait = throttle.acquire(chunk.len() as u64);
        if wait > 0 {
            monoio::time::sleep(std::time::Duration::from_micros(wait)).await;
        }
        progress.write_all(stream, chunk).await?;
        off = end;
    }
    Ok(())
}

/// Write a streamed H1 response: head, then drain the chunk channel. `len: Some(n)` ⇒
/// `content-length: n` + raw bytes (resumable downloads); `None` ⇒ `transfer-encoding:
/// chunked`. `HEAD` and body-forbidden statuses write only the head. An `Err(())` from the
/// channel is a mid-stream upstream abort AFTER the head was sent — we can no longer 502, so
/// close the connection (a partial body under CL, or an unterminated chunked stream, would
/// desync the next pipelined request).
async fn write_h1_stream<S>(
    stream: &mut S,
    buffers: &mut h1_write_buffers::ResponseBuffers,
    emit_103: bool,
    status: http::StatusCode,
    headers: &http::HeaderMap,
    mut rx: tokio::sync::mpsc::Receiver<Result<bytes::Bytes, ()>>,
    len: Option<u64>,
    is_head: bool,
    keep_alive: bool,
    http10: bool,
    throttle: &mut Option<hj_http::BandwidthThrottle>,
    progress: &mut SendProgress<'_>,
    shutdown: &CancellationToken,
) -> WriteOutcome
where
    S: AsyncWriteRent,
{
    // An HTTP/1.0 recipient cannot decode chunked framing (RFC 9112 §6.1): an
    // unknown-length body is delimited by closing the connection instead (#609).
    let mut framing = h1_response_framing(status, headers, len, is_head);
    let close_delimited = http10 && framing == H1ResponseFraming::Chunked;
    if close_delimited {
        framing = H1ResponseFraming::None;
    }
    let keep_alive = keep_alive && !close_delimited;
    let (mut head_buf, has_interim) =
        stream_response_head(buffers, emit_103, status, headers, framing, keep_alive);
    let mut stream_ended = hj_core::response_body_forbidden(is_head, status);
    if stream_ended {
        rx.close();
    }
    let chunked = framing == H1ResponseFraming::Chunked;
    // Non-blocking head+chunk coalescing: when the producer already queued an
    // initial body chunk (and possibly EOF) before we flush headers, merge small
    // payloads into the head buffer so small streamed responses emit one write /
    // TLS record without adding any TTFB wait. Keep 103 Early Hints head writes
    // separate from streamed body chunks (#975).
    let mut deferred_chunk: Option<bytes::Bytes> = None;
    if !stream_ended && throttle.is_none() && !has_interim {
        const COALESCE_MAX: usize = 16 * 1024;
        loop {
            match rx.try_recv() {
                Ok(Ok(b)) if b.is_empty() => continue,
                Ok(Ok(b)) => {
                    let extra = if chunked {
                        b.len().saturating_add(24)
                    } else {
                        b.len()
                    };
                    if head_buf.len().saturating_add(extra) <= COALESCE_MAX {
                        if chunked {
                            push_u64_hex(&mut head_buf, b.len() as u64);
                            head_buf.extend_from_slice(b"\r\n");
                            head_buf.extend_from_slice(&b);
                            head_buf.extend_from_slice(b"\r\n");
                        } else {
                            head_buf.extend_from_slice(&b);
                        }
                        match rx.try_recv() {
                            Err(tokio::sync::mpsc::error::TryRecvError::Disconnected) => {
                                if chunked {
                                    head_buf.extend_from_slice(b"0\r\n\r\n");
                                }
                                stream_ended = true;
                            }
                            Ok(Ok(next)) if !next.is_empty() => deferred_chunk = Some(next),
                            Ok(Ok(_)) => {}
                            Ok(Err(())) => {
                                // Still flush head + first valid chunk, then abort on the next loop turn?
                                // Wait: producer aborted immediately after first chunk — send head+chunk
                                // and return error outcome so the connection closes cleanly.
                                let _ = progress.write_all(stream, head_buf).await;
                                return WriteOutcome::new(true, keep_alive);
                            }
                            Err(tokio::sync::mpsc::error::TryRecvError::Empty) => {}
                        }
                    } else {
                        deferred_chunk = Some(b);
                    }
                    break;
                }
                Ok(Err(())) => {
                    let _ = progress.write_all(stream, head_buf).await;
                    return WriteOutcome::new(true, keep_alive);
                }
                Err(tokio::sync::mpsc::error::TryRecvError::Disconnected) => {
                    if chunked {
                        head_buf.extend_from_slice(b"0\r\n\r\n");
                    }
                    stream_ended = true;
                    break;
                }
                Err(tokio::sync::mpsc::error::TryRecvError::Empty) => break,
            }
        }
    }
    match progress.write_all(stream, head_buf).await {
        Ok(head) => buffers.recycle_stream_head(head),
        Err(_) => return WriteOutcome::new(true, keep_alive),
    }
    if stream_ended {
        return WriteOutcome::new(false, keep_alive);
    }
    let mut stopping = false;
    loop {
        let item = if let Some(b) = deferred_chunk.take() {
            Ok(b)
        } else {
            match next_stream_chunk(&mut rx, shutdown, &mut stopping).await {
                Ok(Some(item)) => item,
                Ok(None) => break,
                // Idle on its backend through the shutdown grace: closing short of the
                // terminator (or of Content-Length) is H1's truncation signal (#1034).
                Err(()) => return WriteOutcome::new(true, keep_alive),
            }
        };
        match item {
            Ok(b) => {
                if b.is_empty() {
                    continue;
                }
                if let Some(t) = throttle.as_mut() {
                    let wait = t.acquire(b.len() as u64);
                    if wait > 0 {
                        monoio::time::sleep(std::time::Duration::from_micros(wait)).await;
                    }
                }
                let result = if chunked {
                    if stream.stages_borrowed_slices() && b.len() <= 65_536 {
                        let mut prefix = [0u8; 20];
                        let mut plen = 0usize;
                        {
                            let mut tmp = [0u8; 16];
                            let mut n = b.len() as u64;
                            let mut i = 0usize;
                            while n > 0 {
                                let d = (n & 0xf) as u8;
                                tmp[i] = if d < 10 { b'0' + d } else { b'a' + (d - 10) };
                                i += 1;
                                n >>= 4;
                            }
                            if i == 0 {
                                tmp[0] = b'0';
                                i = 1;
                            }
                            while i > 0 {
                                i -= 1;
                                prefix[plen] = tmp[i];
                                plen += 1;
                            }
                            prefix[plen] = b'\r';
                            prefix[plen + 1] = b'\n';
                            plen += 2;
                        }
                        let total_len = plen + b.len() + 2;
                        stage_and_flush_borrowed_slices(
                            stream,
                            progress,
                            &[&prefix[..plen], &b, b"\r\n"],
                            total_len,
                            false,
                        )
                        .await
                    } else {
                        let mut prefix = Vec::with_capacity(20);
                        push_u64_hex(&mut prefix, b.len() as u64);
                        prefix.extend_from_slice(b"\r\n");
                        progress
                            .write_vectored(
                                stream,
                                vec![
                                    bytes::Bytes::from(prefix),
                                    b,
                                    bytes::Bytes::from_static(b"\r\n"),
                                ],
                            )
                            .await
                    }
                } else {
                    progress.write_all(stream, b).await.map(drop)
                };
                if result.is_err() {
                    return WriteOutcome::new(true, keep_alive);
                }
            }
            Err(()) => return WriteOutcome::new(true, keep_alive), // upstream abort
        }
    }
    if chunked
        && progress
            .write_all(stream, bytes::Bytes::from_static(b"0\r\n\r\n"))
            .await
            .is_err()
    {
        return WriteOutcome::new(true, keep_alive);
    }
    WriteOutcome::new(false, keep_alive)
}

#[allow(clippy::too_many_arguments)]
async fn write_h1_frames<S: AsyncWriteRent>(
    stream: &mut S,
    buffers: &mut h1_write_buffers::ResponseBuffers,
    emit_103: bool,
    status: http::StatusCode,
    headers: &http::HeaderMap,
    mut rx: tokio::sync::mpsc::Receiver<Result<bridge::StreamFrame, ()>>,
    length: Option<u64>,
    is_head: bool,
    keep_alive: bool,
    http10: bool,
    throttle: &mut Option<hj_http::BandwidthThrottle>,
    progress: &mut SendProgress<'_>,
    shutdown: &CancellationToken,
) -> WriteOutcome {
    let keep_alive = keep_alive && !http10;
    let framing = if http10 {
        H1ResponseFraming::None
    } else {
        h1_response_framing(
            status,
            headers,
            if is_head { length } else { None },
            is_head,
        )
    };
    let (head, _) = stream_response_head(buffers, emit_103, status, headers, framing, keep_alive);
    match progress.write_all(stream, head).await {
        Ok(head) => buffers.recycle_stream_head(head),
        Err(_) => return WriteOutcome::new(true, keep_alive),
    }
    if hj_core::response_body_forbidden(is_head, status) {
        rx.close();
        return WriteOutcome::new(false, keep_alive);
    }
    let mut stopping = false;
    loop {
        let envelope = match next_stream_chunk(&mut rx, shutdown, &mut stopping).await {
            Ok(Some(Ok(envelope))) => envelope,
            Ok(None) => break,
            _ => return WriteOutcome::new(true, keep_alive),
        };
        let _trailer_lease = envelope.trailer_lease;
        match envelope.frame.into_data() {
            Ok(data) => {
                if data.is_empty() {
                    continue;
                }
                if let Some(throttle) = throttle.as_mut() {
                    let wait = throttle.acquire(data.len() as u64);
                    if wait > 0 {
                        monoio::time::sleep(std::time::Duration::from_micros(wait)).await;
                    }
                }
                let written = if http10 {
                    progress.write_all(stream, data).await.map(drop)
                } else if stream.stages_borrowed_slices() && data.len() <= 65_536 {
                    use std::io::Write;
                    const PREFIX_LEN: usize = 20;
                    let mut prefix = [0u8; PREFIX_LEN];
                    let mut dst = prefix.as_mut_slice();
                    let _ = write!(dst, "{:x}\r\n", data.len());
                    let plen = PREFIX_LEN.saturating_sub(dst.len());
                    let pslice = prefix.get(..plen).unwrap_or_default();
                    let total_len = plen + data.len() + 2;
                    stage_and_flush_borrowed_slices(
                        stream,
                        progress,
                        &[pslice, &data, b"\r\n"],
                        total_len,
                        false,
                    )
                    .await
                } else {
                    let mut prefix = Vec::with_capacity(20);
                    push_u64_hex(&mut prefix, data.len() as u64);
                    prefix.extend_from_slice(b"\r\n");
                    progress
                        .write_vectored(
                            stream,
                            vec![
                                bytes::Bytes::from(prefix),
                                data,
                                bytes::Bytes::from_static(b"\r\n"),
                            ],
                        )
                        .await
                };
                if written.is_err() {
                    return WriteOutcome::new(true, keep_alive);
                }
            }
            Err(frame) => {
                let Ok(trailers) = frame.into_trailers() else {
                    return WriteOutcome::new(true, keep_alive);
                };
                if hj_core::trailers::validate_trailers(&trailers, 64 * 1024).is_err() {
                    return WriteOutcome::new(true, keep_alive);
                }
                if !http10 {
                    let mut terminal = b"0\r\n".to_vec();
                    for (name, value) in &trailers {
                        terminal.extend_from_slice(name.as_str().as_bytes());
                        terminal.extend_from_slice(b": ");
                        terminal.extend_from_slice(value.as_bytes());
                        terminal.extend_from_slice(b"\r\n");
                    }
                    terminal.extend_from_slice(b"\r\n");
                    if progress.write_all(stream, terminal).await.is_err() {
                        return WriteOutcome::new(true, keep_alive);
                    }
                }
                return WriteOutcome::new(false, keep_alive);
            }
        }
    }
    let failed = !http10
        && progress
            .write_all(stream, bytes::Bytes::from_static(b"0\r\n\r\n"))
            .await
            .is_err();
    WriteOutcome::new(failed, keep_alive)
}

/// Append interim and final headers in one owned buffer. Keep interim
/// responses separate from the optional first body chunk.
fn stream_response_head(
    buffers: &mut h1_write_buffers::ResponseBuffers,
    emit_103: bool,
    status: http::StatusCode,
    headers: &http::HeaderMap,
    framing: H1ResponseFraming,
    keep_alive: bool,
) -> (Vec<u8>, bool) {
    let mut head = buffers.take_stream_head();
    let interim = emit_103 && append_103_early_hints(&mut head, headers);
    append_h1_head_framed(&mut head, status, headers, framing, keep_alive);
    (head, interim)
}

#[cfg(test)]
fn serialize_h1_stream_head(
    status: http::StatusCode,
    headers: &http::HeaderMap,
    len: Option<u64>,
    is_head: bool,
    keep_alive: bool,
) -> Vec<u8> {
    serialize_h1_head_framed(
        status,
        headers,
        h1_response_framing(status, headers, len, is_head),
        keep_alive,
    )
}

#[cfg(test)]
fn serialize_h1_head_framed(
    status: http::StatusCode,
    headers: &http::HeaderMap,
    framing: H1ResponseFraming,
    keep_alive: bool,
) -> Vec<u8> {
    let mut out = Vec::new();
    append_h1_head_framed(&mut out, status, headers, framing, keep_alive);
    out
}

/// How long sent data may stay unacknowledged before the kernel aborts the connection:
/// the configured `connTimeout`, the same bound as the other per-connection deadlines.
fn tcp_user_timeout(state: &crate::state::ServerState) -> std::time::Duration {
    state
        .serve_config
        .header_read_timeout
        .unwrap_or(std::time::Duration::from_secs(60))
}

/// Set TCP_NODELAY, SO_KEEPALIVE (+ idle/interval), and TCP_USER_TIMEOUT on the
/// listening socket once so Linux inherits them into every accepted child socket
/// via `sk_clone_lock`, avoiding 5 setsockopt syscalls per accepted connection.
/// Returns `true` only if every setsockopt succeeded.
fn configure_listener_tcp_options(fd: i32, user_timeout: std::time::Duration) -> bool {
    let one: libc::c_int = 1;
    let idle: libc::c_int = hj_proxy::PROXY_KEEPALIVE_IDLE
        .as_secs()
        .clamp(1, i32::MAX as u64) as libc::c_int;
    let intvl: libc::c_int = hj_proxy::PROXY_KEEPALIVE_INTERVAL
        .as_secs()
        .clamp(1, i32::MAX as u64) as libc::c_int;
    let utimeout: libc::c_uint = user_timeout.as_millis().min(u32::MAX as u128) as libc::c_uint;

    // SAFETY: `fd` is a live listening TCP socket owned by the caller; each
    // `val` pointer points to a properly sized, initialized C integer.
    unsafe {
        let ok_nodelay = libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_NODELAY,
            (&raw const one).cast(),
            std::mem::size_of_val(&one) as libc::socklen_t,
        ) == 0;
        let ok_ka = libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_KEEPALIVE,
            (&raw const one).cast(),
            std::mem::size_of_val(&one) as libc::socklen_t,
        ) == 0;
        let ok_idle = libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_KEEPIDLE,
            (&raw const idle).cast(),
            std::mem::size_of_val(&idle) as libc::socklen_t,
        ) == 0;
        let ok_intvl = libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_KEEPINTVL,
            (&raw const intvl).cast(),
            std::mem::size_of_val(&intvl) as libc::socklen_t,
        ) == 0;
        let ok_ut = libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_USER_TIMEOUT,
            (&raw const utimeout).cast(),
            std::mem::size_of_val(&utimeout) as libc::socklen_t,
        ) == 0;
        ok_nodelay && ok_ka && ok_idle && ok_intvl && ok_ut
    }
}

/// Build a `SO_REUSEPORT` TCP listener (std) for a monoio runtime to adopt via
/// [`TcpListener::from_std`]. One independent socket is created PER worker so the
/// kernel load-balances accepts across the per-core runtimes.
fn reuseport_std_listener(addr: SocketAddr) -> io::Result<std::net::TcpListener> {
    let domain = if addr.is_ipv6() {
        Domain::IPV6
    } else {
        Domain::IPV4
    };
    let sock = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    if addr.is_ipv6() {
        sock.set_only_v6(true)?;
    }
    sock.set_reuse_address(true)?;
    sock.set_reuse_port(true)?;
    sock.set_nonblocking(true)?;
    sock.bind(&addr.into())?;
    // Best-effort TCP Fast Open (queue 256): saves 1 RTT for TFO-capable clients
    // and is transparent to standard TCP peers.
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        let qlen: libc::c_int = 256;
        // SAFETY: `sock` is a valid bound TCP socket and `qlen` is a valid c_int.
        unsafe {
            let _ = libc::setsockopt(
                sock.as_raw_fd(),
                libc::IPPROTO_TCP,
                libc::TCP_FASTOPEN,
                (&raw const qlen).cast(),
                std::mem::size_of_val(&qlen) as libc::socklen_t,
            );
        }
    }
    sock.listen(4096)?;
    Ok(sock.into())
}

/// One read into the CONNECTION-OWNED scratch (reused across every read of the
/// connection — monoio's rent API hands the Vec back after each op). Previously this
/// allocated a fresh 8 KiB Vec per read, including each idle keep-alive timeout tick.
/// Returns the number of bytes read; data lands in `scratch[..n]`.
async fn read_timeout_slot<S>(
    stream: &mut S,
    timeout: Option<std::time::Duration>,
    scratch: &mut Vec<u8>,
    slot: &mut write_watch::Slot,
) -> io::Result<usize>
where
    S: monoio::io::AsyncReadRent,
{
    let Some(d) = timeout else {
        return read_timeout(stream, None, scratch).await;
    };
    if d < std::time::Duration::from_secs(1) {
        return read_timeout(stream, Some(d), scratch).await;
    }
    scratch.clear();
    if scratch.capacity() == 0 {
        scratch.reserve(8192);
    }
    let buf = std::mem::take(scratch);
    let idle_started = write_watch::coarse_now();
    let mut read_fut = std::pin::pin!(stream.read(buf));
    let res = std::future::poll_fn(|cx| {
        if let std::task::Poll::Ready(out) = read_fut.as_mut().poll(cx) {
            return std::task::Poll::Ready(Ok(out));
        }
        if slot.poll_idle_timeout(idle_started, d, cx.waker()) {
            return std::task::Poll::Ready(Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "read timed out",
            )));
        }
        std::task::Poll::Pending
    })
    .await;
    match res {
        Ok((Ok(n), b)) => {
            *scratch = b;
            Ok(n)
        }
        Ok((Err(e), _)) => Err(e),
        Err(e) => Err(e),
    }
}

async fn read_timeout<S>(
    stream: &mut S,
    timeout: Option<std::time::Duration>,
    scratch: &mut Vec<u8>,
) -> io::Result<usize>
where
    S: monoio::io::AsyncReadRent,
{
    scratch.clear();
    if scratch.capacity() == 0 {
        scratch.reserve(8192);
    }
    let buf = std::mem::take(scratch);
    match timeout {
        Some(d) if d < std::time::Duration::from_secs(1) => {
            // Sub-second deadlines (e.g. tight body-deadline remainders) use
            // monoio's exact timer wheel rather than the 100 ms lazy sweeper.
            match monoio::time::timeout(d, stream.read(buf)).await {
                Ok((Ok(n), b)) => {
                    *scratch = b;
                    Ok(n)
                }
                Ok((Err(e), _)) => Err(e),
                Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, "read timed out")),
            }
        }
        Some(d) => {
            // Lazy per-core deadline slab (`write_watch::Deadline`) with
            // `coarse_now()`: avoids both timer-wheel churn and `Instant::now()`
            // vDSO calls on every H1 keep-alive read.
            let mut deadline: Option<write_watch::Deadline> = None;
            let mut read_fut = std::pin::pin!(stream.read(buf));
            let res = std::future::poll_fn(|cx| {
                if let std::task::Poll::Ready(out) = read_fut.as_mut().poll(cx) {
                    return std::task::Poll::Ready(Ok(out));
                }
                let dl = deadline.get_or_insert_with(|| {
                    write_watch::Deadline::new(write_watch::coarse_now() + d)
                });
                if dl.expired() {
                    return std::task::Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "read timed out",
                    )));
                }
                dl.arm(cx.waker());
                std::task::Poll::Pending
            })
            .await;
            match res {
                Ok((Ok(n), b)) => {
                    *scratch = b;
                    Ok(n)
                }
                Ok((Err(e), _)) => Err(e),
                Err(e) => Err(e),
            }
        }
        None => {
            let (res, b) = stream.read(buf).await;
            *scratch = b;
            res
        }
    }
}

/// (#1035) The H1 request-body deadline: `connTimeout` from the parsed head, extended
/// by [`hj_core::body_deadline::BodyProgress`] as the body arrives.
struct H1BodyDeadline {
    deadline: std::time::Instant,
    timeout: std::time::Duration,
    progress: hj_core::body_deadline::BodyProgress<std::time::Instant>,
}

impl H1BodyDeadline {
    /// `buffered` is the connection buffer's length (head included) when the body starts.
    fn start(
        timeout: Option<std::time::Duration>,
        ceiling: std::time::Duration,
        buffered: usize,
    ) -> Option<Self> {
        let timeout = timeout?;
        let start = std::time::Instant::now();
        Some(Self {
            deadline: start + timeout,
            timeout,
            progress: hj_core::body_deadline::BodyProgress::new(start, ceiling, buffered as u64),
        })
    }

    /// The connection buffer grew to `buffered` bytes.
    fn received(&mut self, buffered: usize) {
        self.progress.extend(
            &mut self.deadline,
            buffered as u64,
            self.timeout,
            std::time::Instant::now,
        );
    }
}

/// Read under an absolute request deadline. Each successful partial read sees
/// only the deadline's remainder; a read never resets the timer itself.
async fn read_before_deadline<S>(
    stream: &mut S,
    deadline: Option<std::time::Instant>,
    scratch: &mut Vec<u8>,
) -> io::Result<usize>
where
    S: monoio::io::AsyncReadRent,
{
    let timeout =
        deadline.map(|deadline| deadline.saturating_duration_since(std::time::Instant::now()));
    if timeout.is_some_and(|remaining| remaining.is_zero()) {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "request body deadline exceeded",
        ));
    }
    read_timeout(stream, timeout, scratch).await
}

/// (Tier 2) Serve HTTP over a unix domain socket: the SAME per-connection
/// pipeline as the TCP plain path on a `monoio::net::UnixStream`, with a
/// fabricated loopback peer (the socket file's mode/owner is the real access
/// boundary). AF_UNIX has no SO_REUSEPORT, so the listener runs on ONE core —
/// sized for the few on-box peers a UDS listener serves.
/// Returns a prepared group; call `activate` to begin accepting requests.
pub(crate) enum UdsListenerInput {
    Inherited(std::os::unix::net::UnixListener),
    Handoff(worker_group::PreparedUdsHandoff),
}

pub(crate) fn spawn_uring_uds(
    holder: impl Into<ServingView>,
    listener_name: Arc<str>,
    path: std::path::PathBuf,
    input: Option<UdsListenerInput>,
    admission: bridge::BridgeAdmission,
) -> anyhow::Result<WorkerGroup> {
    let holder = holder.into();
    let shutdown = holder.load().shutdown.clone();
    let bridge = build_pipeline_bridge(holder.clone(), listener_name.clone(), admission);
    let core = CoreHandler {
        bridge,
        holder,
        listener_name,
    };
    let (listener, path_owner, predecessor) = match input {
        Some(UdsListenerInput::Inherited(listener)) => (listener, None, None),
        Some(UdsListenerInput::Handoff(prepared)) => {
            let (listener, predecessor, owner) = prepared.into_parts();
            (listener, owner, Some(predecessor))
        }
        None => {
            let (listener, owner) = unix_path::OwnedUnixPath::bind(&path)?;
            (listener, Some(Arc::new(owner)), None)
        }
    };
    listener.set_nonblocking(true)?;
    let listener = Arc::new(listener);
    let thread_listener = listener.try_clone()?;
    let (ready_tx, ready_rx) = std::sync::mpsc::channel();
    let mut group = WorkerGroup::for_uds_epoch(&shutdown, core.holder.trust_epoch(), path.clone());
    let retirement = group.register_uds_acceptor(listener, path_owner)?;
    if let Some(predecessor) = predecessor {
        group.follow_uds_acceptor(predecessor)?;
    }
    let activation = group.activation_gate();
    group.spawn(
        std::thread::Builder::new()
            .name("hj-uring-uds".into())
            .stack_size(crate::RUNTIME_THREAD_STACK_BYTES),
        move |shutdown| {
            place_serving_thread(0, 1);
            per_core_uds(
                core,
                path,
                thread_listener,
                shutdown,
                ready_tx,
                activation,
                retirement,
            )
        },
    )?;
    wait_for_worker_readiness("UDS", 1, ready_rx)?;
    Ok(group)
}

fn per_core_uds(
    core: CoreHandler,
    path: std::path::PathBuf,
    listener: std::os::unix::net::UnixListener,
    shutdown: CancellationToken,
    ready: WorkerReadyTx,
    activation: worker_group::ActivationGate,
    mut retirement: worker_group::UdsAcceptRetirement,
) {
    let _pinned_classes =
        crate::memtrim::pin_size_classes(WORKER_PIN_MIN_CLASS, WORKER_PIN_MAX_CLASS);
    let _pinned_burst = crate::memtrim::worker_burst_pins(crate::memtrim::Transport::Plain);
    let mut rt = match build_core_runtime() {
        Ok(rt) => rt,
        Err(error) => {
            let _ = ready.send(Err(format!("build monoio runtime: {error}")));
            return;
        }
    };
    rt.block_on(async move {
        let listener = match monoio::net::UnixListener::from_std(listener) {
            Ok(listener) => listener,
            Err(error) => {
                retirement.cancel();
                let _ = ready.send(Err(format!("adopt unix listener: {error}")));
                return;
            }
        };
        if ready.send(Ok(())).is_err() || !activation.wait().await {
            retirement.cancel();
            return;
        }
        tracing::info!(path = %path.display(), "uring UDS listener serving (H1/h2c → real pipeline, one core)");
        let core_shutdown = CoreShutdown::from_parent(shutdown);
        accept_drain_loop_unix(listener, core_shutdown, core, &mut retirement).await;
    });
}

/// Single-shot accept loop for the UDS listener (no multishot accept for
/// AF_UNIX), mirroring [`accept_drain_loop`]'s drain semantics.
async fn accept_drain_loop_unix(
    listener: monoio::net::UnixListener,
    shutdown: CoreShutdown,
    core: CoreHandler,
    retirement: &mut worker_group::UdsAcceptRetirement,
) {
    use std::cell::Cell;
    use std::rc::Rc;

    let inflight = Rc::new(Cell::new(0usize));
    thread_local! {
        static UDS_CHUNK_TICKER: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }
    if !UDS_CHUNK_TICKER.with(|t| t.replace(true)) {
        monoio::spawn(access_chunk_flush_ticker(shutdown.token(), None));
    }
    // A UDS peer has no address: both ends of the bridge see fabricated loopback.
    let peer = SocketAddr::from(([127, 0, 0, 1], 0));
    let local = peer;
    let serve = |stream: monoio::net::UnixStream| {
        let state = core.holder.load();
        let cap = state.server.tuning.max_connections;
        let active_conns = state.metrics.active_conns.clone();
        let Some(permit) = ConnectionPermit::try_acquire(active_conns, cap) else {
            tracing::debug!("uring UDS: connection cap reached; rejecting");
            return;
        };
        let fut = handle_conn_bridged(
            stream,
            peer,
            local,
            core.pin_connection(),
            shutdown.clone(),
            ListenerBinding::default(),
            true,
        );
        connection_task::spawn(connection_task::track(fut, &inflight, permit, None));
    };
    let mut shutdown_fut = std::pin::pin!(shutdown.cancelled());
    loop {
        crate::memtrim::collect_if_requested_on_thread();
        let canceller = monoio::io::Canceller::new();
        let mut accept = std::pin::pin!(listener.cancelable_accept(canceller.handle()));
        monoio::select! {
            biased;
            _ = shutdown_fut.as_mut() => {
                // Keep the accept op alive through cancellation: dropping it makes the
                // driver discard an already-completed CQE without closing its fd, and
                // that client would hang until process exit (#670). A stream accepted
                // in the race is served by this (draining) generation.
                canceller.cancel();
                if let Ok((stream, _addr)) = accept.await {
                    serve(stream);
                }
                break;
            }
            accepted = &mut accept => {
                match accepted {
                    Ok((stream, _addr)) => serve(stream),
                    Err(e) => {
                        tracing::debug!(error = %e, "uring UDS accept failed");
                        accept_error_backoff(&e).await;
                    }
                }
            }
        }
    }
    // Release the successor as soon as this accept loop is quiescent; existing
    // connections drain independently on the retiring generation.
    retirement.cancel();
    let start = std::time::Instant::now();
    // Acknowledged requests (--ack-first-paths) have no connection left but run on the
    // cores: the runtime keeps turning until they have finished too.
    let busy = || inflight.get() > 0 || crate::pipeline::ack_first::local_in_flight() > 0;
    while busy() && start.elapsed() < URING_DRAIN_GRACE {
        monoio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    if busy() {
        tracing::warn!(
            remaining = inflight.get(),
            ack_first_in_flight = crate::pipeline::ack_first::local_in_flight(),
            "uring UDS: drain grace elapsed; closing the connections still open"
        );
    }
    connection_task::abandon_tasks().await;
    crate::pipeline::flush_access_chunks();
}

#[cfg(test)]
mod tests;
