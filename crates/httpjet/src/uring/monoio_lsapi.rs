//! On-core `monoio::net::UnixStream` LSAPI fast path for bodyless GET/HEAD PHP
//! requests.
//!
//! Runs directly on the monoio worker thread — no Tokio channel hop, no
//! `tokio::spawn`, no `UnixStream::into_split`, and no Tokio timer-wheel
//! insert/remove (`write_watch::Slot` provides lazy per-core timeouts).
//! Keeps a small thread-local LIFO pool of idle UDS connections keyed by
//! `(socket_path, pool_generation)`.
//!
//! A request is sent at most once. Until BEGIN_REQUEST is on the wire in full an
//! attempt can still decline and the full Tokio pipeline dispatches the request.
//! After that the script is running, so every outcome this path does not finish
//! itself (a non-200, a purge header, an unbuffered or oversized body, a failure)
//! is handed to the pipeline as an already-executed result instead.

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::future::{Future, poll_fn};
use std::io;
use std::os::unix::io::{FromRawFd, IntoRawFd};
use std::os::unix::net::UnixStream as StdUnixStream;
use std::pin::pin;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::task::{Poll, Waker};
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use hj_core::{Body, ReqCtx, Request, Response};
use hj_lsapi::handler::{MONOIO_INLINE_BODY_CAP, log_lsapi_stderr, parse_inline_response_head_raw};
use hj_lsapi::proto::{BeforeHead, before_head, parse_packet_header};
use hj_lsapi::{
    LsapiPool, LsapiScript, MonoioPermit, MonoioPoolTarget, MonoioRelease, MonoioWorker,
    PACKET_HEADER_LEN, PacketType,
};
use monoio::buf::IoBufMut;
use monoio::io::{AsyncReadRent, AsyncWriteRentExt};
use monoio::net::UnixStream;

use super::write_watch::Slot;

/// `IoBufMut` wrapper that appends incoming bytes to `Vec<u8>` at `self.0.len()`
/// instead of monoio's default `Vec<u8>` impl (which writes from offset 0 and
/// overwrites any retained partial-packet prefix, #1303).
struct AppendVecBuf(Vec<u8>);

// SAFETY: `write_ptr` points to the initialized-end / spare-capacity boundary of
// `self.0`, `bytes_total` reports the exact spare capacity, and `set_init(pos)`
// advances `len` by `pos` within `capacity`.
unsafe impl IoBufMut for AppendVecBuf {
    fn write_ptr(&mut self) -> *mut u8 {
        // SAFETY: `self.0.len() <= self.0.capacity()`.
        unsafe { self.0.as_mut_ptr().add(self.0.len()) }
    }

    fn bytes_total(&mut self) -> usize {
        self.0.capacity().saturating_sub(self.0.len())
    }

    unsafe fn set_init(&mut self, pos: usize) {
        let new_len = self.0.len() + pos;
        debug_assert!(new_len <= self.0.capacity());
        // SAFETY: the kernel initialized `pos` bytes starting at `self.0.len()`.
        unsafe {
            self.0.set_len(new_len);
        }
    }
}

/// Largest BEGIN_REQUEST buffer retained in the thread-local scratch pool.
const BEGIN_BUF_KEEP_CAP: usize = 16 * 1024;
/// Read buffer size per LSAPI response read.
const READ_BUF_SIZE: usize = 64 * 1024;
/// Spare room per read while draining what follows a complete response.
const TAIL_READ_SIZE: usize = 512;
/// Maximum number of buffers/slots pooled per worker thread.
const POOL_CAP: usize = 16;
/// Maximum response body size collected inline on-core (256 KiB).
const MAX_BODY_CAP: usize = MONOIO_INLINE_BODY_CAP;

static NEXT_WORKER_LSAPI_SHARD: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

/// Rotating slab size for carving small single-chunk PHP bodies (`<= 2048 B`)
/// without a per-response heap allocation.
const SMALL_BODY_SLAB_SIZE: usize = 4096;
const SMALL_BODY_CARVE_MAX: usize = 2048;

struct WorkerLsapiState {
    shard: usize,
    begin_bufs: Vec<BytesMut>,
    read_bufs: Vec<Vec<u8>>,
    slots: Vec<Slot>,
    body_slab: BytesMut,
}

impl Default for WorkerLsapiState {
    fn default() -> Self {
        Self {
            shard: NEXT_WORKER_LSAPI_SHARD.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
            begin_bufs: Vec::new(),
            read_bufs: Vec::new(),
            slots: Vec::new(),
            body_slab: BytesMut::new(),
        }
    }
}

#[inline]
fn carve_small_body(slice: &[u8]) -> Bytes {
    if slice.len() > SMALL_BODY_CARVE_MAX {
        return Bytes::copy_from_slice(slice);
    }
    WORKER_LSAPI.with(|s| {
        let mut st = s.borrow_mut();
        let slab = &mut st.body_slab;
        if slab.capacity() - slab.len() < slice.len() {
            *slab = BytesMut::with_capacity(SMALL_BODY_SLAB_SIZE);
        }
        slab.extend_from_slice(slice);
        slab.split_to(slice.len()).freeze()
    })
}

thread_local! {
    static WORKER_LSAPI: RefCell<WorkerLsapiState> = RefCell::new(WorkerLsapiState::default());
}

#[inline]
fn worker_lsapi_shard() -> usize {
    WORKER_LSAPI.with(|s| s.borrow().shard)
}

fn take_begin_buf() -> BytesMut {
    WORKER_LSAPI.with(|s| {
        let mut buf = s.borrow_mut().begin_bufs.pop().unwrap_or_default();
        buf.clear();
        buf
    })
}

fn return_begin_buf(mut buf: BytesMut) {
    if buf.capacity() <= BEGIN_BUF_KEEP_CAP {
        buf.clear();
        WORKER_LSAPI.with(|s| {
            let mut st = s.borrow_mut();
            if st.begin_bufs.len() < POOL_CAP {
                st.begin_bufs.push(buf);
            }
        });
    }
}

fn take_read_buf() -> Vec<u8> {
    WORKER_LSAPI.with(|s| {
        s.borrow_mut()
            .read_bufs
            .pop()
            .unwrap_or_else(|| Vec::with_capacity(READ_BUF_SIZE))
    })
}

fn return_read_buf(mut buf: Vec<u8>) {
    if buf.capacity() <= MAX_BODY_CAP + 16 * 1024 {
        buf.clear();
        WORKER_LSAPI.with(|s| {
            let mut st = s.borrow_mut();
            if st.read_bufs.len() < POOL_CAP {
                st.read_bufs.push(buf);
            }
        });
    }
}

fn take_slot() -> Slot {
    WORKER_LSAPI.with(|s| s.borrow_mut().slots.pop().unwrap_or_default())
}

fn return_slot(mut slot: Slot) {
    slot.disarm();
    WORKER_LSAPI.with(|s| {
        let mut st = s.borrow_mut();
        if st.slots.len() < POOL_CAP {
            st.slots.push(slot);
        }
    });
}

struct PooledSlot(Option<Slot>);

impl PooledSlot {
    fn new() -> Self {
        Self(Some(take_slot()))
    }

    fn as_mut(&mut self) -> &mut Slot {
        self.0.get_or_insert_with(Slot::default)
    }
}

impl Drop for PooledSlot {
    fn drop(&mut self) {
        if let Some(slot) = self.0.take() {
            return_slot(slot);
        }
    }
}

struct DisarmGuard<'a> {
    slot: &'a mut Slot,
    armed: bool,
}

impl Drop for DisarmGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.slot.disarm();
        }
    }
}

async fn with_slot<T, F: Future<Output = T>>(
    slot: &mut Slot,
    at: Instant,
    fut: F,
) -> Result<T, ()> {
    let mut fut = pin!(fut);
    let mut guard = DisarmGuard { slot, armed: false };
    std::future::poll_fn(|cx| {
        if guard.armed && guard.slot.expired() {
            return Poll::Ready(Err(()));
        }
        match fut.as_mut().poll(cx) {
            Poll::Ready(val) => Poll::Ready(Ok(val)),
            Poll::Pending => {
                guard.slot.arm(at, cx.waker());
                guard.armed = true;
                Poll::Pending
            }
        }
    })
    .await
}

/// Try to parse one complete LSAPI packet from `buf[pos..]`.
/// Returns:
/// - `Ok(Some((packet_type, little_endian, body_start, next_pos)))` when a full packet is buffered
/// - `Ok(None)` when more bytes are needed
/// - `Err(())` on framing corruption
fn try_parse_packet(
    buf: &[u8],
    pos: usize,
) -> Result<Option<(PacketType, bool, usize, usize)>, ()> {
    let rem = buf.get(pos..).unwrap_or_default();
    let Some(header) = rem.first_chunk() else {
        return Ok(None);
    };
    let head = parse_packet_header(header).map_err(|_| ())?;
    if rem.len() < head.len {
        return Ok(None);
    }
    Ok(Some((
        head.ptype,
        head.little_endian,
        pos + PACKET_HEADER_LEN,
        pos + head.len,
    )))
}

enum AttemptResult {
    /// Complete inline response, its measured TTFB (`RespHeader` arrival minus `sent_at`),
    /// what becomes of its connection, and any worker PID hint advertised in STDERR.
    Response(Response, Duration, After, Option<u32>),
    /// Clean pre-header EOF/reset on a reused idle socket: safe to retry once on a fresh dial.
    RetryFresh,
    /// The request was not sent: the full Tokio pipeline serves it.
    Fallback,
    /// BEGIN_REQUEST reached lsphp in full, so the script ran for this request. The
    /// pipeline finishes this result; the request is never sent again.
    Executed(Executed),
}

/// The connection behind a complete response.
enum After {
    /// Not reusable: the backend closed it or left it out of step.
    Close,
    /// `RESP_END` was read and nothing followed it.
    Release(UnixStream),
    /// The declared length arrived and the script is still running. Whoever waits for the
    /// response does not wait for that (#987); the rest is read by [`drain_tail`].
    Drain(UnixStream, Tail),
}

struct Tail {
    /// Bytes read past the last whole packet.
    unparsed: Vec<u8>,
    /// More than the declared length arrived: the socket is not reused.
    over_delivered: bool,
    read_timeout: Duration,
    abs_deadline: Option<Instant>,
}

/// What a sent request left behind for the pipeline.
enum Executed {
    /// The head was read; body bytes are still arriving on the socket.
    Live(LiveParts),
    /// The backend failed before a head arrived, or the read timed out.
    Failed {
        err: hj_core::HandlerError,
        elapsed: Duration,
    },
}

/// Everything a [`hj_lsapi::LiveResume`] holds except the pool permit, which the caller
/// supplies because its borrowed form cannot leave the dispatch.
struct LiveParts {
    socket: std::os::unix::net::UnixStream,
    generation: u64,
    is_head: bool,
    sent_at: Instant,
    acquire: Duration,
    ttfb: Duration,
    /// Bytes from the start of the RESP_HEADER packet: that packet, then every later
    /// byte read from the socket and not parsed.
    from_head: Bytes,
    /// RESP_STREAM payload already parsed off the socket.
    consumed_body: Bytes,
    /// A request body was written on the socket.
    carried_body: bool,
    /// Worker PID hint observed on this request before switching to streamed resume.
    worker_pid_hint: Option<u32>,
}

impl LiveParts {
    fn into_outcome(
        self,
        permit: hj_lsapi::PoolPermit,
        worker: MonoioWorker,
    ) -> hj_lsapi::LsapiOutcome {
        hj_lsapi::LsapiOutcome::Live(hj_lsapi::LiveResume {
            socket: self.socket,
            permit,
            generation: self.generation,
            is_head: self.is_head,
            sent_at: self.sent_at,
            acquire: self.acquire,
            ttfb: self.ttfb,
            from_head: self.from_head,
            consumed_body: self.consumed_body,
            carried_body: self.carried_body,
            worker: worker.with_pid_hint(self.worker_pid_hint),
        })
    }
}

/// What one request's on-core attempt left for the caller.
pub(crate) enum InlineDispatch {
    /// The whole response was read; `settle_inline_dispatch` decides whether to finalize it here.
    /// Carries `(response, sent_at, acquire, ttfb)` where `ttfb` is `RespHeader` arrival
    /// relative to `sent_at` (distinct from total `sent_at.elapsed()`).
    Response(Response, Instant, Duration, Duration),
    /// Nothing was sent: the full pipeline dispatches the request.
    NotSent,
    /// Pool permit acquisition timed out on-core (`--php-children` saturated):
    /// fail fast instead of double-queueing at the back of Tokio's semaphore for +60s,
    /// while still letting Tokio's `cache_store` serve `stale-if-error` when configured.
    PoolTimeout { elapsed: Duration },
    /// The request ran: the pipeline must finish this result instead of dispatching again.
    Executed(hj_lsapi::LsapiResume),
}

fn bad_gateway(reason: &str) -> hj_core::HandlerError {
    hj_core::HandlerError::BadGateway(reason.to_owned())
}

/// Execute a bodyless GET/HEAD PHP request directly on the current monoio core. The
/// request is sent at most once: an attempt that cannot finish here hands back what it
/// already did ([`InlineDispatch::Executed`]) for the Tokio pipeline to finish.
pub(crate) async fn dispatch_bodyless(
    target: &MonoioPoolTarget,
    req: &Request,
    ctx: &ReqCtx,
    script: &LsapiScript,
) -> InlineDispatch {
    dispatch_inline(target, req, ctx, script, None, None, None).await
}

/// The same for a small POST whose whole body PHP reads before the script starts
/// (`Lsapi::encode_preread_post_begin_request` decides which those are). `BEGIN_REQUEST`
/// goes out alone and the body after it, as on the pooled path: once the body write has
/// begun the request is never sent a second time, except on a socket the worker had
/// already closed (a reset or broken pipe on a reused socket, before any response byte),
/// where the script cannot have started.
pub(crate) async fn dispatch_preread_post(
    target: &MonoioPoolTarget,
    req: &Request,
    ctx: &ReqCtx,
    script: &LsapiScript,
    body: &bytes::Bytes,
) -> InlineDispatch {
    dispatch_inline(target, req, ctx, script, Some(body), None, None).await
}

/// [`dispatch_preread_post`] for a request whose client was already answered: a request
/// PHP never received ([`InlineDispatch::NotSent`]: no socket, no worker, or one a
/// retiring worker reset unread) is sent again every `pause` until PHP takes it or
/// `window` has passed. Returns the last result and how many times it was sent again.
pub(crate) async fn dispatch_preread_post_until_sent(
    target: &MonoioPoolTarget,
    req: &Request,
    ctx: &ReqCtx,
    script: &LsapiScript,
    body: &bytes::Bytes,
    window: Duration,
    pause: Duration,
) -> (InlineDispatch, u32) {
    let give_up = Instant::now() + window;
    let mut resent = 0u32;
    loop {
        let dispatched =
            dispatch_inline(target, req, ctx, script, Some(body), None, Some(give_up)).await;
        if !matches!(
            dispatched,
            InlineDispatch::NotSent | InlineDispatch::PoolTimeout { .. }
        ) || Instant::now() >= give_up
        {
            return (dispatched, resent);
        }
        monoio::time::sleep(pause.min(give_up.saturating_duration_since(Instant::now()))).await;
        if Instant::now() >= give_up {
            return (dispatched, resent);
        }
        resent += 1;
    }
}

/// [`dispatch_preread_post`] that also reports, on `sent`, the moment the whole request
/// is on the wire to PHP (from then on the script runs whatever happens to the client).
pub(crate) async fn dispatch_preread_post_reporting_sent(
    target: &MonoioPoolTarget,
    req: &Request,
    ctx: &ReqCtx,
    script: &LsapiScript,
    body: &bytes::Bytes,
    sent: tokio::sync::oneshot::Sender<()>,
) -> InlineDispatch {
    dispatch_inline(target, req, ctx, script, Some(body), Some(sent), None).await
}

async fn connect_with_eagain_retry(path: &std::path::Path) -> std::io::Result<UnixStream> {
    let mut attempt = 0u8;
    loop {
        match UnixStream::connect(path).await {
            Ok(s) => return Ok(s),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock && attempt < 2 => {
                attempt += 1;
                monoio::time::sleep(Duration::from_millis(u64::from(attempt))).await;
            }
            Err(e) => return Err(e),
        }
    }
}

/// When a busy worker has this many local waiters, a worker with no
/// active PHP requests can ask it for a turn. No protocol gets priority.
const BACKLOG: usize = 8;

/// At most one handoff per this many releases from a busy core.
const TURN_INTERVAL: u8 = 8;

pub(crate) static TURNS: std::sync::LazyLock<crate::state::ShardedAtomic> =
    std::sync::LazyLock::new(crate::state::ShardedAtomic::default);

/// What one serving core holds of a pool's slots, and its requests that wait for one.
///
/// A slot released to the pool-wide queue usually wakes a request on another core: once every
/// slot is taken, that is a thread wake per request. A core therefore passes a slot straight to
/// its own next request, but only within its share of the pool; the slots above the shares, and
/// one share more for the Tokio pipeline, stay in the pool-wide queue, where the longest
/// waiting request of any core gets them.
struct CoreShare {
    pool: Arc<LsapiPool>,
    held: Cell<usize>,
    waiters: RefCell<VecDeque<Rc<Waiter>>>,
    cooldown: Cell<u8>,
}

struct Waiter {
    granted: Cell<Option<LeasedPermit<'static>>>,
    waker: RefCell<Waker>,
}

thread_local! {
    static SHARES: RefCell<Vec<Rc<CoreShare>>> = const { RefCell::new(Vec::new()) };
}

impl CoreShare {
    fn of(pool: &Arc<LsapiPool>) -> Rc<Self> {
        SHARES.with_borrow_mut(|shares| {
            if let Some(share) = shares.iter().find(|s| Arc::ptr_eq(&s.pool, pool)) {
                return Rc::clone(share);
            }
            // A pool replaced by a configuration reload is let go once its requests are done.
            shares.retain(|s| Rc::strong_count(s) > 1);
            let share = Rc::new(Self {
                pool: Arc::clone(pool),
                held: Cell::new(0),
                waiters: RefCell::default(),
                cooldown: Cell::new(0),
            });
            shares.push(Rc::clone(&share));
            share
        })
    }

    fn enqueue(&self, waiter: Rc<Waiter>) {
        let mut waiters = self.waiters.borrow_mut();
        if waiters.is_empty() {
            self.pool.waiting_cores().fetch_add(1, Ordering::Relaxed);
        }
        waiters.push_back(waiter);
        if waiters.len() == BACKLOG {
            self.pool.backlogged_cores().fetch_add(1, Ordering::Relaxed);
        }
    }

    fn remove(
        &self,
        at: impl FnOnce(&VecDeque<Rc<Waiter>>) -> Option<usize>,
    ) -> Option<Rc<Waiter>> {
        let mut waiters = self.waiters.borrow_mut();
        let at = at(&waiters)?;
        let removed = waiters.remove(at)?;
        if waiters.is_empty() {
            self.pool.waiting_cores().fetch_sub(1, Ordering::Relaxed);
        } else if waiters.len() == BACKLOG - 1 {
            self.pool.backlogged_cores().fetch_sub(1, Ordering::Relaxed);
        }
        Some(removed)
    }

    /// Whether this core keeps a slot it gives up. The count includes that slot.
    fn within_share(&self) -> bool {
        let cores = self.pool.waiting_cores().load(Ordering::Relaxed);
        self.held.get() <= self.pool.max_conns() / (cores + 1)
    }
}

/// A slot counted in its core's share until it is given up or leaves the core.
struct LeasedPermit<'a> {
    permit: MonoioPermit<'a>,
    share: HeldSlot,
}

struct HeldSlot(Rc<CoreShare>);

impl HeldSlot {
    fn new(share: Rc<CoreShare>) -> Self {
        share.held.set(share.held.get() + 1);
        Self(share)
    }
}

impl Drop for HeldSlot {
    fn drop(&mut self) {
        self.0.held.set(self.0.held.get() - 1);
    }
}

impl LeasedPermit<'_> {
    fn into_owned(self) -> LeasedPermit<'static> {
        let Self { permit, share } = self;
        let permit = MonoioPermit::Owned(permit.into_owned(&share.0.pool));
        LeasedPermit { permit, share }
    }

    /// Park the socket first, so the request that gets the slot finds it.
    fn park_and_release(self, conn: MonoioRelease) {
        let Self { permit, share } = self;
        let pool = Arc::clone(&share.0.pool);
        if let Some(permit) = pool.park_monoio(conn, permit) {
            LeasedPermit { permit, share }.release();
        }
    }

    /// Give up a slot whose socket, if any, is already parked.
    fn release(mut self) {
        let share = Rc::clone(&self.share.0);
        if let Some(left) = share.cooldown.get().checked_sub(1) {
            share.cooldown.set(left);
        } else if matches!(self.permit, MonoioPermit::Borrowed(_))
            && share.waiters.borrow().len() >= BACKLOG
        {
            // A transferred permit is owned, so it cannot pass between
            // workers again before returning to the semaphore.
            match share.pool.pass_monoio_turn(self.permit) {
                Some(permit) => self.permit = permit,
                None => {
                    share.cooldown.set(TURN_INTERVAL - 1);
                    return;
                }
            }
        }
        if share.within_share()
            && let Some(next) = share.remove(|waiters| (!waiters.is_empty()).then_some(0))
        {
            next.granted.set(Some(self.into_owned()));
            next.waker.borrow().wake_by_ref();
        }
    }
}

/// Leaves the queue on drop; a slot granted but never taken goes back to the pool with it.
struct Queued<'a> {
    share: &'a CoreShare,
    waiter: Rc<Waiter>,
}

impl Drop for Queued<'_> {
    fn drop(&mut self) {
        self.share
            .remove(|waiters| waiters.iter().position(|w| Rc::ptr_eq(w, &self.waiter)));
        if let Some(leased) = self.waiter.granted.take() {
            leased.release();
        }
    }
}

/// Wait in the pool-wide queue and, at the same time, for a slot this core gives up.
async fn queue_for_permit<'a>(
    pool: &'a LsapiPool,
    share: &Rc<CoreShare>,
) -> Result<LeasedPermit<'a>, hj_lsapi::PoolError> {
    let mut global = pin!(pool.acquire_monoio_permit());
    let mut queued: Option<Queued> = None;
    let mut turn: Option<tokio::sync::oneshot::Receiver<hj_lsapi::PoolPermit>> = None;
    poll_fn(|cx| {
        if let Some(leased) = queued.as_ref().and_then(|q| q.waiter.granted.take()) {
            return Poll::Ready(Ok(leased));
        }
        if let Some(receiver) = &mut turn {
            match std::pin::Pin::new(receiver).poll(cx) {
                Poll::Ready(Ok(permit)) => {
                    TURNS.fetch_add(1, Ordering::Relaxed);
                    return Poll::Ready(Ok(LeasedPermit {
                        permit: MonoioPermit::Owned(permit),
                        share: HeldSlot::new(Rc::clone(share)),
                    }));
                }
                Poll::Ready(Err(_)) => turn = None,
                Poll::Pending => {}
            }
        }
        if let Poll::Ready(permit) = global.as_mut().poll(cx) {
            return Poll::Ready(permit.map(|permit| LeasedPermit {
                permit: MonoioPermit::Borrowed(permit),
                share: HeldSlot::new(Rc::clone(share)),
            }));
        }
        match &queued {
            Some(queued) => queued.waiter.waker.borrow_mut().clone_from(cx.waker()),
            None => {
                if share.held.get() == 0 && share.waiters.borrow().is_empty() {
                    turn = pool.request_monoio_turn();
                    if let Some(receiver) = &mut turn {
                        match std::pin::Pin::new(receiver).poll(cx) {
                            Poll::Ready(Ok(permit)) => {
                                TURNS.fetch_add(1, Ordering::Relaxed);
                                return Poll::Ready(Ok(LeasedPermit {
                                    permit: MonoioPermit::Owned(permit),
                                    share: HeldSlot::new(Rc::clone(share)),
                                }));
                            }
                            Poll::Ready(Err(_)) => turn = None,
                            Poll::Pending => {}
                        }
                    }
                }
                let waiter = Rc::new(Waiter {
                    granted: Cell::new(None),
                    waker: RefCell::new(cx.waker().clone()),
                });
                share.enqueue(Rc::clone(&waiter));
                queued = Some(Queued { share, waiter });
            }
        }
        Poll::Pending
    })
    .await
}

async fn dispatch_inline(
    target: &MonoioPoolTarget,
    req: &Request,
    ctx: &ReqCtx,
    script: &LsapiScript,
    body: Option<&bytes::Bytes>,
    mut sent: Option<tokio::sync::oneshot::Sender<()>>,
    retry_deadline: Option<Instant>,
) -> InlineDispatch {
    if !target.handler.is_admitted_fast() {
        return InlineDispatch::NotSent;
    }
    let mut begin = take_begin_buf();
    let encoded = match body {
        None => target
            .handler
            .encode_bodyless_begin_request(req, ctx, script, &mut begin)
            .is_ok(),
        Some(body) => matches!(
            target.handler.encode_preread_post_begin_request(
                req,
                ctx,
                script,
                body.len(),
                &mut begin
            ),
            Ok(true)
        ),
    };
    if !encoded {
        return_begin_buf(begin);
        return InlineDispatch::NotSent;
    }

    let is_head = req.method() == http::Method::HEAD;
    let read_timeout = target.handler.read_timeout_duration();
    let max_process_time = target.handler.max_process_time_duration();

    // Acquire a global `max_conns` permit shared with the Tokio pool so total
    // concurrent + idle sockets never exceed `--php-children` (#896).
    let mut pooled_slot = PooledSlot::new();
    let share = CoreShare::of(&target.pool);
    let (permit, now, acquire) = match target.pool.try_acquire_monoio_permit() {
        Some(p) => {
            let permit = LeasedPermit {
                permit: MonoioPermit::Borrowed(p),
                share: HeldSlot::new(share),
            };
            (permit, Instant::now(), Duration::ZERO)
        }
        None => {
            let acq_start = Instant::now();
            let permit_window = retry_deadline.map_or(target.pool.init_timeout(), |deadline| {
                target
                    .pool
                    .init_timeout()
                    .min(deadline.saturating_duration_since(acq_start))
            });
            let Some(deadline) = acq_start.checked_add(permit_window) else {
                return_begin_buf(begin);
                return InlineDispatch::PoolTimeout {
                    elapsed: acq_start.elapsed(),
                };
            };
            let p = match with_slot(
                pooled_slot.as_mut(),
                deadline,
                queue_for_permit(&target.pool, &share),
            )
            .await
            {
                Ok(Ok(p)) => p,
                Err(()) => {
                    return_begin_buf(begin);
                    return InlineDispatch::PoolTimeout {
                        elapsed: acq_start.elapsed(),
                    };
                }
                Ok(Err(_)) => {
                    return_begin_buf(begin);
                    return InlineDispatch::NotSent;
                }
            };
            let now = Instant::now();
            (p, now, now.saturating_duration_since(acq_start))
        }
    };
    target.pool.note_monoio_inflight();
    // Read after the wait. PHP may have been reloaded meanwhile, and a socket
    // released under the older generation is dropped instead of pooled.
    let generation = target.pool.generation();
    let shard = worker_lsapi_shard();
    for attempt in 0..2u8 {
        let (stream, worker, reused) = if attempt == 0 {
            if let Some((std_s, worker)) =
                target.pool.pop_monoio_idle_sharded(shard, generation, now)
                && let Ok(s) = UnixStream::from_std(std_s)
            {
                (s, worker, true)
            } else {
                match connect_with_eagain_retry(&target.socket_path).await {
                    Ok(s) => {
                        target.pool.note_monoio_dial_success();
                        (s, MonoioWorker::default(), false)
                    }
                    Err(e) => {
                        target.pool.note_monoio_dial_error(&e);
                        permit.release();
                        return_begin_buf(begin);
                        return InlineDispatch::NotSent;
                    }
                }
            }
        } else {
            match connect_with_eagain_retry(&target.socket_path).await {
                Ok(s) => {
                    target.pool.note_monoio_dial_success();
                    (s, MonoioWorker::default(), false)
                }
                Err(e) => {
                    target.pool.note_monoio_dial_error(&e);
                    permit.release();
                    return_begin_buf(begin);
                    return InlineDispatch::NotSent;
                }
            }
        };
        let (result, returned_buf) = run_once(
            stream,
            reused,
            begin,
            body,
            is_head,
            now,
            read_timeout,
            max_process_time,
            generation,
            acquire,
            pooled_slot.as_mut(),
            &mut sent,
        )
        .await;
        begin = returned_buf;
        match result {
            AttemptResult::Response(resp, ttfb, after, worker_pid_hint) => {
                return_begin_buf(begin);
                let carried_body = body.is_some();
                let worker = worker.with_pid_hint(worker_pid_hint);
                let release = move |stream| MonoioRelease {
                    stream,
                    worker,
                    generation,
                    shard,
                    carried_body,
                };
                match after {
                    After::Close => {
                        target.pool.note_monoio_inline();
                        permit.release();
                    }
                    After::Release(stream) => {
                        target.pool.note_monoio_inline();
                        permit.park_and_release(release(into_std_stream(stream)));
                    }
                    After::Drain(stream, tail) => {
                        target.pool.note_monoio_tail();
                        super::connection_task::spawn(drain_tail(
                            stream,
                            tail,
                            permit.into_owned(),
                            release,
                        ));
                    }
                }
                return InlineDispatch::Response(resp, now, acquire, ttfb);
            }
            AttemptResult::RetryFresh if reused && attempt == 0 && !begin.is_empty() => {
                target.pool.note_monoio_reset_replay(false);
                continue;
            }
            AttemptResult::RetryFresh => {
                if attempt > 0 {
                    target.pool.note_monoio_reset_replay(true);
                }
                permit.release();
                return_begin_buf(begin);
                return InlineDispatch::NotSent;
            }
            AttemptResult::Fallback => {
                permit.release();
                return_begin_buf(begin);
                return InlineDispatch::NotSent;
            }
            AttemptResult::Executed(executed) => {
                return_begin_buf(begin);
                let outcome = finish_executed(executed, target, permit, worker);
                return InlineDispatch::Executed(hj_lsapi::LsapiResume::new(outcome));
            }
        }
    }
    permit.release();
    return_begin_buf(begin);
    InlineDispatch::NotSent
}

/// Complete a sent request's result. A live body needs the pool slot to stay taken while
/// the Tokio handler reads it, so the borrowed permit becomes an owned one without ever
/// being released.
fn finish_executed(
    executed: Executed,
    target: &MonoioPoolTarget,
    permit: LeasedPermit<'_>,
    worker: MonoioWorker,
) -> hj_lsapi::LsapiOutcome {
    match executed {
        Executed::Failed { err, elapsed } => hj_lsapi::LsapiOutcome::Failed { err, elapsed },
        Executed::Live(live) => live.into_outcome(permit.permit.into_owned(&target.pool), worker),
    }
}

fn into_std_stream(stream: UnixStream) -> StdUnixStream {
    let raw_fd = stream.into_raw_fd();
    // SAFETY: `into_raw_fd` transfers unique ownership of the open UDS fd.
    unsafe { StdUnixStream::from_raw_fd(raw_fd) }
}

/// Append what is already readable to `buf`, without waiting. `None`: nothing is (or
/// `buf` is full).
fn recv_now(stream: &UnixStream, buf: &mut Vec<u8>) -> Option<io::Result<usize>> {
    use std::os::fd::AsRawFd;
    let spare = buf.capacity() - buf.len();
    if spare == 0 {
        return None;
    }
    // SAFETY: `stream` owns an open UDS fd, and `buf.as_mut_ptr().add(buf.len())`
    // points to `spare` writable bytes within `buf`'s allocation.
    let rc = unsafe {
        libc::recv(
            stream.as_raw_fd(),
            buf.as_mut_ptr().add(buf.len()).cast(),
            spare,
            libc::MSG_DONTWAIT,
        )
    };
    if let Ok(n) = usize::try_from(rc) {
        // SAFETY: `recv` initialized `n <= spare` bytes starting at `buf.len()`.
        unsafe { buf.set_len(buf.len() + n) };
        return Some(Ok(n));
    }
    let err = io::Error::last_os_error();
    match err.kind() {
        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted => None,
        _ => Some(Err(err)),
    }
}

/// Read a complete response's connection up to `RESP_END` and give it back. The pool slot
/// stays taken until then: the lsphp worker is busy with the script for exactly that long.
async fn drain_tail(
    mut stream: UnixStream,
    tail: Tail,
    permit: LeasedPermit<'static>,
    release: impl FnOnce(StdUnixStream) -> MonoioRelease,
) {
    let Tail {
        unparsed: mut buf,
        mut over_delivered,
        read_timeout,
        abs_deadline,
    } = tail;
    let mut slot = PooledSlot::new();
    let mut pos = 0;
    loop {
        match try_parse_packet(&buf, pos) {
            Ok(Some((ptype, _, body_start, next_pos))) => {
                pos = next_pos;
                match ptype {
                    PacketType::RespStream => over_delivered |= next_pos > body_start,
                    PacketType::StderrStream => {
                        log_lsapi_stderr(buf.get(body_start..next_pos).unwrap_or_default());
                    }
                    PacketType::RespEnd => break,
                    PacketType::ConnClose | PacketType::InternalError => return,
                    _ => {}
                }
            }
            Ok(None) => {
                buf.drain(..pos);
                pos = 0;
                buf.reserve(TAIL_READ_SIZE);
                let idle = super::write_watch::coarse_now() + read_timeout;
                let deadline = abs_deadline.map_or(idle, |abs| idle.min(abs));
                let read = stream.read(AppendVecBuf(std::mem::take(&mut buf)));
                match with_slot(slot.as_mut(), deadline, read).await {
                    Ok((Ok(n), AppendVecBuf(filled))) if n > 0 => buf = filled,
                    _ => return,
                }
            }
            Err(()) => return,
        }
    }
    if !over_delivered && pos == buf.len() {
        permit.park_and_release(release(into_std_stream(stream)));
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_once(
    mut stream: UnixStream,
    reused: bool,
    begin_buf: BytesMut,
    request_body: Option<&bytes::Bytes>,
    is_head: bool,
    sent_at: Instant,
    read_timeout: Duration,
    max_process_time: Option<Duration>,
    generation: u64,
    acquire: Duration,
    slot: &mut Slot,
    sent: &mut Option<tokio::sync::oneshot::Sender<()>>,
) -> (AttemptResult, BytesMut) {
    let abs_deadline = max_process_time.map(|d| sent_at + d);
    let next_deadline = || {
        let idle = super::write_watch::coarse_now() + read_timeout;
        match abs_deadline {
            Some(abs) => idle.min(abs),
            None => idle,
        }
    };
    let failed = |reason: &str| {
        AttemptResult::Executed(Executed::Failed {
            err: bad_gateway(reason),
            elapsed: sent_at.elapsed(),
        })
    };
    let timed_out = || {
        AttemptResult::Executed(Executed::Failed {
            err: hj_core::HandlerError::GatewayTimeout,
            elapsed: sent_at.elapsed(),
        })
    };
    let read_failed = |e: &io::Error| {
        if e.kind() == io::ErrorKind::TimedOut {
            timed_out()
        } else {
            AttemptResult::Executed(Executed::Failed {
                err: bad_gateway(&format!("lsapi read: {e}")),
                elapsed: sent_at.elapsed(),
            })
        }
    };

    // Write BEGIN_REQUEST (and coalesce any non-empty in-memory POST body into a
    // single vectored `sendmsg(MSG_DONTWAIT | MSG_NOSIGNAL)` syscall so `lsphp`
    // wakes once with the complete request). Only freeze / await `io_uring` on
    // the rare `EAGAIN` or partial-write fallback.
    let mut pending_body: Option<Bytes> = request_body.filter(|b| !b.is_empty()).cloned();
    let begin_len = begin_buf.len();
    let sent_now = {
        use std::os::fd::AsRawFd;
        let fd = stream.as_raw_fd();
        let sent = if let Some(ref body) = pending_body {
            let mut iov = [
                libc::iovec {
                    iov_base: begin_buf.as_ptr() as *mut libc::c_void,
                    iov_len: begin_len,
                },
                libc::iovec {
                    iov_base: body.as_ptr() as *mut libc::c_void,
                    iov_len: body.len(),
                },
            ];
            // SAFETY: all-zero `msghdr` leaves platform padding zeroed; `iov`
            // points to valid initialized buffers for this synchronous call.
            let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
            msg.msg_iov = iov.as_mut_ptr();
            msg.msg_iovlen = 2;
            unsafe { libc::sendmsg(fd, &msg, libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL) }
        } else {
            // SAFETY: `fd` is an open nonblocking UDS owned by `stream`, and
            // `begin_buf` is a valid initialized byte slice of length `begin_len`.
            unsafe {
                libc::send(
                    fd,
                    begin_buf.as_ptr().cast(),
                    begin_len,
                    libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
                )
            }
        };
        let error = io::Error::last_os_error();
        if sent >= 0 {
            Ok(sent as usize)
        } else if matches!(
            error.kind(),
            io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
        ) {
            Ok(0)
        } else {
            Err(error)
        }
    };
    // lsphp runs nothing before it has the whole BEGIN_REQUEST, so a failed write may go
    // elsewhere: to a fresh connection when it had closed this reused one.
    let not_sent = |e: io::Error| {
        if reused
            && matches!(
                e.kind(),
                io::ErrorKind::BrokenPipe
                    | io::ErrorKind::ConnectionReset
                    | io::ErrorKind::UnexpectedEof
            )
        {
            AttemptResult::RetryFresh
        } else {
            AttemptResult::Fallback
        }
    };
    let begin_buf = match sent_now {
        Ok(written) if written >= begin_len => {
            let body_written = written - begin_len;
            pending_body = pending_body
                .filter(|body| body_written < body.len())
                .map(|body| body.slice(body_written..));
            begin_buf
        }
        Ok(written) => {
            let begin_buf = begin_buf.freeze();
            let rest = begin_buf.slice(written..);
            match with_slot(slot, next_deadline(), stream.write_all(rest)).await {
                Ok((result, rest)) => {
                    drop(rest);
                    let begin_buf = begin_buf.try_into_mut().unwrap_or_default();
                    if let Err(e) = result {
                        return (not_sent(e), begin_buf);
                    }
                    begin_buf
                }
                // The deadline dropped a write the kernel may still complete, so lsphp may
                // hold the whole request: not sent again.
                Err(()) => return (timed_out(), BytesMut::new()),
            }
        }
        Err(e) => return (not_sent(e), begin_buf),
    };

    // Any remaining body bytes not absorbed by the vectored `sendmsg` above.
    // PHP reads this kind of body whole before the script starts, so a worker
    // that had already closed the reused socket never ran it: only that case is
    // sent again, on a fresh connection. Any other failure is final.
    if let Some(body) = pending_body {
        match with_slot(slot, next_deadline(), stream.write_all(body)).await {
            Ok((Ok(_), _)) => {}
            Ok((Err(e), _)) => {
                if reused
                    && matches!(
                        e.kind(),
                        io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionReset
                    )
                {
                    return (AttemptResult::RetryFresh, begin_buf);
                }
                return (failed(&format!("lsapi write body: {e}")), begin_buf);
            }
            Err(()) => return (timed_out(), begin_buf),
        }
    }

    // From here BEGIN_REQUEST is on the wire in full and the script may be running:
    // nothing below falls back to a second dispatch of this request.
    if let Some(sent) = sent.take() {
        let _ = sent.send(());
    }
    let mut acc = take_read_buf();
    acc.clear();
    let mut pos: usize = 0;
    let mut saw_packet = false;
    // Bounds of the raw RESP_HEADER packet inside `acc` once read. It is never dropped
    // by compaction, so a response that outgrows this path can hand the socket to the
    // Tokio handler with its head first. A response that completes pays one comparison.
    let mut head_from: usize;
    let mut head_end: usize = 0;

    // Helper: read more bytes directly into `acc`'s spare capacity without
    // allocating a fresh 64 KiB `Vec` on partial packet reads. When `try_nonblocking`
    // is true (subsequent frames after the first packet arrived), try a direct
    // `recv(MSG_DONTWAIT)` before submitting an `io_uring` read SQE.
    async fn read_more(
        stream: &mut UnixStream,
        acc: &mut Vec<u8>,
        pos: &mut usize,
        head_from: &mut usize,
        head_end: &mut usize,
        try_nonblocking: bool,
        deadline: Instant,
        slot: &mut Slot,
    ) -> Result<io::Result<usize>, ()> {
        if *head_from >= *pos {
            if *pos >= acc.len() {
                acc.clear();
                *pos = 0;
            } else if *pos > 0 {
                acc.copy_within(*pos.., 0);
                acc.truncate(acc.len() - *pos);
                *pos = 0;
            }
        } else {
            // Preserve only the response header slice `head_from..head_end` at
            // `0..head_len` and compact unparsed tail bytes `*pos..` immediately
            // after it, dropping already-consumed `RespStream` packets in
            // `head_end..pos` so multi-chunk responses stay bounded and poolable.
            let head_len = (*head_end).saturating_sub(*head_from);
            if *head_from > 0 && head_len > 0 {
                acc.copy_within(*head_from..*head_end, 0);
            }
            let tail_len = acc.len().saturating_sub(*pos);
            if tail_len > 0 && *pos != head_len {
                acc.copy_within(*pos.., head_len);
            }
            acc.truncate(head_len + tail_len);
            *head_from = 0;
            *head_end = head_len;
            *pos = head_len;
        }
        if acc.capacity().saturating_sub(acc.len()) < 4096 {
            acc.reserve(READ_BUF_SIZE);
        }
        if try_nonblocking && let Some(read) = recv_now(stream, acc) {
            return Ok(read);
        }
        let buf = AppendVecBuf(std::mem::take(acc));
        let res = with_slot(slot, deadline, stream.read(buf)).await;
        match res {
            Ok((r, AppendVecBuf(buf))) => {
                *acc = buf;
                Ok(r)
            }
            Err(()) => Err(()),
        }
    }

    // 1. Read until RESP_HEADER and parse straight into `http::Response` head.
    let mut accept_worker_pid = true;
    let mut worker_pid_hint: Option<u32> = None;
    let ((mut response, enforced_len, unbuffered), head_at) = loop {
        head_from = pos;
        match try_parse_packet(&acc, pos) {
            Ok(Some((ptype, little_endian, body_start, next_pos))) => {
                let first_packet = !std::mem::replace(&mut saw_packet, true);
                let body_slice = acc.get(body_start..next_pos).unwrap_or_default();
                match before_head(
                    ptype,
                    body_slice,
                    first_packet,
                    reused,
                    &mut accept_worker_pid,
                ) {
                    BeforeHead::Head => {
                        let parsed = parse_inline_response_head_raw(
                            body_slice,
                            little_endian,
                            is_head,
                            None,
                        );
                        match parsed {
                            Ok(h) => {
                                head_end = next_pos;
                                break (h, Instant::now());
                            }
                            Err(_) => {
                                return_read_buf(acc);
                                return (failed("lsapi resp header"), begin_buf);
                            }
                        }
                    }
                    BeforeHead::Pid(pid) => {
                        worker_pid_hint = Some(pid);
                        hj_lsapi::pool::record_known_lsphp_pid(pid);
                    }
                    BeforeHead::Stderr => log_lsapi_stderr(body_slice),
                    BeforeHead::Ack => {}
                    BeforeHead::Retired => {
                        return_read_buf(acc);
                        return (AttemptResult::RetryFresh, begin_buf);
                    }
                    BeforeHead::Fail(reason) => {
                        return_read_buf(acc);
                        return (failed(reason), begin_buf);
                    }
                }
                pos = next_pos;
            }
            Ok(None) => {
                match read_more(
                    &mut stream,
                    &mut acc,
                    &mut pos,
                    &mut head_from,
                    &mut head_end,
                    saw_packet,
                    next_deadline(),
                    slot,
                )
                .await
                {
                    Ok(Ok(0)) => {
                        let empty = acc.is_empty();
                        return_read_buf(acc);
                        // An orderly close with nothing sent back: replayed only for a
                        // bodyless request. With a body only a reset (bytes left unread)
                        // shows the script never started.
                        if !saw_packet && empty && reused && request_body.is_none() {
                            return (AttemptResult::RetryFresh, begin_buf);
                        }
                        return (failed("lsapi closed before headers"), begin_buf);
                    }
                    Ok(Ok(_)) => {}
                    Ok(Err(e)) => {
                        let empty = acc.is_empty();
                        return_read_buf(acc);
                        if !saw_packet
                            && empty
                            && reused
                            && e.kind() == io::ErrorKind::ConnectionReset
                        {
                            return (AttemptResult::RetryFresh, begin_buf);
                        }
                        return (read_failed(&e), begin_buf);
                    }
                    Err(()) => {
                        return_read_buf(acc);
                        return (timed_out(), begin_buf);
                    }
                }
            }
            Err(()) => {
                return_read_buf(acc);
                return (failed("lsapi resp parse"), begin_buf);
            }
        }
    };
    #[cfg(test)]
    if let Some(ready) = tests::HEADER_PARSED.take() {
        let _ = ready.send(());
    }
    // Hand the socket, the raw head and the body parsed so far to the Tokio handler,
    // which streams the rest exactly like its own large responses.
    let live = |acc: &[u8],
                head_from: usize,
                head_end: usize,
                pos: usize,
                body_acc: BodyAcc,
                stream: UnixStream| {
        let mut from_head = Vec::with_capacity(head_end - head_from + acc.len() - pos);
        from_head.extend_from_slice(acc.get(head_from..head_end).unwrap_or_default());
        from_head.extend_from_slice(acc.get(pos..).unwrap_or_default());
        let consumed_body = match body_acc {
            BodyAcc::Empty => Bytes::new(),
            BodyAcc::One(bytes) => bytes,
            // A resumed unknown-length stream may already have its entire
            // admission window in this allocation. Transfer the Vec so the
            // fill can recover the true capacity instead of copying it again.
            BodyAcc::Multi(buf) if hj_lsapi::slabs::enabled() && enforced_len.is_none() => {
                Bytes::from(buf)
            }
            BodyAcc::Multi(buf) => hj_core::BODY_BUFS.freeze(buf, hj_core::BODY_BUF_CAP),
        };
        let socket = into_std_stream(stream);
        AttemptResult::Executed(Executed::Live(LiveParts {
            socket,
            generation,
            is_head,
            sent_at,
            acquire,
            ttfb: head_at.saturating_duration_since(sent_at),
            from_head: Bytes::from(from_head),
            consumed_body,
            carried_body: request_body.is_some(),
            worker_pid_hint,
        }))
    };

    if unbuffered || enforced_len.is_some_and(|l| l > MAX_BODY_CAP as u64) {
        // Too large for the inline cap, or unbuffered: stream it from the socket.
        // `pos` still marks the head's own start, so the unparsed tail begins at its end.
        let result = live(&acc, head_from, head_end, head_end, BodyAcc::Empty, stream);
        return_read_buf(acc);
        return (result, begin_buf);
    }
    pos = head_end;

    // 2. Read RESP_STREAM chunks until RESP_END. Single-pass assembly: 1-chunk
    // responses stay zero-Vec (`One(Bytes)`), and multi-chunk responses (>8 KiB)
    // append directly into a single `BytesMut` instead of copying twice.
    enum BodyAcc {
        Empty,
        One(Bytes),
        Multi(Vec<u8>),
    }
    enum BodyEnd {
        /// `RESP_END`.
        Clean,
        /// The backend closed the connection.
        Closed,
        /// The declared length arrived; `RESP_END` has not.
        Running,
    }
    let mut body_acc = BodyAcc::Empty;
    let mut body_len: usize = 0;
    let mut probed_for_end = false;
    let end = loop {
        match try_parse_packet(&acc, pos) {
            Ok(Some((ptype, _, body_start, next_pos))) => {
                let body_slice = acc.get(body_start..next_pos).unwrap_or_default();
                match ptype {
                    PacketType::RespStream => {
                        if !is_head && !body_slice.is_empty() {
                            if body_len + body_slice.len() > MAX_BODY_CAP {
                                // Outgrew the inline cap: the rest streams from the socket.
                                let result = live(&acc, head_from, head_end, pos, body_acc, stream);
                                return_read_buf(acc);
                                return (result, begin_buf);
                            }
                            body_len += body_slice.len();
                            match &mut body_acc {
                                BodyAcc::Empty => {
                                    if let Some(len) = enforced_len
                                        && (len as usize) > body_slice.len()
                                        && (len as usize) <= MAX_BODY_CAP
                                    {
                                        let mut buf =
                                            hj_core::recycle::take_sized_body(len as usize);
                                        buf.extend_from_slice(body_slice);
                                        body_acc = BodyAcc::Multi(buf);
                                    } else if body_slice.len() > 2048 {
                                        let mut buf =
                                            hj_core::recycle::take_open_body(body_slice.len());
                                        buf.extend_from_slice(body_slice);
                                        body_acc = BodyAcc::Multi(buf);
                                    } else {
                                        body_acc = BodyAcc::One(carve_small_body(body_slice));
                                    }
                                }
                                BodyAcc::One(first) => {
                                    let have = first.len() + body_slice.len();
                                    let mut buf = match enforced_len {
                                        Some(len) => hj_core::recycle::take_sized_body(
                                            (len as usize).min(MAX_BODY_CAP).max(have),
                                        ),
                                        None => hj_core::recycle::take_open_body(have),
                                    };
                                    buf.extend_from_slice(first);
                                    buf.extend_from_slice(body_slice);
                                    body_acc = BodyAcc::Multi(buf);
                                }
                                BodyAcc::Multi(buf) => {
                                    buf.extend_from_slice(body_slice);
                                }
                            }
                        }
                        pos = next_pos;
                    }
                    PacketType::StderrStream => {
                        log_lsapi_stderr(body_slice);
                        pos = next_pos;
                    }
                    PacketType::ReqReceived => {
                        pos = next_pos;
                    }
                    PacketType::RespEnd => {
                        pos = next_pos;
                        break BodyEnd::Clean;
                    }
                    PacketType::ConnClose => {
                        pos = next_pos;
                        break BodyEnd::Closed;
                    }
                    PacketType::InternalError => {
                        // Same verdict as the Tokio reader gives its own responses.
                        let result = live(&acc, head_from, head_end, pos, body_acc, stream);
                        return_read_buf(acc);
                        return (result, begin_buf);
                    }
                    _ => {
                        pos = next_pos;
                    }
                }
            }
            Ok(None) => {
                if enforced_len.is_some_and(|len| body_len as u64 >= len) {
                    // Most scripts end with their last body byte, so `RESP_END` is
                    // usually readable by now: one look saves the tail task.
                    if !probed_for_end {
                        probed_for_end = true;
                        match recv_now(&stream, &mut acc) {
                            Some(Ok(n)) if n > 0 => continue,
                            Some(_) => break BodyEnd::Closed,
                            None => {}
                        }
                    }
                    break BodyEnd::Running;
                }
                match read_more(
                    &mut stream,
                    &mut acc,
                    &mut pos,
                    &mut head_from,
                    &mut head_end,
                    true,
                    next_deadline(),
                    slot,
                )
                .await
                {
                    Ok(Ok(0)) => break BodyEnd::Closed,
                    Ok(Ok(_)) => {}
                    Ok(Err(e)) => {
                        return_read_buf(acc);
                        return (read_failed(&e), begin_buf);
                    }
                    Err(()) => {
                        return_read_buf(acc);
                        return (timed_out(), begin_buf);
                    }
                }
            }
            Err(()) => {
                return_read_buf(acc);
                return (failed("lsapi resp parse"), begin_buf);
            }
        }
    };
    // The response is over (RESP_END, CONN_CLOSE or EOF were consumed here), so a body
    // without RESP_END or short of its declared length is decided now: a handover would
    // leave the Tokio reader waiting on a socket that has nothing more to say.
    if (!matches!(end, BodyEnd::Clean) && enforced_len.is_none())
        || enforced_len.is_some_and(|len| (body_len as u64) < len)
    {
        return_read_buf(acc);
        return (failed("lsapi response body truncated"), begin_buf);
    }
    let unparsed = acc.get(pos..).unwrap_or_default();
    let over_delivered = enforced_len.is_some_and(|len| body_len as u64 > len);
    let after = match end {
        BodyEnd::Clean if !over_delivered && unparsed.is_empty() => After::Release(stream),
        BodyEnd::Clean | BodyEnd::Closed => After::Close,
        BodyEnd::Running => After::Drain(
            stream,
            Tail {
                unparsed: unparsed.to_vec(),
                over_delivered,
                read_timeout,
                abs_deadline,
            },
        ),
    };
    return_read_buf(acc);

    let final_len = enforced_len.map_or(body_len, |len| len as usize);
    let body = match body_acc {
        BodyAcc::Empty => Bytes::new(),
        BodyAcc::One(mut b) => {
            b.truncate(final_len);
            b
        }
        BodyAcc::Multi(mut buf) => {
            buf.truncate(final_len);
            hj_core::BODY_BUFS.freeze(buf, hj_core::BODY_BUF_CAP)
        }
    };

    *response.body_mut() = if is_head {
        Body::Empty
    } else {
        Body::Full(body)
    };
    let ttfb = head_at.saturating_duration_since(sent_at);
    (
        AttemptResult::Response(response, ttfb, after, worker_pid_hint),
        begin_buf,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use hj_lsapi::proto::HOST_LSAPI_ENDIAN;
    use std::os::unix::net::UnixListener;
    use std::path::PathBuf;
    use std::sync::Arc;

    const TEST_READ_TIMEOUT: Duration = Duration::from_millis(400);

    thread_local! {
        // Only the runtime thread of the delayed-body fixture signals its mock.
        pub(super) static HEADER_PARSED: std::cell::Cell<Option<std::sync::mpsc::Sender<()>>> =
            const { std::cell::Cell::new(None) };
    }

    fn tmp_sock(name: &str) -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "hj-monoio-lsapi-{}-{name}.sock",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        path
    }

    fn put_packet(buf: &mut Vec<u8>, ptype: PacketType, body: &[u8]) {
        let total = PACKET_HEADER_LEN + body.len();
        buf.extend_from_slice(b"LS");
        buf.push(ptype as u8);
        buf.push(HOST_LSAPI_ENDIAN);
        buf.extend_from_slice(&(total as u32).to_le_bytes());
        buf.extend_from_slice(body);
    }

    #[test]
    fn a_packet_longer_than_the_protocol_cap_is_a_framing_error() {
        let mut buf = Vec::new();
        buf.extend_from_slice(b"LS");
        buf.push(PacketType::RespStream as u8);
        buf.push(HOST_LSAPI_ENDIAN);
        buf.extend_from_slice(&((hj_lsapi::proto::MAX_PACKET_LEN + 1) as u32).to_ne_bytes());
        assert!(try_parse_packet(&buf, 0).is_err());
        buf.truncate(4);
        buf.extend_from_slice(&(hj_lsapi::proto::MAX_PACKET_LEN as u32).to_ne_bytes());
        assert!(matches!(try_parse_packet(&buf, 0), Ok(None)));
    }

    struct Woken(std::sync::atomic::AtomicBool);

    impl std::task::Wake for Woken {
        fn wake(self: Arc<Self>) {
            self.0.store(true, Ordering::Relaxed);
        }
    }

    fn slot<'a>(pool: &'a LsapiPool, share: &Rc<CoreShare>) -> LeasedPermit<'a> {
        LeasedPermit {
            permit: MonoioPermit::Borrowed(pool.try_acquire_monoio_permit().expect("a free slot")),
            share: HeldSlot::new(Rc::clone(share)),
        }
    }

    fn transfer_share(pool: &Arc<LsapiPool>) -> Rc<CoreShare> {
        Rc::new(CoreShare {
            pool: pool.clone(),
            held: Cell::new(0),
            waiters: RefCell::default(),
            cooldown: Cell::new(0),
        })
    }

    #[test]
    fn a_busy_worker_can_pass_one_real_slot_to_an_idle_worker() {
        let pool = Arc::new(LsapiPool::new("/nonexistent", 2, Duration::from_secs(1)));
        let share = transfer_share(&pool);
        let first = slot(&pool, &share);
        let second = slot(&pool, &share);
        let mut cx = std::task::Context::from_waker(Waker::noop());
        let mut requests: Vec<_> = (0..BACKLOG)
            .map(|_| Box::pin(queue_for_permit(&pool, &share)))
            .collect();
        for r in &mut requests {
            assert!(pool.request_monoio_turn().is_none());
            assert!(r.as_mut().poll(&mut cx).is_pending());
        }
        assert_eq!(pool.backlogged_cores().load(Ordering::Relaxed), 1);
        std::thread::scope(|scope| {
            let (registered, ready) = std::sync::mpsc::channel();
            let (sent, receive) = std::sync::mpsc::channel();
            let pool = &pool;
            let task = scope.spawn(move || {
                let idle = transfer_share(pool);
                let signal = Arc::new(Woken(Default::default()));
                let waker = Waker::from(Arc::clone(&signal));
                let mut cx = std::task::Context::from_waker(&waker);
                let mut wait = pin!(queue_for_permit(pool, &idle));
                assert!(wait.as_mut().poll(&mut cx).is_pending());
                registered.send(()).unwrap();
                receive.recv_timeout(Duration::from_secs(5)).unwrap();
                assert!(signal.0.load(Ordering::Relaxed));
                let Poll::Ready(Ok(slot)) = wait.as_mut().poll(&mut cx) else {
                    panic!("the idle serving core did not receive a turn");
                };
                assert!(matches!(slot.permit, MonoioPermit::Owned(_)));
                assert_eq!(idle.held.get(), 1);
                assert!(pool.try_acquire_monoio_permit().is_none());
                slot.release();
                assert_eq!(idle.held.get(), 0);
            });
            ready.recv_timeout(Duration::from_secs(5)).unwrap();
            first.release();
            sent.send(()).unwrap();
            task.join().unwrap();
        });
        assert_eq!(share.cooldown.get(), 7);
        let third = transfer_share(&pool);
        let mut wait = Box::pin(queue_for_permit(&pool, &third));
        assert!(wait.as_mut().poll(&mut cx).is_pending());
        second.release();
        assert!(wait.as_mut().poll(&mut cx).is_pending(), "cooldown");
        assert!(requests[0].as_mut().poll(&mut cx).is_ready());
        assert_eq!(pool.backlogged_cores().load(Ordering::Relaxed), 0);
        drop(wait);
        drop(requests);
        assert_eq!(pool.waiting_cores().load(Ordering::Relaxed), 0);
        assert_eq!(pool.inflight(), 0);
    }

    #[test]
    fn a_turn_cannot_pass_through_a_second_worker_or_cross_pools() {
        let pool = Arc::new(LsapiPool::new("/first", 1, Duration::from_secs(1)));
        let other = LsapiPool::new("/second", 1, Duration::from_secs(1));
        let busy = transfer_share(&pool);
        let held = slot(&pool, &busy).into_owned();
        let mut cx = std::task::Context::from_waker(Waker::noop());
        let mut pending: Vec<_> = (0..BACKLOG)
            .map(|_| Box::pin(queue_for_permit(&pool, &busy)))
            .collect();
        for request in &mut pending {
            assert!(request.as_mut().poll(&mut cx).is_pending());
        }
        assert!(other.request_monoio_turn().is_none());
        let mut request = pool.request_monoio_turn().unwrap();
        held.release();
        assert!(std::pin::Pin::new(&mut request).poll(&mut cx).is_pending());
        assert!(pending[0].as_mut().poll(&mut cx).is_ready());
        drop(pending);
        assert_eq!(pool.inflight(), 0);
        assert_eq!(other.inflight(), 0);
    }

    #[test]
    fn cancellation_on_either_side_of_a_turn_releases_exactly_one_slot() {
        for before in [false, true] {
            let pool = Arc::new(LsapiPool::new("/nonexistent", 1, Duration::from_secs(1)));
            let busy = transfer_share(&pool);
            let idle = transfer_share(&pool);
            let held = slot(&pool, &busy);
            let mut cx = std::task::Context::from_waker(Waker::noop());
            let mut pending: Vec<_> = (0..BACKLOG)
                .map(|_| Box::pin(queue_for_permit(&pool, &busy)))
                .collect();
            for request in &mut pending {
                assert!(request.as_mut().poll(&mut cx).is_pending());
            }
            let mut waiting = Box::pin(queue_for_permit(&pool, &idle));
            assert!(waiting.as_mut().poll(&mut cx).is_pending());
            if before {
                drop(waiting);
                held.release();
                assert_eq!(busy.cooldown.get(), 0);
            } else {
                held.release();
                assert!(pending[0].as_mut().poll(&mut cx).is_pending());
                drop(waiting);
            }
            let Poll::Ready(Ok(permit)) = pending[0].as_mut().poll(&mut cx) else {
                panic!("the global queue did not recover its slot");
            };
            drop(pending);
            assert_eq!(pool.waiting_cores().load(Ordering::Relaxed), 0);
            assert_eq!(pool.backlogged_cores().load(Ordering::Relaxed), 0);
            assert!(pool.try_acquire_monoio_permit().is_none());
            drop(permit);
            let last = pool.try_acquire_monoio_permit().unwrap();
            assert!(pool.try_acquire_monoio_permit().is_none());
            drop(last);
        }
    }

    #[test]
    fn a_core_passes_on_slots_only_within_its_share() {
        let pool = Arc::new(LsapiPool::new("/nonexistent", 2, Duration::from_secs(1)));
        let share = CoreShare::of(&pool);
        let (first, second) = (slot(&pool, &share), slot(&pool, &share));
        let mut elsewhere = std::task::Context::from_waker(Waker::noop());
        let mut longest = pin!(pool.acquire_monoio_permit());
        let mut later = pin!(pool.acquire_monoio_permit());
        assert!(longest.as_mut().poll(&mut elsewhere).is_pending());
        assert!(later.as_mut().poll(&mut elsewhere).is_pending());

        let woken = Arc::new(Woken(Default::default()));
        let waker = Waker::from(Arc::clone(&woken));
        let mut cx = std::task::Context::from_waker(&waker);
        let mut own = pin!(queue_for_permit(&pool, &share));
        assert!(own.as_mut().poll(&mut cx).is_pending());
        assert_eq!(pool.waiting_cores().load(Ordering::Relaxed), 1);

        // Two of two slots are more than this core's half.
        first.release();
        assert!(own.as_mut().poll(&mut cx).is_pending());
        let taken = longest.as_mut().poll(&mut elsewhere);
        assert!(taken.is_ready());

        second.release();
        assert!(woken.0.load(Ordering::Relaxed));
        assert!(later.as_mut().poll(&mut elsewhere).is_pending());
        assert!(own.as_mut().poll(&mut cx).is_ready());
        assert_eq!(pool.waiting_cores().load(Ordering::Relaxed), 0);
    }

    #[test]
    fn a_slot_passed_to_a_request_that_gave_up_returns_to_the_pool() {
        let pool = Arc::new(LsapiPool::new("/nonexistent", 2, Duration::from_secs(1)));
        let share = CoreShare::of(&pool);
        let elsewhere = pool.try_acquire_monoio_permit().expect("a free slot");
        let held = slot(&pool, &share);
        let mut cx = std::task::Context::from_waker(Waker::noop());
        {
            let mut waiting = pin!(queue_for_permit(&pool, &share));
            assert!(waiting.as_mut().poll(&mut cx).is_pending());
        }
        assert!(share.waiters.borrow().is_empty(), "it left the queue");
        assert_eq!(pool.waiting_cores().load(Ordering::Relaxed), 0);
        {
            let mut waiting = pin!(queue_for_permit(&pool, &share));
            assert!(waiting.as_mut().poll(&mut cx).is_pending());
            held.release();
            assert_eq!(share.held.get(), 1, "the slot is the waiting request's");
            assert!(pool.try_acquire_monoio_permit().is_none());
        }
        assert_eq!(share.held.get(), 0);
        assert_eq!(pool.waiting_cores().load(Ordering::Relaxed), 0);
        assert!(pool.try_acquire_monoio_permit().is_some());
        drop(elsewhere);
    }

    fn resp_header_body(status: i32, headers: &[(&str, &str)]) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&(headers.len() as i32).to_le_bytes());
        body.extend_from_slice(&status.to_le_bytes());
        let lines: Vec<String> = headers.iter().map(|(n, v)| format!("{n}: {v}")).collect();
        for line in &lines {
            body.extend_from_slice(&((line.len() + 1) as u16).to_le_bytes());
        }
        for line in &lines {
            body.extend_from_slice(line.as_bytes());
            body.push(0);
        }
        body
    }

    /// Take one whole packet framed by [`put_packet`] off the front of `bytes`.
    fn take_packet(bytes: &mut &[u8]) -> (PacketType, Vec<u8>) {
        assert!(bytes.len() >= PACKET_HEADER_LEN, "truncated packet header");
        let (head, rest) = bytes.split_at(PACKET_HEADER_LEN);
        let total = u32::from_le_bytes([head[4], head[5], head[6], head[7]]) as usize;
        assert!(
            rest.len() >= total - PACKET_HEADER_LEN,
            "truncated packet body"
        );
        let (body, rest) = rest.split_at(total - PACKET_HEADER_LEN);
        *bytes = rest;
        (
            PacketType::from_u8(head[2]).expect("packet type"),
            body.to_vec(),
        )
    }

    /// Payload of the RESP_STREAM packets in `bytes`.
    fn stream_payload(mut bytes: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        while bytes.len() >= PACKET_HEADER_LEN {
            let (ptype, body) = take_packet(&mut bytes);
            if ptype == PacketType::RespStream {
                out.extend_from_slice(&body);
            }
        }
        out
    }

    /// One accepted connection of the fake backend, for its script to answer on.
    struct MockConn<'a>(&'a std::os::unix::net::UnixStream);

    impl MockConn<'_> {
        /// Write everything, waiting for the reader whenever the socket buffer is full.
        fn send(&self, bytes: &[u8]) {
            let mut writer = self.0.try_clone().expect("clone the socket");
            let mut sent = 0;
            while sent < bytes.len() {
                use std::io::Write;
                match writer.write(&bytes[sent..]) {
                    Ok(0) => panic!("the web tier closed the socket"),
                    Ok(n) => sent += n,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(2));
                    }
                    Err(e) => panic!("write: {e}"),
                }
            }
        }

        fn close(&self) {
            let _ = self.0.shutdown(std::net::Shutdown::Both);
        }
    }

    /// What the fake backend received.
    struct Backend {
        path: PathBuf,
        report: std::sync::mpsc::Receiver<(usize, usize)>,
    }

    impl Backend {
        /// Wait for the backend to go quiet: (connections accepted, requests received).
        fn report(&self) -> (usize, usize) {
            self.report.recv().expect("the backend reports")
        }
    }

    /// Fake lsphp: counts every BEGIN_REQUEST on every connection and answers each
    /// with `serve`. It stops after no connection has produced bytes for a while.
    fn mock_lsphp(name: &str, serve: impl Fn(usize, &MockConn<'_>) + Send + 'static) -> Backend {
        let path = tmp_sock(name);
        let listener = UnixListener::bind(&path).expect("bind mock socket");
        listener
            .set_nonblocking(true)
            .expect("nonblocking listener");
        let (tx, report) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut count = 0usize;
            let mut connections = 0usize;
            let mut last_byte = Instant::now();
            let mut open: Vec<(std::os::unix::net::UnixStream, Vec<u8>)> = Vec::new();
            while last_byte.elapsed() < Duration::from_millis(600) {
                if let Ok((stream, _)) = listener.accept() {
                    stream.set_nonblocking(true).expect("nonblocking stream");
                    open.push((stream, Vec::new()));
                    connections += 1;
                    last_byte = Instant::now();
                }
                open.retain_mut(|(stream, buf)| {
                    let mut chunk = [0u8; 8192];
                    loop {
                        use std::io::Read;
                        match stream.read(&mut chunk) {
                            Ok(0) => return false,
                            Ok(n) => {
                                buf.extend_from_slice(&chunk[..n]);
                                last_byte = Instant::now();
                            }
                            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                            Err(e) => panic!("mock read: {e}"),
                        }
                    }
                    while buf.len() >= PACKET_HEADER_LEN {
                        let total = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]) as usize;
                        if buf.len() < total {
                            break;
                        }
                        let ptype = PacketType::from_u8(buf[2]).expect("packet type");
                        buf.drain(..total);
                        if ptype == PacketType::BeginRequest {
                            count += 1;
                            serve(count, &MockConn(stream));
                        }
                    }
                    true
                });
                std::thread::sleep(Duration::from_millis(2));
            }
            let _ = tx.send((connections, count));
        });
        Backend { path, report }
    }

    fn server() -> Arc<hj_core::config::ServerConfig> {
        use hj_core::config::{ServerConfig, Tuning};
        Arc::new(ServerConfig {
            server_root: PathBuf::from("/usr/local/lsws"),
            server_name: "it".into(),
            user: "nobody".into(),
            group: "nobody".into(),
            index_files: vec!["index.php".into()],
            tuning: Tuning::default(),
            quic_enable: false,
            use_ip_in_proxy_header: 0,
            expires: Default::default(),
            cache: Default::default(),
            security: Default::default(),
            suexec: Default::default(),
            ext_processors: vec![],
            php_config: None,
            listeners: vec![],
            vhosts: Default::default(),
            vhost_order: vec![],
            mime: Default::default(),
            health_path: None,
            access_log_json: None,
        })
    }

    fn ctx() -> ReqCtx {
        use hj_core::config::VHostConfig;
        let vhost = VHostConfig {
            doc_root: PathBuf::from("/web/test"),
            ..Default::default()
        };
        ReqCtx {
            server: server(),
            vhost_name: "test".into(),
            vhost: Arc::new(vhost),
            peer_ip: "127.0.0.1".parse().expect("loopback"),
            client_ip: "127.0.0.1".parse().expect("loopback"),
            is_tls: false,
            protocol: hj_core::Proto::Http1,
            trusted_proxy: false,
            forwarding_trusted: false,
            env: vec![],
            local_addr: "127.0.0.1:8080".parse().expect("addr"),
            peer_port: 0,
            peer_unix: false,
            request_time: std::time::SystemTime::now(),
            request_id: Default::default(),
            tls: None,
            redirect_guard: None,
        }
    }

    fn target(path: &std::path::Path) -> MonoioPoolTarget {
        target_reading_for(path, TEST_READ_TIMEOUT)
    }

    fn target_reading_for(path: &std::path::Path, read_timeout: Duration) -> MonoioPoolTarget {
        let pool = Arc::new(
            hj_lsapi::LsapiPool::new(path, 4, Duration::from_secs(1))
                .idle_ttl(Duration::from_secs(5)),
        );
        MonoioPoolTarget {
            socket_path: path.to_path_buf(),
            handler: Arc::new(hj_lsapi::Lsapi::new(pool.clone()).read_timeout(read_timeout)),
            pool,
        }
    }

    async fn dispatch(target: &MonoioPoolTarget, method: &str) -> InlineDispatch {
        let script = LsapiScript {
            script: PathBuf::from("/web/test/index.php"),
            script_name: Some("/index.php".into()),
            path_info: None,
            special_env: Vec::new(),
        };
        let request = http::Request::builder()
            .method(method)
            .uri("/index.php")
            .header("Host", "test")
            .body(hj_core::empty_incoming())
            .expect("request");
        dispatch_bodyless(target, &request, &ctx(), &script).await
    }

    fn describe(result: &InlineDispatch) -> &'static str {
        match result {
            InlineDispatch::Response(..) => "response",
            InlineDispatch::NotSent => "not sent",
            InlineDispatch::PoolTimeout { .. } => "pool timeout",
            InlineDispatch::Executed(_) => "executed",
        }
    }

    /// The live handover of a dispatch result; everything else panics.
    fn live(result: InlineDispatch) -> hj_lsapi::LiveResume {
        let InlineDispatch::Executed(resume) = result else {
            panic!("expected a handover, got {}", describe(&result));
        };
        match resume.take() {
            Some(hj_lsapi::LsapiOutcome::Live(live)) => live,
            _ => panic!("expected a live handover"),
        }
    }

    /// Everything the backend still sends on a handed-over socket.
    fn drain_rest(socket: &std::os::unix::net::UnixStream) -> Vec<u8> {
        use std::io::Read;
        let mut socket = socket.try_clone().expect("clone the socket");
        let mut rest = Vec::new();
        let mut chunk = [0u8; 65536];
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("read timeout");
        socket.set_nonblocking(false).expect("blocking socket");
        loop {
            match socket.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => rest.extend_from_slice(&chunk[..n]),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == io::ErrorKind::TimedOut => break,
                Err(e) => panic!("drain: {e}"),
            }
        }
        rest
    }

    #[test]
    fn saturated_pool_uses_init_timeout_and_releases_waiters() {
        let mut runtime = super::super::build_core_runtime().unwrap();
        let exercise = async {
            let path = tmp_sock("permit-budget");
            let make_target = |init, read| {
                let pool = Arc::new(hj_lsapi::LsapiPool::new(&path, 1, init));
                MonoioPoolTarget {
                    socket_path: path.clone(),
                    handler: Arc::new(hj_lsapi::Lsapi::new(pool.clone()).read_timeout(read)),
                    pool,
                }
            };
            let short = make_target(Duration::from_millis(100), Duration::from_secs(60));
            let held = short.pool.try_acquire_monoio_permit().unwrap();
            for method in ["GET", "POST"] {
                let outcome = monoio::time::timeout(Duration::from_secs(2), async {
                    if method == "GET" {
                        dispatch(&short, method).await
                    } else {
                        post(&short, POST_BODY).await
                    }
                })
                .await
                .expect("the configured permit timeout must win");
                let InlineDispatch::PoolTimeout { elapsed } = outcome else {
                    panic!("expected a terminal timeout")
                };
                assert!(elapsed >= Duration::from_millis(100));
                assert_eq!(short.pool.waiting_cores().load(Ordering::Relaxed), 0);
            }
            drop(held);
            assert!(short.pool.try_acquire_monoio_permit().is_some());
            let long = make_target(Duration::from_secs(8), TEST_READ_TIMEOUT);
            let held = long.pool.try_acquire_monoio_permit().unwrap();
            let mut pending = pin!(post(&long, POST_BODY));
            monoio::select! {
                _ = monoio::time::sleep(Duration::from_millis(5200)) => {},
                _ = pending.as_mut() => panic!("read timeout or a fixed queue cap fired before init timeout"),
            }
            let backend = mock_post_lsphp_at(path.clone(), vec![PostStep::AnswerThenClose]);
            drop(held);
            let outcome = pending.await;
            assert!(
                matches!(&outcome,InlineDispatch::Response(resp,..) if resp.status()==200),
                "{}",
                describe(&outcome)
            );
            assert_eq!(
                backend
                    .report
                    .recv_timeout(Duration::from_secs(3))
                    .unwrap()
                    .1,
                1
            );
            let _ = std::fs::remove_file(path);
        };
        runtime.block_on(exercise);
    }

    /// The request ran once: a non-200 read on-core comes back as that response.
    #[test]
    fn a_non_200_response_is_read_once_and_returned() {
        let mut runtime = super::super::build_core_runtime().expect("monoio runtime");
        runtime.block_on(async {
            let backend = mock_lsphp("non200", |_n, conn| {
                let mut out = Vec::new();
                put_packet(
                    &mut out,
                    PacketType::RespHeader,
                    &resp_header_body(404, &[("Content-Type", "text/html")]),
                );
                put_packet(&mut out, PacketType::RespStream, b"missing");
                put_packet(&mut out, PacketType::RespEnd, b"");
                conn.send(&out);
            });
            let target = target(&backend.path);
            let result = dispatch(&target, "GET").await;
            let InlineDispatch::Response(response, _, _, _) = &result else {
                panic!(
                    "a 404 read on-core is a response, got {}",
                    describe(&result)
                );
            };
            assert_eq!(response.status(), http::StatusCode::NOT_FOUND);
            match response.body() {
                Body::Full(body) => assert_eq!(&body[..], b"missing"),
                other => panic!("unexpected body kind: {:?}", std::mem::discriminant(other)),
            }
            assert_eq!(backend.report(), (1, 1));
            let _ = std::fs::remove_file(&backend.path);
        });
    }

    /// A body too large for the inline cap is handed over from its head, and the
    /// request is not sent again.
    #[test]
    fn a_large_declared_body_is_handed_over_with_its_head_read_once() {
        const LEN: usize = 300_000;
        let mut runtime = super::super::build_core_runtime().expect("monoio runtime");
        runtime.block_on(async {
            let backend = mock_lsphp("large", move |_n, conn| {
                let mut out = Vec::new();
                put_packet(
                    &mut out,
                    PacketType::RespHeader,
                    &resp_header_body(200, &[("Content-Length", &LEN.to_string())]),
                );
                conn.send(&out);
                std::thread::sleep(Duration::from_millis(60));
                let payload: Vec<u8> = (0..LEN).map(|i| (i % 251) as u8).collect();
                for piece in payload.chunks(50_000) {
                    let mut out = Vec::new();
                    put_packet(&mut out, PacketType::RespStream, piece);
                    conn.send(&out);
                }
                let mut end = Vec::new();
                put_packet(&mut end, PacketType::RespEnd, b"");
                conn.send(&end);
            });
            let target = target(&backend.path);
            let result = dispatch(&target, "GET").await;
            let path = backend.path.clone();
            let live = live(result);
            let mut head: &[u8] = &live.from_head;
            let (ptype, _) = take_packet(&mut head);
            assert_eq!(
                ptype,
                PacketType::RespHeader,
                "the handover starts at the head"
            );
            // Bytes read after the head but not parsed yet may travel with it; the head
            // itself exactly once.
            let mut rest: &[u8] = head;
            while rest.len() >= PACKET_HEADER_LEN {
                let total = u32::from_le_bytes([rest[4], rest[5], rest[6], rest[7]]) as usize;
                if rest.len() < total {
                    break;
                }
                let (ptype, _) = take_packet(&mut rest);
                assert_ne!(
                    ptype,
                    PacketType::RespHeader,
                    "the head is handed over exactly once"
                );
            }
            assert!(live.consumed_body.is_empty());
            let mut all = live.from_head.to_vec();
            all.extend_from_slice(&drain_rest(&live.socket));
            assert_eq!(
                stream_payload(&all).len(),
                LEN,
                "every body byte is handed over"
            );
            assert_eq!(backend.report(), (1, 1));
            let _ = std::fs::remove_file(&path);
        });
    }

    /// A body with no declared length that outgrows the inline cap mid-stream is
    /// handed over as head + unparsed bytes plus the payload parsed before, each
    /// body byte exactly once.
    #[test]
    fn a_body_outgrowing_the_cap_is_handed_over_without_duplication() {
        let first = vec![b'a'; 150 * 1024];
        let second = vec![b'b'; 150 * 1024];
        let mut runtime = super::super::build_core_runtime().expect("monoio runtime");
        runtime.block_on(async {
            let (len_a, len_b) = (first.len(), second.len());
            let backend = mock_lsphp("outgrow", move |_n, conn| {
                let mut out = Vec::new();
                put_packet(
                    &mut out,
                    PacketType::RespHeader,
                    &resp_header_body(200, &[("Content-Type", "text/plain")]),
                );
                put_packet(&mut out, PacketType::RespStream, &first);
                conn.send(&out);
                std::thread::sleep(Duration::from_millis(60));
                let mut out = Vec::new();
                put_packet(&mut out, PacketType::RespStream, &second);
                put_packet(&mut out, PacketType::RespEnd, b"");
                conn.send(&out);
            });
            let target = target(&backend.path);
            let result = dispatch(&target, "GET").await;
            let path = backend.path.clone();
            let live = live(result);
            let mut consumed = live.consumed_body.to_vec();
            assert_eq!(
                consumed.len(),
                len_a,
                "the half that fitted was parsed on-core"
            );
            let mut rest = live.from_head.to_vec();
            {
                let mut cursor: &[u8] = &rest;
                let (ptype, _) = take_packet(&mut cursor);
                assert_eq!(
                    ptype,
                    PacketType::RespHeader,
                    "the handover starts at the head"
                );
            }
            rest.extend_from_slice(&drain_rest(&live.socket));
            consumed.extend_from_slice(&stream_payload(&rest));
            assert_eq!(consumed.len(), len_a + len_b);
            assert!(consumed[..len_a].iter().all(|&b| b == b'a'));
            assert!(consumed[len_a..].iter().all(|&b| b == b'b'));
            assert_eq!(backend.report(), (1, 1));
            let _ = std::fs::remove_file(&path);
        });
    }

    /// The script ran, so a hung backend is a final 504 for this request.
    #[test]
    fn a_timeout_before_the_head_is_terminal_not_a_second_dispatch() {
        let mut runtime = super::super::build_core_runtime().expect("monoio runtime");
        runtime.block_on(async {
            let backend = mock_lsphp("timeout", |_n, _conn| {});
            let target = target(&backend.path);
            let result = dispatch(&target, "GET").await;
            let InlineDispatch::Executed(resume) = &result else {
                panic!(
                    "a sent request is never handed back for dispatch, got {}",
                    describe(&result)
                );
            };
            match resume.take() {
                Some(hj_lsapi::LsapiOutcome::Failed {
                    err: hj_core::HandlerError::GatewayTimeout,
                    ..
                }) => {}
                _ => panic!("a hung backend after the request was sent is a 504"),
            }
            assert_eq!(backend.report(), (1, 1));
            let _ = std::fs::remove_file(&backend.path);
        });
    }

    /// RESP_END was read here, so a body short of its Content-Length is a 502 now, not a
    /// handover to a reader that would wait for an end that already came.
    #[test]
    fn a_body_short_of_its_declared_length_is_a_final_502() {
        let mut runtime = super::super::build_core_runtime().expect("monoio runtime");
        runtime.block_on(async {
            let backend = mock_lsphp("short", |_n, conn| {
                let mut out = Vec::new();
                put_packet(
                    &mut out,
                    PacketType::RespHeader,
                    &resp_header_body(200, &[("Content-Length", "100")]),
                );
                put_packet(&mut out, PacketType::RespStream, b"short");
                put_packet(&mut out, PacketType::RespEnd, b"");
                conn.send(&out);
            });
            let target = target(&backend.path);
            let result = dispatch(&target, "GET").await;
            let InlineDispatch::Executed(resume) = &result else {
                panic!(
                    "a truncated response is decided here, got {}",
                    describe(&result)
                );
            };
            match resume.take() {
                Some(hj_lsapi::LsapiOutcome::Failed { err, .. }) => {
                    assert_eq!(err.status(), http::StatusCode::BAD_GATEWAY);
                }
                _ => panic!("a truncated response is a failure, not a live handover"),
            }
            assert_eq!(backend.report(), (1, 1));
            let _ = std::fs::remove_file(&backend.path);
        });
    }

    /// A script may flush its page and keep working. The response is complete at its
    /// declared length, so it is not held until `RESP_END`; the connection is, together
    /// with its pool slot, and is reused only once the script has ended.
    #[test]
    fn a_declared_body_is_returned_before_the_script_ends() {
        let mut runtime = super::super::build_core_runtime().expect("monoio runtime");
        runtime.block_on(async {
            const WORK: Duration = Duration::from_millis(250);
            let backend = mock_lsphp("tail", |n, conn| {
                let mut out = Vec::new();
                put_packet(
                    &mut out,
                    PacketType::RespHeader,
                    &resp_header_body(200, &[("Content-Length", "4")]),
                );
                put_packet(&mut out, PacketType::RespStream, b"page");
                conn.send(&out);
                std::thread::sleep(WORK);
                let mut out = Vec::new();
                put_packet(&mut out, PacketType::StderrStream, b"late notice");
                if n == 2 {
                    put_packet(&mut out, PacketType::RespStream, b"extra");
                }
                put_packet(&mut out, PacketType::RespEnd, b"");
                conn.send(&out);
            });
            let target = target(&backend.path);
            for round in 1..=3 {
                let started = Instant::now();
                let result = dispatch(&target, "GET").await;
                assert!(started.elapsed() < WORK / 2, "round {round} waited");
                let InlineDispatch::Response(response, _, _, _) = &result else {
                    panic!("round {round}: got {}", describe(&result));
                };
                match response.body() {
                    Body::Full(body) => assert_eq!(&body[..], b"page"),
                    _ => panic!("round {round}: unexpected body kind"),
                }
                assert_eq!(target.pool.inflight(), 1, "the worker is still busy");
                assert_eq!(target.pool.stats().inline_tail_drains, round);
                monoio::time::sleep(WORK + Duration::from_millis(100)).await;
                assert_eq!(target.pool.inflight(), 0, "round {round}: slot given back");
            }
            // Round 1's connection served round 2, whose extra bytes made it unusable.
            assert_eq!(backend.report(), (2, 3));
            let _ = std::fs::remove_file(&backend.path);
        });
    }

    /// The usual script ends with its last body byte: no tail task, same connection.
    #[test]
    fn a_declared_body_that_ends_with_the_script_needs_no_tail() {
        let mut runtime = super::super::build_core_runtime().expect("monoio runtime");
        runtime.block_on(async {
            let backend = mock_lsphp("no-tail", |_n, conn| {
                let mut out = Vec::new();
                put_packet(
                    &mut out,
                    PacketType::RespHeader,
                    &resp_header_body(200, &[("Content-Length", "4")]),
                );
                put_packet(&mut out, PacketType::RespStream, b"page");
                put_packet(&mut out, PacketType::RespEnd, b"");
                conn.send(&out);
            });
            let target = target(&backend.path);
            for _ in 0..3 {
                let result = dispatch(&target, "GET").await;
                assert!(matches!(result, InlineDispatch::Response(..)));
                assert_eq!(target.pool.inflight(), 0);
            }
            assert_eq!(target.pool.stats().inline_tail_drains, 0);
            assert_eq!(backend.report(), (1, 3));
            let _ = std::fs::remove_file(&backend.path);
        });
    }

    /// Park one connection to `listener` with a small send buffer. Returns the backend's end
    /// and the buffer's size.
    fn park_small_send_buffer(
        listener: &UnixListener,
        target: &MonoioPoolTarget,
    ) -> (std::os::unix::net::UnixStream, usize) {
        let client = std::os::unix::net::UnixStream::connect(&target.socket_path).unwrap();
        let (peer, _) = listener.accept().unwrap();
        listener.set_nonblocking(true).unwrap();
        client.set_nonblocking(true).unwrap();
        let socket = socket2::SockRef::from(&client);
        socket.set_send_buffer_size(4096).unwrap();
        let capacity = socket.send_buffer_size().unwrap();
        target.pool.release_monoio(
            MonoioRelease {
                stream: client,
                worker: MonoioWorker::default(),
                generation: target.pool.generation(),
                shard: worker_lsapi_shard(),
                carried_body: false,
            },
            MonoioPermit::Borrowed(target.pool.try_acquire_monoio_permit().unwrap()),
        );
        (peer, capacity)
    }

    /// Read one request slowly, its BEGIN_REQUEST and `body`, answer it, and check that
    /// nothing follows. Ends with the BEGIN_REQUEST.
    fn take_slowly(
        mut peer: std::os::unix::net::UnixStream,
        body: &'static [u8],
    ) -> std::thread::JoinHandle<Vec<u8>> {
        std::thread::spawn(move || {
            use std::io::{Read, Write};
            // Let the first write fill the buffer.
            std::thread::sleep(Duration::from_millis(50));
            let mut begin = vec![0; PACKET_HEADER_LEN];
            peer.read_exact(&mut begin).unwrap();
            let length = u32::from_le_bytes([begin[4], begin[5], begin[6], begin[7]]);
            begin.resize(length as usize, 0);
            peer.read_exact(&mut begin[PACKET_HEADER_LEN..]).unwrap();
            let mut got = vec![0; body.len()];
            peer.read_exact(&mut got).unwrap();
            assert!(got == body, "the body did not arrive as sent");
            let mut answer = Vec::new();
            let head = resp_header_body(200, &[]);
            put_packet(&mut answer, PacketType::RespHeader, &head);
            put_packet(&mut answer, PacketType::RespStream, b"ok");
            put_packet(&mut answer, PacketType::RespEnd, b"");
            peer.write_all(&answer).unwrap();
            let timeout = Some(Duration::from_millis(50));
            peer.set_read_timeout(timeout).unwrap();
            let more = peer.read(&mut [0; 1]);
            assert!(!matches!(more, Ok(1)), "bytes after the request");
            begin
        })
    }

    /// Park one connection whose send buffer is smaller than the BEGIN_REQUEST of the request
    /// it returns, so that the write cannot finish at once. Also returns the backend's end and
    /// the packet.
    fn request_larger_than_the_socket_buffer(
        listener: &UnixListener,
        target: &MonoioPoolTarget,
    ) -> (
        std::os::unix::net::UnixStream,
        Request,
        ReqCtx,
        LsapiScript,
        BytesMut,
    ) {
        let (peer, capacity) = park_small_send_buffer(listener, target);
        let script = LsapiScript {
            script: PathBuf::from("/web/test/index.php"),
            script_name: Some("/index.php".into()),
            path_info: None,
            special_env: Vec::new(),
        };
        // An oversized BEGIN_REQUEST is rejected by the encoder before any write.
        let request = http::Request::builder()
            .method("GET")
            .uri("/index.php")
            .header("Host", "test")
            .header("X-Fill", "x".repeat(24 * 1024))
            .body(hj_core::empty_incoming())
            .expect("request");
        let context = ctx();
        let mut packet = BytesMut::new();
        target
            .handler
            .encode_bodyless_begin_request(&request, &context, &script, &mut packet)
            .expect("fixture must reach the write path");
        assert!(packet.len() > capacity);
        (peer, request, context, script, packet)
    }

    /// A BEGIN_REQUEST that does not fit the socket buffer is written in parts, each byte once.
    #[test]
    fn a_begin_write_larger_than_the_socket_buffer_arrives_whole() {
        let mut runtime = super::super::build_core_runtime().expect("monoio runtime");
        runtime.block_on(async {
            let path = tmp_sock("partial-write");
            let listener = UnixListener::bind(&path).expect("bind");
            let target = target(&path);
            let (peer, request, context, script, packet) =
                request_larger_than_the_socket_buffer(&listener, &target);
            let backend = take_slowly(peer, b"");
            let result = dispatch_bodyless(&target, &request, &context, &script).await;
            assert_eq!(describe(&result), "response");
            assert!(
                backend.join().unwrap() == packet,
                "the request did not arrive as encoded"
            );
            let _ = std::fs::remove_file(&path);
        });
    }

    /// A BEGIN_REQUEST write that stalls past its deadline may still be completed by the
    /// kernel, so lsphp may hold the whole request: it is a final 504, never sent again.
    #[test]
    fn a_begin_write_that_times_out_is_terminal_not_a_second_dispatch() {
        let mut runtime = super::super::build_core_runtime().expect("monoio runtime");
        runtime.block_on(async {
            let path = tmp_sock("stalled-write");
            let listener = UnixListener::bind(&path).expect("bind");
            let target = target(&path);
            let (mut peer, request, context, script, packet) =
                request_larger_than_the_socket_buffer(&listener, &target);
            let result = dispatch_bodyless(&target, &request, &context, &script).await;
            let InlineDispatch::Executed(resume) = &result else {
                panic!(
                    "a request that may have reached the backend is not handed back, got {}",
                    describe(&result)
                );
            };
            match resume.take() {
                Some(hj_lsapi::LsapiOutcome::Failed {
                    err: hj_core::HandlerError::GatewayTimeout,
                    ..
                }) => {}
                _ => panic!("a stalled request write is a 504"),
            }
            peer.set_nonblocking(true).unwrap();
            let mut prefix = vec![0; packet.len()];
            let written = std::io::Read::read(&mut peer, &mut prefix).unwrap();
            assert!(
                written > 0 && written < packet.len(),
                "expected a stalled partial write"
            );
            assert!(
                packet.starts_with(&prefix[..written]),
                "wrong BEGIN_REQUEST prefix"
            );
            assert_eq!(
                listener.accept().unwrap_err().kind(),
                io::ErrorKind::WouldBlock,
                "the timed out write must not be retried"
            );
            let _ = std::fs::remove_file(&path);
        });
    }

    /// A backend that closes without answering a fresh request is a final 502.
    #[test]
    fn a_backend_closing_before_the_head_is_terminal_on_a_fresh_socket() {
        let mut runtime = super::super::build_core_runtime().expect("monoio runtime");
        runtime.block_on(async {
            let backend = mock_lsphp("closed", |_n, conn| conn.close());
            let target = target(&backend.path);
            let result = dispatch(&target, "GET").await;
            let InlineDispatch::Executed(resume) = &result else {
                panic!(
                    "a sent request is never handed back for dispatch, got {}",
                    describe(&result)
                );
            };
            match resume.take() {
                Some(hj_lsapi::LsapiOutcome::Failed { err, .. }) => {
                    assert_eq!(err.status(), http::StatusCode::BAD_GATEWAY);
                }
                _ => panic!("a closed backend is a failure"),
            }
            assert_eq!(backend.report(), (1, 1));
            let _ = std::fs::remove_file(&backend.path);
        });
    }

    /// A packet that cannot come before the head means the stream is out of step (#1197).
    /// Skipping it returned a 200 without its first chunk and pooled the socket.
    #[test]
    fn a_packet_before_the_head_is_a_final_502_and_its_socket_is_not_reused() {
        let mut runtime = super::super::build_core_runtime().expect("monoio runtime");
        runtime.block_on(async {
            let mut backends = Vec::new();
            for (name, ptype) in [
                ("early-stream", PacketType::RespStream),
                ("early-begin", PacketType::BeginRequest),
                ("early-abort", PacketType::AbortRequest),
            ] {
                let backend = mock_lsphp(name, move |n, conn| {
                    let mut out = Vec::new();
                    if n == 1 {
                        put_packet(&mut out, ptype, b"chunk-1 ");
                    }
                    put_packet(
                        &mut out,
                        PacketType::RespHeader,
                        &resp_header_body(200, &[]),
                    );
                    put_packet(&mut out, PacketType::RespStream, b"chunk-2");
                    put_packet(&mut out, PacketType::RespEnd, b"");
                    conn.send(&out);
                });
                let target = target(&backend.path);
                let first = dispatch(&target, "GET").await;
                let InlineDispatch::Executed(resume) = &first else {
                    panic!("{name}: got {}", describe(&first));
                };
                match resume.take() {
                    Some(hj_lsapi::LsapiOutcome::Failed { err, .. }) => {
                        assert_eq!(err.status(), http::StatusCode::BAD_GATEWAY, "{name}");
                    }
                    _ => panic!("{name}: a broken response is a failure"),
                }
                assert_eq!(target.pool.inflight(), 0, "{name}: slot given back");
                let next = dispatch(&target, "GET").await;
                assert_eq!(describe(&next), "response", "{name}");
                backends.push((name, backend));
            }
            // `report` blocks the runtime, whose coarse clock the next deadline would use.
            for (name, backend) in backends {
                assert_eq!(
                    backend.report(),
                    (2, 2),
                    "{name}: the bad socket was reused"
                );
                let _ = std::fs::remove_file(&backend.path);
            }
        });
    }

    /// The unchanged hot path: a response that needs several reads completes on-core
    /// and leaves the socket clean for the next request on it.
    #[test]
    fn a_multi_read_response_completes_inline_and_the_socket_is_reused_cleanly() {
        let mut runtime = super::super::build_core_runtime().expect("monoio runtime");
        runtime.block_on(async {
            let backend = mock_lsphp("multiread", |_n, conn| {
                let mut out = Vec::new();
                put_packet(
                    &mut out,
                    PacketType::RespHeader,
                    &resp_header_body(200, &[("Content-Type", "text/plain")]),
                );
                conn.send(&out);
                std::thread::sleep(Duration::from_millis(40));
                let mut out = Vec::new();
                put_packet(&mut out, PacketType::RespStream, b"al");
                conn.send(&out);
                std::thread::sleep(Duration::from_millis(40));
                let mut out = Vec::new();
                put_packet(&mut out, PacketType::RespStream, b"pha");
                put_packet(&mut out, PacketType::RespEnd, b"");
                conn.send(&out);
            });
            let target = target(&backend.path);
            for _ in 0..2 {
                let result = dispatch(&target, "GET").await;
                let InlineDispatch::Response(response, _, _, _) = &result else {
                    panic!(
                        "a small response is served on-core, got {}",
                        describe(&result)
                    );
                };
                assert_eq!(response.status(), http::StatusCode::OK);
                match response.body() {
                    Body::Full(body) => assert_eq!(&body[..], b"alpha"),
                    other => panic!("unexpected body kind: {:?}", std::mem::discriminant(other)),
                }
            }
            assert_eq!(target.pool.inflight(), 0, "no pool slot stays checked out");
            assert_eq!(
                backend.report(),
                (1, 2),
                "two requests on one pooled connection, none left over"
            );
            let _ = std::fs::remove_file(&backend.path);
        });
    }

    /// PHP is reloaded while a request waits for a slot. Its connection belongs to the new
    /// workers, so the next request finds it in the pool.
    #[test]
    fn a_request_queued_across_a_reload_leaves_its_socket_for_the_next_one() {
        let mut runtime = super::super::build_core_runtime().expect("monoio runtime");
        runtime.block_on(async {
            let backend = mock_lsphp("reload", |_n, conn| {
                let mut out = Vec::new();
                put_packet(
                    &mut out,
                    PacketType::RespHeader,
                    &resp_header_body(200, &[("Content-Type", "text/plain")]),
                );
                put_packet(&mut out, PacketType::RespStream, b"ok");
                put_packet(&mut out, PacketType::RespEnd, b"");
                conn.send(&out);
            });
            let target = target(&backend.path);
            let held: Vec<_> =
                std::iter::from_fn(|| target.pool.try_acquire_monoio_permit()).collect();
            let reload = async {
                monoio::time::sleep(Duration::from_millis(30)).await;
                target.pool.bump_generation(1);
                drop(held);
            };
            let (first, ()) = monoio::join!(dispatch(&target, "GET"), reload);
            assert_eq!(describe(&first), "response");
            assert_eq!(describe(&dispatch(&target, "GET").await), "response");
            assert_eq!(
                backend.report(),
                (1, 2),
                "the second request must reuse the connection"
            );
            let _ = std::fs::remove_file(&backend.path);
        });
    }

    /// With no backend to send to, nothing is sent and the full pipeline takes over.
    #[test]
    fn a_missing_backend_socket_is_not_sent() {
        let mut runtime = super::super::build_core_runtime().expect("monoio runtime");
        runtime.block_on(async {
            let path = tmp_sock("missing");
            let target = target(&path);
            let result = dispatch(&target, "GET").await;
            assert!(matches!(result, InlineDispatch::NotSent));
        });
    }

    const POST_BODY: &[u8] = b"event=view&thread=12345";

    /// What a body-aware fake lsphp does with the Nth request it receives.
    #[derive(Clone, Copy, PartialEq)]
    enum PostStep {
        /// Read BEGIN_REQUEST and the body, answer 200, keep the connection.
        Answer,
        /// Read BEGIN_REQUEST and the body, answer 200, then close.
        AnswerThenClose,
        /// Read BEGIN_REQUEST and the body, then close without a byte.
        ReadThenClose,
        /// Send CONN_CLOSE and close, as a worker does that has not read the request.
        CloseNotice,
        /// Read BEGIN_REQUEST and the body, wait 200 ms, answer 200, keep the connection.
        AnswerLate,
    }

    struct PostBackend {
        path: PathBuf,
        /// (connections accepted, requests fully received, bodies seen in order)
        report: std::sync::mpsc::Receiver<(usize, usize, Vec<Vec<u8>>)>,
    }

    /// Fake lsphp for POSTs: each request is one BEGIN_REQUEST packet followed by
    /// `POST_BODY.len()` raw bytes. `steps[n]` scripts the nth request.
    fn mock_post_lsphp(name: &str, steps: Vec<PostStep>) -> PostBackend {
        mock_post_lsphp_at(tmp_sock(name), steps)
    }

    fn mock_post_lsphp_at(path: PathBuf, steps: Vec<PostStep>) -> PostBackend {
        let listener = UnixListener::bind(&path).expect("bind mock socket");
        listener
            .set_nonblocking(true)
            .expect("nonblocking listener");
        let (tx, report) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let (mut connections, mut requests) = (0usize, 0usize);
            let mut bodies = Vec::new();
            let mut last = Instant::now();
            let mut open: Vec<(std::os::unix::net::UnixStream, Vec<u8>)> = Vec::new();
            // The first request may come late on a busy machine; after it, 600 ms of quiet
            // show that no other one follows.
            let quiet = |requests| match requests {
                0 if !steps.is_empty() => Duration::from_secs(10),
                _ => Duration::from_millis(600),
            };
            while last.elapsed() < quiet(requests) {
                if let Ok((stream, _)) = listener.accept() {
                    stream.set_nonblocking(true).expect("nonblocking stream");
                    open.push((stream, Vec::new()));
                    connections += 1;
                    last = Instant::now();
                }
                open.retain_mut(|(stream, buf)| {
                    let mut chunk = [0u8; 8192];
                    loop {
                        use std::io::Read;
                        match stream.read(&mut chunk) {
                            Ok(0) => return false,
                            Ok(n) => {
                                buf.extend_from_slice(&chunk[..n]);
                                last = Instant::now();
                            }
                            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                            Err(_) => return false,
                        }
                    }
                    loop {
                        if buf.len() < PACKET_HEADER_LEN {
                            return true;
                        }
                        let begin = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]) as usize;
                        if buf.len() < begin + POST_BODY.len() {
                            return true;
                        }
                        assert_eq!(buf[2], PacketType::BeginRequest as u8);
                        bodies.push(buf[begin..begin + POST_BODY.len()].to_vec());
                        buf.drain(..begin + POST_BODY.len());
                        let step = steps.get(requests).copied().unwrap_or(PostStep::Answer);
                        requests += 1;
                        if step == PostStep::ReadThenClose {
                            return false;
                        }
                        if step == PostStep::CloseNotice {
                            let mut out = Vec::new();
                            put_packet(&mut out, PacketType::ConnClose, b"");
                            MockConn(stream).send(&out);
                            return false;
                        }
                        if step == PostStep::AnswerLate {
                            std::thread::sleep(Duration::from_millis(200));
                        }
                        let mut out = Vec::new();
                        put_packet(
                            &mut out,
                            PacketType::RespHeader,
                            &resp_header_body(200, &[("Content-Type", "text/plain")]),
                        );
                        put_packet(&mut out, PacketType::RespStream, b"ok");
                        put_packet(&mut out, PacketType::RespEnd, b"");
                        MockConn(stream).send(&out);
                        if step == PostStep::AnswerThenClose {
                            return false;
                        }
                    }
                });
                std::thread::sleep(Duration::from_millis(2));
            }
            let _ = tx.send((connections, requests, bodies));
        });
        PostBackend { path, report }
    }

    async fn post(target: &MonoioPoolTarget, body: &'static [u8]) -> InlineDispatch {
        let script = LsapiScript {
            script: PathBuf::from("/web/test/index.php"),
            script_name: Some("/index.php".into()),
            path_info: None,
            special_env: Vec::new(),
        };
        let request = http::Request::builder()
            .method("POST")
            .uri("/index.php")
            .header("Host", "test")
            .header("Content-Type", "application/x-www-form-urlencoded")
            .header("Content-Length", body.len().to_string())
            .body(hj_core::empty_incoming())
            .expect("request");
        dispatch_preread_post(
            target,
            &request,
            &ctx(),
            &script,
            &bytes::Bytes::from_static(body),
        )
        .await
    }

    /// The sent report comes once the whole request is on the wire, while the script is
    /// still running, and the response is still read in full afterwards.
    #[test]
    fn the_sent_report_comes_before_a_slow_scripts_response() {
        let mut runtime = super::super::build_core_runtime().expect("monoio runtime");
        runtime.block_on(async {
            let backend = mock_post_lsphp("post-sent", vec![PostStep::AnswerLate]);
            let target = std::rc::Rc::new(target(&backend.path));
            let (sent_tx, sent_rx) = tokio::sync::oneshot::channel();
            let started = Instant::now();
            let task_target = target.clone();
            let dispatch = monoio::spawn(async move {
                let script = LsapiScript {
                    script: PathBuf::from("/web/test/index.php"),
                    script_name: Some("/index.php".into()),
                    path_info: None,
                    special_env: Vec::new(),
                };
                let request = http::Request::builder()
                    .method("POST")
                    .uri("/index.php")
                    .header("Host", "test")
                    .header("Content-Type", "application/x-www-form-urlencoded")
                    .header("Content-Length", POST_BODY.len().to_string())
                    .body(hj_core::empty_incoming())
                    .expect("request");
                let result = dispatch_preread_post_reporting_sent(
                    &task_target,
                    &request,
                    &ctx(),
                    &script,
                    &bytes::Bytes::from_static(POST_BODY),
                    sent_tx,
                )
                .await;
                (result, started.elapsed())
            });
            sent_rx.await.expect("the request was reported sent");
            let sent_after = started.elapsed();
            let (result, done_after) = dispatch.await;
            assert!(
                matches!(&result, InlineDispatch::Response(r, _, _, _) if r.status() == 200),
                "got {}",
                describe(&result)
            );
            assert!(
                sent_after < Duration::from_millis(150) && done_after >= Duration::from_millis(200),
                "sent at {sent_after:?}, answered at {done_after:?}"
            );
            let (_, requests, _) = backend.report.recv().expect("report");
            assert_eq!(requests, 1);
            let _ = std::fs::remove_file(&backend.path);
        });
    }

    /// An answered request PHP is not there for is sent again until PHP is back, and runs
    /// once; with no PHP at all it gives up when the window ends.
    #[test]
    fn an_answered_request_is_sent_again_until_php_takes_it() {
        let mut runtime = super::super::build_core_runtime().expect("monoio runtime");
        runtime.block_on(async {
            let path = tmp_sock("post-absent");
            let target = target_reading_for(&path, Duration::from_secs(10));
            let script = LsapiScript {
                script: PathBuf::from("/web/test/index.php"),
                script_name: Some("/index.php".into()),
                path_info: None,
                special_env: Vec::new(),
            };
            let request = http::Request::builder()
                .method("POST")
                .uri("/index.php")
                .header("Host", "test")
                .header("Content-Type", "application/x-www-form-urlencoded")
                .header("Content-Length", POST_BODY.len().to_string())
                .body(hj_core::empty_incoming())
                .expect("request");
            let body = bytes::Bytes::from_static(POST_BODY);
            // A longer window where the machine was too busy for three attempts in this one.
            for window in [120, 1_000, 10_000].map(Duration::from_millis) {
                let started = Instant::now();
                let (result, resent) = dispatch_preread_post_until_sent(
                    &target,
                    &request,
                    &ctx(),
                    &script,
                    &body,
                    window,
                    Duration::from_millis(20),
                )
                .await;
                assert!(
                    matches!(result, InlineDispatch::NotSent),
                    "got {}",
                    describe(&result)
                );
                assert!(started.elapsed() >= window, "it gave up early");
                if resent >= 2 {
                    break;
                }
                assert!(window.as_secs() < 10, "tried {resent} more times");
            }
            // PHP comes up while the request is waiting for it. This thread starts it, after
            // the first attempt went to the kernel.
            let ctx = ctx();
            let waiting = dispatch_preread_post_until_sent(
                &target,
                &request,
                &ctx,
                &script,
                &body,
                Duration::from_secs(10),
                Duration::from_millis(20),
            );
            let php = async {
                monoio::time::sleep(Duration::from_millis(80)).await;
                mock_post_lsphp_at(path.clone(), vec![PostStep::Answer])
            };
            let ((result, resent), backend) = monoio::join!(waiting, php);
            assert!(
                matches!(&result, InlineDispatch::Response(r, _, _, _) if r.status() == 200),
                "got {}",
                describe(&result)
            );
            assert!(resent >= 1, "it waited for PHP");
            let (_, requests, _) = backend.report.recv().expect("report");
            assert_eq!(requests, 1, "the script ran once");
            let _ = std::fs::remove_file(&path);
        });
    }

    /// The body follows BEGIN_REQUEST byte for byte, and the socket is reused.
    #[test]
    fn a_small_post_is_sent_once_with_its_body_and_reuses_the_socket() {
        let mut runtime = super::super::build_core_runtime().expect("monoio runtime");
        runtime.block_on(async {
            let backend = mock_post_lsphp("post-ok", vec![PostStep::Answer, PostStep::Answer]);
            let target = target(&backend.path);
            for _ in 0..2 {
                let result = post(&target, POST_BODY).await;
                let InlineDispatch::Response(response, _, _, _) = &result else {
                    panic!("expected a response, got {}", describe(&result));
                };
                assert_eq!(response.status(), http::StatusCode::OK);
            }
            let (connections, requests, bodies) = backend.report.recv().expect("report");
            assert_eq!((connections, requests), (1, 2));
            assert!(bodies.iter().all(|b| b == POST_BODY));
            let _ = std::fs::remove_file(&backend.path);
        });
    }

    /// The first write takes BEGIN_REQUEST and as much of the body as fits the socket buffer.
    /// Only the rest may follow.
    #[test]
    fn a_post_body_larger_than_the_socket_buffer_arrives_once() {
        let mut runtime = super::super::build_core_runtime().expect("monoio runtime");
        runtime.block_on(async {
            let path = tmp_sock("partial-body");
            let listener = UnixListener::bind(&path).expect("bind");
            let target = target(&path);
            let (peer, capacity) = park_small_send_buffer(&listener, &target);
            // No part of it looks like another.
            let body: Vec<u8> = (0..hj_lsapi::ONCORE_POST_MAX as u32)
                .map(|i| (i.wrapping_mul(0x9E37_79B1) >> 24) as u8)
                .collect();
            let body: &'static [u8] = body.leak();
            let backend = take_slowly(peer, body);
            let result = post(&target, body).await;
            assert_eq!(describe(&result), "response");
            let begin = backend.join().unwrap();
            assert!(begin.len() < capacity / 2 && capacity < body.len());
            let _ = std::fs::remove_file(&path);
        });
    }

    /// A worker that closed the pooled socket never read the next request: it is sent
    /// again on a fresh connection, and the script runs once for it.
    #[test]
    fn a_post_on_a_socket_the_worker_closed_is_replayed_once() {
        let mut runtime = super::super::build_core_runtime().expect("monoio runtime");
        runtime.block_on(async {
            let backend = mock_post_lsphp(
                "post-retired",
                vec![PostStep::AnswerThenClose, PostStep::Answer],
            );
            let target = target(&backend.path);
            assert!(matches!(
                post(&target, POST_BODY).await,
                InlineDispatch::Response(..)
            ));
            monoio::time::sleep(Duration::from_millis(50)).await;
            let result = post(&target, POST_BODY).await;
            assert!(
                matches!(result, InlineDispatch::Response(..)),
                "got {}",
                describe(&result)
            );
            let (connections, requests, _) = backend.report.recv().expect("report");
            assert_eq!((connections, requests), (2, 2), "each request ran once");
            let _ = std::fs::remove_file(&backend.path);
        });
    }

    /// #1509: CONN_CLOSE as the first answer on a pooled socket is a worker giving the
    /// connection up between two requests, not a failed script.
    #[test]
    fn a_post_that_meets_a_close_notice_is_sent_again() {
        let mut runtime = super::super::build_core_runtime().expect("monoio runtime");
        runtime.block_on(async {
            let backend = mock_post_lsphp(
                "post-notice",
                vec![PostStep::Answer, PostStep::CloseNotice, PostStep::Answer],
            );
            let target = target(&backend.path);
            for _ in 0..2 {
                let result = post(&target, POST_BODY).await;
                assert!(
                    matches!(&result, InlineDispatch::Response(r, _, _, _) if r.status() == 200),
                    "got {}",
                    describe(&result)
                );
            }
            let (connections, requests, _) = backend.report.recv().expect("report");
            assert_eq!(
                (connections, requests),
                (2, 3),
                "one of the three was refused"
            );
            let _ = std::fs::remove_file(&backend.path);
        });
    }

    /// A worker that took the whole request and then closed may have run the script:
    /// the POST fails here and is never sent a second time.
    #[test]
    fn a_post_the_worker_read_and_dropped_is_not_sent_again() {
        let mut runtime = super::super::build_core_runtime().expect("monoio runtime");
        runtime.block_on(async {
            let backend = mock_post_lsphp(
                "post-dropped",
                vec![PostStep::Answer, PostStep::ReadThenClose, PostStep::Answer],
            );
            let target = target(&backend.path);
            assert!(matches!(
                post(&target, POST_BODY).await,
                InlineDispatch::Response(..)
            ));
            let result = post(&target, POST_BODY).await;
            let InlineDispatch::Executed(resume) = result else {
                panic!("expected a final failure, got {}", describe(&result));
            };
            assert!(matches!(
                resume.take(),
                Some(hj_lsapi::LsapiOutcome::Failed { .. })
            ));
            let (_, requests, _) = backend.report.recv().expect("report");
            assert_eq!(requests, 2, "the dropped request was not replayed");
            let _ = std::fs::remove_file(&backend.path);
        });
    }

    /// A worker that answered without taking the body leaves it queued on the socket,
    /// where lsphp would read it as the next request: that socket is closed, never
    /// pooled, and the next request gets a connection of its own.
    #[test]
    fn a_socket_with_an_unread_post_body_is_not_pooled() {
        use std::io::{Read, Write};
        let path = tmp_sock("post-unread");
        let listener = UnixListener::bind(&path).expect("bind mock socket");
        let (tx, served) = std::sync::mpsc::channel();
        let (finish, finished) = std::sync::mpsc::channel::<()>();
        std::thread::spawn(move || {
            let mut connections = 0usize;
            let mut open = Vec::new();
            for _ in 0..2 {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                connections += 1;
                // Exactly the BEGIN_REQUEST packet and not one byte of the body.
                let mut head = [0u8; PACKET_HEADER_LEN];
                stream.read_exact(&mut head).expect("packet header");
                let total = u32::from_le_bytes([head[4], head[5], head[6], head[7]]) as usize;
                let mut rest = vec![0u8; total - PACKET_HEADER_LEN];
                stream.read_exact(&mut rest).expect("begin request");
                let mut out = Vec::new();
                put_packet(
                    &mut out,
                    PacketType::RespHeader,
                    &resp_header_body(200, &[("Content-Type", "text/plain")]),
                );
                put_packet(&mut out, PacketType::RespStream, b"ok");
                put_packet(&mut out, PacketType::RespEnd, b"");
                stream.write_all(&out).expect("response");
                // The socket stays open, body still unread, while the next request runs.
                open.push(stream);
                let _ = tx.send(connections);
            }
            let _ = finished.recv();
        });
        let mut runtime = super::super::build_core_runtime().expect("monoio runtime");
        runtime.block_on(async {
            let target = target_reading_for(&path, Duration::from_secs(10));
            for expected in 1..=2usize {
                let result = post(&target, POST_BODY).await;
                assert!(
                    matches!(result, InlineDispatch::Response(..)),
                    "got {}",
                    describe(&result)
                );
                assert_eq!(
                    served.recv().expect("served"),
                    expected,
                    "the socket holding an unread body was reused"
                );
            }
            assert_eq!(target.pool.stats().unread_body_drops, 2);
            drop(finish);
            let _ = std::fs::remove_file(&path);
        });
    }

    /// Bodies the pooled path must take are declined before anything is sent.
    #[test]
    fn posts_outside_the_preread_class_are_not_sent_on_core() {
        let mut runtime = super::super::build_core_runtime().expect("monoio runtime");
        runtime.block_on(async {
            let backend = mock_post_lsphp("post-declined", Vec::new());
            let target = target(&backend.path);
            let script = LsapiScript {
                script: PathBuf::from("/web/test/index.php"),
                script_name: Some("/index.php".into()),
                path_info: None,
                special_env: Vec::new(),
            };
            let build = |ct: Option<&str>, cl: Option<&str>, te: bool| {
                let mut b = http::Request::builder()
                    .method("POST")
                    .uri("/index.php")
                    .header("Host", "test");
                if let Some(ct) = ct {
                    b = b.header("Content-Type", ct);
                }
                if let Some(cl) = cl {
                    b = b.header("Content-Length", cl);
                }
                if te {
                    b = b.header("Transfer-Encoding", "chunked");
                }
                b.body(hj_core::empty_incoming()).expect("request")
            };
            let len = POST_BODY.len().to_string();
            let body = bytes::Bytes::from_static(POST_BODY);
            let cases = [
                (
                    "multipart",
                    build(Some("multipart/form-data; boundary=x"), Some(&len), false),
                ),
                ("no content type", build(None, Some(&len), false)),
                ("no content length", build(Some("text/plain"), None, false)),
                (
                    "wrong content length",
                    build(Some("text/plain"), Some("5"), false),
                ),
                (
                    "transfer coding",
                    build(Some("text/plain"), Some(&len), true),
                ),
            ];
            for (name, request) in &cases {
                let result = dispatch_preread_post(&target, request, &ctx(), &script, &body).await;
                assert!(
                    matches!(result, InlineDispatch::NotSent),
                    "{name}: {}",
                    describe(&result)
                );
            }
            let big = bytes::Bytes::from(vec![b'a'; hj_lsapi::ONCORE_POST_MAX + 1]);
            let request = build(Some("text/plain"), Some(&big.len().to_string()), false);
            assert!(matches!(
                dispatch_preread_post(&target, &request, &ctx(), &script, &big).await,
                InlineDispatch::NotSent
            ));
            let (connections, requests, _) = backend.report.recv().expect("report");
            assert_eq!(
                (connections, requests),
                (0, 0),
                "nothing reached the backend"
            );
            let _ = std::fs::remove_file(&backend.path);
        });
    }

    #[test]
    fn inline_response_records_ttfb_before_delayed_body() {
        let mut runtime = super::super::build_core_runtime().expect("monoio runtime");
        runtime.block_on(async {
            let (ready, parsed) = std::sync::mpsc::channel();
            let (window, observed) = std::sync::mpsc::channel();
            HEADER_PARSED.set(Some(ready));
            let backend = mock_lsphp("ttfb-before-body", move |_n, conn| {
                let mut hdr = Vec::new();
                put_packet(
                    &mut hdr,
                    PacketType::RespHeader,
                    &resp_header_body(200, &[("Content-Type", "text/plain")]),
                );
                let before = Instant::now();
                conn.send(&hdr);
                // Wait until the reader actually parsed the header. Scheduler
                // delays before that point are part of TTFB, not body time.
                parsed
                    .recv_timeout(TEST_READ_TIMEOUT)
                    .expect("header parsed");
                window.send((before, Instant::now())).unwrap();
                std::thread::sleep(Duration::from_millis(35));
                let mut tail = Vec::new();
                put_packet(&mut tail, PacketType::RespStream, b"delayed");
                put_packet(&mut tail, PacketType::RespEnd, b"");
                conn.send(&tail);
            });
            let target = target(&backend.path);
            let result = dispatch(&target, "GET").await;
            let InlineDispatch::Response(response, sent_at, _acquire, ttfb) = result else {
                panic!("expected inline response, got {}", describe(&result));
            };
            let total = sent_at.elapsed();
            assert_eq!(response.status(), 200);
            let (before, after) = observed.try_recv().expect("mock header window");
            assert!(
                (before..=after).contains(&(sent_at + ttfb)),
                "header timestamp outside the mock send and parse window: {ttfb:?} of {total:?}"
            );
            assert!(
                total.saturating_sub(ttfb) >= Duration::from_millis(30),
                "body delay missing after the header: {ttfb:?} of {total:?}"
            );
            assert!(matches!(response.body(), Body::Full(b) if b.as_ref() == b"delayed"));
            let _ = std::fs::remove_file(&backend.path);
        });
    }
}
