//! `DirectWriteSocket`: a monoio `TcpStream` wrapper with direct nonblocking
//! TCP writes and an io_uring fallback on `EAGAIN`. Reads stay on io_uring.
//!
//! Why: on loopback bulk transfer io_uring's write is *slower* than a plain `write(2)`
//! — io_uring's edge is hiding *blocking* I/O, but a loopback socket write never blocks,
//! so the submit→reap round-trip is pure overhead. tokio uses a plain `write` syscall and
//! wins large-body egress for exactly this reason. Wrapping the socket UNDER
//! `monoio_rustls::ServerTlsStream` (which is generic over its IO) means rustls/aws-lc-rs
//! still does the AEAD — only the socket write of the already-encrypted bytes switches to a
//! syscall, matching tokio's write path and closing the userspace-TLS large-body gap.

use std::cell::{OnceCell, RefCell};
use std::future::Future;
use std::os::fd::{AsRawFd, RawFd};
use std::rc::Rc;

use monoio::BufResult;
use monoio::buf::{IoBuf, IoBufMut, IoVecBuf, IoVecBufMut};
use monoio::buf_ring::{
    BufRingLease, FixedFd, ProvidedBufRing, RecvMultiEvent, RecvMultiStream, register_fixed_files,
};
use monoio::io::{AsyncReadRent, AsyncWriteRent, Split};
use monoio::net::TcpStream;

const TCP_BUF_RING_BGID: u16 = 1;
const TCP_BUF_RING_ENTRIES: u16 = 1024;
const TCP_BUF_RING_BUF_LEN: usize = 8192;
const TCP_FIXED_FILE_CAPACITY: u32 = 4096;
const TCP_FIXED_BITMAP_WORDS: usize = (TCP_FIXED_FILE_CAPACITY as usize) / 64;

/// Lowest-first free-slot bitmap (`4,096` slots across 64 `u64` words) so active
/// fixed-file descriptors pack densely into the lowest table indices and retired
/// slots coalesce into contiguous runs for `io_uring_register_files_update`.
struct FixedSlotBitmap {
    words: [u64; TCP_FIXED_BITMAP_WORDS],
    capacity: u32,
}

impl FixedSlotBitmap {
    const fn empty() -> Self {
        Self {
            words: [0; TCP_FIXED_BITMAP_WORDS],
            capacity: 0,
        }
    }

    fn init(&mut self, slots: u32) {
        self.clear();
        let capped = slots.min(TCP_FIXED_FILE_CAPACITY);
        self.capacity = capped;
        let full_words = (capped / 64) as usize;
        for w in self.words.iter_mut().take(full_words) {
            *w = u64::MAX;
        }
        let rem = capped % 64;
        if rem > 0
            && let Some(word) = self.words.get_mut(full_words)
        {
            *word = (1u64 << rem) - 1;
        }
    }

    fn clear(&mut self) {
        self.words.fill(0);
        self.capacity = 0;
    }

    #[inline]
    fn alloc(&mut self) -> Option<u32> {
        for (wi, word) in self.words.iter_mut().enumerate() {
            if *word != 0 {
                let bit = word.trailing_zeros();
                *word &= !(1u64 << bit);
                return Some((wi as u32) * 64 + bit);
            }
        }
        None
    }

    #[inline]
    fn free(&mut self, slot: u32) {
        if slot >= self.capacity {
            return;
        }
        let wi = (slot / 64) as usize;
        let bit = slot % 64;
        if let Some(word) = self.words.get_mut(wi) {
            *word |= 1u64 << bit;
        }
    }
}

thread_local! {
    static TCP_BUF_RING: RefCell<Option<Rc<ProvidedBufRing>>> = const { RefCell::new(None) };
    static TCP_FIXED_SLOTS: RefCell<FixedSlotBitmap> = const { RefCell::new(FixedSlotBitmap::empty()) };
}

/// Register the per-worker `ProvidedBufRing` and sparse fixed-file table for
/// multishot TCP `IORING_OP_RECV`. Gracefully no-ops on unsupported kernels.
pub(crate) fn init_tcp_buf_ring() {
    // Small request heads use the first page of each receive buffer.
    // Preserve the full 8 KiB descriptor for uploads and pipelined reads.
    const HOT: usize = 4096;
    match ProvidedBufRing::register_prefault(
        TCP_BUF_RING_ENTRIES,
        TCP_BUF_RING_BUF_LEN,
        TCP_BUF_RING_BGID,
        HOT,
    ) {
        Ok(ring) => {
            TCP_BUF_RING.with(|cell| *cell.borrow_mut() = Some(ring));
        }
        Err(e) => {
            tracing::debug!(error = %e, "uring tls: ProvidedBufRing unavailable; using single-shot TCP recv");
        }
    }
    let slots = fixed_file_capacity(open_file_limit());
    if register_fixed_files(slots).is_ok() {
        TCP_FIXED_SLOTS.with(|cell| cell.borrow_mut().init(slots));
    }
}

/// The kernel refuses a table with more slots than the process may open files.
fn fixed_file_capacity(open_files: u64) -> u32 {
    u32::try_from(open_files)
        .unwrap_or(u32::MAX)
        .min(TCP_FIXED_FILE_CAPACITY)
}

fn open_file_limit() -> u64 {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `getrlimit` only fills the structure it is given.
    match unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) } {
        0 => limit.rlim_cur,
        _ => u64::from(TCP_FIXED_FILE_CAPACITY),
    }
}

/// Drop the per-worker `ProvidedBufRing` and fixed-file slot pool while the
/// monoio runtime is still active.
pub(crate) fn clear_tcp_buf_ring() {
    TCP_BUF_RING.with(|cell| {
        let _ = cell.borrow_mut().take();
    });
    TCP_FIXED_SLOTS.with(|cell| cell.borrow_mut().clear());
}

/// Called by the driver once a retired slot's table entry is cleared, never earlier:
/// a slot handed out again while an operation of its last connection could still
/// reach the kernel would let that operation act on the next connection's socket.
fn release_tcp_slot(slot: u32) {
    let _ = TCP_FIXED_SLOTS.try_with(|cell| cell.borrow_mut().free(slot));
}

fn alloc_tcp_fixed_fd(fd: RawFd) -> Option<FixedFd> {
    let slot = TCP_FIXED_SLOTS.with(|cell| cell.borrow_mut().alloc())?;
    match FixedFd::register_pooled(slot, fd, release_tcp_slot) {
        Ok(fixed) => Some(fixed),
        Err(e) if e.kind() == std::io::ErrorKind::ResourceBusy => None,
        Err(_) => {
            TCP_FIXED_SLOTS.with(|cell| cell.borrow_mut().free(slot));
            None
        }
    }
}

fn current_tcp_buf_ring() -> Option<Rc<ProvidedBufRing>> {
    TCP_BUF_RING.with(|cell| cell.borrow().clone())
}

/// A multishot `IORING_OP_RECV` that stays armed between reads: a request then needs no
/// submission of its own, which while a core polls would be a system call for each one.
/// On a busy core a single receive finds all the requests that came in the meantime, where the
/// standing one wakes the connection for each arrival: 4% of the throughput of ten H2 streams.
/// So an H2 connection changes over as its core fills up. H1 has one request at a time and is
/// up to 9% slower with single receives.
///
/// Drop order is load-bearing: the owner MUST drop this before the socket closes the
/// descriptor, so `MultiOp`'s `AsyncCancel` is queued while it is valid.
struct StandingRecv {
    /// The rest of a buffer longer than the last read asked for.
    pending: Option<(BufRingLease, usize)>,
    stream: Option<RecvMultiStream>,
    follows_load: bool,
    /// Cancelled, but not over before its last completion: until then it still delivers.
    stopping: bool,
    /// Reads in a row that spoke for the other way.
    doubts: u8,
    off: bool,
}

/// Tasks a core runs in one turn from which on it counts as busy.
const BUSY_TURN: usize = 12;
/// Reads in a row that change over.
const CHANGE_OVER: u8 = 8;

fn busy_turn() -> bool {
    monoio::ready_batch_size() >= BUSY_TURN
}

impl StandingRecv {
    fn new(follows_load: bool) -> Self {
        Self {
            pending: None,
            stream: None,
            follows_load,
            stopping: false,
            // The first quiet turn arms it.
            doubts: CHANGE_OVER - 1,
            off: false,
        }
    }

    /// `Err` hands the buffer back: read the socket with a single receive this time.
    async fn read<T: IoBufMut>(
        &mut self,
        fd: RawFd,
        fixed: Option<&FixedFd>,
        mut buf: T,
    ) -> Result<BufResult<usize, T>, T> {
        let capacity = buf.bytes_total();
        if capacity == 0 {
            return Ok((Ok(0), buf));
        }
        if let Some((lease, offset)) = self.pending.take() {
            let n = self.hand_over(lease, offset, &mut buf);
            return Ok((Ok(n), buf));
        }
        loop {
            if self.stream.is_none() {
                if self.off || (self.follows_load && !self.doubted(!busy_turn())) {
                    return Err(buf);
                }
                let Some(ring) = current_tcp_buf_ring() else {
                    return Err(buf);
                };
                let armed = match fixed {
                    Some(ff) => RecvMultiStream::new_fixed(ff, ring),
                    None => RecvMultiStream::new(fd, ring),
                };
                match armed {
                    Ok(stream) => {
                        self.stream = Some(stream);
                        self.stopping = false;
                    }
                    Err(_) => {
                        self.off = true;
                        return Err(buf);
                    }
                }
            }
            let Some(stream) = self.stream.as_mut() else {
                return Err(buf);
            };
            match stream.next_event().await {
                Ok(RecvMultiEvent::Data(lease)) => {
                    if self.follows_load && !self.stopping && self.doubted(busy_turn()) {
                        self.stopping = true;
                        if let Some(stream) = self.stream.as_mut() {
                            stream.stop();
                        }
                    }
                    let n = self.hand_over(lease, 0, &mut buf);
                    return Ok((Ok(n), buf));
                }
                Ok(RecvMultiEvent::Eof) => {
                    self.stream = None;
                    return Ok((Ok(0), buf));
                }
                Ok(RecvMultiEvent::Rearm) => self.stream = None,
                Err(e) if self.stopping && e.raw_os_error() == Some(libc::ECANCELED) => {
                    self.stream = None;
                    return Err(buf);
                }
                // Ring momentarily exhausted under burst; the multishot has ended.
                Err(e) if e.raw_os_error() == Some(libc::ENOBUFS) => {
                    self.stream = None;
                    return Err(buf);
                }
                Err(e)
                    if matches!(
                        e.raw_os_error(),
                        Some(libc::EINVAL | libc::EOPNOTSUPP | libc::ENOSYS)
                    ) =>
                {
                    self.stream = None;
                    self.off = true;
                    return Err(buf);
                }
                Err(e) => {
                    self.stream = None;
                    return Ok((Err(e), buf));
                }
            }
        }
    }

    fn doubted(&mut self, doubt: bool) -> bool {
        self.doubts = if doubt { self.doubts + 1 } else { 0 };
        let change = self.doubts >= CHANGE_OVER;
        if change {
            self.doubts = 0;
        }
        change
    }

    /// Copies what fits and keeps the rest for the next read.
    fn hand_over<T: IoBufMut>(&mut self, lease: BufRingLease, offset: usize, buf: &mut T) -> usize {
        let slice = lease.get(offset..).unwrap_or_default();
        let n = slice.len().min(buf.bytes_total());
        // SAFETY: `buf.write_ptr()` has `bytes_total() >= n` writable bytes.
        unsafe {
            std::ptr::copy_nonoverlapping(slice.as_ptr(), buf.write_ptr(), n);
            buf.set_init(n);
        }
        if n < slice.len() {
            self.pending = Some((lease, offset + n));
        }
        n
    }
}

/// On a busy core, writes up to this size go through the ring, one system call for all the
/// connections of a turn. Worth it for one or two small replies a write: ten cost the same
/// either way.
const H2_RING_WRITE_MAX: usize = 4096;

/// Direct-write TCP socket wrapper for H2-over-TLS.
///
/// Reads through a [`StandingRecv`] from the third read on, where that pays, and sends
/// ciphertext via direct nonblocking `write`/`sendmsg` with `EAGAIN` fallback to `io_uring`.
pub(crate) struct DirectWriteSocket {
    // Dropped before `fixed_fd` and `inner` close `fd`: see [`StandingRecv`].
    recv: StandingRecv,
    // Lazily registered via `OnceCell` on first standing receive (read #3) or
    // first io_uring-queued write so short-lived 1-request connections skip
    // `io_uring_register_files_update`. Safe under `unsafe impl Split`: `OnceCell`
    // transitions synchronously before `.await` on the single-threaded core and
    // is immutable thereafter.
    fixed_fd: OnceCell<Option<FixedFd>>,
    reads: u8,
    inner: TcpStream,
    fd: RawFd,
    progress: hj_h2::server::WireProgress,
}

impl DirectWriteSocket {
    pub(crate) fn new(inner: TcpStream, progress: hj_h2::server::WireProgress) -> Self {
        let fd = inner.as_raw_fd();
        // The accepted socket is already O_NONBLOCK (accept flags in the vendored monoio, and the
        // std-accept path sets it), so a full socket buffer returns EAGAIN (-> io_uring fallback)
        // instead of blocking the core; io_uring ops are unaffected (they wait via the ring).
        #[cfg(debug_assertions)]
        // SAFETY: plain fcntl on our owned socket fd.
        unsafe {
            assert!(
                libc::fcntl(fd, libc::F_GETFL) & libc::O_NONBLOCK != 0,
                "a socket handed to DirectWriteSocket must be non-blocking"
            );
        }
        Self {
            recv: StandingRecv::new(true),
            fixed_fd: OnceCell::new(),
            reads: 0,
            inner,
            fd,
            progress,
        }
    }
}

impl DirectWriteSocket {
    async fn queue_write<T: IoBuf>(&mut self, buf: T) -> BufResult<usize, T> {
        let fd = self.fd;
        let (result, buf) = match self
            .fixed_fd
            .get_or_init(|| alloc_tcp_fixed_fd(fd))
            .as_ref()
        {
            Some(fixed) => monoio::buf_ring::write_fixed(fixed, buf).await,
            None => self.inner.write(buf).await,
        };
        if let Ok(written) = result {
            self.progress.wrote(written);
        }
        (result, buf)
    }

    async fn queue_writev<T: IoVecBuf>(&mut self, buf_vec: T) -> BufResult<usize, T> {
        let fd = self.fd;
        let (result, buf_vec) = match self
            .fixed_fd
            .get_or_init(|| alloc_tcp_fixed_fd(fd))
            .as_ref()
        {
            Some(fixed) => monoio::buf_ring::writev_fixed(fixed, buf_vec).await,
            None => self.inner.writev(buf_vec).await,
        };
        if let Ok(written) = result {
            self.progress.wrote(written);
        }
        (result, buf_vec)
    }
}

impl AsyncReadRent for DirectWriteSocket {
    fn read<T: IoBufMut>(&mut self, mut buf: T) -> impl Future<Output = BufResult<usize, T>> {
        async move {
            // A connection that asks once is over before a standing receive pays.
            if self.reads >= 2 {
                let fd = self.fd;
                let fixed = self
                    .fixed_fd
                    .get_or_init(|| alloc_tcp_fixed_fd(fd))
                    .as_ref();
                match self.recv.read(fd, fixed, buf).await {
                    Ok(done) => return done,
                    Err(unread) => buf = unread,
                }
            } else {
                self.reads += 1;
            }
            self.inner.read(buf).await
        }
    }
    fn readv<T: IoVecBufMut>(&mut self, buf: T) -> impl Future<Output = BufResult<usize, T>> {
        self.inner.readv(buf)
    }
}

impl AsyncWriteRent for DirectWriteSocket {
    fn write<T: IoBuf>(&mut self, buf: T) -> impl Future<Output = BufResult<usize, T>> {
        async move {
            let len = buf.bytes_init();
            if len == 0 {
                return (Ok(0), buf);
            }
            if len <= H2_RING_WRITE_MAX && busy_turn() {
                return self.queue_write(buf).await;
            }
            loop {
                // SAFETY: `buf` owns `len` initialized bytes at `read_ptr()` for this call.
                let n = unsafe { send_now(self.fd, buf.read_ptr(), len) };
                if n >= 0 {
                    self.progress.wrote(n as usize);
                    return (Ok(n as usize), buf);
                }
                let e = std::io::Error::last_os_error();
                match e.kind() {
                    std::io::ErrorKind::Interrupted => continue,
                    std::io::ErrorKind::WouldBlock => return self.queue_write(buf).await,
                    _ => return (Err(e), buf),
                }
            }
        }
    }
    fn writev<T: IoVecBuf>(&mut self, buf_vec: T) -> impl Future<Output = BufResult<usize, T>> {
        async move {
            let count = buf_vec.read_iovec_len().min(64);
            if count == 0 {
                return (Ok(0), buf_vec);
            }
            if busy_turn() {
                // SAFETY: `read_iovec_ptr()` yields `count` valid `libc::iovec` entries.
                let iovecs = unsafe { std::slice::from_raw_parts(buf_vec.read_iovec_ptr(), count) };
                if iovecs.iter().map(|iov| iov.iov_len).sum::<usize>() <= H2_RING_WRITE_MAX {
                    return self.queue_writev(buf_vec).await;
                }
            }
            // SAFETY: an all-zero msghdr is an empty C message header. Set
            // only the iovecs so both libc layouts retain zeroed padding.
            let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
            message.msg_iov = buf_vec.read_iovec_ptr().cast_mut();
            message.msg_iovlen = count as _; // bounded to 64 on all targets
            loop {
                // SAFETY: the IoVecBuf owns count readable descriptors and
                // their payloads for this synchronous, nonblocking call.
                let sent = unsafe {
                    libc::sendmsg(self.fd, &message, libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL)
                };
                if sent >= 0 {
                    self.progress.wrote(sent as usize);
                    return (Ok(sent as usize), buf_vec);
                }
                let error = std::io::Error::last_os_error();
                match error.kind() {
                    std::io::ErrorKind::Interrupted => {}
                    std::io::ErrorKind::WouldBlock => return self.queue_writev(buf_vec).await,
                    _ => return (Err(error), buf_vec),
                }
            }
        }
    }
    fn flush(&mut self) -> impl Future<Output = std::io::Result<()>> {
        self.inner.flush()
    }
    fn shutdown(&mut self) -> impl Future<Output = std::io::Result<()>> {
        // Synchronous nonblocking `shutdown(SHUT_WR)` flips socket state immediately
        // without submitting an async `IORING_OP_SHUTDOWN` SQE round-trip.
        let rc = unsafe { libc::shutdown(self.fd, libc::SHUT_WR) };
        let res = if rc == 0 {
            Ok(())
        } else {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ENOTCONN) {
                Ok(())
            } else {
                Err(err)
            }
        };
        std::future::ready(res)
    }
}

// SAFETY: read and write touch disjoint socket state (read side vs write side); the inner
// TcpStream is itself `Split`. Mirrors monoio's model for split read/write halves.
unsafe impl Split for DirectWriteSocket {}

impl AsRawFd for DirectWriteSocket {
    fn as_raw_fd(&self) -> RawFd {
        self.fd
    }
}

/// H1-over-TLS socket wrapper with multishot `IORING_OP_RECV` + `ProvidedBufRing`,
/// per-worker `FixedFd` pooling, and ring-batched small ciphertext writes (#335).
pub(crate) struct H1DirectWriteSocket {
    // Dropped before `inner` closes `fd`: see [`StandingRecv`]. The fixed slot itself
    // stays registered until the driver has seen every operation that names it complete.
    recv: StandingRecv,
    fixed_fd: Option<FixedFd>,
    fixed_fd_attempted: bool,
    reads_completed: u32,
    writes_completed: u32,
    inner: TcpStream,
    fd: RawFd,
}

impl H1DirectWriteSocket {
    pub(crate) fn new(inner: TcpStream) -> Self {
        let fd = inner.as_raw_fd();
        #[cfg(debug_assertions)]
        // SAFETY: plain fcntl on our owned socket fd.
        unsafe {
            assert!(
                libc::fcntl(fd, libc::F_GETFL) & libc::O_NONBLOCK != 0,
                "a socket handed to H1DirectWriteSocket must be non-blocking"
            );
        }
        // Defer io_uring fixed-fd registration until Request #2 keep-alive reuse so
        // 1-shot connections never pay `io_uring_register_files_update`.
        Self {
            recv: StandingRecv::new(false),
            fixed_fd: None,
            fixed_fd_attempted: false,
            reads_completed: 0,
            writes_completed: 0,
            inner,
            fd,
        }
    }

    #[inline]
    fn maybe_register_fixed_fd(&mut self) {
        if !self.fixed_fd_attempted && (self.writes_completed >= 1 || self.reads_completed >= 2) {
            self.fixed_fd_attempted = true;
            self.fixed_fd = alloc_tcp_fixed_fd(self.fd);
        }
    }

    async fn queue_write<T: IoBuf>(&mut self, buf: T) -> BufResult<usize, T> {
        let res = match self.fixed_fd {
            Some(ref fixed) => monoio::buf_ring::write_fixed(fixed, buf).await,
            None => self.inner.write(buf).await,
        };
        if res.0.is_ok() {
            self.writes_completed = self.writes_completed.saturating_add(1);
        }
        res
    }

    async fn queue_writev<T: IoVecBuf>(&mut self, buf_vec: T) -> BufResult<usize, T> {
        let res = match self.fixed_fd {
            Some(ref fixed) => monoio::buf_ring::writev_fixed(fixed, buf_vec).await,
            None => self.inner.writev(buf_vec).await,
        };
        if res.0.is_ok() {
            self.writes_completed = self.writes_completed.saturating_add(1);
        }
        res
    }
}

impl AsyncReadRent for H1DirectWriteSocket {
    fn read<T: IoBufMut>(&mut self, mut buf: T) -> impl Future<Output = BufResult<usize, T>> {
        async move {
            // Defer arming until Request #2 / Read #2 (mirroring fixed_fd deferral) so
            // 1-shot connections never pay an AsyncCancel SQE on drop.
            if self.writes_completed >= 1 || self.reads_completed >= 1 {
                self.maybe_register_fixed_fd();
                match self.recv.read(self.fd, self.fixed_fd.as_ref(), buf).await {
                    Ok(done) => {
                        if matches!(done.0, Ok(n) if n > 0) {
                            self.reads_completed = self.reads_completed.saturating_add(1);
                        }
                        return done;
                    }
                    Err(unread) => buf = unread,
                }
            }
            let (res, buf) = self.inner.read(buf).await;
            if matches!(res, Ok(n) if n > 0) {
                self.reads_completed = self.reads_completed.saturating_add(1);
            }
            (res, buf)
        }
    }
    fn readv<T: IoVecBufMut>(&mut self, buf: T) -> impl Future<Output = BufResult<usize, T>> {
        self.inner.readv(buf)
    }
}

/// (#335) Writes up to this many bytes go through the io_uring ring instead
/// of the direct write(2): under a high rate of SMALL responses the ring
/// batches many sockets' writes into the enters the reads already pay
/// (measured +9-22% on h1/empty/c50, all interleaved pairs), while LARGE
/// egress keeps the direct syscall this module was built for (ring
/// submit->reap is pure overhead when the copy dominates and the write
/// never blocks).
// +64 B covers a full 16,384 B TLS 1.3 record (+5 B header + 1 B type + 16 B GCM tag = 16,406 B).
const RING_WRITE_MAX: usize = 16 * 1024 + 64;

/// Sends what the socket takes without waiting. A `send` skips the file layer that a `write`
/// goes through on its way to the socket.
///
/// # Safety
/// `ptr` must be valid for reads of `len` bytes.
unsafe fn send_now(fd: RawFd, ptr: *const u8, len: usize) -> isize {
    // SAFETY: the caller's contract.
    unsafe { libc::send(fd, ptr.cast(), len, libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL) }
}

/// A small reply goes out at once when the dispatch batch has at most this many tasks; 0 queues
/// all of them on the ring. Measured per architecture.
const DIRECT_TASKS: usize = if cfg!(target_arch = "x86_64") { 4 } else { 0 };

#[inline]
fn use_ring() -> bool {
    !direct_small_write(monoio::ready_batch_size())
}

/// The whole dispatch batch uses the same hint. Looking at the remaining
/// queue here would let the last few writes jump ahead of earlier submissions.
#[inline]
fn direct_small_write(ready: usize) -> bool {
    (1..=DIRECT_TASKS).contains(&ready)
}

impl AsyncWriteRent for H1DirectWriteSocket {
    fn write<T: IoBuf>(&mut self, buf: T) -> impl Future<Output = BufResult<usize, T>> {
        async move {
            let len = buf.bytes_init();
            if len == 0 {
                return (Ok(0), buf);
            }
            if len <= RING_WRITE_MAX {
                self.maybe_register_fixed_fd();
                if self.fixed_fd_attempted && use_ring() {
                    return self.queue_write(buf).await;
                }
            }
            // A new connection, a light batch, or a bulk write can send
            // immediately. Keep the fixed registration for backpressure.
            loop {
                // SAFETY: `buf` owns `len` initialized bytes at `read_ptr()` for this call.
                let n = unsafe { send_now(self.fd, buf.read_ptr(), len) };
                if n >= 0 {
                    self.writes_completed = self.writes_completed.saturating_add(1);
                    return (Ok(n as usize), buf);
                }
                let e = std::io::Error::last_os_error();
                match e.kind() {
                    std::io::ErrorKind::Interrupted => continue,
                    std::io::ErrorKind::WouldBlock => return self.queue_write(buf).await,
                    _ => return (Err(e), buf),
                }
            }
        }
    }
    fn writev<T: IoVecBuf>(&mut self, buf_vec: T) -> impl Future<Output = BufResult<usize, T>> {
        async move {
            let count = buf_vec.read_iovec_len().min(64);
            if count == 0 {
                return (Ok(0), buf_vec);
            }
            // SAFETY: `read_iovec_ptr()` yields `count` valid `libc::iovec` entries.
            let iovecs = unsafe { std::slice::from_raw_parts(buf_vec.read_iovec_ptr(), count) };
            let mut total = 0usize;
            for iov in iovecs {
                total = total.saturating_add(iov.iov_len);
                if total > RING_WRITE_MAX {
                    break;
                }
            }
            // Apply the same batch policy to a vectored TLS flush.
            if total <= RING_WRITE_MAX {
                self.maybe_register_fixed_fd();
                if self.fixed_fd_attempted && use_ring() {
                    return self.queue_writev(buf_vec).await;
                }
            }
            // SAFETY: an all-zero msghdr is an empty C message header. Set
            // only the iovecs so both libc layouts retain zeroed padding.
            let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
            message.msg_iov = buf_vec.read_iovec_ptr().cast_mut();
            message.msg_iovlen = count as _; // bounded to 64 on all targets
            loop {
                // SAFETY: the IoVecBuf owns count readable descriptors and
                // their payloads for this synchronous, nonblocking call.
                let sent = unsafe {
                    libc::sendmsg(self.fd, &message, libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL)
                };
                if sent >= 0 {
                    self.writes_completed = self.writes_completed.saturating_add(1);
                    return (Ok(sent as usize), buf_vec);
                }
                let error = std::io::Error::last_os_error();
                match error.kind() {
                    std::io::ErrorKind::Interrupted => {}
                    std::io::ErrorKind::WouldBlock => {
                        return self.queue_writev(buf_vec).await;
                    }
                    _ => return (Err(error), buf_vec),
                }
            }
        }
    }
    fn flush(&mut self) -> impl Future<Output = std::io::Result<()>> {
        self.inner.flush()
    }
    fn shutdown(&mut self) -> impl Future<Output = std::io::Result<()>> {
        // Synchronous nonblocking `shutdown(SHUT_WR)` flips socket state immediately
        // without submitting an async `IORING_OP_SHUTDOWN` SQE round-trip.
        let rc = unsafe { libc::shutdown(self.fd, libc::SHUT_WR) };
        let res = if rc == 0 {
            Ok(())
        } else {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ENOTCONN) {
                Ok(())
            } else {
                Err(err)
            }
        };
        std::future::ready(res)
    }
}

// SAFETY: read and write touch disjoint socket state (read side vs write side); the inner
// TcpStream is itself `Split`. Mirrors monoio's model for split read/write halves.
unsafe impl Split for H1DirectWriteSocket {}

#[cfg(test)]
#[test]
fn a_standing_receive_changes_over_only_after_a_full_run_of_doubts() {
    let mut recv = StandingRecv::new(true);
    assert!(recv.doubted(true), "the first quiet turn arms it");
    for _ in 1..CHANGE_OVER {
        assert!(!recv.doubted(true));
    }
    assert!(!recv.doubted(false), "an interrupted run starts again");
    for _ in 0..2 {
        for _ in 1..CHANGE_OVER {
            assert!(!recv.doubted(true));
        }
        assert!(recv.doubted(true));
    }
}

#[cfg(test)]
#[test]
fn small_write_policy_requires_a_light_active_batch() {
    for (ready, direct) in [
        (0, false),
        (1, true),
        (4, true),
        (5, false),
        (usize::MAX, false),
    ] {
        assert_eq!(
            direct_small_write(ready),
            direct && cfg!(target_arch = "x86_64"),
            "{ready}"
        );
    }
}

impl AsRawFd for H1DirectWriteSocket {
    fn as_raw_fd(&self) -> RawFd {
        self.fd
    }
}

#[cfg(test)]
#[test]
fn a_descriptor_table_fits_the_open_file_limit() {
    assert_eq!(fixed_file_capacity(1024), 1024);
    assert_eq!(fixed_file_capacity(65_536), TCP_FIXED_FILE_CAPACITY);
    assert_eq!(
        fixed_file_capacity(libc::RLIM_INFINITY),
        TCP_FIXED_FILE_CAPACITY
    );
    assert!(open_file_limit() > 0);
}

#[cfg(test)]
async fn yield_once() {
    let mut yielded = false;
    std::future::poll_fn(|cx| {
        if std::mem::replace(&mut yielded, true) {
            return std::task::Poll::Ready(());
        }
        cx.waker().wake_by_ref();
        std::task::Poll::Pending
    })
    .await;
}

#[cfg(test)]
#[test]
fn small_h1_replies_are_batched_without_a_registered_descriptor() {
    use std::future::poll_fn;
    use std::io::Read;

    let mut runtime = crate::uring::build_core_runtime().unwrap();
    runtime.block_on(async {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut client = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();
        server.set_nonblocking(true).unwrap();
        let mut socket = H1DirectWriteSocket::new(TcpStream::from_std(server).unwrap());
        // Small replies go to the ring while more than `DIRECT_TASKS` tasks are ready.
        for _ in 0..8 {
            monoio::spawn(async {
                loop {
                    yield_once().await;
                }
            });
        }
        yield_once().await;
        for (reply, queued) in [("first", false), ("later", true), ("last.", true)] {
            assert!(monoio::ready_batch_size() > DIRECT_TASKS, "{reply}");
            {
                let mut write = std::pin::pin!(socket.write(reply.as_bytes()));
                let mut pending = false;
                let written = poll_fn(|cx| {
                    let polled = write.as_mut().poll(cx);
                    pending |= polled.is_pending();
                    polled
                })
                .await;
                assert_eq!((written.0.unwrap(), pending), (5, queued), "{reply}");
            }
            assert!(socket.fixed_fd.is_none());
            let mut got = [0; 5];
            client.read_exact(&mut got).unwrap();
            assert_eq!(got, reply.as_bytes());
        }
    });
}

#[cfg(test)]
#[test]
fn dispatch_hint_only_lives_inside_a_task_batch() {
    assert_eq!(monoio::ready_batch_size(), 0);
    let mut rt = monoio::RuntimeBuilder::<monoio::IoUringDriver>::new()
        .build()
        .unwrap();
    rt.block_on(async {
        let reported = monoio::spawn(async {
            let ready = monoio::ready_batch_size();
            let other = monoio::spawn(async {});
            assert_eq!(ready, monoio::ready_batch_size());
            other.await;
            ready
        })
        .await;
        assert!(reported > 0);
    });
    assert_eq!(monoio::ready_batch_size(), 0);
}

#[cfg(test)]
#[test]
fn tcp_ring_reuses_full_slots_across_the_prefault_boundary() {
    use std::io::Write;
    use std::time::Duration;

    let mut runtime = crate::uring::build_core_runtime().unwrap();
    runtime.block_on(async {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut sender = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        sender
            .set_write_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        sender.set_nodelay(true).unwrap();
        let (receiver, _) = listener.accept().unwrap();
        receiver.set_nonblocking(true).unwrap();
        let ring =
            ProvidedBufRing::register_prefault(8, TCP_BUF_RING_BUF_LEN, TCP_BUF_RING_BGID, 4096)
                .unwrap();
        assert_eq!(ring.buf_size(), TCP_BUF_RING_BUF_LEN);
        let mut stream = RecvMultiStream::new(receiver.as_raw_fd(), ring).unwrap();
        for (sequence, len) in [8192, 17, 4095, 4096, 4097, 12007]
            .into_iter()
            .cycle()
            .take(36)
            .enumerate()
        {
            let body: Vec<_> = (0..len).map(|index| (index + sequence) as u8).collect();
            sender.write_all(&body).unwrap();
            let mut offset = 0;
            while offset < body.len() {
                let event = monoio::time::timeout(Duration::from_secs(2), stream.next_event())
                    .await
                    .unwrap()
                    .unwrap();
                let RecvMultiEvent::Data(lease) = event else {
                    panic!("premature end of TCP stream")
                };
                assert!(!lease.is_empty());
                let next = offset + lease.len();
                assert_eq!(&*lease, &body[offset..next]);
                offset = next;
            }
        }
    });
}

#[cfg(test)]
#[test]
fn a_standing_receive_loses_nothing_when_its_ring_runs_out() {
    use std::io::Write;
    use std::time::Duration;

    const TOTAL: usize = 2 << 20;
    let byte = |at: usize| (at % 251) as u8;
    let mut runtime = crate::uring::build_core_runtime().unwrap();
    runtime.block_on(async {
        let ring =
            ProvidedBufRing::register_prefault(4, TCP_BUF_RING_BUF_LEN, TCP_BUF_RING_BGID, 4096)
                .unwrap();
        TCP_BUF_RING.with(|cell| *cell.borrow_mut() = Some(ring));
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut sender = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (receiver, _) = listener.accept().unwrap();
        receiver.set_nonblocking(true).unwrap();
        let mut socket = DirectWriteSocket::new(
            TcpStream::from_std(receiver).unwrap(),
            hj_h2::server::WireProgress::default(),
        );
        let sending = std::thread::spawn(move || {
            let body: Vec<u8> = (0..TOTAL).map(byte).collect();
            for piece in body.chunks(30_011) {
                sender.write_all(piece).unwrap();
            }
        });
        let (mut at, mut reads) = (0, 0);
        loop {
            if reads % 16 == 5 {
                // The kernel fills every buffer of the ring meanwhile.
                monoio::time::sleep(Duration::from_millis(1)).await;
            }
            let room = [100, 16_384, 1, 8192, 5000][reads % 5];
            let read = socket.read(Vec::with_capacity(room));
            let (n, buf) = monoio::time::timeout(Duration::from_secs(5), read)
                .await
                .unwrap();
            let n = n.unwrap();
            if n == 0 {
                break;
            }
            assert_eq!(n, buf.len());
            for (i, got) in buf.iter().enumerate() {
                assert_eq!(*got, byte(at + i), "byte {} of read {reads}", at + i);
            }
            (at, reads) = (at + n, reads + 1);
        }
        assert_eq!(at, TOTAL);
        assert!(socket.recv.stream.is_none() && !socket.recv.off);
        sending.join().unwrap();
        clear_tcp_buf_ring();
    });
}

#[cfg(test)]
#[test]
fn a_connection_changes_over_with_the_load_of_its_core_and_loses_nothing() {
    use std::cell::Cell;
    use std::io::Write;

    let byte = |at: usize| (at % 251) as u8;
    let mut runtime = crate::uring::build_core_runtime().unwrap();
    runtime.block_on(async {
        init_tcp_buf_ring();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut sender = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        sender.set_nodelay(true).unwrap();
        let (receiver, _) = listener.accept().unwrap();
        receiver.set_nonblocking(true).unwrap();
        let mut socket = DirectWriteSocket::new(
            TcpStream::from_std(receiver).unwrap(),
            hj_h2::server::WireProgress::default(),
        );
        let (busy, over) = (Rc::new(Cell::new(true)), Rc::new(Cell::new(false)));
        for _ in 0..BUSY_TURN {
            let (busy, over) = (Rc::clone(&busy), Rc::clone(&over));
            monoio::spawn(async move {
                while !over.get() {
                    if busy.get() {
                        yield_once().await;
                    } else {
                        monoio::time::sleep(std::time::Duration::from_millis(5)).await;
                    }
                }
            });
        }
        let (armed, ended) = monoio::spawn(async move {
            let (mut sent, mut at, mut armed, mut ended) = (0, 0, 0, 0);
            let mut was = false;
            for turn in 0..4000 {
                if turn % 200 == 0 {
                    busy.set(!busy.get());
                    monoio::time::sleep(std::time::Duration::from_millis(6)).await;
                }
                // One piece ahead of the reader: some arrive while a receive is cancelled.
                while sent < at + 9000 {
                    let piece: Vec<u8> = (sent..sent + 1 + turn * 37 % 9000).map(byte).collect();
                    sender.write_all(&piece).unwrap();
                    sent += piece.len();
                }
                yield_once().await;
                let (n, buf) = socket.read(Vec::with_capacity(16_384)).await;
                assert_eq!(n.unwrap(), buf.len());
                assert!(!buf.is_empty());
                for (i, got) in buf.iter().enumerate() {
                    assert_eq!(*got, byte(at + i), "byte {} of read {turn}", at + i);
                }
                at += buf.len();
                let is = socket.recv.stream.is_some();
                armed += usize::from(is && !was);
                ended += usize::from(was && !is);
                was = is;
            }
            over.set(true);
            (armed, ended)
        })
        .await;
        assert!(armed > 4 && ended > 4, "armed {armed} times, ended {ended}");
        clear_tcp_buf_ring();
    });
}

#[cfg(test)]
#[test]
fn a_read_that_is_given_up_keeps_what_arrives_for_the_next() {
    use std::io::Write;
    use std::time::Duration;

    let mut runtime = crate::uring::build_core_runtime().unwrap();
    runtime.block_on(async {
        init_tcp_buf_ring();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut sender = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        sender.set_nodelay(true).unwrap();
        let (receiver, _) = listener.accept().unwrap();
        receiver.set_nonblocking(true).unwrap();
        let mut socket = DirectWriteSocket::new(
            TcpStream::from_std(receiver).unwrap(),
            hj_h2::server::WireProgress::default(),
        );
        for word in [b"one", b"two", b"six"] {
            sender.write_all(word).unwrap();
            let (n, buf) = socket.read(Vec::with_capacity(64)).await;
            assert_eq!((n.unwrap(), &buf[..]), (3, &word[..]));
        }
        assert!(socket.recv.stream.is_some());
        let given_up = monoio::time::timeout(
            Duration::from_millis(5),
            socket.read(Vec::<u8>::with_capacity(64)),
        );
        assert!(given_up.await.is_err());
        sender.write_all(b"late").unwrap();
        let (n, buf) = socket.read(Vec::with_capacity(64)).await;
        assert_eq!((n.unwrap(), &buf[..]), (4, &b"late"[..]));
        drop(socket);
        clear_tcp_buf_ring();
    });
}

#[cfg(test)]
#[test]
fn direct_write_socket_completes_writev_after_peer_half_close_and_detects_reset() {
    use std::io::Read;
    use std::net::Shutdown;
    use std::time::{Duration, Instant};

    use monoio::buf::VecBuf;

    let fill_once = |fd: RawFd| -> usize {
        let chunk = vec![0x5Au8; 64 * 1024];
        let mut filled = 0usize;
        let mut size = chunk.len();
        while size >= 1 {
            loop {
                // SAFETY: `chunk` holds `size` valid bytes and `fd` is a live stream socket.
                let n = unsafe { send_now(fd, chunk.as_ptr(), size) };
                if n > 0 {
                    filled += n as usize;
                } else {
                    let err = std::io::Error::last_os_error();
                    if err.kind() == std::io::ErrorKind::WouldBlock {
                        break;
                    }
                    panic!("fill send failed: {err}");
                }
            }
            size /= 2;
        }
        filled
    };

    let fill_half_closed_tcp = |server_fd: RawFd, client: &std::net::TcpStream| -> usize {
        let mut filled = fill_once(server_fd);
        client.shutdown(Shutdown::Write).unwrap();
        std::thread::sleep(Duration::from_millis(40));
        filled += fill_once(server_fd);
        filled
    };

    let mut runtime = crate::uring::build_core_runtime().unwrap();
    runtime.block_on(async {
        init_tcp_buf_ring();

        // 1) Half-closed TCP peer draining late: DirectWriteSocket::writev (via writev_fixed)
        //    and poll_writable_fd must wait for room instead of returning EAGAIN / POLLRDHUP.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut client = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();
        server.set_nonblocking(true).unwrap();
        let socket = DirectWriteSocket::new(
            TcpStream::from_std(server).unwrap(),
            hj_h2::server::WireProgress::default(),
        );
        let _filled = fill_half_closed_tcp(socket.as_raw_fd(), &client);

        let drainer = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(100));
            client
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut total = 0usize;
            let mut rbuf = vec![0u8; 256 * 1024];
            loop {
                let n = client.read(&mut rbuf).unwrap();
                if n == 0 {
                    break;
                }
                total += n;
            }
            total
        });

        let poll_start = Instant::now();
        monoio::time::timeout(
            Duration::from_secs(5),
            monoio::buf_ring::poll_writable_fd(socket.as_raw_fd()),
        )
        .await
        .expect("poll_writable_fd timed out")
        .expect("poll_writable_fd must wait for drain, not fail");
        assert!(
            poll_start.elapsed() >= Duration::from_millis(50),
            "poll_writable_fd woke prematurely on POLLRDHUP ({:?})",
            poll_start.elapsed()
        );
        // Drop and let drainer finish before starting the dedicated writev case below.
        drop(socket);
        monoio::time::sleep(Duration::from_millis(20)).await;
        let _ = drainer.join().unwrap();

        // Dedicated writev_fixed + WireProgress case through DirectWriteSocket::writev.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let mut client = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();
        server.set_nonblocking(true).unwrap();
        let mut socket = DirectWriteSocket::new(
            TcpStream::from_std(server).unwrap(),
            hj_h2::server::WireProgress::default(),
        );
        let filled = fill_half_closed_tcp(socket.as_raw_fd(), &client);

        let drainer = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(100));
            client
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut total = 0usize;
            let mut rbuf = vec![0u8; 256 * 1024];
            loop {
                let n = client.read(&mut rbuf).unwrap();
                if n == 0 {
                    break;
                }
                total += n;
            }
            total
        });

        let payload = VecBuf::from(vec![b"HEAD".to_vec(), vec![0xB7u8; 64 * 1024]]);
        let (res, _) = socket.writev(payload).await;
        let written = res.expect("DirectWriteSocket::writev must not return EAGAIN on half-close");
        assert!(written > 0);
        drop(socket);
        // Let the driver unregister the retired fixed-file slot so the peer observes FIN/EOF.
        monoio::time::sleep(Duration::from_millis(20)).await;
        let total = drainer.join().unwrap();
        assert_eq!(total, filled + written);

        // 2) UnixStream::writev on a filled, half-closed nonblocking Unix stream socket.
        let (ours, mut peer) = std::os::unix::net::UnixStream::pair().unwrap();
        ours.set_nonblocking(true).unwrap();
        let unix_filled = fill_once(ours.as_raw_fd());
        peer.shutdown(Shutdown::Write).unwrap();
        let mut unix_stream = monoio::net::UnixStream::from_std(ours).unwrap();
        let unix_drainer = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(80));
            peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut total = 0usize;
            let mut rbuf = vec![0u8; 256 * 1024];
            loop {
                let n = peer.read(&mut rbuf).unwrap();
                if n == 0 {
                    break;
                }
                total += n;
            }
            total
        });
        let (unix_res, _) = unix_stream
            .writev(VecBuf::from(vec![
                b"UNIX".to_vec(),
                vec![0x7Eu8; 16 * 1024],
            ]))
            .await;
        let unix_written =
            unix_res.expect("UnixStream::writev must not return EAGAIN on half-close");
        assert!(unix_written > 0);
        drop(unix_stream);
        monoio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(unix_drainer.join().unwrap(), unix_filled + unix_written);

        // 3) Half-closed TCP peer that does not read -> timeout cancels cleanly,
        //    then TCP RST wakes promptly with BrokenPipe/ConnectionReset.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let client = std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();
        server.set_nonblocking(true).unwrap();
        let mut socket = DirectWriteSocket::new(
            TcpStream::from_std(server).unwrap(),
            hj_h2::server::WireProgress::default(),
        );
        let _filled = fill_half_closed_tcp(socket.as_raw_fd(), &client);

        let timed_out = monoio::time::timeout(
            Duration::from_millis(80),
            socket.writev(VecBuf::from(vec![vec![0x11u8; 64 * 1024]])),
        )
        .await;
        assert!(
            timed_out.is_err(),
            "DirectWriteSocket::writev must remain pending while half-closed peer is not reading"
        );

        let resetter = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(60));
            let linger = libc::linger {
                l_onoff: 1,
                l_linger: 0,
            };
            // SAFETY: `linger` is a live `libc::linger` passed with its exact byte size.
            unsafe {
                libc::setsockopt(
                    client.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_LINGER,
                    std::ptr::from_ref(&linger).cast(),
                    std::mem::size_of::<libc::linger>() as libc::socklen_t,
                );
            }
            drop(client);
        });
        let (rst_res, _) = monoio::time::timeout(
            Duration::from_secs(2),
            socket.writev(VecBuf::from(vec![vec![0xCCu8; 64 * 1024]])),
        )
        .await
        .expect("peer RST must wake DirectWriteSocket::writev promptly");
        assert!(
            matches!(
                rst_res,
                Err(ref e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::BrokenPipe | std::io::ErrorKind::ConnectionReset
                    )
            ),
            "expected BrokenPipe/ConnectionReset after RST, got {rst_res:?}"
        );
        drop(socket);
        monoio::time::sleep(Duration::from_millis(20)).await;
        resetter.join().unwrap();
        clear_tcp_buf_ring();
    });
}
