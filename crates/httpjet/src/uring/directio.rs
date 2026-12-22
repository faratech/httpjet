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

use std::cell::RefCell;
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

thread_local! {
    static TCP_BUF_RING: RefCell<Option<Rc<ProvidedBufRing>>> = const { RefCell::new(None) };
    static TCP_FIXED_SLOTS: RefCell<Vec<u32>> = const { RefCell::new(Vec::new()) };
}

fn tcp_recv_multi_enabled() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| {
        std::env::var_os("HJ_TCP_RECV_MULTI").as_deref() != Some(std::ffi::OsStr::new("0"))
    })
}

fn tcp_fixed_fd_enabled() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| {
        std::env::var_os("HJ_TCP_FIXED_FD").as_deref() != Some(std::ffi::OsStr::new("0"))
    })
}

/// Register the per-worker `ProvidedBufRing` and sparse fixed-file table for
/// multishot TCP `IORING_OP_RECV`. Gracefully no-ops on unsupported kernels or
/// when disabled via env kill switches.
pub(crate) fn init_tcp_buf_ring() {
    if !tcp_recv_multi_enabled() {
        return;
    }
    // Small request heads use the first page of each receive buffer.
    // Preserve the full 8 KiB descriptor for uploads and pipelined reads.
    let hot = if crate::memtrim::full_transport_reserve() {
        TCP_BUF_RING_BUF_LEN
    } else {
        4096
    };
    match ProvidedBufRing::register_prefault(
        TCP_BUF_RING_ENTRIES,
        TCP_BUF_RING_BUF_LEN,
        TCP_BUF_RING_BGID,
        hot,
    ) {
        Ok(ring) => {
            TCP_BUF_RING.with(|cell| *cell.borrow_mut() = Some(ring));
        }
        Err(e) => {
            tracing::debug!(error = %e, "uring tls: ProvidedBufRing unavailable; using single-shot TCP recv");
        }
    }
    if tcp_fixed_fd_enabled() && register_fixed_files(TCP_FIXED_FILE_CAPACITY).is_ok() {
        TCP_FIXED_SLOTS.with(|cell| {
            *cell.borrow_mut() = (0..TCP_FIXED_FILE_CAPACITY).rev().collect();
        });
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
    let _ = TCP_FIXED_SLOTS.try_with(|cell| cell.borrow_mut().push(slot));
}

fn alloc_tcp_fixed_fd(fd: RawFd) -> Option<FixedFd> {
    let slot = TCP_FIXED_SLOTS.with(|cell| cell.borrow_mut().pop())?;
    match FixedFd::register_pooled(slot, fd, release_tcp_slot) {
        Ok(fixed) => Some(fixed),
        Err(e) if e.kind() == std::io::ErrorKind::ResourceBusy => None,
        Err(_) => {
            TCP_FIXED_SLOTS.with(|cell| cell.borrow_mut().push(slot));
            None
        }
    }
}

fn current_tcp_buf_ring() -> Option<Rc<ProvidedBufRing>> {
    TCP_BUF_RING.with(|cell| cell.borrow().clone())
}

/// Zero-overhead direct-write TCP socket wrapper for H2-over-TLS.
///
/// Keeps `AsyncReadRent::read` as a pure passthrough to `monoio::net::TcpStream`
/// (zero `async move` state machine bloat and zero extra branches on H2 reads)
/// while sending ciphertext via direct nonblocking `write`/`sendmsg` with
/// `EAGAIN` fallback to `io_uring`.
pub(crate) struct DirectWriteSocket {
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
            inner,
            fd,
            progress,
        }
    }
}

impl AsyncReadRent for DirectWriteSocket {
    fn read<T: IoBufMut>(&mut self, buf: T) -> impl Future<Output = BufResult<usize, T>> {
        self.inner.read(buf)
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
            loop {
                // SAFETY: `buf` owns `len` initialized bytes at `read_ptr()` for this call.
                let n = unsafe { libc::write(self.fd, buf.read_ptr() as *const libc::c_void, len) };
                if n >= 0 {
                    self.progress.wrote(n as usize);
                    return (Ok(n as usize), buf);
                }
                let e = std::io::Error::last_os_error();
                match e.kind() {
                    std::io::ErrorKind::Interrupted => continue,
                    std::io::ErrorKind::WouldBlock => {
                        let (result, buf) = self.inner.write(buf).await;
                        if let Ok(written) = result {
                            self.progress.wrote(written);
                        }
                        return (result, buf);
                    }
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
                    std::io::ErrorKind::WouldBlock => {
                        let (result, buf) = self.inner.writev(buf_vec).await;
                        if let Ok(written) = result {
                            self.progress.wrote(written);
                        }
                        return (result, buf);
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
unsafe impl Split for DirectWriteSocket {}

impl AsRawFd for DirectWriteSocket {
    fn as_raw_fd(&self) -> RawFd {
        self.fd
    }
}

/// H1-over-TLS socket wrapper with multishot `IORING_OP_RECV` + `ProvidedBufRing`,
/// per-worker `FixedFd` pooling, and ring-batched small ciphertext writes (#335).
pub(crate) struct H1DirectWriteSocket {
    // Drop order is load-bearing: `pending_lease` and `recv_multi` MUST drop
    // before `inner: TcpStream` closes `fd`, so `MultiOp`'s `AsyncCancel` is
    // queued while the descriptor is valid. The fixed slot itself stays registered
    // until the driver has seen every operation that names it complete.
    pending_lease: Option<(BufRingLease, usize)>,
    recv_multi: Option<RecvMultiStream>,
    fixed_fd: Option<FixedFd>,
    fixed_fd_attempted: bool,
    reads_completed: u32,
    writes_completed: u32,
    recv_multi_disabled: bool,
    direct_tasks: u8,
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
            pending_lease: None,
            recv_multi: None,
            fixed_fd: None,
            fixed_fd_attempted: false,
            reads_completed: 0,
            writes_completed: 0,
            recv_multi_disabled: false,
            direct_tasks: direct_task_threshold(),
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
}

impl AsyncReadRent for H1DirectWriteSocket {
    fn read<T: IoBufMut>(&mut self, mut buf: T) -> impl Future<Output = BufResult<usize, T>> {
        async move {
            let dst_cap = buf.bytes_total();
            if dst_cap == 0 {
                return (Ok(0), buf);
            }
            if let Some((lease, offset)) = self.pending_lease.take() {
                let slice = lease.get(offset..).unwrap_or_default();
                let n = slice.len().min(dst_cap);
                // SAFETY: `buf.write_ptr()` has `dst_cap >= n` writable bytes.
                unsafe {
                    std::ptr::copy_nonoverlapping(slice.as_ptr(), buf.write_ptr(), n);
                    buf.set_init(n);
                }
                if n < slice.len() {
                    self.pending_lease = Some((lease, offset + n));
                }
                return (Ok(n), buf);
            }
            // Defer RecvMultiStream arming until Request #2 / Read #2 (mirroring
            // fixed_fd deferral) so 1-shot connections never pay an AsyncCancel SQE
            // on drop.
            if !self.recv_multi_disabled
                && (self.writes_completed >= 1 || self.reads_completed >= 1)
                && let Some(ring) = current_tcp_buf_ring()
            {
                self.maybe_register_fixed_fd();
                loop {
                    if self.recv_multi.is_none() {
                        let armed = match self.fixed_fd.as_ref() {
                            Some(ff) => RecvMultiStream::new_fixed(ff, Rc::clone(&ring)),
                            None => RecvMultiStream::new(self.fd, Rc::clone(&ring)),
                        };
                        match armed {
                            Ok(stream) => self.recv_multi = Some(stream),
                            Err(_) => {
                                self.recv_multi_disabled = true;
                                break;
                            }
                        }
                    }
                    let Some(stream) = self.recv_multi.as_mut() else {
                        break;
                    };
                    match stream.next_event().await {
                        Ok(RecvMultiEvent::Data(lease)) => {
                            let slice: &[u8] = &lease;
                            let n = slice.len().min(dst_cap);
                            // SAFETY: `buf.write_ptr()` has `dst_cap >= n` writable bytes.
                            unsafe {
                                std::ptr::copy_nonoverlapping(slice.as_ptr(), buf.write_ptr(), n);
                                buf.set_init(n);
                            }
                            if n < slice.len() {
                                self.pending_lease = Some((lease, n));
                            }
                            self.reads_completed = self.reads_completed.saturating_add(1);
                            return (Ok(n), buf);
                        }
                        Ok(RecvMultiEvent::Eof) => {
                            self.recv_multi = None;
                            return (Ok(0), buf);
                        }
                        Ok(RecvMultiEvent::Rearm) => {
                            self.recv_multi = None;
                            continue;
                        }
                        Err(e) if e.raw_os_error() == Some(libc::ENOBUFS) => {
                            // Ring momentarily exhausted under burst; drop the
                            // terminated multishot and serve this read single-shot.
                            self.recv_multi = None;
                            break;
                        }
                        Err(e)
                            if matches!(
                                e.raw_os_error(),
                                Some(libc::EINVAL | libc::EOPNOTSUPP | libc::ENOSYS)
                            ) =>
                        {
                            self.recv_multi = None;
                            self.recv_multi_disabled = true;
                            break;
                        }
                        Err(e) => {
                            self.recv_multi = None;
                            return (Err(e), buf);
                        }
                    }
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

fn direct_task_threshold() -> u8 {
    static MAX: std::sync::OnceLock<u8> = std::sync::OnceLock::new();
    *MAX.get_or_init(|| task_limit(std::env::var("HJ_H1_DIRECT_TASKS").ok().as_deref()))
}

fn task_limit(value: Option<&str>) -> u8 {
    match value {
        None if cfg!(target_arch = "x86_64") => 4,
        Some(v) => v.parse().ok().filter(|n| *n <= 64).unwrap_or(0),
        None => 0,
    }
}

#[inline]
fn use_ring(max: u8) -> bool {
    max == 0 || !direct_small_write(max, monoio::ready_batch_size())
}

/// The whole dispatch batch uses the same hint. Looking at the remaining
/// queue here would let the last few writes jump ahead of earlier submissions.
#[inline]
fn direct_small_write(max: u8, ready: usize) -> bool {
    ready != 0 && ready <= usize::from(max)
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
                if let Some(ref ff) = self.fixed_fd
                    && use_ring(self.direct_tasks)
                {
                    let res = monoio::buf_ring::write_fixed(ff, buf).await;
                    if res.0.is_ok() {
                        self.writes_completed = self.writes_completed.saturating_add(1);
                    }
                    return res;
                }
            }
            // A new connection, a light batch, or a bulk write can send
            // immediately. Keep the fixed registration for backpressure.
            loop {
                // SAFETY: `buf` owns `len` initialized bytes at `read_ptr()` for this call.
                let n = unsafe { libc::write(self.fd, buf.read_ptr() as *const libc::c_void, len) };
                if n >= 0 {
                    self.writes_completed = self.writes_completed.saturating_add(1);
                    return (Ok(n as usize), buf);
                }
                let e = std::io::Error::last_os_error();
                match e.kind() {
                    std::io::ErrorKind::Interrupted => continue,
                    std::io::ErrorKind::WouldBlock => {
                        let res = if let Some(ref ff) = self.fixed_fd {
                            monoio::buf_ring::write_fixed(ff, buf).await
                        } else {
                            self.inner.write(buf).await
                        };
                        if res.0.is_ok() {
                            self.writes_completed = self.writes_completed.saturating_add(1);
                        }
                        return res;
                    }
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
            if total <= RING_WRITE_MAX && self.fixed_fd.is_some() && use_ring(self.direct_tasks) {
                let res = self.inner.writev(buf_vec).await;
                if res.0.is_ok() {
                    self.writes_completed = self.writes_completed.saturating_add(1);
                }
                return res;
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
                        let res = self.inner.writev(buf_vec).await;
                        if res.0.is_ok() {
                            self.writes_completed = self.writes_completed.saturating_add(1);
                        }
                        return res;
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
fn small_write_policy_requires_a_light_active_batch() {
    assert_eq!(
        task_limit(None),
        if cfg!(target_arch = "x86_64") { 4 } else { 0 }
    );
    for (input, expected) in [("0", 0), ("64", 64), ("65", 0), ("4", 4), ("invalid", 0)] {
        assert_eq!(task_limit(Some(input)), expected);
    }
    assert!(use_ring(0));
    assert!(!direct_small_write(0, 1));
    assert!(!direct_small_write(4, 0));
    assert!(direct_small_write(4, 1));
    assert!(direct_small_write(4, 4));
    assert!(!direct_small_write(4, 5));
    assert!(!direct_small_write(64, usize::MAX));
}

impl AsRawFd for H1DirectWriteSocket {
    fn as_raw_fd(&self) -> RawFd {
        self.fd
    }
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
