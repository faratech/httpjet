//! Provided buffer rings (`IORING_REGISTER_PBUF_RING`), multishot receive
//! streams (`IORING_OP_RECV`, `IORING_OP_RECVMSG_MULTI`), and sparse fixed-file
//! registration (`IORING_REGISTER_FILES`) for the `io_uring` driver.

use std::{
    alloc::{alloc_zeroed, dealloc, Layout},
    cell::Cell,
    future::poll_fn,
    io,
    ops::Deref,
    os::unix::io::RawFd,
    ptr::NonNull,
    rc::Rc,
    sync::atomic::{AtomicU16, Ordering},
};

use io_uring::{cqueue, opcode, types};

use crate::driver::{
    op::{MultiOp, Op, OpAble},
    Inner, CURRENT,
};

/// A kernel-registered `io_uring` provided buffer ring (`IORING_REGISTER_PBUF_RING`).
///
/// One ring is shared across many sockets on the same monoio core. Buffers are
/// leased out as [`BufRingLease`] values on CQE arrival and automatically
/// returned to the kernel tail on drop.
pub struct ProvidedBufRing {
    ring_ptr: NonNull<types::BufRingEntry>,
    ring_layout: Layout,
    ring_entries: u16,
    ring_mask: u16,
    buf_size: usize,
    bgid: u16,
    backing: std::mem::ManuallyDrop<Box<[u8]>>,
    local_tail: Cell<u16>,
}

impl ProvidedBufRing {
    /// Allocate and register a new provided buffer ring on the current core's
    /// `io_uring` driver.
    ///
    /// `ring_entries` must be a non-zero power of two (`<= 32768`), and
    /// `buf_size` must be non-zero.
    pub fn register(ring_entries: u16, buf_size: usize, bgid: u16) -> io::Result<Rc<Self>> {
        if ring_entries == 0 || !ring_entries.is_power_of_two() || ring_entries > 32768 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "ring_entries must be a power of two in 1..=32768",
            ));
        }
        if buf_size == 0 || buf_size > u32::MAX as usize {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "buf_size must be in 1..=u32::MAX",
            ));
        }
        let ring_bytes = usize::from(ring_entries) * std::mem::size_of::<types::BufRingEntry>();
        let page_align = 4096usize.max(std::mem::align_of::<types::BufRingEntry>());
        let ring_layout = Layout::from_size_align(ring_bytes.max(page_align), page_align)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid ring layout"))?;
        // SAFETY: `ring_layout` has non-zero size and power-of-two alignment.
        let raw = unsafe { alloc_zeroed(ring_layout) };
        let Some(ring_ptr) = NonNull::new(raw.cast::<types::BufRingEntry>()) else {
            std::alloc::handle_alloc_error(ring_layout);
        };

        let reg_res = CURRENT.with(|inner| match inner {
            Inner::Uring(u) => {
                let u = unsafe { &mut *u.get() };
                unsafe {
                    u.uring.submitter().register_buf_ring_with_flags(
                        ring_ptr.as_ptr() as u64,
                        ring_entries,
                        bgid,
                        0,
                    )
                }
            }
            #[cfg(feature = "legacy")]
            Inner::Legacy(_) => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "provided buffer rings require the io_uring driver",
            )),
        });
        if let Err(err) = reg_res {
            // SAFETY: `ring_ptr` was allocated with `ring_layout` above.
            unsafe { dealloc(ring_ptr.as_ptr().cast::<u8>(), ring_layout) };
            return Err(err);
        }

        let total_backing = usize::from(ring_entries)
            .checked_mul(buf_size)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "backing size overflow"))?;
        let mut backing = vec![0u8; total_backing].into_boxed_slice();
        // Pre-touch every 4 KiB page once at worker startup so kernel `io_recvmsg_multishot`
        // (`_copy_to_iter`) never triggers minor page faults on live QUIC RX bursts.
        for off in (0..backing.len()).step_by(4096) {
            backing[off] = 0;
        }
        let ring = Rc::new(Self {
            ring_ptr,
            ring_layout,
            ring_entries,
            ring_mask: ring_entries - 1,
            buf_size,
            bgid,
            backing: std::mem::ManuallyDrop::new(backing),
            local_tail: Cell::new(0),
        });
        for bid in 0..ring_entries {
            ring.push_entry(bid);
        }
        ring.publish_tail();
        Ok(ring)
    }

    /// Return the registered buffer group ID (`bgid`).
    #[inline]
    pub fn bgid(&self) -> u16 {
        self.bgid
    }

    /// Return the byte size of each buffer slot in this ring.
    #[inline]
    pub fn buf_size(&self) -> usize {
        self.buf_size
    }

    #[inline]
    fn push_entry(&self, bid: u16) {
        let tail = self.local_tail.get();
        let slot = usize::from(tail & self.ring_mask);
        let addr = unsafe { self.backing.as_ptr().add(usize::from(bid) * self.buf_size) } as u64;
        // SAFETY: `slot < self.ring_entries`, and `ring_ptr` is uniquely owned
        // on this thread for producer writes up to `tail`.
        unsafe {
            let entry = &mut *self.ring_ptr.as_ptr().add(slot);
            entry.set_addr(addr);
            entry.set_len(self.buf_size as u32);
            entry.set_bid(bid);
        }
        self.local_tail.set(tail.wrapping_add(1));
    }

    #[inline]
    fn publish_tail(&self) {
        let tail = self.local_tail.get();
        // SAFETY: `BufRingEntry::tail` returns the shared atomic tail pointer
        // inside the first ring entry page.
        unsafe {
            let tail_ptr = types::BufRingEntry::tail(self.ring_ptr.as_ptr()) as *const AtomicU16;
            (*tail_ptr).store(tail, Ordering::Release);
        }
    }

    #[inline]
    pub(crate) fn recycle(&self, bid: u16) {
        debug_assert!(bid < self.ring_entries);
        self.push_entry(bid);
        self.publish_tail();
    }

    #[inline]
    fn slice(&self, bid: u16, len: usize) -> &[u8] {
        let start = usize::from(bid) * self.buf_size;
        let end = start + len.min(self.buf_size);
        &self.backing[start..end]
    }
}

impl Drop for ProvidedBufRing {
    fn drop(&mut self) {
        let unregistered = if CURRENT.is_set() {
            CURRENT.with(|inner| match inner {
                Inner::Uring(u) => {
                    let u = unsafe { &mut *u.get() };
                    u.uring.submitter().unregister_buf_ring(self.bgid).is_ok()
                }
                #[cfg(feature = "legacy")]
                Inner::Legacy(_) => true,
            })
        } else {
            false
        };
        if unregistered {
            // SAFETY: unregistration succeeded so the kernel no longer holds
            // references to `ring_ptr` or `backing`. If unregistration failed,
            // both allocations are intentionally leaked to prevent kernel UAF.
            unsafe {
                std::mem::ManuallyDrop::drop(&mut self.backing);
                dealloc(self.ring_ptr.as_ptr().cast::<u8>(), self.ring_layout);
            }
        }
    }
}

/// Borrowed slice of a kernel-provided buffer from [`ProvidedBufRing`].
/// Dropping the lease recycles the buffer back to the kernel ring.
pub struct BufRingLease {
    ring: Rc<ProvidedBufRing>,
    bid: u16,
    len: usize,
}

impl BufRingLease {
    /// Return the buffer ID inside the ring.
    #[inline]
    pub fn bid(&self) -> u16 {
        self.bid
    }
}

impl Deref for BufRingLease {
    type Target = [u8];

    #[inline]
    fn deref(&self) -> &Self::Target {
        self.ring.slice(self.bid, self.len)
    }
}

impl Drop for BufRingLease {
    fn drop(&mut self) {
        self.ring.recycle(self.bid);
    }
}

struct RecvMultiOp {
    fd: RawFd,
    fixed_slot: Option<u32>,
    bgid: u16,
}

impl OpAble for RecvMultiOp {
    fn uring_op(&mut self) -> io_uring::squeue::Entry {
        match self.fixed_slot {
            Some(slot) => opcode::RecvMulti::new(types::Fixed(slot), self.bgid).build(),
            None => opcode::RecvMulti::new(types::Fd(self.fd), self.bgid).build(),
        }
    }

    #[cfg(any(feature = "legacy", feature = "poll-io"))]
    fn legacy_interest(&self) -> Option<(crate::driver::ready::Direction, usize)> {
        None
    }

    #[cfg(all(any(feature = "legacy", feature = "poll-io"), unix))]
    fn legacy_call(&mut self) -> io::Result<crate::driver::op::MaybeFd> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "multishot recv requires the io_uring driver",
        ))
    }
}

/// Multishot stream receive (`IORING_OP_RECV` + `IOSQE_BUFFER_SELECT`) backed
/// by a [`ProvidedBufRing`].
pub struct RecvMultiStream {
    op: MultiOp<RecvMultiOp>,
    ring: Rc<ProvidedBufRing>,
}

/// Event returned by [`RecvMultiStream::next_event`], distinguishing real peer
/// EOF (`n == 0`) from multishot SQE termination (`Rearm`, e.g. when the kernel
/// cleared `IORING_CQE_F_MORE` under buffer-ring pressure).
pub enum RecvMultiEvent {
    /// Received non-empty payload bytes from the provided buffer ring.
    Data(BufRingLease),
    /// Peer closed the stream (`recv` returned `0` bytes).
    Eof,
    /// Multishot SQE terminated without `IORING_CQE_F_MORE`; caller should re-arm.
    Rearm,
}

impl RecvMultiStream {
    /// Arm a multishot receive operation on `fd` using `ring`.
    pub fn new(fd: RawFd, ring: Rc<ProvidedBufRing>) -> io::Result<Self> {
        let op = MultiOp::submit_with(
            RecvMultiOp {
                fd,
                fixed_slot: None,
                bgid: ring.bgid(),
            },
            false,
        )?;
        op.attach_buf_ring(Rc::clone(&ring));
        Ok(Self { op, ring })
    }

    /// Arm a multishot receive operation against a registered [`FixedFd`] slot
    /// using `ring`, avoiding per-SQE kernel `fdget`/`fdput` atomic refcounts.
    pub fn new_fixed(fixed_slot: u32, ring: Rc<ProvidedBufRing>) -> io::Result<Self> {
        let op = MultiOp::submit_with(
            RecvMultiOp {
                fd: -1,
                fixed_slot: Some(fixed_slot),
                bgid: ring.bgid(),
            },
            false,
        )?;
        op.attach_buf_ring(Rc::clone(&ring));
        Ok(Self { op, ring })
    }

    /// Await the next multishot receive event, distinguishing real EOF from
    /// multishot termination requiring a re-arm.
    pub async fn next_event(&mut self) -> io::Result<RecvMultiEvent> {
        let Some(meta) = poll_fn(|cx| self.op.poll_next_completion(cx)).await else {
            return Ok(RecvMultiEvent::Rearm);
        };
        let bid = cqueue::buffer_select(meta.flags);
        let n = match meta.result {
            Ok(v) => v.into_inner() as usize,
            Err(e) => {
                if let Some(bid) = bid {
                    self.ring.recycle(bid);
                }
                return Err(e);
            }
        };
        if n == 0 {
            if let Some(bid) = bid {
                self.ring.recycle(bid);
            }
            return Ok(RecvMultiEvent::Eof);
        }
        let bid = bid.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::Other,
                "multishot recv completion missing IORING_CQE_F_BUFFER",
            )
        })?;
        Ok(RecvMultiEvent::Data(BufRingLease {
            ring: Rc::clone(&self.ring),
            bid,
            len: n,
        }))
    }

    /// Await the next received chunk. Returns `Ok(None)` on EOF or stream end.
    pub async fn next_chunk(&mut self) -> io::Result<Option<BufRingLease>> {
        match self.next_event().await? {
            RecvMultiEvent::Data(lease) => Ok(Some(lease)),
            RecvMultiEvent::Eof | RecvMultiEvent::Rearm => Ok(None),
        }
    }
}

struct RecvMsgMultiOp {
    fd: RawFd,
    fixed_slot: Option<u32>,
    bgid: u16,
    msghdr: Box<libc::msghdr>,
}

impl OpAble for RecvMsgMultiOp {
    fn uring_op(&mut self) -> io_uring::squeue::Entry {
        let mh = self.msghdr.as_ref() as *const libc::msghdr;
        match self.fixed_slot {
            Some(slot) => opcode::RecvMsgMulti::new(types::Fixed(slot), mh, self.bgid).build(),
            None => opcode::RecvMsgMulti::new(types::Fd(self.fd), mh, self.bgid).build(),
        }
    }

    #[cfg(any(feature = "legacy", feature = "poll-io"))]
    fn legacy_interest(&self) -> Option<(crate::driver::ready::Direction, usize)> {
        None
    }

    #[cfg(all(any(feature = "legacy", feature = "poll-io"), unix))]
    fn legacy_call(&mut self) -> io::Result<crate::driver::op::MaybeFd> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "multishot recvmsg requires the io_uring driver",
        ))
    }
}

/// Multishot datagram receive (`IORING_OP_RECVMSG_MULTI`) backed by a
/// [`ProvidedBufRing`], suitable for UDP / HTTP/3 sockets.
pub struct RecvMsgMultiStream {
    op: MultiOp<RecvMsgMultiOp>,
    ring: Rc<ProvidedBufRing>,
}

impl RecvMsgMultiStream {
    /// Arm a multishot `recvmsg` operation on `fd` using `ring`.
    /// `name_len` and `control_len` reserve peer sockaddr and cmsg space in
    /// each `io_uring_recvmsg_out` completion buffer.
    pub fn new(
        fd: RawFd,
        ring: Rc<ProvidedBufRing>,
        name_len: u32,
        control_len: usize,
    ) -> io::Result<Self> {
        // SAFETY: an all-zero `libc::msghdr` is a valid empty message header.
        let mut msghdr: Box<libc::msghdr> = Box::new(unsafe { std::mem::zeroed() });
        msghdr.msg_namelen = name_len;
        msghdr.msg_controllen = control_len as _;
        let op = MultiOp::submit_with(
            RecvMsgMultiOp {
                fd,
                fixed_slot: None,
                bgid: ring.bgid(),
                msghdr,
            },
            false,
        )?;
        op.attach_buf_ring(Rc::clone(&ring));
        Ok(Self { op, ring })
    }

    /// Arm a multishot `recvmsg` operation against a registered [`FixedFd`]
    /// slot (eliminating per-SQE kernel `fget`/`fput` refcount traffic).
    pub fn new_fixed(
        fixed_slot: u32,
        ring: Rc<ProvidedBufRing>,
        name_len: u32,
        control_len: usize,
    ) -> io::Result<Self> {
        let mut msghdr: Box<libc::msghdr> = Box::new(unsafe { std::mem::zeroed() });
        msghdr.msg_namelen = name_len;
        msghdr.msg_controllen = control_len as _;
        let op = MultiOp::submit_with(
            RecvMsgMultiOp {
                fd: -1,
                fixed_slot: Some(fixed_slot),
                bgid: ring.bgid(),
                msghdr,
            },
            false,
        )?;
        op.attach_buf_ring(Rc::clone(&ring));
        Ok(Self { op, ring })
    }

    /// Reference to the template `libc::msghdr` used to parse
    /// `io_uring::types::RecvMsgOut::parse(&lease, stream.msghdr())`.
    #[inline]
    pub fn msghdr(&self) -> &libc::msghdr {
        self.op.data().msghdr.as_ref()
    }

    fn finish_msg(
        &mut self,
        meta: Option<crate::driver::op::CompletionMeta>,
    ) -> io::Result<Option<BufRingLease>> {
        let Some(meta) = meta else {
            return Ok(None);
        };
        let bid = cqueue::buffer_select(meta.flags);
        let n = match meta.result {
            Ok(v) => v.into_inner() as usize,
            Err(e) => {
                if let Some(bid) = bid {
                    self.ring.recycle(bid);
                }
                return Err(e);
            }
        };
        if n == 0 {
            if let Some(bid) = bid {
                self.ring.recycle(bid);
            }
            return Ok(None);
        }
        let bid = bid.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::Other,
                "multishot recvmsg completion missing IORING_CQE_F_BUFFER",
            )
        })?;
        Ok(Some(BufRingLease {
            ring: Rc::clone(&self.ring),
            bid,
            len: n,
        }))
    }

    /// Pop the next already-reaped datagram buffer without parking or issuing a syscall.
    pub fn try_next_msg(&mut self) -> Option<io::Result<Option<BufRingLease>>> {
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        match self.op.poll_next_completion(&mut cx) {
            std::task::Poll::Ready(meta) => Some(self.finish_msg(meta)),
            std::task::Poll::Pending => None,
        }
    }

    /// Await the next received datagram buffer.
    pub async fn next_msg(&mut self) -> io::Result<Option<BufRingLease>> {
        let meta = poll_fn(|cx| self.op.poll_next_completion(cx)).await;
        self.finish_msg(meta)
    }
}

/// Reap any newly-posted CQEs from the current core's shared-memory `io_uring`
/// completion ring in userspace without issuing an `io_uring_enter` syscall.
/// Returns `true` if at least one CQE was pending in the ring.
#[inline]
pub fn reap_completions() -> bool {
    CURRENT.with(|inner| match inner {
        Inner::Uring(u) => {
            let u = unsafe { &mut *u.get() };
            if u.uring.completion().is_empty() {
                return false;
            }
            let _ = u.tick();
            true
        }
        #[cfg(feature = "legacy")]
        Inner::Legacy(_) => false,
    })
}

/// Register a sparse fixed-file table of `capacity` slots on the current core's
/// `io_uring` ring (`IORING_REGISTER_FILES2` / `register_files_sparse`).
pub fn register_fixed_files(capacity: u32) -> io::Result<()> {
    CURRENT.with(|inner| match inner {
        Inner::Uring(u) => {
            let u = unsafe { &mut *u.get() };
            u.uring.submitter().register_files_sparse(capacity)
        }
        #[cfg(feature = "legacy")]
        Inner::Legacy(_) => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "fixed files require the io_uring driver",
        )),
    })
}

/// RAII handle for one registered file descriptor slot in the current core's
/// `io_uring` fixed-file table. Unregisters the slot (`-1`) on drop.
pub struct FixedFd {
    slot: u32,
}

impl FixedFd {
    /// Install `fd` into fixed-file table slot `slot`.
    pub fn register(slot: u32, fd: RawFd) -> io::Result<Self> {
        let fds = [fd];
        CURRENT.with(|inner| match inner {
            Inner::Uring(u) => {
                let u = unsafe { &mut *u.get() };
                u.uring.submitter().register_files_update(slot, &fds)?;
                Ok(())
            }
            #[cfg(feature = "legacy")]
            Inner::Legacy(_) => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "fixed files require the io_uring driver",
            )),
        })?;
        Ok(Self { slot })
    }

    /// Return the fixed-file table index for `io_uring::types::Fixed(slot)`.
    #[inline]
    pub fn slot(&self) -> u32 {
        self.slot
    }
}

impl Drop for FixedFd {
    fn drop(&mut self) {
        let empty = [-1];
        CURRENT.with(|inner| match inner {
            Inner::Uring(u) => {
                let u = unsafe { &mut *u.get() };
                let _ = u.uring.submitter().register_files_update(self.slot, &empty);
            }
            #[cfg(feature = "legacy")]
            Inner::Legacy(_) => {}
        });
    }
}

struct WriteFixed<T> {
    slot: u32,
    buf: T,
}

impl<T: crate::buf::IoBuf> OpAble for WriteFixed<T> {
    fn uring_op(&mut self) -> io_uring::squeue::Entry {
        opcode::Write::new(
            types::Fixed(self.slot),
            self.buf.read_ptr(),
            self.buf.bytes_init() as _,
        )
        .offset(-1i64 as _)
        .build()
    }

    #[cfg(any(feature = "legacy", feature = "poll-io"))]
    fn legacy_interest(&self) -> Option<(crate::driver::ready::Direction, usize)> {
        None
    }

    #[cfg(all(any(feature = "legacy", feature = "poll-io"), unix))]
    fn legacy_call(&mut self) -> io::Result<crate::driver::op::MaybeFd> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "fixed-file write requires the io_uring driver",
        ))
    }
}

/// Submit an `IORING_OP_WRITE` targeting a registered fixed-file table `slot`
/// (`IOSQE_FIXED_FILE`), avoiding kernel `fget`/`fdput` atomic refcount traffic.
/// Cancellation-safe: `Op<WriteFixed<T>>` retains `buf` inside the driver slab
/// until the kernel CQE completes even if the returned future is dropped early.
pub async fn write_fixed<T: crate::buf::IoBuf>(slot: u32, buf: T) -> crate::BufResult<usize, T> {
    match Op::submit_with(WriteFixed { slot, buf }) {
        Ok(op) => {
            let complete = op.await;
            (
                complete.meta.result.map(|v| v.into_inner() as usize),
                complete.data.buf,
            )
        }
        Err(err) => {
            // `Op::submit_with` only fails on legacy/non-uring drivers, where
            // `FixedFd::register` already fails; still return a clean error.
            unreachable!("write_fixed requires io_uring driver: {err}");
        }
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::io::AsRawFd;

    use super::*;

    #[test]
    fn provided_buf_ring_recv_multi_and_recvmsg_multi_roundtrip() {
        let mut rt = crate::RuntimeBuilder::<crate::IoUringDriver>::new()
            .build()
            .unwrap();
        rt.block_on(async {
            // 1. Fixed file table registration + slot install/drop.
            register_fixed_files(16).expect("register_files_sparse");
            let udp_srv = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            let udp_addr = udp_srv.local_addr().unwrap();
            let fixed = FixedFd::register(0, udp_srv.as_raw_fd()).expect("register fixed fd");
            assert_eq!(fixed.slot(), 0);

            // 2. UDP multishot recvmsg over a ProvidedBufRing.
            let udp_ring = ProvidedBufRing::register(32, 2048, 1).expect("register udp buf_ring");
            let mut msg_stream = RecvMsgMultiStream::new(
                udp_srv.as_raw_fd(),
                Rc::clone(&udp_ring),
                std::mem::size_of::<libc::sockaddr_storage>() as u32,
                64,
            )
            .expect("arm recvmsg_multi");
            let udp_cli = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            udp_cli.send_to(b"hello-h3-pbuf", udp_addr).unwrap();
            let lease = msg_stream
                .next_msg()
                .await
                .expect("next_msg ok")
                .expect("datagram arrived");
            let parsed = types::RecvMsgOut::parse(&lease, msg_stream.msghdr())
                .expect("parse io_uring_recvmsg_out");
            assert_eq!(parsed.payload_data(), b"hello-h3-pbuf");
            drop(lease);
            drop(msg_stream);
            drop(fixed);

            // 3. TCP multishot recv over a ProvidedBufRing.
            let tcp_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let tcp_addr = tcp_listener.local_addr().unwrap();
            let mut tcp_cli = std::net::TcpStream::connect(tcp_addr).unwrap();
            let (tcp_srv, _) = tcp_listener.accept().unwrap();
            let tcp_ring = ProvidedBufRing::register(32, 4096, 2).expect("register tcp buf_ring");
            let mut recv_stream =
                RecvMultiStream::new(tcp_srv.as_raw_fd(), Rc::clone(&tcp_ring))
                    .expect("arm recv_multi");
            use std::io::Write;
            tcp_cli.write_all(b"GET / HTTP/1.1\r\n\r\n").unwrap();
            let chunk = recv_stream
                .next_chunk()
                .await
                .expect("next_chunk ok")
                .expect("tcp bytes arrived");
            assert_eq!(&*chunk, b"GET / HTTP/1.1\r\n\r\n");

            // 4. Fixed-file write (`IOSQE_FIXED_FILE`) over TCP.
            let tcp_fixed = FixedFd::register(1, tcp_srv.as_raw_fd()).expect("register tcp fixed");
            let (wr, _) = write_fixed(tcp_fixed.slot(), b"HTTP/1.1 200 OK\r\n\r\n".to_vec()).await;
            assert_eq!(wr.expect("write_fixed ok"), 19);
            let mut reply = [0u8; 19];
            use std::io::Read;
            tcp_cli.read_exact(&mut reply).unwrap();
            assert_eq!(&reply, b"HTTP/1.1 200 OK\r\n\r\n");
            drop(tcp_fixed);
        });
    }
}
