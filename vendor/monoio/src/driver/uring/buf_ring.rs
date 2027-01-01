//! Provided buffer rings (`IORING_REGISTER_PBUF_RING`), multishot receive
//! streams (`IORING_OP_RECV`, `IORING_OP_RECVMSG_MULTI`), and sparse fixed-file
//! registration (`IORING_REGISTER_FILES`) for the `io_uring` driver.

use std::{
    alloc::{alloc_zeroed, dealloc, Layout},
    cell::{Cell, RefCell},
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
        Self::register_prefault(ring_entries, buf_size, bgid, buf_size)
    }

    /// Register the same full-size buffers, pre-touching only the first
    /// `hot_bytes` of each slot. The full backing remains initialized for
    /// the lifetime of the ring. The kernel may fill the entire slot.
    pub fn register_prefault(
        ring_entries: u16,
        buf_size: usize,
        bgid: u16,
        hot_bytes: usize,
    ) -> io::Result<Rc<Self>> {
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
        // Short receives use the front of a slot. A large TCP read or
        // GRO burst can still fill the rest without changing descriptors.
        for slot in backing.chunks_exact_mut(buf_size) {
            for off in (0..hot_bytes.min(buf_size)).step_by(4096) {
                slot[off] = 0;
            }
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

    /// Publish the accumulated local ring tail to the kernel with `Release` ordering.
    #[inline]
    pub fn publish_tail(&self) {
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
    pub(crate) fn recycle_deferred(&self, bid: u16) {
        debug_assert!(bid < self.ring_entries);
        self.push_entry(bid);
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
    deferred: bool,
}

impl BufRingLease {
    /// Return the buffer ID inside the ring.
    #[inline]
    pub fn bid(&self) -> u16 {
        self.bid
    }

    /// Return the buffer to the ring's local tail without publishing the
    /// atomic `Release` tail yet. The caller MUST call `ring.publish_tail()`
    /// after finishing its drain batch.
    #[inline]
    pub fn recycle_deferred(mut self) {
        self.ring.recycle_deferred(self.bid);
        self.deferred = true;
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
        if !self.deferred {
            self.ring.recycle(self.bid);
        }
    }
}

struct RecvMultiOp {
    fd: RawFd,
    fixed: Option<FixedFd>,
    bgid: u16,
}

impl OpAble for RecvMultiOp {
    fn uring_op(&mut self) -> io_uring::squeue::Entry {
        match &self.fixed {
            Some(fixed) => opcode::RecvMulti::new(types::Fixed(fixed.slot()), self.bgid).build(),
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
                fixed: None,
                bgid: ring.bgid(),
            },
            false,
        )?;
        op.attach_buf_ring(Rc::clone(&ring));
        Ok(Self { op, ring })
    }

    /// Arm a multishot receive operation against a registered [`FixedFd`] slot
    /// using `ring`, avoiding per-SQE kernel `fdget`/`fdput` atomic refcounts.
    /// The operation keeps the slot registered until its terminal completion.
    pub fn new_fixed(fixed: &FixedFd, ring: Rc<ProvidedBufRing>) -> io::Result<Self> {
        let op = MultiOp::submit_with(
            RecvMultiOp {
                fd: -1,
                fixed: Some(fixed.share()),
                bgid: ring.bgid(),
            },
            false,
        )?;
        op.attach_buf_ring(Rc::clone(&ring));
        Ok(Self { op, ring })
    }

    /// Ask the kernel to end the operation. Whatever it received before still comes from
    /// `next_event`, then `ECANCELED` or `Rearm`: only that says that it is over.
    pub fn stop(&mut self) {
        self.op.cancel();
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
            deferred: false,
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
    fixed: Option<FixedFd>,
    bgid: u16,
    msghdr: Box<libc::msghdr>,
}

impl OpAble for RecvMsgMultiOp {
    fn uring_op(&mut self) -> io_uring::squeue::Entry {
        let mh = self.msghdr.as_ref() as *const libc::msghdr;
        match &self.fixed {
            Some(fixed) => {
                opcode::RecvMsgMulti::new(types::Fixed(fixed.slot()), mh, self.bgid).build()
            }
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
                fixed: None,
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
        fixed: &FixedFd,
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
                fixed: Some(fixed.share()),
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
            deferred: false,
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
                if u.uring.submission().taskrun() {
                    let _ = u.uring.submitter().submit_and_wait(0);
                }
                if u.uring.completion().is_empty() {
                    return false;
                }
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

/// The registered fixed-file slots of one `io_uring` driver.
///
/// A slot is live from its registration until every [`FixedFd`] handle naming it,
/// including the clones held by operations still known to the kernel, is gone. Only
/// then is it retired, and the driver unregisters it at its next turn: a queued
/// submission entry naming the slot can therefore never be resolved by the kernel
/// against a socket registered there later.
#[derive(Default)]
pub(crate) struct FixedTable {
    live: RefCell<Vec<bool>>,
    retired: RefCell<Vec<(u32, Option<fn(u32)>)>>,
}

impl FixedTable {
    fn claim(&self, slot: u32) -> bool {
        let mut live = self.live.borrow_mut();
        let index = slot as usize;
        if live.len() <= index {
            live.resize(index + 1, false);
        }
        let claimed = !live[index];
        live[index] = true;
        claimed
    }

    fn release(&self, slot: u32) {
        if let Some(live) = self.live.borrow_mut().get_mut(slot as usize) {
            *live = false;
        }
    }

    /// The next slot whose last holder is gone, with its owner's release hook.
    pub(crate) fn next_retired(&self) -> Option<(u32, Option<fn(u32)>)> {
        self.retired.borrow_mut().pop()
    }

    /// Whether any slot was registered and not yet cleared.
    pub(crate) fn any_registered(&self) -> bool {
        self.live.borrow().iter().any(|live| *live)
    }

    /// Mark `slot` free again once its table entry has been cleared.
    pub(crate) fn unregistered(&self, slot: u32) {
        self.release(slot);
    }
}

struct FixedSlot {
    slot: u32,
    fd: RawFd,
    release: Option<fn(u32)>,
    table: Rc<FixedTable>,
}

impl Drop for FixedSlot {
    fn drop(&mut self) {
        // No syscall here: this can run inside the driver's completion loop, or after
        // the runtime is gone. The driver clears the entry at its next turn.
        self.table
            .retired
            .borrow_mut()
            .push((self.slot, self.release));
    }
}

/// Handle for one registered file descriptor slot in the current core's `io_uring`
/// fixed-file table. Operations naming the slot hold a clone, so the slot stays
/// registered to this descriptor until the last of them has completed.
pub struct FixedFd(Rc<FixedSlot>);

impl FixedFd {
    /// Install `fd` into fixed-file table slot `slot`. Fails with
    /// [`io::ErrorKind::ResourceBusy`] while an earlier registration of `slot` is
    /// still held.
    ///
    /// `fd` must stay open while a [`write_fixed`] or [`writev_fixed`] is awaited:
    /// one that has to wait for a half-closed peer goes on with `fd` itself.
    pub fn register(slot: u32, fd: RawFd) -> io::Result<Self> {
        Self::register_inner(slot, fd, None)
    }

    /// Like [`register`](Self::register); `release` is called with `slot` once the
    /// slot has been unregistered, so a caller-owned pool can hand it out again.
    /// It runs inside the driver and must only touch thread-local state.
    pub fn register_pooled(slot: u32, fd: RawFd, release: fn(u32)) -> io::Result<Self> {
        Self::register_inner(slot, fd, Some(release))
    }

    fn register_inner(slot: u32, fd: RawFd, release: Option<fn(u32)>) -> io::Result<Self> {
        let fds = [fd];
        let table = CURRENT.with(|inner| match inner {
            Inner::Uring(u) => {
                let u = unsafe { &mut *u.get() };
                let table = Rc::clone(&u.fixed);
                if !table.claim(slot) {
                    return Err(io::Error::new(
                        io::ErrorKind::ResourceBusy,
                        "fixed-file slot is still registered",
                    ));
                }
                if let Err(error) = u.uring.submitter().register_files_update(slot, &fds) {
                    table.release(slot);
                    return Err(error);
                }
                Ok(table)
            }
            #[cfg(feature = "legacy")]
            Inner::Legacy(_) => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "fixed files require the io_uring driver",
            )),
        })?;
        Ok(Self(Rc::new(FixedSlot {
            slot,
            fd,
            release,
            table,
        })))
    }

    /// Return the fixed-file table index for `io_uring::types::Fixed(slot)`.
    #[inline]
    pub fn slot(&self) -> u32 {
        self.0.slot
    }

    #[inline]
    pub(crate) fn raw_fd(&self) -> RawFd {
        self.0.fd
    }

    #[inline]
    fn share(&self) -> Self {
        Self(Rc::clone(&self.0))
    }
}

struct WriteFixed<T> {
    fixed: FixedFd,
    buf: T,
}

impl<T: crate::buf::IoBuf> OpAble for WriteFixed<T> {
    fn uring_op(&mut self) -> io_uring::squeue::Entry {
        // A send skips the file layer that a write goes through on its way to the socket.
        opcode::Send::new(
            types::Fixed(self.fixed.slot()),
            self.buf.read_ptr(),
            self.buf.bytes_init() as _,
        )
        .flags(libc::MSG_NOSIGNAL)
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

/// Submit an `IORING_OP_SEND` targeting a registered fixed-file table `slot`
/// (`IOSQE_FIXED_FILE`), avoiding kernel `fget`/`fdput` atomic refcount traffic.
/// Cancellation-safe: `Op<WriteFixed<T>>` retains `buf` and the slot inside the
/// driver slab until the kernel CQE completes even if the returned future is
/// dropped early.
pub async fn write_fixed<T: crate::buf::IoBuf>(
    fixed: &FixedFd,
    buf: T,
) -> crate::BufResult<usize, T> {
    match Op::submit_with(WriteFixed {
        fixed: fixed.share(),
        buf,
    }) {
        Ok(op) => {
            let complete = op.await;
            let res = complete.meta.result.map(|v| v.into_inner() as usize);
            if matches!(&res, Err(e) if e.kind() == io::ErrorKind::WouldBlock) {
                return wait_and_send_buf(
                    fixed.raw_fd(),
                    None,
                    Some(fixed.share()),
                    complete.data.buf,
                    None,
                )
                .await;
            }
            (res, complete.data.buf)
        }
        Err(err) => {
            // `Op::submit_with` only fails on legacy/non-uring drivers, where
            // `FixedFd::register` already fails; still return a clean error.
            unreachable!("write_fixed requires io_uring driver: {err}");
        }
    }
}

struct WritevFixed<T> {
    fixed: FixedFd,
    buf: T,
    // Heap-pinned msghdr so that even if `Op` is dropped mid-flight and moved
    // into `Lifecycle::Ignored`, the kernel's pointer to `msghdr` remains valid.
    msg: Box<libc::msghdr>,
}

impl<T: crate::buf::IoVecBuf> OpAble for WritevFixed<T> {
    fn uring_op(&mut self) -> io_uring::squeue::Entry {
        let count = self.buf.read_iovec_len().min(64);
        self.msg.msg_iov = self.buf.read_iovec_ptr().cast_mut();
        self.msg.msg_iovlen = count as _;
        opcode::SendMsg::new(
            types::Fixed(self.fixed.slot()),
            (&*self.msg) as *const libc::msghdr,
        )
        .flags(libc::MSG_NOSIGNAL as u32)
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
            "fixed-file writev requires the io_uring driver",
        ))
    }
}

/// Submit an `IORING_OP_SENDMSG` targeting a registered fixed-file table `slot`
/// (`IOSQE_FIXED_FILE`) with `MSG_NOSIGNAL`. Cancellation-safe: both `buf` and
/// the boxed `msghdr` stay owned by the driver slab until the kernel CQE completes.
pub async fn writev_fixed<T: crate::buf::IoVecBuf>(
    fixed: &FixedFd,
    buf: T,
) -> crate::BufResult<usize, T> {
    // SAFETY: an all-zero `libc::msghdr` is a valid empty C message header.
    let msg = Box::new(unsafe { std::mem::zeroed::<libc::msghdr>() });
    match Op::submit_with(WritevFixed {
        fixed: fixed.share(),
        buf,
        msg,
    }) {
        Ok(op) => {
            let complete = op.await;
            let res = complete.meta.result.map(|v| v.into_inner() as usize);
            if matches!(&res, Err(e) if e.kind() == io::ErrorKind::WouldBlock) {
                return wait_and_sendmsg_iov(
                    fixed.raw_fd(),
                    None,
                    Some(fixed.share()),
                    complete.data.buf,
                    None,
                )
                .await;
            }
            (res, complete.data.buf)
        }
        Err(err) => {
            unreachable!("writev_fixed requires io_uring driver: {err}");
        }
    }
}

/// Events indicating a socket is genuinely writable or terminated (excluding `POLLRDHUP`).
pub(crate) const WRITABLE_OR_ERROR_MASK: u32 =
    (libc::POLLOUT | libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) as u32;

struct PollEpollIn {
    ep: std::os::fd::OwnedFd,
    _shared: Option<crate::driver::shared_fd::SharedFd>,
    _fixed: Option<FixedFd>,
}

impl OpAble for PollEpollIn {
    fn uring_op(&mut self) -> io_uring::squeue::Entry {
        use std::os::fd::AsRawFd;
        opcode::PollAdd::new(types::Fd(self.ep.as_raw_fd()), libc::POLLIN as _).build()
    }

    #[cfg(any(feature = "legacy", feature = "poll-io"))]
    fn legacy_interest(&self) -> Option<(crate::driver::ready::Direction, usize)> {
        None
    }

    #[cfg(all(any(feature = "legacy", feature = "poll-io"), unix))]
    fn legacy_call(&mut self) -> io::Result<crate::driver::op::MaybeFd> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "epoll readiness wait requires the io_uring driver",
        ))
    }
}

/// Wait for genuine `EPOLLOUT | EPOLLERR | EPOLLHUP` (excluding `EPOLLRDHUP`)
/// on `fd` by watching a temporary `epoll` fd via `IORING_OP_POLL_ADD(POLLIN)`.
///
/// Linux `io_uring` unconditionally ORs `EPOLLRDHUP` (`IO_POLL_UNMASK`) into
/// poll masks, causing write polls and blocked `IORING_OP_SENDMSG`/`WRITEV`
/// operations on half-closed `O_NONBLOCK` sockets to wake immediately on peer
/// FIN and complete with `POLLRDHUP` or `-EAGAIN`.
async fn poll_writable_via_epoll(
    fd: RawFd,
    shared: Option<crate::driver::shared_fd::SharedFd>,
    fixed: Option<FixedFd>,
    cancel: Option<&crate::io::CancelHandle>,
) -> io::Result<()> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    if cancel.is_some_and(crate::io::CancelHandle::canceled) {
        return Err(crate::io::operation_canceled());
    }
    // SAFETY: `epoll_create1(EPOLL_CLOEXEC)` returns a fresh owned fd or -1.
    let ep_raw = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
    if ep_raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `ep_raw >= 0` is exclusively owned by this function.
    let ep = unsafe { OwnedFd::from_raw_fd(ep_raw) };
    let mut ev = libc::epoll_event {
        events: libc::EPOLLOUT as u32,
        u64: 0,
    };
    // SAFETY: `ep` is live and `ev` is initialized. `EPOLLOUT` implicitly tracks
    // `EPOLLERR | EPOLLHUP` and does NOT trigger on `EPOLLRDHUP`.
    if unsafe { libc::epoll_ctl(ep.as_raw_fd(), libc::EPOLL_CTL_ADD, fd, &mut ev) } < 0 {
        return Err(io::Error::last_os_error());
    }
    // `PollEpollIn` owns `ep` inside the `Op` so cancellation cannot close `ep`
    // before the kernel reaps the cancelled `POLL_ADD` CQE.
    let op = Op::submit_with(PollEpollIn {
        ep,
        _shared: shared,
        _fixed: fixed,
    })?;
    let _guard = cancel.map(|c| c.clone().associate_op(op.op_canceller()));
    let complete = op.await;
    if cancel.is_some_and(crate::io::CancelHandle::canceled) {
        return Err(crate::io::operation_canceled());
    }
    complete.meta.result.map(|_| ())
}

pub(crate) async fn poll_writable_via_epoll_shared(
    shared: crate::driver::shared_fd::SharedFd,
) -> io::Result<()> {
    let fd = shared.raw_fd();
    poll_writable_via_epoll(fd, Some(shared), None, None).await
}

async fn sleep_uring_timeout(
    duration: std::time::Duration,
    cancel: Option<&crate::io::CancelHandle>,
) -> io::Result<()> {
    if cancel.is_some_and(crate::io::CancelHandle::canceled) {
        return Err(crate::io::operation_canceled());
    }
    let ts = Box::new(
        types::Timespec::new()
            .sec(duration.as_secs())
            .nsec(duration.subsec_nanos()),
    );
    let op = Op::submit_with(PreciseTimeout { ts })?;
    let _guard = cancel.map(|c| c.clone().associate_op(op.op_canceller()));
    let _ = op.await;
    if cancel.is_some_and(crate::io::CancelHandle::canceled) {
        return Err(crate::io::operation_canceled());
    }
    Ok(())
}

/// Cold recovery path when an io_uring vectored socket write (`IORING_OP_SENDMSG` /
/// `IORING_OP_WRITEV`) completes with `EAGAIN` on an `O_NONBLOCK` socket whose peer
/// half-closed (`EPOLLRDHUP`). Waits for genuine `EPOLLOUT | EPOLLERR | EPOLLHUP`
/// via `epoll` (zero `io-wq` threads, zero spinning) and sends with `MSG_DONTWAIT`.
#[cold]
pub(crate) async fn wait_and_sendmsg_iov<T: crate::buf::IoVecBuf>(
    fd: RawFd,
    shared: Option<crate::driver::shared_fd::SharedFd>,
    fixed: Option<FixedFd>,
    buf: T,
    cancel: Option<&crate::io::CancelHandle>,
) -> crate::BufResult<usize, T> {
    const MAX_IOV: usize = 1024;
    let count = buf.read_iovec_len().min(MAX_IOV);
    if count == 0 {
        return (Ok(0), buf);
    }
    let mut spurious_eagain = 0u32;
    loop {
        match poll_writable_via_epoll(
            fd,
            shared.clone(),
            fixed.as_ref().map(FixedFd::share),
            cancel,
        )
        .await
        {
            Ok(()) => {}
            Err(err)
                if matches!(
                    err.raw_os_error(),
                    Some(libc::EMFILE | libc::ENFILE | libc::ENOMEM)
                ) =>
            {
                if let Err(cerr) =
                    sleep_uring_timeout(std::time::Duration::from_millis(2), cancel).await
                {
                    return (Err(cerr), buf);
                }
            }
            Err(err) if err.raw_os_error() == Some(libc::EPERM) => {
                return (Err(io::ErrorKind::WouldBlock.into()), buf);
            }
            Err(err) => return (Err(err), buf),
        }
        loop {
            // SAFETY: all-zero `libc::msghdr` is valid; `buf` owns `count` readable
            // descriptors for this synchronous nonblocking call.
            let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
            msg.msg_iov = buf.read_iovec_ptr().cast_mut();
            msg.msg_iovlen = count as _;
            let sent = unsafe { libc::sendmsg(fd, &msg, libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL) };
            if sent >= 0 {
                return (Ok(sent as usize), buf);
            }
            let err = io::Error::last_os_error();
            match err.kind() {
                io::ErrorKind::Interrupted => continue,
                io::ErrorKind::WouldBlock => {
                    spurious_eagain = spurious_eagain.saturating_add(1);
                    if spurious_eagain >= 2 {
                        if let Err(cerr) =
                            sleep_uring_timeout(std::time::Duration::from_millis(1), cancel).await
                        {
                            return (Err(cerr), buf);
                        }
                    }
                    break;
                }
                _ => return (Err(err), buf),
            }
        }
    }
}

/// Cold recovery path matching [`wait_and_sendmsg_iov`] for single-buffer socket writes.
#[cold]
pub(crate) async fn wait_and_send_buf<T: crate::buf::IoBuf>(
    fd: RawFd,
    shared: Option<crate::driver::shared_fd::SharedFd>,
    fixed: Option<FixedFd>,
    buf: T,
    cancel: Option<&crate::io::CancelHandle>,
) -> crate::BufResult<usize, T> {
    let len = buf.bytes_init();
    if len == 0 {
        return (Ok(0), buf);
    }
    let mut spurious_eagain = 0u32;
    loop {
        match poll_writable_via_epoll(
            fd,
            shared.clone(),
            fixed.as_ref().map(FixedFd::share),
            cancel,
        )
        .await
        {
            Ok(()) => {}
            Err(err)
                if matches!(
                    err.raw_os_error(),
                    Some(libc::EMFILE | libc::ENFILE | libc::ENOMEM)
                ) =>
            {
                if let Err(cerr) =
                    sleep_uring_timeout(std::time::Duration::from_millis(2), cancel).await
                {
                    return (Err(cerr), buf);
                }
            }
            Err(err) if err.raw_os_error() == Some(libc::EPERM) => {
                return (Err(io::ErrorKind::WouldBlock.into()), buf);
            }
            Err(err) => return (Err(err), buf),
        }
        loop {
            // SAFETY: `buf` owns `len` readable initialized bytes for this call.
            let sent = unsafe {
                libc::send(
                    fd,
                    buf.read_ptr().cast(),
                    len,
                    libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
                )
            };
            if sent >= 0 {
                return (Ok(sent as usize), buf);
            }
            let err = io::Error::last_os_error();
            match err.kind() {
                io::ErrorKind::Interrupted => continue,
                io::ErrorKind::WouldBlock => {
                    spurious_eagain = spurious_eagain.saturating_add(1);
                    if spurious_eagain >= 2 {
                        if let Err(cerr) =
                            sleep_uring_timeout(std::time::Duration::from_millis(1), cancel).await
                        {
                            return (Err(cerr), buf);
                        }
                    }
                    break;
                }
                _ => return (Err(err), buf),
            }
        }
    }
}

struct PollFdWrite {
    fd: RawFd,
}

impl OpAble for PollFdWrite {
    fn uring_op(&mut self) -> io_uring::squeue::Entry {
        opcode::PollAdd::new(types::Fd(self.fd), libc::POLLOUT as _).build()
    }

    #[cfg(any(feature = "legacy", feature = "poll-io"))]
    fn legacy_interest(&self) -> Option<(crate::driver::ready::Direction, usize)> {
        None
    }

    #[cfg(all(any(feature = "legacy", feature = "poll-io"), unix))]
    fn legacy_call(&mut self) -> io::Result<crate::driver::op::MaybeFd> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "poll_writable_fd requires the io_uring driver",
        ))
    }
}

/// Wait for `POLLOUT` readiness on a raw socket descriptor via `IORING_OP_POLL_ADD`.
/// Caller must ensure `fd` remains open while the returned future is awaited.
/// Falls back to an `epoll(EPOLLOUT)` wait if `io_uring` woke solely on `POLLRDHUP`.
pub async fn poll_writable_fd(fd: RawFd) -> io::Result<()> {
    let op = Op::submit_with(PollFdWrite { fd })?;
    let complete = op.await;
    match complete.meta.result {
        Ok(mask) if (mask.fd() & WRITABLE_OR_ERROR_MASK) != 0 => Ok(()),
        Ok(_) => poll_writable_via_epoll(fd, None, None, None).await,
        Err(err) => Err(err),
    }
}

/// High-resolution `IORING_OP_TIMEOUT` sleep that bypasses monoio's 1 ms
/// hashed timer wheel. Intended for sub-millisecond QUIC pacing and ACK
/// timers where 1 ms ceiling rounding stretches 100–500 µs waits to 1–2 ms.
struct PreciseTimeout {
    // Heap-pinned so that if the future is dropped while still in flight and
    // moved into `Lifecycle::Ignored`, the kernel's pointer to `Timespec` stays valid.
    ts: Box<types::Timespec>,
}

impl OpAble for PreciseTimeout {
    fn uring_op(&mut self) -> io_uring::squeue::Entry {
        opcode::Timeout::new(&*self.ts as *const types::Timespec).build()
    }

    #[cfg(any(feature = "legacy", feature = "poll-io"))]
    fn legacy_interest(&self) -> Option<(crate::driver::ready::Direction, usize)> {
        None
    }

    #[cfg(any(feature = "legacy", feature = "poll-io"))]
    fn legacy_call(&mut self) -> io::Result<crate::driver::op::MaybeFd> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "sleep_precise requires io_uring",
        ))
    }
}

/// Submit any queued SQEs on the current io_uring driver without parking.
/// A zero-cost no-op when the submission queue is already empty.
#[inline]
pub fn submit_if_pending() {
    if !CURRENT.is_set() {
        return;
    }
    CURRENT.with(|inner| match inner {
        Inner::Uring(u) => {
            let u = unsafe { &mut *u.get() };
            if !u.uring.submission().is_empty() {
                let _ = u.uring.submit();
            }
        }
        #[cfg(feature = "legacy")]
        Inner::Legacy(_) => {}
    });
}

/// Eagerly submitted `IORING_OP_TIMEOUT` sleep (nanosecond resolution, bypassing
/// monoio's 1 ms timer wheel). Submitting on construction prevents deadline
/// overshoot when a higher-priority `biased; select!` arm delays the first poll,
/// and the concrete type eliminates `Box<dyn Future>` allocation.
pub struct PreciseSleep {
    op: Option<Op<PreciseTimeout>>,
    fallback: Option<crate::time::Sleep>,
}

impl PreciseSleep {
    /// Arm a nanosecond-resolution `IORING_OP_TIMEOUT` immediately on the
    /// current io_uring driver (falling back to `monoio::time::sleep` if
    /// unavailable).
    pub fn new(duration: std::time::Duration) -> Self {
        if duration.is_zero() {
            return Self {
                op: None,
                fallback: None,
            };
        }
        let ts = Box::new(
            types::Timespec::new()
                .sec(duration.as_secs())
                .nsec(duration.subsec_nanos()),
        );
        match Op::submit_with(PreciseTimeout { ts }) {
            Ok(op) => Self {
                op: Some(op),
                fallback: None,
            },
            Err(_) => Self {
                op: None,
                fallback: Some(crate::time::sleep(duration)),
            },
        }
    }
}

impl std::future::Future for PreciseSleep {
    type Output = ();

    fn poll(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Self::Output> {
        // SAFETY: we only project to `op` or `fallback` without moving `self`.
        let this = unsafe { self.get_unchecked_mut() };
        if let Some(op) = this.op.as_mut() {
            // SAFETY: `op` is structurally pinned inside `self`.
            let op = unsafe { std::pin::Pin::new_unchecked(op) };
            match op.poll(cx) {
                std::task::Poll::Ready(_) => {
                    this.op = None;
                    std::task::Poll::Ready(())
                }
                std::task::Poll::Pending => std::task::Poll::Pending,
            }
        } else if let Some(fb) = this.fallback.as_mut() {
            // SAFETY: `fb` is structurally pinned inside `self`.
            let fb = unsafe { std::pin::Pin::new_unchecked(fb) };
            match fb.poll(cx) {
                std::task::Poll::Ready(()) => {
                    this.fallback = None;
                    std::task::Poll::Ready(())
                }
                std::task::Poll::Pending => std::task::Poll::Pending,
            }
        } else {
            std::task::Poll::Ready(())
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
            let mut recv_stream = RecvMultiStream::new(tcp_srv.as_raw_fd(), Rc::clone(&tcp_ring))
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
            let (wr, _) = write_fixed(&tcp_fixed, b"HTTP/1.1 200 OK\r\n\r\n".to_vec()).await;
            assert_eq!(wr.expect("write_fixed ok"), 19);
            let mut reply = [0u8; 19];
            use std::io::Read;
            tcp_cli.read_exact(&mut reply).unwrap();
            assert_eq!(&reply, b"HTTP/1.1 200 OK\r\n\r\n");
            drop(tcp_fixed);
        });
    }

    fn poll_once<F: std::future::Future>(fut: std::pin::Pin<&mut F>) -> bool {
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        fut.poll(&mut cx).is_pending()
    }

    fn timer_runtime() -> crate::Runtime<crate::time::TimeDriver<crate::IoUringDriver>> {
        crate::RuntimeBuilder::<crate::IoUringDriver>::new()
            .enable_timer()
            .build()
            .unwrap()
    }

    fn nonblocking_pair() -> (
        std::os::unix::net::UnixStream,
        std::os::unix::net::UnixStream,
    ) {
        let (ours, peer) = std::os::unix::net::UnixStream::pair().unwrap();
        ours.set_nonblocking(true).unwrap();
        peer.set_nonblocking(true).unwrap();
        (ours, peer)
    }

    // A write queued for one socket and dropped before the ring was entered must
    // never reach whichever socket is registered in the same slot afterwards.
    #[test]
    fn queued_write_fixed_never_reaches_slot_successor() {
        timer_runtime().block_on(async {
            register_fixed_files(4).expect("register_files_sparse");
            let (a, _a_peer) = nonblocking_pair();
            let (b, b_peer) = nonblocking_pair();
            let fixed_a = FixedFd::register(0, a.as_raw_fd()).unwrap();
            {
                let fut = write_fixed(&fixed_a, b"LEAK".to_vec());
                let mut fut = std::pin::pin!(fut);
                assert!(poll_once(fut.as_mut()), "the write must still be queued");
            }
            drop(fixed_a);
            // While the dropped write still names the slot, it cannot be taken.
            let early = FixedFd::register(0, b.as_raw_fd());
            assert!(matches!(&early, Err(e) if e.kind() == io::ErrorKind::ResourceBusy));
            crate::time::sleep(std::time::Duration::from_millis(20)).await;
            // After the write completed (to A) and the driver cleared the slot, the
            // successor really is registered there and still receives nothing.
            let fixed_b = FixedFd::register(0, b.as_raw_fd()).expect("slot cleared");
            crate::time::sleep(std::time::Duration::from_millis(20)).await;
            use std::io::Read;
            let mut buf = [0u8; 16];
            let got = (&b_peer).read(&mut buf);
            assert!(
                matches!(&got, Err(e) if e.kind() == std::io::ErrorKind::WouldBlock),
                "the successor's peer received {got:?}"
            );
            let mut a_buf = [0u8; 16];
            assert_eq!(
                (&_a_peer).read(&mut a_buf).unwrap(),
                4,
                "the write went to A"
            );
            drop(fixed_b);
        });
    }

    // A receive armed for one socket and dropped before the ring was entered must
    // not consume bytes meant for the socket registered in the same slot next.
    #[test]
    fn queued_recv_multi_fixed_does_not_consume_successor_bytes() {
        timer_runtime().block_on(async {
            register_fixed_files(4).expect("register_files_sparse");
            let ring = ProvidedBufRing::register(8, 4096, 7).expect("register buf_ring");
            let (a, _a_peer) = nonblocking_pair();
            let (b, b_peer) = nonblocking_pair();
            let fixed_a = FixedFd::register(0, a.as_raw_fd()).unwrap();
            drop(RecvMultiStream::new_fixed(&fixed_a, Rc::clone(&ring)).unwrap());
            drop(fixed_a);
            let early = FixedFd::register(0, b.as_raw_fd());
            assert!(matches!(&early, Err(e) if e.kind() == io::ErrorKind::ResourceBusy));
            crate::time::sleep(std::time::Duration::from_millis(20)).await;
            let fixed_b = FixedFd::register(0, b.as_raw_fd()).expect("slot cleared");
            use std::io::{Read, Write};
            (&b_peer).write_all(b"HELLO").unwrap();
            crate::time::sleep(std::time::Duration::from_millis(20)).await;
            let mut buf = [0u8; 16];
            let n = (&b).read(&mut buf).unwrap_or(0);
            assert_eq!(&buf[..n], b"HELLO", "the successor lost its own bytes");
            drop(fixed_b);
        });
    }

    thread_local! {
        static RELEASED: RefCell<Vec<u32>> = const { RefCell::new(Vec::new()) };
    }

    fn release_to_test_pool(slot: u32) {
        RELEASED.with(|r| r.borrow_mut().push(slot));
    }

    // Closing a connection must still close its socket promptly: the table entry
    // holds the file open, so it is cleared within one driver turn of the last
    // holder going away, and only then is the slot handed back.
    #[test]
    fn a_closed_slot_is_released_and_its_peer_sees_eof_within_one_turn() {
        timer_runtime().block_on(async {
            register_fixed_files(4).expect("register_files_sparse");
            let ring = ProvidedBufRing::register(8, 4096, 9).expect("register buf_ring");
            let (a, a_peer) = nonblocking_pair();
            let fixed = FixedFd::register_pooled(2, a.as_raw_fd(), release_to_test_pool).unwrap();
            let stream = RecvMultiStream::new_fixed(&fixed, Rc::clone(&ring)).unwrap();
            crate::time::sleep(std::time::Duration::from_millis(5)).await;
            drop(stream);
            drop(fixed);
            assert!(
                RELEASED.with(|r| r.borrow().is_empty()),
                "released too early"
            );
            drop(a);
            crate::time::sleep(std::time::Duration::from_millis(20)).await;
            assert_eq!(RELEASED.with(|r| r.borrow().clone()), vec![2]);
            use std::io::Read;
            let mut buf = [0u8; 4];
            assert_eq!(
                (&a_peer).read(&mut buf).unwrap(),
                0,
                "the peer must see EOF"
            );
            let (b, _b_peer) = nonblocking_pair();
            drop(FixedFd::register(2, b.as_raw_fd()).expect("the slot is free again"));
        });
    }

    #[test]
    fn a_handle_that_outlives_its_runtime_drops_without_panicking() {
        let (a, _peer) = nonblocking_pair();
        let fixed = timer_runtime().block_on(async {
            register_fixed_files(4).expect("register_files_sparse");
            FixedFd::register(1, a.as_raw_fd()).unwrap()
        });
        drop(fixed);
    }
}
