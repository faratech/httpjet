use std::cell::{Cell, RefCell};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::os::fd::{AsRawFd, BorrowedFd};
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};

use monoio::net::udp::UdpSocket;
use quinn_udp::{RecvMeta, Transmit, UdpSockRef, UdpSocketState};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, clap::ValueEnum)]
#[repr(u8)]
pub(crate) enum GsoSegments {
    #[default]
    #[value(name = "10")]
    Ten = 10,
    #[value(name = "20")]
    Twenty = 20,
    #[value(name = "32")]
    ThirtyTwo = 32,
    #[value(name = "48")]
    FortyEight = 48,
}

/// Maximum messages per sendmmsg call; GSO datagrams still count individually
/// against the connection's existing cooperative transmit budget.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, clap::ValueEnum)]
#[repr(u8)]
pub(crate) enum SendBatch {
    #[default]
    #[value(name = "1")]
    One = 1,
    #[value(name = "4")]
    Four = 4,
    #[value(name = "8")]
    Eight = 8,
    #[value(name = "16")]
    Sixteen = 16,
}

static CONFIGURED_SEND_BATCH: AtomicU8 = AtomicU8::new(1);
pub(crate) fn configure_send_batch(value: SendBatch) {
    CONFIGURED_SEND_BATCH.store(value as u8, Ordering::Relaxed);
}
fn configured_send_batch() -> SendBatch {
    match CONFIGURED_SEND_BATCH.load(Ordering::Relaxed) {
        4 => SendBatch::Four,
        8 => SendBatch::Eight,
        16 => SendBatch::Sixteen,
        _ => SendBatch::One,
    }
}

struct QueuedTransmit {
    destination: SocketAddr,
    ecn: Option<quinn_udp::EcnCodepoint>,
    segment_size: Option<usize>,
    src_ip: Option<IpAddr>,
    contents: Vec<u8>,
}
impl QueuedTransmit {
    fn borrowed(&self) -> Transmit<'_> {
        Transmit {
            destination: self.destination,
            ecn: self.ecn,
            contents: &self.contents,
            segment_size: self.segment_size,
            src_ip: self.src_ip,
        }
    }
}

/// Bounded endpoint-owned payloads. A buffer returns to the pool only after its
/// complete message was accepted or the scalar-equivalent error dropped it.
/// Nothing borrowed by sendmmsg survives that synchronous syscall.
struct SendQueue {
    pending: Vec<QueuedTransmit>,
    free: Vec<Vec<u8>>,
    limit: usize,
}
impl SendQueue {
    fn new(limit: usize) -> Self {
        Self {
            pending: Vec::with_capacity(limit),
            free: (0..limit)
                .map(|_| Vec::with_capacity(super::MAX_DATAGRAM))
                .collect(),
            limit,
        }
    }
    fn enqueue(&mut self, transmit: quinn_proto::Transmit, buffer: &mut Vec<u8>) {
        // Callers check `batch_has_room` first, so a reserved buffer is always free.
        let mut replacement = self
            .free
            .pop()
            .unwrap_or_else(|| Vec::with_capacity(super::MAX_DATAGRAM));
        replacement.clear();
        std::mem::swap(buffer, &mut replacement);
        replacement.truncate(transmit.size);
        self.pending.push(QueuedTransmit {
            destination: transmit.destination,
            ecn: transmit
                .ecn
                .and_then(|e| quinn_udp::EcnCodepoint::from_bits(e as u8)),
            segment_size: transmit.segment_size,
            src_ip: transmit.src_ip,
            contents: replacement,
        });
    }
    fn consume(&mut self, count: usize) {
        for mut transmit in self.pending.drain(..count) {
            transmit.contents.clear();
            self.free.push(transmit.contents);
        }
    }
    fn flush_with(&mut self, mut send: impl FnMut(&[QueuedTransmit]) -> io::Result<usize>) -> bool {
        // Every successful iteration consumes at least one message, so this is
        // bounded by the fixed queue capacity even for repeated short sends.
        while !self.pending.is_empty() {
            match send(&self.pending) {
                Ok(count) if count > 0 && count <= self.pending.len() => self.consume(count),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => return false,
                Ok(_) => return false,
                // Like the existing scalar adapter, a permanent UDP send error
                // drops this one transmit. QUIC's loss recovery retains authority.
                Err(_) => self.consume(1),
            }
        }
        true
    }
}

static CONFIGURED_SEGMENTS: AtomicU8 = AtomicU8::new(GsoSegments::Ten as u8);

/// Startup only. Each UDP driver snapshots this once at construction; packet
/// transmission reads no configuration atomic and existing drivers never change.
pub(crate) fn configure_gso_segments(value: GsoSegments) {
    CONFIGURED_SEGMENTS.store(value as u8, Ordering::Relaxed);
}

fn configured_segments() -> GsoSegments {
    match CONFIGURED_SEGMENTS.load(Ordering::Relaxed) {
        20 => GsoSegments::Twenty,
        32 => GsoSegments::ThirtyTwo,
        48 => GsoSegments::FortyEight,
        _ => GsoSegments::Ten,
    }
}

pub(super) fn segment_cap(kernel_limit: usize, requested: GsoSegments, remaining: usize) -> usize {
    kernel_limit.max(1).min(requested as usize).min(remaining)
}

/// The sockets of one SO_REUSEPORT group among which the kernel picks by connection ID
/// (`attach_quic_dcid_reuseport_cbpf`), one clone per worker.
///
/// UDP_GRO merges the packets of one client socket before that pick, so a client that runs
/// several connections over one socket can get packets of two workers merged, and all of
/// them delivered to the first one's worker. Such a client is rare and merging makes
/// ordinary uploads much cheaper, so the group merges until it sees the first mixed batch.
#[derive(Clone)]
pub(super) struct Steering {
    workers: u8,
    mixed: Arc<AtomicBool>,
}

impl Steering {
    /// `workers` as passed to the kernel program, which takes 2 to 255.
    pub(super) fn new(workers: usize) -> Option<Self> {
        Some(Self {
            workers: u8::try_from(workers).ok().filter(|workers| *workers > 1)?,
            mixed: Arc::new(AtomicBool::new(false)),
        })
    }

    /// The worker the kernel program picks for a packet; `None` when it goes by flow hash.
    fn worker_of(&self, packet: &[u8]) -> Option<u8> {
        let id = match packet {
            [first, id, ..] if first & 0x80 == 0 => id,
            [_, _, _, _, _, len, id, ..] if *len > 0 => id,
            _ => return None,
        };
        Some(id % self.workers)
    }

    fn is_mixed(&self, message: &[u8], stride: usize) -> bool {
        let mut owners = message.chunks(stride).map(|packet| self.worker_of(packet));
        let first = owners.next().flatten();
        owners.any(|owner| owner != first)
    }
}

pub(super) struct IoUringDatagram {
    socket: UdpSocket,
    /// `Some` while this socket still merges receives.
    merging: RefCell<Option<Steering>>,
    state: UdpSocketState,
    segment_limit: GsoSegments,
    send_queue: Option<RefCell<SendQueue>>,
    send_blocked: Cell<bool>,
    fixed_fd: Option<monoio::buf_ring::FixedFd>,
    #[cfg(test)]
    force_batch_would_block: Cell<bool>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum SendOutcome {
    Sent,
    Dropped,
    Unavailable,
}

impl IoUringDatagram {
    pub(super) fn new(socket: UdpSocket, steering: Option<Steering>) -> io::Result<Self> {
        // SAFETY: the owned socket outlives the temporary borrowed descriptor.
        let fd = unsafe { BorrowedFd::borrow_raw(socket.as_raw_fd()) };
        let state = UdpSocketState::new(UdpSockRef::from(&fd))?;
        let fixed_fd =
            if std::env::var_os("HJ_H3_FIXED_FD").as_deref() == Some(std::ffi::OsStr::new("0")) {
                None
            } else {
                let _ = monoio::buf_ring::register_fixed_files(16);
                monoio::buf_ring::FixedFd::register(0, socket.as_raw_fd()).ok()
            };
        Ok(Self {
            socket,
            merging: RefCell::new(steering),
            state,
            segment_limit: configured_segments(),
            send_queue: match configured_send_batch() {
                SendBatch::One => None,
                batch => Some(RefCell::new(SendQueue::new(batch as usize))),
            },
            send_blocked: Cell::new(false),
            fixed_fd,
            #[cfg(test)]
            force_batch_would_block: Cell::new(false),
        })
    }

    #[cfg(test)]
    pub(super) fn from_parts_with_limit(
        socket: UdpSocket,
        state: UdpSocketState,
        segment_limit: GsoSegments,
        send_batch: SendBatch,
    ) -> Self {
        Self {
            socket,
            merging: RefCell::new(None),
            state,
            segment_limit,
            send_queue: match send_batch {
                SendBatch::One => None,
                batch => Some(RefCell::new(SendQueue::new(batch as usize))),
            },
            send_blocked: Cell::new(false),
            fixed_fd: None,
            #[cfg(test)]
            force_batch_would_block: Cell::new(false),
        }
    }

    /// Stop merging receives once any worker of the group received a mixed batch. The
    /// packets already delivered to the wrong worker are lost, and QUIC sends them again.
    pub(super) fn watch_merged(&self, message: &[u8], stride: usize) {
        let mut merging = self.merging.borrow_mut();
        let Some(steering) = merging.as_ref() else {
            return;
        };
        if stride < message.len() && steering.is_mixed(message, stride) {
            let known = steering.mixed.swap(true, Ordering::Relaxed);
            if !known {
                tracing::info!(
                    "one client socket carries HTTP/3 connections of several workers: receive merging is off for this listener"
                );
            }
        }
        if steering.mixed.load(Ordering::Relaxed) {
            let off: libc::c_int = 0;
            // SAFETY: `self.socket` owns the descriptor, and `off` outlives the call.
            unsafe {
                libc::setsockopt(
                    self.socket.as_raw_fd(),
                    libc::SOL_UDP,
                    libc::UDP_GRO,
                    std::ptr::from_ref(&off).cast(),
                    std::mem::size_of_val(&off) as libc::socklen_t,
                );
            }
            *merging = None;
        }
    }

    #[inline]
    pub(super) fn batch_enabled(&self) -> bool {
        self.send_queue.is_some()
    }
    pub(super) fn send_blocked(&self) -> bool {
        self.send_blocked.get()
    }
    pub(super) fn has_pending_sends(&self) -> bool {
        self.send_queue
            .as_ref()
            .is_some_and(|queue| !queue.borrow().pending.is_empty())
    }
    pub(super) fn batch_has_room(&self) -> bool {
        self.send_queue.as_ref().is_some_and(|queue| {
            let queue = queue.borrow();
            queue.pending.len() < queue.limit
        })
    }
    /// Only called after `batch_has_room`, which is false without a configured queue.
    pub(super) fn queue_transmit(&self, transmit: quinn_proto::Transmit, buffer: &mut Vec<u8>) {
        if let Some(queue) = &self.send_queue {
            queue.borrow_mut().enqueue(transmit, buffer);
        }
    }
    /// Attempt the queued prefix once per progress step. On EAGAIN the endpoint
    /// selects writability alongside RX and deadlines, retaining every payload.
    pub(super) fn flush_pending(&self) -> bool {
        let Some(queue) = &self.send_queue else {
            return true;
        };
        if self.send_blocked.get() {
            return false;
        }
        // SAFETY: `self.socket` owns the descriptor and outlives this borrow, which
        // ends with the synchronous flush below.
        let fd = unsafe { BorrowedFd::borrow_raw(self.socket.as_raw_fd()) };
        let empty = queue.borrow_mut().flush_with(|pending| {
            #[cfg(test)]
            if self.force_batch_would_block.replace(false) {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            const MAX_QUEUE_BATCH: usize = SendBatch::Sixteen as usize;
            let count = pending.len().min(MAX_QUEUE_BATCH);
            if count == 0 {
                return Ok(0);
            }
            let mut transmits =
                [const { std::mem::MaybeUninit::<Transmit<'_>>::uninit() }; MAX_QUEUE_BATCH];
            let mut written = 0usize;
            for item in pending.iter().take(count) {
                if let Some(slot) = transmits.get_mut(written) {
                    slot.write(item.borrowed());
                    written += 1;
                }
            }
            // SAFETY: `transmits[..written]` were all initialized above, and `Transmit`
            // contains no drop glue requiring cleanup beyond this borrowed slice.
            let slice: &[Transmit<'_>] = unsafe {
                std::slice::from_raw_parts(transmits.as_ptr().cast::<Transmit<'_>>(), written)
            };
            self.state.try_send_batch(UdpSockRef::from(&fd), slice)
        });
        self.send_blocked.set(!empty);
        empty
    }
    #[cfg(test)]
    pub(super) fn defer_next_batch_for_test(&self) {
        self.force_batch_would_block.set(true);
    }
    #[cfg(test)]
    pub(super) fn pending_send_count(&self) -> usize {
        self.send_queue
            .as_ref()
            .map_or(0, |queue| queue.borrow().pending.len())
    }

    pub(super) async fn writable(&self) -> io::Result<()> {
        self.socket.writable(false).await?;
        self.send_blocked.set(false);
        Ok(())
    }

    #[inline]
    pub(super) fn transmit_segment_cap(&self, remaining: usize) -> usize {
        // Kernel capability remains dynamic: an EIO/EINVAL send can lower it to
        // one. Never cache that capability alongside the startup configuration.
        segment_cap(self.state.max_gso_segments(), self.segment_limit, remaining)
    }

    #[inline]
    pub(super) fn recv(
        &self,
        buffers: &mut [std::io::IoSliceMut<'_>],
        metadata: &mut [RecvMeta],
    ) -> io::Result<usize> {
        // SAFETY: the owned socket outlives the temporary borrowed descriptor.
        let fd = unsafe { BorrowedFd::borrow_raw(self.socket.as_raw_fd()) };
        self.state.recv(UdpSockRef::from(&fd), buffers, metadata)
    }

    pub(super) async fn send(&self, transmit: &Transmit<'_>) -> SendOutcome {
        loop {
            // SAFETY: the owned socket outlives the temporary borrowed descriptor.
            let fd = unsafe { BorrowedFd::borrow_raw(self.socket.as_raw_fd()) };
            match self.state.try_send(UdpSockRef::from(&fd), transmit) {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    if self.socket.writable(false).await.is_err() {
                        return SendOutcome::Unavailable;
                    }
                }
                Ok(()) => return SendOutcome::Sent,
                Err(_) => return SendOutcome::Dropped,
            }
        }
    }

    pub(super) async fn readable(&self) -> io::Result<()> {
        self.socket.readable(false).await
    }

    /// Attempt to register a per-core `IORING_REGISTER_PBUF_RING` and arm
    /// `IORING_OP_RECVMSG_MULTI` on this UDP socket. Returns `None` if disabled
    /// via `HJ_H3_PBUF_RING=0` or unsupported by the running kernel, allowing
    /// seamless fallback to `PollAdd` + `recvmmsg`.
    pub(super) fn try_open_recvmsg_multi(
        &self,
    ) -> Option<(
        Rc<monoio::buf_ring::ProvidedBufRing>,
        monoio::buf_ring::RecvMsgMultiStream,
    )> {
        if std::env::var_os("HJ_H3_PBUF_RING").as_deref() == Some(std::ffi::OsStr::new("0")) {
            return None;
        }
        // A 64 KiB UDP_GRO super-packet, and one page for what the kernel writes in
        // front of it (its header, the peer address and the control data, 272 bytes).
        // 256 slots (17 MiB per H3 worker) keep 96-conn bursts from exhausting the
        // ring and triggering ENOBUFS multishot termination.
        const SLOT: usize = 65_536 + 4096;
        // Pre-touch the common single-datagram path in each slot. Large
        // GRO receives can fault in their remaining pages on first use.
        let hot_bytes = if crate::memtrim::full_transport_reserve() {
            SLOT
        } else {
            4096
        };
        let ring =
            monoio::buf_ring::ProvidedBufRing::register_prefault(256, SLOT, 1, hot_bytes).ok()?;
        let stream = self.open_recvmsg_multi_on(&ring)?;
        Some((ring, stream))
    }

    fn open_recvmsg_multi_on(
        &self,
        ring: &Rc<monoio::buf_ring::ProvidedBufRing>,
    ) -> Option<monoio::buf_ring::RecvMsgMultiStream> {
        let name_len = std::mem::size_of::<libc::sockaddr_storage>() as u32;
        if let Some(ref fixed) = self.fixed_fd
            && let Ok(stream) = monoio::buf_ring::RecvMsgMultiStream::new_fixed(
                fixed,
                Rc::clone(ring),
                name_len,
                128,
            )
        {
            return Some(stream);
        }
        monoio::buf_ring::RecvMsgMultiStream::new(
            self.socket.as_raw_fd(),
            Rc::clone(ring),
            name_len,
            128,
        )
        .ok()
    }

    /// Re-arm `IORING_OP_RECVMSG_MULTI` against an already-registered buffer ring.
    pub(super) fn rearm_recvmsg_multi(
        &self,
        ring: &Rc<monoio::buf_ring::ProvidedBufRing>,
    ) -> Option<monoio::buf_ring::RecvMsgMultiStream> {
        self.open_recvmsg_multi_on(ring)
    }
}

/// Parsed metadata and payload slice from one `IORING_OP_RECVMSG_MULTI` completion.
pub(super) struct ParsedRecvMsg<'a> {
    pub(super) addr: SocketAddr,
    pub(super) dst_ip: Option<IpAddr>,
    pub(super) ecn: Option<quinn_proto::EcnCodepoint>,
    pub(super) stride: usize,
    pub(super) payload: &'a [u8],
}

/// Parse peer sockaddr, `IP_PKTINFO`/`IPV6_PKTINFO`, ECN, and `UDP_GRO` stride
/// out of a `RecvMsgMulti` completion buffer.
pub(super) fn parse_recvmsg_multi<'a>(
    buf: &'a [u8],
    msghdr: &libc::msghdr,
) -> Option<ParsedRecvMsg<'a>> {
    let out = io_uring::types::RecvMsgOut::parse(buf, msghdr).ok()?;
    let name = out.name_data();
    let addr = parse_sockaddr(name)?;
    let payload_slice = out.payload_data();
    let payload_off = payload_slice.as_ptr() as usize - buf.as_ptr() as usize;
    let payload = buf.get(payload_off..payload_off + payload_slice.len())?;
    let mut dst_ip: Option<IpAddr> = None;
    let mut ecn: Option<quinn_proto::EcnCodepoint> = None;
    let mut stride: usize = payload.len();

    // Walk packed Linux cmsghdrs inside `out.control_data()`.
    let ctrl = out.control_data();
    let hdr_len = std::mem::size_of::<libc::cmsghdr>();
    let align = std::mem::size_of::<usize>();
    let align_up = |n: usize| (n + align - 1) & !(align - 1);
    let mut off = 0usize;
    while off + hdr_len <= ctrl.len() {
        // SAFETY: `ctrl[off..off + hdr_len]` is a valid initialized byte slice.
        let chdr: libc::cmsghdr =
            unsafe { std::ptr::read_unaligned(ctrl.as_ptr().add(off).cast::<libc::cmsghdr>()) };
        let cmsg_len = chdr.cmsg_len as usize;
        if cmsg_len < hdr_len || off + cmsg_len > ctrl.len() {
            break;
        }
        let data = &ctrl[off + hdr_len..off + cmsg_len];
        match (chdr.cmsg_level, chdr.cmsg_type) {
            (libc::IPPROTO_IP, libc::IP_PKTINFO)
                if data.len() >= std::mem::size_of::<libc::in_pktinfo>() =>
            {
                // SAFETY: length verified above.
                let info: libc::in_pktinfo =
                    unsafe { std::ptr::read_unaligned(data.as_ptr().cast()) };
                dst_ip = Some(IpAddr::V4(Ipv4Addr::from(u32::from_be(
                    info.ipi_addr.s_addr,
                ))));
            }
            (libc::IPPROTO_IPV6, libc::IPV6_PKTINFO)
                if data.len() >= std::mem::size_of::<libc::in6_pktinfo>() =>
            {
                // SAFETY: length verified above.
                let info: libc::in6_pktinfo =
                    unsafe { std::ptr::read_unaligned(data.as_ptr().cast()) };
                dst_ip = Some(IpAddr::V6(Ipv6Addr::from(info.ipi6_addr.s6_addr)));
            }
            (libc::IPPROTO_IP, libc::IP_TOS) if !data.is_empty() => {
                ecn = quinn_proto::EcnCodepoint::from_bits(data[0] & 0x03);
            }
            (libc::IPPROTO_IPV6, libc::IPV6_TCLASS) if data.len() >= 4 => {
                let tc = i32::from_ne_bytes([data[0], data[1], data[2], data[3]]);
                ecn = quinn_proto::EcnCodepoint::from_bits((tc & 0x03) as u8);
            }
            (libc::SOL_UDP, libc::UDP_GRO) if data.len() >= 2 => {
                let gso = u16::from_ne_bytes([data[0], data[1]]) as usize;
                if gso > 0 {
                    stride = gso;
                }
            }
            _ => {}
        }
        let step = align_up(cmsg_len);
        if step == 0 {
            break;
        }
        off = off.saturating_add(step);
    }

    Some(ParsedRecvMsg {
        addr,
        dst_ip,
        ecn,
        stride,
        payload,
    })
}

fn parse_sockaddr(bytes: &[u8]) -> Option<SocketAddr> {
    if bytes.len() < 2 {
        return None;
    }
    let family = u16::from_ne_bytes([bytes[0], bytes[1]]) as libc::c_int;
    match family {
        libc::AF_INET if bytes.len() >= std::mem::size_of::<libc::sockaddr_in>() => {
            // SAFETY: length checked above.
            let sin: libc::sockaddr_in =
                unsafe { std::ptr::read_unaligned(bytes.as_ptr().cast::<libc::sockaddr_in>()) };
            let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
            let port = u16::from_be(sin.sin_port);
            Some(SocketAddr::V4(SocketAddrV4::new(ip, port)))
        }
        libc::AF_INET6 if bytes.len() >= std::mem::size_of::<libc::sockaddr_in6>() => {
            // SAFETY: length checked above.
            let sin6: libc::sockaddr_in6 =
                unsafe { std::ptr::read_unaligned(bytes.as_ptr().cast::<libc::sockaddr_in6>()) };
            let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
            let port = u16::from_be(sin6.sin6_port);
            Some(SocketAddr::V6(SocketAddrV6::new(
                ip,
                port,
                sin6.sin6_flowinfo,
                sin6.sin6_scope_id,
            )))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn on_uring<T>(run: impl AsyncFnOnce() -> T) -> T {
        monoio::RuntimeBuilder::<monoio::IoUringDriver>::new()
            .enable_timer()
            .build()
            .unwrap()
            .block_on(run())
    }

    fn set_udp_option(socket: &std::net::UdpSocket, name: libc::c_int, value: libc::c_int) {
        // SAFETY: a live descriptor and a c_int that outlives the call.
        let result = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::SOL_UDP,
                name,
                std::ptr::from_ref(&value).cast(),
                std::mem::size_of_val(&value) as libc::socklen_t,
            )
        };
        assert_eq!(result, 0, "{}", io::Error::last_os_error());
    }

    /// #1499: the largest train of full-size packets must fit one receive buffer with the
    /// kernel's own header, address and control data in front of it.
    #[test]
    fn a_full_merged_receive_keeps_its_last_packet() {
        let server = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        server.set_nonblocking(true).unwrap();
        let address = server.local_addr().unwrap();
        let client = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        for packet in [1452usize, 1200] {
            let train: Vec<u8> = (0..65_507 / packet * packet).map(|i| i as u8).collect();
            set_udp_option(&client, libc::UDP_SEGMENT, packet as libc::c_int);
            let server = server.try_clone().unwrap();
            let client = client.try_clone().unwrap();
            on_uring(async move || {
                let udp = IoUringDatagram::new(UdpSocket::from_std(server).unwrap(), None).unwrap();
                let (_ring, mut stream) = udp.try_open_recvmsg_multi().unwrap();
                client.send_to(&train, address).unwrap();
                let received =
                    monoio::time::timeout(std::time::Duration::from_secs(5), stream.next_msg())
                        .await
                        .unwrap()
                        .unwrap()
                        .unwrap();
                let parsed = parse_recvmsg_multi(&received, stream.msghdr()).unwrap();
                assert_eq!(parsed.stride, packet);
                assert_eq!(parsed.payload.len(), train.len());
                assert!(parsed.payload == train);
            });
        }
    }

    /// #1498: receive merging runs before the kernel picks a worker, so packets of two
    /// connections on one client socket can all reach the first one's worker.
    #[test]
    fn a_batch_of_two_workers_ends_merging_for_the_whole_group() {
        let short = |worker: u8| vec![0x40, worker, 1, 2, 3, 4, 5, 6];
        let long = |id: u8| vec![0xc0, 0, 0, 0, 1, 8, id, 9];
        let steering = Steering::new(2).unwrap();
        for (batch, mixed) in [
            ([short(0), short(0), short(2)].concat(), false),
            ([short(1), long(3), long(1)].concat(), false),
            ([short(1), short(1), short(0)].concat(), true),
            ([long(4), long(5)].concat(), true),
        ] {
            assert_eq!(steering.is_mixed(&batch, 8), mixed, "{batch:?}");
        }
        assert!(Steering::new(1).is_none());

        on_uring(async move || {
            let open = || {
                let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
                socket.set_nonblocking(true).unwrap();
                let watched = socket.try_clone().unwrap();
                let udp = IoUringDatagram::new(
                    UdpSocket::from_std(socket).unwrap(),
                    Some(steering.clone()),
                );
                (udp.unwrap(), watched)
            };
            let merges = |socket: &std::net::UdpSocket| {
                let mut value: libc::c_int = -1;
                let mut len = std::mem::size_of_val(&value) as libc::socklen_t;
                // SAFETY: a live descriptor, and out-parameters of the sizes given.
                let result = unsafe {
                    libc::getsockopt(
                        socket.as_raw_fd(),
                        libc::SOL_UDP,
                        libc::UDP_GRO,
                        std::ptr::from_mut(&mut value).cast(),
                        &mut len,
                    )
                };
                assert_eq!(result, 0);
                value == 1
            };
            let ((first, first_fd), (second, second_fd)) = (open(), open());
            let own = [short(1), short(1)].concat();
            first.watch_merged(&own, 8);
            assert!(merges(&first_fd) && merges(&second_fd));
            first.watch_merged(&[short(1), short(0)].concat(), 8);
            assert!(!merges(&first_fd));
            second.watch_merged(&short(1), 8);
            assert!(!merges(&second_fd));
        });
    }

    #[test]
    fn requested_cap_and_remaining_flush_budget_both_bound_gso() {
        for requested in [GsoSegments::Ten, GsoSegments::Twenty] {
            for kernel in [0, 1, 8, 16, 64] {
                for remaining in 0..=20 {
                    let cap = segment_cap(kernel, requested, remaining);
                    assert!(cap <= remaining && cap <= requested as usize);
                    assert_eq!(cap, kernel.max(1).min(requested as usize).min(remaining));
                }
            }
        }
        assert_eq!(segment_cap(64, GsoSegments::Ten, 20), 10);
        assert_eq!(segment_cap(64, GsoSegments::Twenty, 20), 20);
        assert_eq!(segment_cap(64, GsoSegments::Twenty, 3), 3);
    }

    #[test]
    fn dynamic_kernel_fallback_overrides_either_requested_batch_size() {
        for requested in [GsoSegments::Ten, GsoSegments::Twenty] {
            assert!(segment_cap(64, requested, 20) > 1);
            assert_eq!(segment_cap(1, requested, 20), 1);
        }
    }
    fn enqueue_byte(queue: &mut SendQueue, byte: u8) -> *const u8 {
        let mut buffer = vec![byte; 32];
        let pointer = buffer.as_ptr();
        queue.enqueue(
            quinn_proto::Transmit {
                destination: "127.0.0.1:12345".parse().unwrap(),
                ecn: Some(quinn_proto::EcnCodepoint::Ect0),
                size: buffer.len(),
                segment_size: None,
                src_ip: Some("127.0.0.1".parse().unwrap()),
            },
            &mut buffer,
        );
        pointer
    }

    #[test]
    fn batch_short_send_then_would_block_retains_exact_tail_and_buffers() {
        let mut queue = SendQueue::new(4);
        let pointers: Vec<_> = (1..=4).map(|byte| enqueue_byte(&mut queue, byte)).collect();
        let mut calls = 0;
        assert!(!queue.flush_with(|pending| {
            calls += 1;
            if calls == 1 {
                assert_eq!(
                    pending.iter().map(|p| p.contents[0]).collect::<Vec<_>>(),
                    vec![1, 2, 3, 4]
                );
                Ok(2)
            } else {
                assert_eq!(
                    pending.iter().map(|p| p.contents[0]).collect::<Vec<_>>(),
                    vec![3, 4]
                );
                Err(io::ErrorKind::WouldBlock.into())
            }
        }));
        assert_eq!(queue.pending.len(), 2);
        assert_eq!(queue.pending[0].contents.as_ptr(), pointers[2]);
        assert_eq!(queue.pending[1].contents.as_ptr(), pointers[3]);
        assert_eq!(queue.free.len(), 2);
        assert!(queue.flush_with(|pending| {
            assert_eq!(
                pending[0].borrowed().src_ip,
                Some("127.0.0.1".parse().unwrap())
            );
            assert_eq!(
                pending[1].borrowed().ecn,
                Some(quinn_udp::EcnCodepoint::Ect0)
            );
            Ok(pending.len())
        }));
        assert_eq!(queue.free.len(), 4);
    }

    #[test]
    fn batch_permanent_error_drops_only_the_unaccepted_head() {
        let mut queue = SendQueue::new(4);
        for byte in 1..=3 {
            enqueue_byte(&mut queue, byte);
        }
        let mut heads = Vec::new();
        assert!(queue.flush_with(|pending| {
            heads.push(pending[0].contents[0]);
            if heads.len() == 1 {
                Err(io::ErrorKind::InvalidInput.into())
            } else {
                Ok(pending.len())
            }
        }));
        assert_eq!(heads, vec![1, 2]);
        assert!(queue.pending.is_empty());
        assert_eq!(queue.free.len(), 4);
    }

    #[test]
    fn batch_zero_progress_keeps_the_unaccepted_payload() {
        let mut queue = SendQueue::new(4);
        enqueue_byte(&mut queue, 9);
        assert!(!queue.flush_with(|_| Ok(0)));
        assert_eq!(queue.pending[0].contents[0], 9);
        assert_eq!(queue.free.len(), 3);
    }
}
