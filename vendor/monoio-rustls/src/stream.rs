use std::{
    cell::RefCell,
    io::{self, Read, Write},
    mem::MaybeUninit,
    ops::{Deref, DerefMut},
    rc::Rc,
};

use monoio::{
    buf::{IoBuf, IoBufMut, IoVecBuf, IoVecBufMut, RawBuf},
    io::{AsyncReadRent, AsyncWriteRent, AsyncWriteRentExt, Splitable},
    BufResult,
};
use rustls::{ClientConnection, ConnectionCommon, ServerConnection, SideData};

/// Bounded `IoBufMut` wrapper around rustls's `DeframerVecBuffer` backing `Vec<u8>`.
/// Reads directly from the socket into `vec[vec.len()..min(vec.capacity(), max_len)]`,
/// eliminating the intermediate 16 KiB `monoio_io_wrapper::ReadBuffer` and per-read `memcpy`.
struct DeframerIoBuf {
    vec: Vec<u8>,
    max_len: usize,
}

unsafe impl IoBufMut for DeframerIoBuf {
    fn write_ptr(&mut self) -> *mut u8 {
        // SAFETY: `self.vec.len() <= self.vec.capacity()`.
        unsafe { self.vec.as_mut_ptr().add(self.vec.len()) }
    }

    fn bytes_total(&mut self) -> usize {
        self.vec
            .capacity()
            .min(self.max_len)
            .saturating_sub(self.vec.len())
    }

    unsafe fn set_init(&mut self, pos: usize) {
        let new_len = self.vec.len() + pos;
        debug_assert!(new_len <= self.vec.capacity());
        debug_assert!(new_len <= self.max_len);
        self.vec.set_len(new_len);
    }
}

/// One rustls send batch in one write: accommodates a full 64 KiB payload plus
/// HTTP/1 or HTTP/2 framing and TLS record headers without growing.
const TLS_WRITE_BUFFER_IDLE: usize = 68 * 1024;
const TLS_WRITE_BUFFER_BURST: usize = 512 * 1024;
/// Idle-size write buffers kept warm per thread (see [`take_idle_box`]).
const IDLE_BUFFER_POOL_CAP: usize = 128;

thread_local! {
    static IDLE_BUFFERS: RefCell<Vec<Box<[MaybeUninit<u8>]>>> = const { RefCell::new(Vec::new()) };
    static RECORD_BATCHES: RefCell<Vec<OwnedRecordBatch>> = const { RefCell::new(Vec::new()) };
}

struct OwnedRecordBatch {
    records: Vec<Vec<u8>>,
    iovecs: Vec<libc::iovec>,
    start: usize,
}

impl OwnedRecordBatch {
    fn new() -> Self {
        Self {
            records: Vec::with_capacity(32),
            iovecs: Vec::with_capacity(32),
            start: 0,
        }
    }

    fn prepare_iovecs(&mut self) -> usize {
        self.iovecs.clear();
        self.start = 0;
        let mut total = 0usize;
        for rec in &self.records {
            total += rec.len();
            self.iovecs.push(libc::iovec {
                iov_base: rec.as_ptr() as *mut libc::c_void,
                iov_len: rec.len(),
            });
        }
        total
    }

    fn advance(&mut self, mut sent: usize) {
        while self.start < self.iovecs.len() && sent >= self.iovecs[self.start].iov_len {
            sent -= self.iovecs[self.start].iov_len;
            self.start += 1;
        }
        if sent > 0 && self.start < self.iovecs.len() {
            let iov = &mut self.iovecs[self.start];
            // SAFETY: `sent < iov.iov_len` and `iov_base` points into `self.records[self.start]`.
            iov.iov_base = unsafe { (iov.iov_base as *const u8).add(sent) as *mut libc::c_void };
            iov.iov_len -= sent;
        }
    }

    fn is_done(&self) -> bool {
        self.start >= self.iovecs.len()
    }
}

unsafe impl IoVecBuf for OwnedRecordBatch {
    fn read_iovec_ptr(&self) -> *const libc::iovec {
        if self.start >= self.iovecs.len() {
            self.iovecs.as_ptr()
        } else {
            // SAFETY: `self.start < self.iovecs.len()`.
            unsafe { self.iovecs.as_ptr().add(self.start) }
        }
    }

    fn read_iovec_len(&self) -> usize {
        self.iovecs.len().saturating_sub(self.start)
    }
}

fn take_record_batch() -> OwnedRecordBatch {
    RECORD_BATCHES
        .try_with(|pool| pool.borrow_mut().pop())
        .ok()
        .flatten()
        .unwrap_or_else(OwnedRecordBatch::new)
}

fn put_record_batch(mut batch: OwnedRecordBatch) {
    for rec in batch.records.drain(..) {
        rustls::recycle_tls_record_vec(rec);
    }
    batch.iovecs.clear();
    batch.start = 0;
    let _ = RECORD_BATCHES.try_with(move |pool| {
        let mut pool = pool.borrow_mut();
        if pool.len() < IDLE_BUFFER_POOL_CAP {
            pool.push(batch);
        }
    });
}

/// httpjet fork: a connection holds a write buffer only while it has ciphertext to send.
/// Idle origin connections are numerous (thousands of Cloudflare connections held open
/// between requests) and each used to keep a 64 KiB buffer; a flushed buffer now returns
/// to this thread's pool and the next write takes a warm one, so there is no allocation
/// or page fault per response.
fn take_idle_box() -> Box<[MaybeUninit<u8>]> {
    IDLE_BUFFERS
        .try_with(|pool| pool.borrow_mut().pop())
        .ok()
        .flatten()
        .unwrap_or_else(|| uninit_box(TLS_WRITE_BUFFER_IDLE))
}

fn put_idle_box(buf: Box<[MaybeUninit<u8>]>) {
    let _ = IDLE_BUFFERS.try_with(move |pool| {
        let mut pool = pool.borrow_mut();
        if pool.len() < IDLE_BUFFER_POOL_CAP {
            pool.push(buf);
        }
    });
}

#[cfg(any(target_arch = "aarch64", test))]
const H1_TLS_BATCH_LIMIT: usize = 64 * 1024;
#[cfg(any(target_arch = "aarch64", test))]
const H1_TLS_HEADROOM: usize = 4 * 1024;

#[cfg(any(target_arch = "aarch64", test))]
fn h1_write_crosses_batch_limit<T: IoVecBuf>(buffer: &T) -> bool {
    if buffer.read_iovec_len() != 2 {
        return false;
    }
    // SAFETY: the buffer owns the two readable descriptors it reported.
    let parts = unsafe { std::slice::from_raw_parts(buffer.read_iovec_ptr(), 2) };
    let total = parts[0].iov_len.saturating_add(parts[1].iov_len);
    total > H1_TLS_BATCH_LIMIT && total <= H1_TLS_BATCH_LIMIT + H1_TLS_HEADROOM
}

#[cfg(test)]
#[test]
fn h1_tls_headroom_bounds_the_complete_vectored_write() {
    for (head, body, expected) in [
        (512, H1_TLS_BATCH_LIMIT - 512, false),
        (512, H1_TLS_BATCH_LIMIT, true),
        (512, H1_TLS_BATCH_LIMIT + H1_TLS_HEADROOM - 512, true),
        (512, H1_TLS_BATCH_LIMIT + H1_TLS_HEADROOM, false),
    ] {
        let buffer = monoio::buf::VecBuf::from(vec![vec![0; head], vec![0; body]]);
        assert_eq!(h1_write_crosses_batch_limit(&buffer), expected);
    }
    let single = monoio::buf::VecBuf::from(vec![vec![0; H1_TLS_BATCH_LIMIT + 512]]);
    assert!(!h1_write_crosses_batch_limit(&single));
}

/// Convert rental metadata only for the synchronous rustls plaintext call.
/// Keep the small H1/H2 stack path and cover the native H2 flush's 64-slice
/// batch without allocating another descriptor vector. Larger batches retain
/// every slice: splitting their prefix could reduce TLS record aggregation
/// and add transport writes. No borrowed descriptor survives an I/O await.
fn write_plaintext_iovecs<W: Write, T: IoVecBuf>(writer: &mut W, buf: &T) -> io::Result<usize> {
    let ptr = buf.read_iovec_ptr();
    let count = buf.read_iovec_len();
    let slice = |index| {
        // SAFETY: IoVecBuf owns count readable descriptors and their initialized
        // bytes for this entire synchronous call. Empty libc iovecs may have a
        // null base, so do not turn those into a Rust slice from a null pointer.
        let iov = unsafe { &*ptr.add(index) };
        if iov.iov_len == 0 {
            io::IoSlice::new(&[])
        } else {
            io::IoSlice::new(unsafe {
                std::slice::from_raw_parts(iov.iov_base as *const u8, iov.iov_len)
            })
        }
    };
    if count <= 8 {
        let mut slices = [io::IoSlice::new(&[]); 8];
        for (index, slot) in slices.iter_mut().enumerate().take(count) {
            *slot = slice(index);
        }
        writer.write_vectored(&slices[..count])
    } else if count <= 64 {
        let mut slices = [io::IoSlice::new(&[]); 64];
        for (index, slot) in slices.iter_mut().enumerate().take(count) {
            *slot = slice(index);
        }
        writer.write_vectored(&slices[..count])
    } else {
        let slices: Vec<io::IoSlice<'_>> = (0..count).map(slice).collect();
        writer.write_vectored(&slices)
    }
}

#[derive(Debug)]
pub struct Stream<IO, C> {
    pub(crate) io: IO,
    pub(crate) session: C,
    read_in_flight: bool,
    w_buffer: WriteBuffer,
    /// httpjet fork: record framing of every ciphertext byte handed to rustls, kept
    /// until the first application read, so [`Stream::drain_received`] can tell whether
    /// rustls still holds a partial record (it has no public accessor for that).
    rx_records: Option<RecordBoundary>,
    #[cfg(target_arch = "aarch64")]
    h1_write_headroom: bool,
}

/// Tracks TLS record boundaries over a ciphertext byte stream.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct RecordBoundary {
    header: [u8; 5],
    header_len: usize,
    body_remaining: usize,
}

impl RecordBoundary {
    pub(crate) fn feed(&mut self, mut bytes: &[u8]) {
        while !bytes.is_empty() {
            if self.body_remaining > 0 {
                let take = self.body_remaining.min(bytes.len());
                self.body_remaining -= take;
                bytes = &bytes[take..];
                continue;
            }
            let take = (5 - self.header_len).min(bytes.len());
            self.header[self.header_len..self.header_len + take].copy_from_slice(&bytes[..take]);
            self.header_len += take;
            bytes = &bytes[take..];
            if self.header_len == 5 {
                self.body_remaining = u16::from_be_bytes([self.header[3], self.header[4]]) as usize;
                self.header_len = 0;
            }
        }
    }

    pub(crate) fn at_boundary(&self) -> bool {
        self.header_len == 0 && self.body_remaining == 0
    }
}

/// Read half of a TLS stream. Only the raw transport is split: the rustls
/// connection remains a single value behind a checked, single-threaded cell.
/// Every borrow of that connection is released before an I/O await.
pub struct ReadHalf<IO, C> {
    io: IO,
    session: Rc<RefCell<C>>,
    read_in_flight: bool,
}

/// Write half of a TLS stream. The write adapter buffer belongs exclusively
/// to this half; rustls state is shared with [`ReadHalf`] through `RefCell`.
pub struct WriteHalf<IO, C> {
    io: IO,
    session: Rc<RefCell<C>>,
    w_buffer: WriteBuffer,
}

impl<IO> Stream<IO, ServerConnection> {
    #[inline]
    pub fn alpn_protocol(&self) -> Option<Vec<u8>> {
        self.session.alpn_protocol().map(|s| s.to_vec())
    }
}

impl<IO> Stream<IO, ClientConnection> {
    #[inline]
    pub fn alpn_protocol(&self) -> Option<Vec<u8>> {
        self.session.alpn_protocol().map(|s| s.to_vec())
    }
}

impl<IO: Splitable, C> Splitable for Stream<IO, C> {
    type OwnedRead = ReadHalf<IO::OwnedRead, C>;
    type OwnedWrite = WriteHalf<IO::OwnedWrite, C>;

    fn into_split(self) -> (Self::OwnedRead, Self::OwnedWrite) {
        let (read_io, write_io) = self.io.into_split();
        let session = Rc::new(RefCell::new(self.session));
        (
            ReadHalf {
                io: read_io,
                session: Rc::clone(&session),
                read_in_flight: self.read_in_flight,
            },
            WriteHalf {
                io: write_io,
                session,
                w_buffer: self.w_buffer,
            },
        )
    }
}

impl<IO, C> Stream<IO, C> {
    pub fn new(io: IO, session: C) -> Self {
        Self {
            io,
            session,
            read_in_flight: false,
            rx_records: Some(RecordBoundary::default()),
            #[cfg(target_arch = "aarch64")]
            h1_write_headroom: false,
            // httpjet fork: adaptive TLS write buffer. Nothing is held while idle; a write
            // takes a pooled 64 KiB buffer, large writes still grow to the old 512 KiB
            // batching ceiling for throughput, and the flush releases it again.
            w_buffer: WriteBuffer::idle(),
        }
    }

    /// Enable unsafe-io.
    /// # Safety
    /// Users must make sure the buffer ptr and len is valid until io finished.
    /// So the Future cannot be dropped directly. Consider using CancellableIO.
    #[cfg(feature = "unsafe_io")]
    pub unsafe fn new_unsafe(io: IO, session: C) -> Self {
        Self {
            io,
            session,
            read_in_flight: false,
            w_buffer: WriteBuffer::new_unsafe(),
            rx_records: Some(RecordBoundary::default()),
            #[cfg(target_arch = "aarch64")]
            h1_write_headroom: false,
        }
    }

    /// Split into the transport and the rustls connection. Ciphertext still in the
    /// adapter's read-ahead is dropped: call [`Stream::drain_received`] first and only
    /// split when it reports nothing undecrypted remains.
    pub fn into_parts(self) -> (IO, C) {
        (self.io, self.session)
    }

    /// Borrow the rustls connection without detaching it from the transport
    /// adapter's read-ahead and pending-write buffers.
    #[inline]
    pub fn session(&self) -> &C {
        &self.session
    }

    /// Mutably borrow the rustls connection without detaching it from the
    /// transport adapter's read-ahead and pending-write buffers.
    #[inline]
    pub fn session_mut(&mut self) -> &mut C {
        &mut self.session
    }

    /// Replace only the underlying I/O object, retaining the rustls connection
    /// and both adapter buffers exactly as they stood before the mapping.
    ///
    /// This is the lossless way to wrap an accepted stream after its handshake:
    /// [`Stream::into_parts`] intentionally returns only the public I/O/session
    /// pair and therefore cannot preserve ciphertext already read ahead by the
    /// adapter.
    #[inline]
    pub fn map_io<IO2, F>(self, map: F) -> Stream<IO2, C>
    where
        F: FnOnce(IO) -> IO2,
    {
        Stream {
            io: map(self.io),
            session: self.session,
            read_in_flight: self.read_in_flight,
            w_buffer: self.w_buffer,
            rx_records: self.rx_records,
            #[cfg(target_arch = "aarch64")]
            h1_write_headroom: self.h1_write_headroom,
        }
    }

    /// Whether this connection holds a ciphertext write buffer right now.
    pub fn holds_write_buffer(&self) -> bool {
        match &self.w_buffer {
            WriteBuffer::Safe(buffer) => buffer.buffer.as_ref().is_none_or(|b| b.capacity() > 0),
            #[cfg(feature = "unsafe_io")]
            WriteBuffer::Unsafe(_) => false,
        }
    }

    /// Let an H1 response head share the write batch with a nearly full body.
    /// The caller uses rustls's default 64 KiB buffer limit at idle.
    #[cfg(target_arch = "aarch64")]
    pub fn enable_h1_write_headroom(&mut self) {
        self.h1_write_headroom = true;
    }

    /// Allow large writes to transfer the record allocations to the transport.
    pub fn enable_owned_ciphertext_writes(&mut self) {
        match &mut self.w_buffer {
            WriteBuffer::Safe(buffer) => buffer.owned_batches = true,
            #[cfg(feature = "unsafe_io")]
            WriteBuffer::Unsafe(_) => {}
        }
    }

    pub(crate) fn map_conn<C2, F: FnOnce(C) -> C2>(self, f: F) -> Stream<IO, C2> {
        Stream {
            io: self.io,
            session: f(self.session),
            read_in_flight: self.read_in_flight,
            w_buffer: self.w_buffer,
            rx_records: self.rx_records,
            #[cfg(target_arch = "aarch64")]
            h1_write_headroom: self.h1_write_headroom,
        }
    }
}

#[cfg(test)]
mod transition_tests {
    use std::future::Future;
    use std::io::Write;
    use std::sync::Arc;
    use std::task::{Context, Poll, Waker};

    use monoio::buf::{IoBuf, IoBufMut};

    use super::{Buffer, Stream, WriteBuffer};

    fn ready<F: Future>(future: F) -> F::Output {
        let mut future = std::pin::pin!(future);
        let mut context = Context::from_waker(Waker::noop());
        match future.as_mut().poll(&mut context) {
            Poll::Ready(output) => output,
            Poll::Pending => panic!("in-memory I/O unexpectedly yielded"),
        }
    }

    /// An in-memory transport that records what the write buffer flushed.
    #[derive(Default)]
    struct Sink(Vec<u8>);

    impl monoio::io::AsyncWriteRent for Sink {
        async fn write<T: monoio::buf::IoBuf>(&mut self, buf: T) -> monoio::BufResult<usize, T> {
            // SAFETY: an IoBuf guarantees `bytes_init` initialized bytes at `read_ptr`.
            let bytes = unsafe { std::slice::from_raw_parts(buf.read_ptr(), buf.bytes_init()) };
            self.0.extend_from_slice(bytes);
            (Ok(bytes.len()), buf)
        }
        async fn writev<T: monoio::buf::IoVecBuf>(
            &mut self,
            _buf: T,
        ) -> monoio::BufResult<usize, T> {
            unreachable!("the write buffer flushes with write_all")
        }
        async fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
        async fn shutdown(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn owned_ciphertext_batch_resumes_inside_first_record() {
        #[derive(Default)]
        struct ShortSink(Sink);

        impl monoio::io::AsyncWriteRent for ShortSink {
            async fn write<T: IoBuf>(&mut self, buf: T) -> monoio::BufResult<usize, T> {
                monoio::io::AsyncWriteRent::write(&mut self.0, buf).await
            }

            async fn writev<T: monoio::buf::IoVecBuf>(
                &mut self,
                buf: T,
            ) -> monoio::BufResult<usize, T> {
                let Ok(first) = monoio::buf::IoVecWrapper::new(buf) else {
                    panic!("owned write submitted an empty batch");
                };
                let n = first.bytes_init().min(2);
                // SAFETY: the first descriptor owns at least n initialized bytes.
                let bytes = unsafe { std::slice::from_raw_parts(first.read_ptr(), n) };
                self.0 .0.extend_from_slice(bytes);
                (Ok(n), first.into_inner())
            }

            async fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }

            async fn shutdown(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let mut buffer = WriteBuffer::idle();
        let mut sink = ShortSink::default();
        let mut batch = super::take_record_batch();
        batch.records.push(b"abcd".to_vec());
        batch.records.push(b"efgh".to_vec());
        assert_eq!(
            ready(buffer.write_owned_batch(&mut sink, batch)).unwrap(),
            8
        );
        assert_eq!(sink.0 .0, b"abcdefgh");
        assert_eq!(capacity(&buffer), 0);
    }

    fn capacity(buffer: &WriteBuffer) -> usize {
        match buffer {
            WriteBuffer::Safe(b) => b.buffer.as_ref().expect("not in flight").capacity(),
            #[cfg(feature = "unsafe_io")]
            WriteBuffer::Unsafe(_) => unreachable!(),
        }
    }

    fn storage(buffer: &WriteBuffer) -> *const u8 {
        match buffer {
            WriteBuffer::Safe(b) => b
                .buffer
                .as_ref()
                .expect("not in flight")
                .buf
                .as_ptr()
                .cast(),
            #[cfg(feature = "unsafe_io")]
            WriteBuffer::Unsafe(_) => unreachable!(),
        }
    }

    /// A transport whose writes never complete, so a flush can be dropped mid-flight.
    struct Stuck;

    impl monoio::io::AsyncWriteRent for Stuck {
        async fn write<T: monoio::buf::IoBuf>(&mut self, buf: T) -> monoio::BufResult<usize, T> {
            std::future::pending::<()>().await;
            (Ok(0), buf)
        }
        async fn writev<T: monoio::buf::IoVecBuf>(
            &mut self,
            buf: T,
        ) -> monoio::BufResult<usize, T> {
            (Ok(0), buf)
        }
        async fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
        async fn shutdown(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// A flush dropped while its write is in flight takes the buffer with it; the next
    /// write, flush or flush attempt (a close_notify at shutdown) is an error, not a panic.
    #[test]
    fn write_cancelled_in_flight_is_an_error_not_a_panic() {
        let mut a = WriteBuffer::idle();
        assert_eq!(a.write(b"alert").unwrap(), 5);
        {
            let mut stuck = Stuck;
            let mut flush = std::pin::pin!(a.do_io(&mut stuck));
            let mut context = Context::from_waker(Waker::noop());
            assert!(flush.as_mut().poll(&mut context).is_pending());
        }
        let broken = |e: std::io::Error| e.kind() == std::io::ErrorKind::BrokenPipe;
        assert!(a.write(b"close_notify").is_err_and(broken));
        assert!(a.flush().is_err_and(broken));
        assert!(ready(a.do_io(&mut Sink::default())).is_err_and(broken));
        a.shrink_to_idle();
    }

    /// Idle holds nothing; a write takes a pooled buffer, and the flushed buffer goes back
    /// to the pool for the next connection instead of being freed and re-faulted.
    #[test]
    fn idle_write_buffer_is_released_to_a_warm_pool() {
        super::IDLE_BUFFERS.with(|pool| pool.borrow_mut().clear());
        let mut a = WriteBuffer::idle();
        assert_eq!(capacity(&a), 0, "a fresh connection holds no write buffer");
        assert_eq!(a.write(b"").unwrap(), 0);
        assert_eq!(capacity(&a), 0, "an empty write takes nothing");

        a.write_all(b"record one").unwrap();
        assert_eq!(capacity(&a), super::TLS_WRITE_BUFFER_IDLE);
        let first = storage(&a);
        a.shrink_to_idle();
        assert_eq!(
            capacity(&a),
            super::TLS_WRITE_BUFFER_IDLE,
            "unflushed data is kept"
        );

        let mut sink = Sink::default();
        ready(a.do_io(&mut sink)).unwrap();
        assert_eq!(sink.0, b"record one");
        a.shrink_to_idle();
        assert_eq!(capacity(&a), 0, "a drained buffer is released");

        let mut b = WriteBuffer::idle();
        b.write_all(b"record two").unwrap();
        assert_eq!(
            storage(&b),
            first,
            "the next writer reuses the pooled buffer"
        );
        ready(b.do_io(&mut sink)).unwrap();
        assert_eq!(sink.0, b"record onerecord two");
    }

    /// A buffer grown past the idle size for a burst is freed, never pooled.
    #[test]
    fn grown_write_buffer_is_not_pooled() {
        super::IDLE_BUFFERS.with(|pool| pool.borrow_mut().clear());
        let mut a = WriteBuffer::idle();
        let burst = vec![7u8; super::TLS_WRITE_BUFFER_IDLE + 1];
        a.write_all(&burst).unwrap();
        assert!(capacity(&a) > super::TLS_WRITE_BUFFER_IDLE);
        let mut sink = Sink::default();
        ready(a.do_io(&mut sink)).unwrap();
        assert_eq!(sink.0, burst);
        a.shrink_to_idle();
        assert_eq!(capacity(&a), 0);
        assert!(super::IDLE_BUFFERS.with(|pool| pool.borrow().is_empty()));
    }

    /// rustls offers every queued record to one `write_vectored`. Whole records that fit
    /// the held buffer go out together; one that does not fit stays whole, and so does
    /// everything after it, for the next write. Only the first slice may grow the buffer.
    #[test]
    fn vectored_write_copies_only_whole_slices_into_held_space() {
        use std::io::IoSlice;

        super::IDLE_BUFFERS.with(|pool| pool.borrow_mut().clear());
        // A full rustls batch: 64 KiB of plaintext as four TLS 1.2 AES-GCM records.
        let records: Vec<Vec<u8>> = (1..=5u8).map(|byte| vec![byte; 16_413]).collect();
        let slices: Vec<IoSlice<'_>> = records.iter().map(|r| IoSlice::new(r)).collect();
        let mut a = WriteBuffer::idle();
        assert_eq!(a.write_vectored(&slices).unwrap(), 4 * 16_413);
        assert_eq!(capacity(&a), super::TLS_WRITE_BUFFER_IDLE);
        let mut sink = Sink::default();
        ready(a.do_io(&mut sink)).unwrap();
        assert_eq!(sink.0, records[..4].concat());

        let big = vec![9u8; super::TLS_WRITE_BUFFER_IDLE - 100];
        let partly_fits = vec![8u8; 101];
        let would_fit = vec![7u8; 10];
        let slices = [
            IoSlice::new(&[]),
            IoSlice::new(&big),
            IoSlice::new(&partly_fits),
            IoSlice::new(&would_fit),
        ];
        assert_eq!(a.write_vectored(&slices).unwrap(), big.len());
        assert_eq!(capacity(&a), super::TLS_WRITE_BUFFER_IDLE);
        sink.0.clear();
        ready(a.do_io(&mut sink)).unwrap();
        assert_eq!(sink.0, big);

        let small = vec![6u8; 10];
        let idle = vec![5u8; super::TLS_WRITE_BUFFER_IDLE];
        assert_eq!(
            a.write_vectored(&[IoSlice::new(&small), IoSlice::new(&idle)])
                .unwrap(),
            small.len(),
            "a later slice never grows the buffer"
        );
        assert_eq!(capacity(&a), super::TLS_WRITE_BUFFER_IDLE);
        sink.0.clear();
        ready(a.do_io(&mut sink)).unwrap();
        a.shrink_to_idle();

        let burst = vec![4u8; super::TLS_WRITE_BUFFER_IDLE + 1];
        assert_eq!(
            a.write_vectored(&[IoSlice::new(&burst), IoSlice::new(&small)])
                .unwrap(),
            burst.len() + small.len(),
            "the first slice grows the buffer as write does"
        );
        assert!(capacity(&a) > super::TLS_WRITE_BUFFER_IDLE);
        sink.0.clear();
        ready(a.do_io(&mut sink)).unwrap();
        assert_eq!(sink.0, [burst, small].concat());
        a.shrink_to_idle();

        let mut b = WriteBuffer::idle();
        assert_eq!(b.write_vectored(&[IoSlice::new(&[]); 3]).unwrap(), 0);
        assert_eq!(capacity(&b), 0, "empty slices take no buffer");
    }

    #[test]
    fn maybe_uninit_buffer_exposes_only_the_written_prefix_across_growth() {
        let mut buffer = Buffer {
            read: 0,
            write: 0,
            buf: super::uninit_box(4),
        };
        assert_eq!(buffer.bytes_init(), 0);
        assert_eq!(buffer.copy_from(b"abc"), 3);
        // Exercise the IoBufMut completion path independently of copy_from.
        unsafe {
            buffer.write_ptr().write(b'd');
            buffer.set_init(1);
        }
        let initialized =
            unsafe { std::slice::from_raw_parts(buffer.read_ptr(), buffer.bytes_init()) };
        assert_eq!(initialized, b"abcd");

        buffer.advance(2);
        buffer.grow_to(16);
        let initialized =
            unsafe { std::slice::from_raw_parts(buffer.read_ptr(), buffer.bytes_init()) };
        assert_eq!(initialized, b"cd");
    }

    #[test]
    fn record_boundary_tracks_split_headers_and_bodies() {
        use super::RecordBoundary;
        let mut wire = Vec::new();
        for body in [&b"hello"[..], b"", &[7u8; 300]] {
            wire.extend_from_slice(&[0x17, 0x03, 0x03]);
            wire.extend_from_slice(&(body.len() as u16).to_be_bytes());
            wire.extend_from_slice(body);
        }
        for split in 0..=wire.len() {
            let mut records = RecordBoundary::default();
            records.feed(&wire[..split]);
            let boundary = [0, 10, 15, 320].contains(&split);
            assert_eq!(records.at_boundary(), boundary, "split at {split}");
            records.feed(&wire[split..]);
            assert!(records.at_boundary(), "whole stream at {split}");
        }
    }

    #[test]
    fn map_io_preserves_session_and_adapter_buffers() {
        let session = Arc::new("session-marker");
        let mut stream = Stream::new("original-io", session.clone());
        stream.w_buffer.write_all(b"pending-ciphertext").unwrap();

        let mapped = stream.map_io(|io| {
            assert_eq!(io, "original-io");
            "wrapped-io"
        });
        assert_eq!(mapped.io, "wrapped-io");
        assert!(Arc::ptr_eq(mapped.session(), &session));

        match &mapped.w_buffer {
            WriteBuffer::Safe(buffer) => assert_eq!(
                buffer.buffer.as_ref().expect("write buffer").len(),
                b"pending-ciphertext".len()
            ),
            #[cfg(feature = "unsafe_io")]
            WriteBuffer::Unsafe(_) => panic!("safe constructor selected unsafe buffer"),
        }
    }
}

#[derive(Debug)]
enum WriteBuffer {
    Safe(SafeWriteBuffer),
    #[cfg(feature = "unsafe_io")]
    Unsafe(monoio_io_wrapper::WriteBuffer),
}

impl WriteBuffer {
    fn idle() -> Self {
        Self::Safe(SafeWriteBuffer::idle())
    }

    #[cfg(feature = "unsafe_io")]
    pub const unsafe fn new_unsafe() -> Self {
        Self::Unsafe(monoio_io_wrapper::WriteBuffer::new_unsafe())
    }

    async fn do_io<IO: AsyncWriteRent>(&mut self, mut io: IO) -> io::Result<usize> {
        match self {
            Self::Safe(buf) => buf.do_io(&mut io).await,
            #[cfg(feature = "unsafe_io")]
            Self::Unsafe(buf) => buf.do_io(&mut io).await,
        }
    }

    #[cfg(feature = "unsafe_io")]
    fn is_safe(&self) -> bool {
        match self {
            Self::Safe(_) => true,
            Self::Unsafe(buf) => buf.is_safe(),
        }
    }

    #[cfg(not(feature = "unsafe_io"))]
    const fn is_safe(&self) -> bool {
        true
    }

    fn accepts_owned_batch(&self) -> bool {
        match self {
            Self::Safe(buffer) => {
                buffer.owned_batches
                    && matches!(buffer.status, WriteStatus::Ok)
                    && buffer.buffer.as_ref().is_some_and(Buffer::is_empty)
            }
            #[cfg(feature = "unsafe_io")]
            Self::Unsafe(_) => false,
        }
    }

    async fn write_owned_record<IO: AsyncWriteRent>(
        &mut self,
        mut io: IO,
        record: Vec<u8>,
    ) -> io::Result<usize> {
        #[allow(irrefutable_let_patterns)]
        let Self::Safe(buffer) = self
        else {
            return Err(write_cancelled_in_flight());
        };
        let empty = buffer.buffer.take().ok_or_else(write_cancelled_in_flight)?;
        let total = record.len();
        let (result, record) = io.write_all(record).await;
        rustls::recycle_tls_record_vec(record);
        result?;
        buffer.buffer = Some(empty);
        Ok(total)
    }

    async fn write_owned_batch<IO: AsyncWriteRent>(
        &mut self,
        mut io: IO,
        mut batch: OwnedRecordBatch,
    ) -> io::Result<usize> {
        #[allow(irrefutable_let_patterns)]
        let Self::Safe(buffer) = self
        else {
            put_record_batch(batch);
            return Err(write_cancelled_in_flight());
        };
        // A canceled or failed write leaves this adapter unusable. Once records
        // leave rustls, continuing on the connection could skip bytes on the wire.
        let empty = match buffer.buffer.take() {
            Some(empty) => empty,
            None => {
                put_record_batch(batch);
                return Err(write_cancelled_in_flight());
            }
        };
        let total = batch.prepare_iovecs();
        let mut remaining = total;
        while !batch.is_done() {
            let (result, returned) = io.writev(batch).await;
            batch = returned;
            let sent = match result {
                Ok(n) => n,
                Err(err) => {
                    put_record_batch(batch);
                    return Err(err);
                }
            };
            if sent == 0 || sent > remaining {
                put_record_batch(batch);
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "incomplete TLS record write",
                ));
            }
            remaining -= sent;
            batch.advance(sent);
        }
        put_record_batch(batch);
        buffer.buffer = Some(empty);
        Ok(total)
    }

    #[inline]
    fn shrink_to_idle(&mut self) {
        match self {
            Self::Safe(buf) => buf.release_idle(),
            #[cfg(feature = "unsafe_io")]
            Self::Unsafe(_) => {}
        }
    }
}

impl io::Write for WriteBuffer {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Safe(b) => b.write(buf),
            #[cfg(feature = "unsafe_io")]
            Self::Unsafe(b) => b.write(buf),
        }
    }

    fn write_vectored(&mut self, bufs: &[io::IoSlice<'_>]) -> io::Result<usize> {
        match self {
            Self::Safe(b) => b.write_vectored(bufs),
            #[cfg(feature = "unsafe_io")]
            Self::Unsafe(b) => b.write_vectored(bufs),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Safe(b) => b.flush(),
            #[cfg(feature = "unsafe_io")]
            Self::Unsafe(b) => b.flush(),
        }
    }
}

#[derive(Debug)]
struct SafeWriteBuffer {
    buffer: Option<Buffer>,
    owned_batches: bool,
    status: WriteStatus,
}

#[derive(Debug)]
enum WriteStatus {
    Err(io::Error),
    Ok,
}

/// httpjet fork: a write future dropped mid-flight (a read that flushed alerts inside
/// `read_io`, cancelled by a shutdown select) leaves no buffer behind. Every later use
/// reports the connection as broken instead of panicking (panic=abort in httpjet).
fn write_cancelled_in_flight() -> io::Error {
    io::Error::new(io::ErrorKind::BrokenPipe, "TLS write cancelled in flight")
}

impl SafeWriteBuffer {
    fn idle() -> Self {
        Self {
            buffer: Some(Buffer::empty()),
            owned_batches: false,
            status: WriteStatus::Ok,
        }
    }

    async fn do_io<IO: AsyncWriteRent>(&mut self, mut io: IO) -> io::Result<usize> {
        let Some(buffer) = self.buffer.as_ref() else {
            return Err(write_cancelled_in_flight());
        };
        if buffer.is_empty() {
            return Ok(0);
        }

        let Some(buffer) = self.buffer.take() else {
            return Err(write_cancelled_in_flight());
        };
        let (result, mut buffer) = io.write_all(buffer).await;
        match result {
            Ok(written_len) => {
                buffer.advance(written_len);
                self.buffer = Some(buffer);
                Ok(written_len)
            }
            Err(e) => {
                let rerr = e.kind().into();
                self.status = WriteStatus::Err(e);
                self.buffer = Some(buffer);
                Err(rerr)
            }
        }
    }

    /// Give a drained buffer back. `None` means an io_uring write owns it right now.
    #[inline]
    fn release_idle(&mut self) {
        let Some(buffer) = self.buffer.as_mut() else {
            return;
        };
        if buffer.capacity() == 0 || !buffer.is_empty() {
            return;
        }
        let released = std::mem::replace(buffer, Buffer::empty());
        // A buffer grown for a burst is freed rather than pooled.
        if released.capacity() == TLS_WRITE_BUFFER_IDLE {
            put_idle_box(released.buf);
        }
    }
}

impl io::Write for SafeWriteBuffer {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let Some(buffer) = self.buffer.as_mut() else {
            return Err(write_cancelled_in_flight());
        };
        match std::mem::replace(&mut self.status, WriteStatus::Ok) {
            WriteStatus::Err(e) => return Err(e),
            WriteStatus::Ok => {}
        }
        if buf.is_empty() {
            return Ok(0);
        }
        if buffer.capacity() == 0 {
            *buffer = Buffer::pooled();
        }

        if buffer.available() < buf.len() && buffer.capacity() < TLS_WRITE_BUFFER_BURST {
            let needed = buffer.len().saturating_add(buf.len());
            let grown = buffer
                .capacity()
                .saturating_mul(2)
                .max(needed)
                .min(TLS_WRITE_BUFFER_BURST);
            buffer.grow_to(grown);
        }

        if buffer.is_full() {
            return Err(io::ErrorKind::WouldBlock.into());
        }

        Ok(buffer.copy_from(buf))
    }

    /// httpjet fork: rustls hands every queued record to one `write_vectored`; the
    /// default copies only the first, costing one socket write per record. The first
    /// slice keeps `write`'s semantics (buffer take, burst growth, WouldBlock); later
    /// slices are copied only whole and only into space already held, so a record is
    /// never split across writes and nothing grows the buffer.
    fn write_vectored(&mut self, bufs: &[io::IoSlice<'_>]) -> io::Result<usize> {
        let mut rest = bufs.iter().skip_while(|slice| slice.is_empty());
        let Some(first) = rest.next() else {
            return self.write(&[]);
        };
        let mut written = self.write(first)?;
        if written < first.len() {
            return Ok(written);
        }
        let Some(buffer) = self.buffer.as_mut() else {
            return Ok(written);
        };
        for slice in rest {
            if slice.len() > buffer.available() {
                break;
            }
            written += buffer.copy_from(slice);
        }
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        let Some(buffer) = self.buffer.as_mut() else {
            return Err(write_cancelled_in_flight());
        };
        match std::mem::replace(&mut self.status, WriteStatus::Ok) {
            WriteStatus::Err(e) => Err(e),
            WriteStatus::Ok if !buffer.is_empty() => Err(io::ErrorKind::WouldBlock.into()),
            WriteStatus::Ok => Ok(()),
        }
    }
}

#[derive(Debug)]
struct Buffer {
    read: usize,
    write: usize,
    // Storage remains MaybeUninit until individual bytes are written. Keeping the
    // type honest avoids asserting that a fresh 64/512 KiB allocation is initialized
    // while retaining the no-memset handshake fast path.
    buf: Box<[MaybeUninit<u8>]>,
}

/// httpjet patches (#349/#514): allocate ciphertext without a zero fill while
/// retaining its uninitialized type until each byte is written.
/// Every byte below `write` is explicitly written (`copy_from` / `IoBufMut`
/// completion / `grow_to`'s prefix copy) before any read exposes it
/// (`read_ptr`/`bytes_init` are bounded by `write`), so the 64 KiB-per-accept
/// (512 KiB on burst growth) memset was pure cost on the handshake path.
fn uninit_box(size: usize) -> Box<[MaybeUninit<u8>]> {
    Box::<[u8]>::new_uninit_slice(size)
}

impl Buffer {
    /// No storage: what an idle connection holds.
    fn empty() -> Self {
        Self {
            read: 0,
            write: 0,
            buf: Box::default(),
        }
    }

    /// An idle-size buffer from this thread's pool. Its old bytes are never read: everything
    /// below `write` (0 here) is written first, as with a fresh uninitialized allocation.
    fn pooled() -> Self {
        Self {
            read: 0,
            write: 0,
            buf: take_idle_box(),
        }
    }

    fn capacity(&self) -> usize {
        self.buf.len()
    }

    fn len(&self) -> usize {
        self.write - self.read
    }

    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn available(&self) -> usize {
        self.buf.len() - self.write
    }

    fn is_full(&self) -> bool {
        self.available() == 0
    }

    fn advance(&mut self, n: usize) {
        assert!(self.read + n <= self.write);
        self.read += n;
        if self.read == self.write {
            self.read = 0;
            self.write = 0;
        }
    }

    fn grow_to(&mut self, new_cap: usize) {
        if new_cap <= self.buf.len() {
            return;
        }
        if self.read > 0 {
            self.buf.copy_within(self.read..self.write, 0);
            self.write -= self.read;
            self.read = 0;
        }
        let len = self.write;
        let mut next = uninit_box(new_cap);
        next[..len].copy_from_slice(&self.buf[..len]);
        self.buf = next;
    }

    fn copy_from(&mut self, src: &[u8]) -> usize {
        let to_copy = src.len().min(self.available());
        // SAFETY: the destination covers `to_copy` distinct elements inside the
        // allocation's spare suffix, and the source slice contains that many bytes.
        if to_copy != 0 {
            unsafe {
                std::ptr::copy_nonoverlapping(
                    src.as_ptr(),
                    self.buf.as_mut_ptr().cast::<u8>().add(self.write),
                    to_copy,
                );
            }
        }
        self.write += to_copy;
        to_copy
    }
}

// SAFETY: `read_ptr` points at initialized bytes in `buf[read..write]`, and
// `bytes_init` returns exactly that initialized length.
unsafe impl IoBuf for Buffer {
    fn read_ptr(&self) -> *const u8 {
        // Only the prefix through `write` has been initialized; `bytes_init`
        // bounds every consumer to that prefix.
        self.buf[self.read..].as_ptr().cast()
    }

    fn bytes_init(&self) -> usize {
        self.write - self.read
    }
}

// SAFETY: `write_ptr` points at spare capacity in `buf[write..]`; `set_init`
// advances `write` by the number of bytes the I/O operation initialized.
unsafe impl monoio::buf::IoBufMut for Buffer {
    fn write_ptr(&mut self) -> *mut u8 {
        // The write operation owns the spare suffix until it returns and calls
        // `set_init` with the number of bytes it initialized.
        self.buf[self.write..].as_mut_ptr().cast()
    }

    fn bytes_total(&mut self) -> usize {
        self.buf.len() - self.write
    }

    unsafe fn set_init(&mut self, pos: usize) {
        assert!(pos <= self.available());
        self.write += pos;
    }
}

impl<IO: AsyncReadRent + AsyncWriteRent, C, SD: SideData> Stream<IO, C>
where
    C: DerefMut + Deref<Target = ConnectionCommon<SD>>,
{
    /// httpjet fork: decrypt every record already received — the adapter's read-ahead
    /// and rustls's own buffer — appending the plaintext to `out`, without socket I/O.
    /// `Ok(true)` means no undecrypted ciphertext remains in this process, so the raw
    /// transport may be handed to another TLS implementation (kernel TLS) at rustls's
    /// current record sequence. `Ok(false)` (a partial record is buffered, or an
    /// application read already happened) means only this stream can continue it.
    /// A KeyUpdate may have rotated rustls's keys; the caller must check the extracted
    /// secrets before programming another implementation.
    pub fn drain_received(&mut self, out: &mut Vec<u8>) -> io::Result<bool> {
        self.session
            .process_new_packets()
            .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
        let mut chunk = [0u8; 8192];
        loop {
            match self.session.reader().read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => out.extend_from_slice(&chunk[..n]),
                Err(ref err) if err.kind() == io::ErrorKind::WouldBlock => break,
                Err(err) => return Err(err),
            }
        }
        Ok(self.rx_records.is_some_and(|r| r.at_boundary()))
    }

    pub(crate) async fn read_io(&mut self, splitted: bool) -> io::Result<usize> {
        if self.read_in_flight {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "tls read cancelled in flight",
            ));
        }
        let n = match self.session.take_read_tls_buf()? {
            None => 0,
            Some((vec, max_len)) => {
                let prev_len = vec.len();
                let io_buf = DeframerIoBuf { vec, max_len };
                self.read_in_flight = true;
                let (res, io_buf) = self.io.read(io_buf).await;
                self.read_in_flight = false;
                match res {
                    Ok(n) => {
                        if let Some(records) = self.rx_records.as_mut() {
                            records.feed(&io_buf.vec[prev_len..prev_len + n]);
                        }
                        self.session.commit_read_tls_buf(io_buf.vec, n);
                        n
                    }
                    Err(err) => {
                        self.session.restore_read_tls_buf(io_buf.vec);
                        return Err(err);
                    }
                }
            }
        };

        let state = match self.session.process_new_packets() {
            Ok(state) => state,
            Err(err) => {
                // When to write_io? If we do this in read call, the UnsafeWrite may crash
                // when we impl split in an UnsafeCell way.
                // Here we choose not to do write when read.
                // User should manually shutdown it on error.
                if !splitted {
                    let _ = self.write_io().await;
                }
                return Err(io::Error::new(io::ErrorKind::InvalidData, err));
            }
        };

        if state.peer_has_closed() && self.session.is_handshaking() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "tls handshake alert",
            ));
        }

        // Post-handshake messages such as KeyUpdate can queue TLS output without
        // yielding plaintext. An unsplit stream can flush it directly here.
        if !splitted && state.plaintext_bytes_to_read() == 0 {
            while self.session.wants_write() {
                if self.write_io().await? == 0 {
                    break;
                }
            }
        }

        Ok(n)
    }

    pub(crate) async fn write_io(&mut self) -> io::Result<usize> {
        if self.w_buffer.accepts_owned_batch() {
            if let Some(record) = self.session.take_single_tls_record() {
                return self.w_buffer.write_owned_record(&mut self.io, record).await;
            }
            if self.session.has_tls_write_batch() {
                let mut batch = take_record_batch();
                if self.session.take_tls_write_batch_into(&mut batch.records) {
                    return self.w_buffer.write_owned_batch(&mut self.io, batch).await;
                }
                put_record_batch(batch);
            }
        }
        let n = loop {
            match self.session.write_tls(&mut self.w_buffer) {
                Ok(n) => {
                    if self.w_buffer.is_safe() {
                        self.w_buffer.do_io(&mut self.io).await?;
                    }
                    break n;
                }
                Err(ref err) if err.kind() == io::ErrorKind::WouldBlock => {
                    // here we don't have to check WouldBlock since we already captured the
                    // mem block info under unsafe-io.
                    #[allow(unused_unsafe)]
                    unsafe {
                        self.w_buffer.do_io(&mut self.io).await?
                    };
                    continue;
                }
                Err(err) => return Err(err),
            }
        };

        Ok(n)
    }

    pub(crate) async fn handshake(&mut self, defer_tls13_tickets: bool) -> io::Result<(usize, usize)> {
        let mut wrlen = 0;
        let mut rdlen = 0;
        let mut eof = false;

        loop {
            while self.session.wants_write() && self.session.is_handshaking() {
                wrlen += self.write_io().await?;
            }
            while !eof && self.session.wants_read() && self.session.is_handshaking() {
                let n = self.read_io(false).await?;
                rdlen += n;
                if n == 0 {
                    eof = true;
                }
            }

            match (eof, self.session.is_handshaking()) {
                (true, true) => {
                    let err = io::Error::new(io::ErrorKind::UnexpectedEof, "tls handshake eof");
                    return Err(err);
                }
                (false, true) => (),
                (_, false) => {
                    break;
                }
            };
        }

        // On TLS 1.3 servers, once `is_handshaking()` is false, any pending
        // `wants_write()` records are post-handshake `NewSessionTicket` messages
        // (RFC 8446 §4.6.1). Leave them queued so the first application write
        // (H2 SETTINGS or H1 response) coalesces them into one `writev`.
        let skip_ticket_flush = defer_tls13_tickets
            && self.session.protocol_version() == Some(rustls::ProtocolVersion::TLSv1_3);
        if !skip_ticket_flush {
            while self.session.wants_write() {
                wrlen += self.write_io().await?;
            }
        }
        // Deferred tickets wait inside rustls, so the drained buffer goes back either way:
        // a peer that never sends a request must not hold one.
        self.w_buffer.shrink_to_idle();

        Ok((rdlen, wrlen))
    }

    pub(crate) async fn read_inner<T: monoio::buf::IoBufMut>(
        &mut self,
        mut buf: T,
        splitted: bool,
    ) -> BufResult<usize, T> {
        self.rx_records = None;
        loop {
            // read from rustls to buffer
            match read_plaintext(&mut self.session.reader(), &mut buf) {
                Ok(n) => return (Ok(n), buf),
                // we need more data, read something.
                Err(ref err) if err.kind() == io::ErrorKind::WouldBlock => (),
                Err(e) => {
                    return (Err(e), buf);
                }
            }

            // now we need data, read something into rustls
            if let Err(e) = self.read_io(splitted).await {
                return (Err(e), buf);
            }
        }
    }
}

fn read_plaintext<T: IoBufMut>(
    reader: &mut rustls::Reader<'_>,
    buf: &mut T,
) -> io::Result<usize> {
    let capacity = buf.bytes_total();
    if capacity == 0 {
        return Ok(0);
    }
    // SAFETY: the rental owns this writable range for the duration of the call.
    let spare = unsafe {
        std::slice::from_raw_parts_mut(buf.write_ptr().cast::<MaybeUninit<u8>>(), capacity)
    };
    let len = reader.read_into_spare(spare)?;
    // SAFETY: rustls initialized exactly the returned prefix.
    unsafe { buf.set_init(len) };
    Ok(len)
}

impl<IO: AsyncReadRent, C, SD: SideData> ReadHalf<IO, C>
where
    C: DerefMut + Deref<Target = ConnectionCommon<SD>>,
{
    async fn read_io(&mut self) -> io::Result<usize> {
        if self.read_in_flight {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "tls read cancelled in flight",
            ));
        }
        let taken = {
            let mut session = self.session.borrow_mut();
            session.take_read_tls_buf()?
        };
        let n = match taken {
            None => 0,
            Some((vec, max_len)) => {
                let io_buf = DeframerIoBuf { vec, max_len };
                self.read_in_flight = true;
                let (res, io_buf) = self.io.read(io_buf).await;
                self.read_in_flight = false;
                let mut session = self.session.borrow_mut();
                match res {
                    Ok(n) => {
                        session.commit_read_tls_buf(io_buf.vec, n);
                        n
                    }
                    Err(err) => {
                        session.restore_read_tls_buf(io_buf.vec);
                        return Err(err);
                    }
                }
            }
        };

        let state = {
            let mut session = self.session.borrow_mut();
            session.process_new_packets()
        };
        let state = match state {
            Ok(state) => state,
            Err(err) => {
                // A split reader cannot write the alert queued by rustls. This
                // matches the pre-fix split behavior: return the protocol error
                // and let the connection owner close the transport.
                return Err(io::Error::new(io::ErrorKind::InvalidData, err));
            }
        };
        if state.peer_has_closed() && self.session.borrow().is_handshaking() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "tls handshake alert",
            ));
        }
        Ok(n)
    }

    async fn read_inner<T: IoBufMut>(&mut self, mut buf: T) -> BufResult<usize, T> {
        loop {
            let result = {
                let mut session = self.session.borrow_mut();
                read_plaintext(&mut session.reader(), &mut buf)
            };
            match result {
                Ok(n) => return (Ok(n), buf),
                Err(ref err) if err.kind() == io::ErrorKind::WouldBlock => {}
                Err(err) => return (Err(err), buf),
            }
            if let Err(err) = self.read_io().await {
                return (Err(err), buf);
            }
        }
    }
}

impl<IO: AsyncReadRent, C, SD: SideData + 'static> AsyncReadRent for ReadHalf<IO, C>
where
    C: DerefMut + Deref<Target = ConnectionCommon<SD>>,
{
    async fn read<T: IoBufMut>(&mut self, buf: T) -> BufResult<usize, T> {
        self.read_inner(buf).await
    }

    async fn readv<T: IoVecBufMut>(&mut self, mut buf: T) -> BufResult<usize, T> {
        let result = match unsafe { RawBuf::new_from_iovec_mut(&mut buf) } {
            Some(raw) => self.read(raw).await.0,
            None => Ok(0),
        };
        if let Ok(n) = result {
            unsafe { buf.set_init(n) };
        }
        (result, buf)
    }
}

impl<IO: AsyncWriteRent, C, SD: SideData> WriteHalf<IO, C>
where
    C: DerefMut + Deref<Target = ConnectionCommon<SD>>,
{
    async fn write_io(&mut self) -> io::Result<usize> {
        if self.w_buffer.accepts_owned_batch() {
            let single = self.session.borrow_mut().take_single_tls_record();
            if let Some(record) = single {
                return self.w_buffer.write_owned_record(&mut self.io, record).await;
            }
            if self.session.borrow().has_tls_write_batch() {
                let mut batch = take_record_batch();
                let has_batch = self
                    .session
                    .borrow_mut()
                    .take_tls_write_batch_into(&mut batch.records);
                if has_batch {
                    return self.w_buffer.write_owned_batch(&mut self.io, batch).await;
                }
                put_record_batch(batch);
            }
        }
        let n = loop {
            let result = {
                let mut session = self.session.borrow_mut();
                session.write_tls(&mut self.w_buffer)
            };
            match result {
                Ok(n) => {
                    if self.w_buffer.is_safe() {
                        self.w_buffer.do_io(&mut self.io).await?;
                    }
                    break n;
                }
                Err(ref err) if err.kind() == io::ErrorKind::WouldBlock => {
                    #[allow(unused_unsafe)]
                    unsafe {
                        self.w_buffer.do_io(&mut self.io).await?
                    };
                }
                Err(err) => return Err(err),
            }
        };
        Ok(n)
    }

    fn wants_write(&self) -> bool {
        self.session.borrow().wants_write()
    }

    async fn flush_pending(&mut self) -> io::Result<()> {
        while self.wants_write() {
            if self.write_io().await? == 0 {
                break;
            }
        }
        Ok(())
    }
}

impl<IO: AsyncWriteRent, C, SD: SideData + 'static> AsyncWriteRent for WriteHalf<IO, C>
where
    C: DerefMut + Deref<Target = ConnectionCommon<SD>>,
{
    async fn write<T: IoBuf>(&mut self, buf: T) -> BufResult<usize, T> {
        let slice = unsafe { std::slice::from_raw_parts(buf.read_ptr(), buf.bytes_init()) };
        // Stage plaintext first so any deferred TLS 1.3 NewSessionTicket coalesces
        // into the same `writev` batch; pre-flush only if rustls's send buffer is full.
        let mut written = {
            let mut session = self.session.borrow_mut();
            session.writer().write(slice)
        };
        if matches!(written, Ok(0)) && !slice.is_empty() && self.wants_write() {
            if let Err(err) = self.write_io().await {
                return (Err(err), buf);
            }
            let mut session = self.session.borrow_mut();
            written = session.writer().write(slice);
        }
        let written = match written {
            Ok(n) => n,
            Err(err) => return (Err(err), buf),
        };
        if let Err(err) = self.flush_pending().await {
            return (Err(err), buf);
        }
        self.w_buffer.shrink_to_idle();
        (Ok(written), buf)
    }

    async fn writev<T: IoVecBuf>(&mut self, buf_vec: T) -> BufResult<usize, T> {
        let mut result = {
            let mut session = self.session.borrow_mut();
            write_plaintext_iovecs(&mut session.writer(), &buf_vec)
        };
        if matches!(result, Ok(0)) && buf_vec.read_iovec_len() > 0 && self.wants_write() {
            if let Err(err) = self.write_io().await {
                return (Err(err), buf_vec);
            }
            let mut session = self.session.borrow_mut();
            result = write_plaintext_iovecs(&mut session.writer(), &buf_vec);
        }
        let total = match result {
            Ok(n) => n,
            Err(err) => return (Err(err), buf_vec),
        };
        if let Err(err) = self.flush_pending().await {
            return (Err(err), buf_vec);
        }
        self.w_buffer.shrink_to_idle();
        (Ok(total), buf_vec)
    }

    async fn flush(&mut self) -> io::Result<()> {
        {
            let mut session = self.session.borrow_mut();
            session.writer().flush()?;
        }
        self.flush_pending().await?;
        let result = self.io.flush().await;
        if result.is_ok() {
            self.w_buffer.shrink_to_idle();
        }
        result
    }

    async fn shutdown(&mut self) -> io::Result<()> {
        self.session.borrow_mut().send_close_notify();
        self.flush_pending().await?;
        self.w_buffer.shrink_to_idle();
        self.io.shutdown().await
    }

    #[inline]
    fn stages_borrowed_slices(&self) -> bool {
        true
    }

    #[inline]
    fn stage_borrowed_slices(&mut self, slices: &[io::IoSlice<'_>]) -> io::Result<usize> {
        self.session.borrow_mut().writer().write_vectored(slices)
    }

    #[inline]
    fn stage_close_notify(&mut self) {
        self.session.borrow_mut().send_close_notify();
    }

    async fn shutdown_transport(&mut self) -> io::Result<()> {
        self.w_buffer.shrink_to_idle();
        self.io.shutdown().await
    }

    async fn flush_staged(&mut self) -> io::Result<()> {
        self.flush_pending().await?;
        self.w_buffer.shrink_to_idle();
        Ok(())
    }
}

impl<IO: AsyncReadRent + AsyncWriteRent, C, SD: SideData + 'static> AsyncReadRent for Stream<IO, C>
where
    C: DerefMut + Deref<Target = ConnectionCommon<SD>>,
{
    async fn read<T: IoBufMut>(&mut self, buf: T) -> BufResult<usize, T> {
        self.read_inner(buf, false).await
    }

    async fn readv<T: IoVecBufMut>(&mut self, mut buf: T) -> BufResult<usize, T> {
        let n = match unsafe { RawBuf::new_from_iovec_mut(&mut buf) } {
            Some(raw_buf) => self.read(raw_buf).await.0,
            None => Ok(0),
        };
        if let Ok(n) = n {
            unsafe { buf.set_init(n) };
        }
        (n, buf)
    }

    fn drain_staged_read(&mut self, out: &mut Vec<u8>) -> io::Result<usize> {
        let mut total = 0usize;
        let mut reader = self.session.reader();
        loop {
            let spare_cap = out.capacity().saturating_sub(out.len());
            if spare_cap < 1024 {
                out.reserve(4096);
            }
            let cap = out.capacity() - out.len();
            // SAFETY: `out.as_mut_ptr().add(out.len())` points to `cap` writable spare bytes.
            let spare = unsafe {
                std::slice::from_raw_parts_mut(
                    out.as_mut_ptr().add(out.len()).cast::<MaybeUninit<u8>>(),
                    cap,
                )
            };
            match reader.read_into_spare(spare) {
                Ok(0) => break,
                Ok(n) => {
                    // SAFETY: `read_into_spare` initialized `n <= cap` bytes.
                    unsafe { out.set_len(out.len() + n) };
                    total += n;
                }
                Err(ref err) if err.kind() == io::ErrorKind::WouldBlock => break,
                Err(err) => return Err(err),
            }
        }
        Ok(total)
    }
}

impl<IO: AsyncReadRent + AsyncWriteRent, C, SD: SideData + 'static> AsyncWriteRent for Stream<IO, C>
where
    C: DerefMut + Deref<Target = ConnectionCommon<SD>>,
{
    async fn write<T: IoBuf>(&mut self, buf: T) -> BufResult<usize, T> {
        // construct slice
        let slice = unsafe { std::slice::from_raw_parts(buf.read_ptr(), buf.bytes_init()) };

        // Stage plaintext first so any deferred TLS 1.3 NewSessionTicket coalesces
        // into the same `writev` batch; pre-flush only if rustls's send buffer is full.
        let mut res = self.session.writer().write(slice);
        if matches!(res, Ok(0)) && !slice.is_empty() && self.session.wants_write() {
            if let Err(e) = self.write_io().await {
                return (Err(e), buf);
            }
            res = self.session.writer().write(slice);
        }
        let n = match res {
            Ok(n) => n,
            Err(e) => return (Err(e), buf),
        };

        // write from rustls to connection
        while self.session.wants_write() {
            match self.write_io().await {
                Ok(0) => {
                    break;
                }
                Ok(_) => (),
                Err(e) => return (Err(e), buf),
            }
        }
        self.w_buffer.shrink_to_idle();
        (Ok(n), buf)
    }

    // Real vectored write (httpjet fork): queue EVERY iovec into the rustls plaintext
    // writer, then flush the encrypted bytes — matching tokio's `write_vectored`-into-rustls
    // path (one buffered copy). Upstream 0.4.0 only wrote the FIRST iovec.
    async fn writev<T: IoVecBuf>(&mut self, buf_vec: T) -> BufResult<usize, T> {
        // Rustls consumes/copies plaintext synchronously; only its owned
        // ciphertext buffer enters the transport, while buf_vec stays rented
        // through every CQE. Descriptor scratch has already gone out of scope.
        #[cfg(target_arch = "aarch64")]
        let expand = self.h1_write_headroom && h1_write_crosses_batch_limit(&buf_vec);
        #[cfg(target_arch = "aarch64")]
        if expand {
            self.session
                .set_buffer_limit(Some(H1_TLS_BATCH_LIMIT + H1_TLS_HEADROOM));
        }
        let mut result = write_plaintext_iovecs(&mut self.session.writer(), &buf_vec);
        if matches!(result, Ok(0)) && buf_vec.read_iovec_len() > 0 && self.session.wants_write() {
            if let Err(e) = self.write_io().await {
                #[cfg(target_arch = "aarch64")]
                if expand {
                    self.session.set_buffer_limit(Some(H1_TLS_BATCH_LIMIT));
                }
                return (Err(e), buf_vec);
            }
            result = write_plaintext_iovecs(&mut self.session.writer(), &buf_vec);
        }
        #[cfg(target_arch = "aarch64")]
        if expand {
            // Restore before the asynchronous write, including on writer error.
            self.session.set_buffer_limit(Some(H1_TLS_BATCH_LIMIT));
        }
        let total = match result {
            Ok(n) => n,
            Err(e) => return (Err(e), buf_vec),
        };
        while self.session.wants_write() {
            match self.write_io().await {
                Ok(0) => break,
                Ok(_) => (),
                Err(e) => return (Err(e), buf_vec),
            }
        }
        self.w_buffer.shrink_to_idle();
        (Ok(total), buf_vec)
    }

    async fn flush(&mut self) -> io::Result<()> {
        self.session.writer().flush()?;
        while self.session.wants_write() {
            self.write_io().await?;
        }
        let result = self.io.flush().await;
        if result.is_ok() {
            self.w_buffer.shrink_to_idle();
        }
        result
    }

    async fn shutdown(&mut self) -> io::Result<()> {
        self.session.send_close_notify();

        while self.session.wants_write() {
            self.write_io().await?;
        }
        self.w_buffer.shrink_to_idle();
        self.io.shutdown().await
    }

    #[inline]
    fn stages_borrowed_slices(&self) -> bool {
        true
    }

    #[inline]
    fn stage_borrowed_slices(&mut self, slices: &[io::IoSlice<'_>]) -> io::Result<usize> {
        #[cfg(target_arch = "aarch64")]
        if self.h1_write_headroom {
            let total: usize = slices.iter().map(|s| s.len()).sum();
            let crosses = slices.len() > 1
                && total > H1_TLS_BATCH_LIMIT
                && total < H1_TLS_BATCH_LIMIT + H1_TLS_HEADROOM;
            if crosses {
                self.session
                    .set_buffer_limit(Some(H1_TLS_BATCH_LIMIT + H1_TLS_HEADROOM));
                let res = self.session.writer().write_vectored(slices);
                self.session.set_buffer_limit(Some(H1_TLS_BATCH_LIMIT));
                return res;
            }
        }
        self.session.writer().write_vectored(slices)
    }

    async fn flush_staged(&mut self) -> io::Result<()> {
        while self.session.wants_write() {
            if self.write_io().await? == 0 {
                break;
            }
        }
        self.w_buffer.shrink_to_idle();
        Ok(())
    }

    #[inline]
    fn stage_close_notify(&mut self) {
        self.session.send_close_notify();
    }

    async fn shutdown_transport(&mut self) -> io::Result<()> {
        self.w_buffer.shrink_to_idle();
        self.io.shutdown().await
    }
}
