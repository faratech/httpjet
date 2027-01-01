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
use rustls::{ConnectionCommon, ServerConnection, SideData};

/// Bounded `IoBufMut` wrapper around rustls's `DeframerVecBuffer` backing `Vec<u8>`.
/// Reads directly from the socket into `vec[vec.len()..min(vec.capacity(), max_len)]`,
/// without an intermediate buffer or a `memcpy` per read.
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

/// Empty record batches kept per thread.
const RECORD_BATCH_POOL_CAP: usize = 128;

thread_local! {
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
        if pool.len() < RECORD_BATCH_POOL_CAP {
            pool.push(batch);
        }
    });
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
    write_in_flight: bool,
    /// httpjet fork: record framing of every ciphertext byte handed to rustls, kept
    /// until the first application read, so [`Stream::drain_received`] can tell whether
    /// rustls still holds a partial record (it has no public accessor for that).
    rx_records: Option<RecordBoundary>,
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

/// Write half of a TLS stream. Only this half sends ciphertext; rustls state is
/// shared with [`ReadHalf`] through `RefCell`.
pub struct WriteHalf<IO, C> {
    io: IO,
    session: Rc<RefCell<C>>,
    write_in_flight: bool,
}

impl<IO> Stream<IO, ServerConnection> {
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
                write_in_flight: self.write_in_flight,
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
            write_in_flight: false,
            rx_records: Some(RecordBoundary::default()),
        }
    }

    /// Split into the transport and the rustls connection. Ciphertext still in the
    /// adapter's read-ahead is dropped: call [`Stream::drain_received`] first and only
    /// split when it reports nothing undecrypted remains.
    pub fn into_parts(self) -> (IO, C) {
        (self.io, self.session)
    }

    /// Borrow the rustls connection.
    #[inline]
    pub fn session(&self) -> &C {
        &self.session
    }

    /// Mutably borrow the rustls connection.
    #[inline]
    pub fn session_mut(&mut self) -> &mut C {
        &mut self.session
    }

    /// Replace only the underlying I/O object, retaining the rustls connection
    /// and the state of the adapter exactly as they stood before the mapping.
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
            write_in_flight: self.write_in_flight,
            rx_records: self.rx_records,
        }
    }
}

#[cfg(test)]
mod transition_tests {
    use std::future::Future;
    use std::sync::Arc;
    use std::task::{Context, Poll, Waker};

    use monoio::buf::IoBuf;

    use super::Stream;

    fn ready<F: Future>(future: F) -> F::Output {
        let mut future = std::pin::pin!(future);
        let mut context = Context::from_waker(Waker::noop());
        match future.as_mut().poll(&mut context) {
            Poll::Ready(output) => output,
            Poll::Pending => panic!("in-memory I/O unexpectedly yielded"),
        }
    }

    /// An in-memory transport that takes at most two bytes per vectored write.
    #[derive(Default)]
    struct ShortSink(Vec<u8>);

    impl monoio::io::AsyncWriteRent for ShortSink {
        async fn write<T: IoBuf>(&mut self, _buf: T) -> monoio::BufResult<usize, T> {
            unreachable!("a batch of records is a vectored write")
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
            self.0.extend_from_slice(bytes);
            (Ok(n), first.into_inner())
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
        let mut sink = ShortSink::default();
        let mut batch = super::take_record_batch();
        batch.records.push(b"abc".to_vec());
        batch.records.push(b"defgh".to_vec());
        assert_eq!(ready(super::write_batch(&mut sink, batch)).unwrap(), 8);
        assert_eq!(sink.0, b"abcdefgh");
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
    fn map_io_preserves_session_and_adapter_state() {
        let session = Arc::new("session-marker");
        let mut stream = Stream::new("original-io", session.clone());
        stream.read_in_flight = true;
        stream.write_in_flight = true;

        let mapped = stream.map_io(|io| {
            assert_eq!(io, "original-io");
            "wrapped-io"
        });
        assert_eq!(mapped.io, "wrapped-io");
        assert!(Arc::ptr_eq(mapped.session(), &session));
        assert!(mapped.read_in_flight && mapped.write_in_flight);
    }
}

/// What one call of `write_io` takes out of rustls: everything queued, up to the 32 records
/// of a batch. rustls gives the records up, so once they are here they have to reach the wire.
enum Queued {
    Record(Vec<u8>),
    Batch(OwnedRecordBatch),
}

fn take_queued<SD: SideData>(session: &mut ConnectionCommon<SD>) -> Option<Queued> {
    if let Some(record) = session.take_single_tls_record() {
        return Some(Queued::Record(record));
    }
    if !session.has_tls_write_batch() {
        return None;
    }
    let mut batch = take_record_batch();
    session.take_tls_write_batch_into(&mut batch.records);
    Some(Queued::Batch(batch))
}

/// Send what rustls has queued. `in_flight` stays set unless every byte was written: after a
/// write that failed, or whose future was dropped, part of a record may be on the wire, and no
/// byte may follow it on this connection. Every later call is then an error (not a panic:
/// httpjet builds with panic=abort).
async fn write_queued<IO: AsyncWriteRent>(
    io: &mut IO,
    queued: Queued,
    in_flight: &mut bool,
) -> io::Result<usize> {
    *in_flight = true;
    let written = match queued {
        Queued::Record(record) => write_record(io, record).await?,
        Queued::Batch(batch) => write_batch(io, batch).await?,
    };
    *in_flight = false;
    Ok(written)
}

fn write_broken() -> io::Error {
    io::Error::new(
        io::ErrorKind::BrokenPipe,
        "TLS write failed or was cancelled in flight",
    )
}

async fn write_record<IO: AsyncWriteRent>(io: &mut IO, record: Vec<u8>) -> io::Result<usize> {
    let (result, record) = io.write_all(record).await;
    rustls::recycle_tls_record_vec(record);
    result
}

async fn write_batch<IO: AsyncWriteRent>(
    io: &mut IO,
    mut batch: OwnedRecordBatch,
) -> io::Result<usize> {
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
    Ok(total)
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
        if self.write_in_flight {
            return Err(write_broken());
        }
        match take_queued(&mut self.session) {
            Some(queued) => write_queued(&mut self.io, queued, &mut self.write_in_flight).await,
            None => Ok(0),
        }
    }

    pub(crate) async fn handshake(
        &mut self,
        defer_tls13_tickets: bool,
    ) -> io::Result<(usize, usize)> {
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

fn read_plaintext<T: IoBufMut>(reader: &mut rustls::Reader<'_>, buf: &mut T) -> io::Result<usize> {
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
        if self.write_in_flight {
            return Err(write_broken());
        }
        let queued = take_queued(&mut self.session.borrow_mut());
        match queued {
            Some(queued) => write_queued(&mut self.io, queued, &mut self.write_in_flight).await,
            None => Ok(0),
        }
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
        (Ok(total), buf_vec)
    }

    async fn flush(&mut self) -> io::Result<()> {
        {
            let mut session = self.session.borrow_mut();
            session.writer().flush()?;
        }
        self.flush_pending().await?;
        self.io.flush().await
    }

    async fn shutdown(&mut self) -> io::Result<()> {
        self.session.borrow_mut().send_close_notify();
        self.flush_pending().await?;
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
        self.io.shutdown().await
    }

    async fn flush_staged(&mut self) -> io::Result<()> {
        self.flush_pending().await?;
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
        (Ok(n), buf)
    }

    // Real vectored write (httpjet fork): queue EVERY iovec into the rustls plaintext
    // writer, then flush the encrypted bytes — matching tokio's `write_vectored`-into-rustls
    // path (one buffered copy). Upstream 0.4.0 only wrote the FIRST iovec.
    async fn writev<T: IoVecBuf>(&mut self, buf_vec: T) -> BufResult<usize, T> {
        // Rustls consumes/copies plaintext synchronously; only its owned
        // ciphertext buffer enters the transport, while buf_vec stays rented
        // through every CQE. Descriptor scratch has already gone out of scope.
        let mut result = write_plaintext_iovecs(&mut self.session.writer(), &buf_vec);
        if matches!(result, Ok(0)) && buf_vec.read_iovec_len() > 0 && self.session.wants_write() {
            if let Err(e) = self.write_io().await {
                return (Err(e), buf_vec);
            }
            result = write_plaintext_iovecs(&mut self.session.writer(), &buf_vec);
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
        (Ok(total), buf_vec)
    }

    async fn flush(&mut self) -> io::Result<()> {
        self.session.writer().flush()?;
        while self.session.wants_write() {
            self.write_io().await?;
        }
        self.io.flush().await
    }

    async fn shutdown(&mut self) -> io::Result<()> {
        self.session.send_close_notify();

        while self.session.wants_write() {
            self.write_io().await?;
        }
        self.io.shutdown().await
    }

    #[inline]
    fn stages_borrowed_slices(&self) -> bool {
        true
    }

    #[inline]
    fn stage_borrowed_slices(&mut self, slices: &[io::IoSlice<'_>]) -> io::Result<usize> {
        self.session.writer().write_vectored(slices)
    }

    async fn flush_staged(&mut self) -> io::Result<()> {
        while self.session.wants_write() {
            if self.write_io().await? == 0 {
                break;
            }
        }
        Ok(())
    }

    #[inline]
    fn stage_close_notify(&mut self) {
        self.session.send_close_notify();
    }

    async fn shutdown_transport(&mut self) -> io::Result<()> {
        self.io.shutdown().await
    }
}
