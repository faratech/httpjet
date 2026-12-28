//! A streaming compression body: wraps an upstream [`StreamBody`] and emits a
//! compressed stream incrementally, frame by frame, without buffering the whole
//! body.
//!
//! Each codec drives a `std::io::Write` encoder whose sink is an internal
//! `Vec<u8>`. Upstream data frames are accumulated into a small input buffer
//! and written into the encoder + flushed once the buffer reaches
//! [`FLUSH_THRESHOLD`] (#326) — closing a compression block per upstream frame
//! wrecked the ratio and burned encoder CPU on small frames (a 4 KiB-framed
//! render compressed ~30-80% larger than one flushed in 32 KiB batches). SSE
//! (`text/event-stream`) is never compressed (`Compress::plan` refuses it). A
//! proxied feed a client may read as it arrives (`hj_core::ProxiedBody`) also
//! flushes whenever its upstream stalls ([`CompressStream::flush_when_idle`]);
//! local renders batch with no interactivity cost. On upstream
//! end-of-stream any buffered input is written and the encoder is *finished*
//! (its trailer/epilogue emitted). The concatenation of all emitted chunks is
//! a single, complete stream in the chosen coding.

use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use flate2::{Compress as FlateCompress, Compression, Crc, FlushCompress, Status as FlateStatus};
use hj_core::{BoxError, StreamBody};
use http_body::{Body, Frame, SizeHint};
use http_body_util::BodyExt;

use std::io::{self, Write};

use std::sync::{Mutex, PoisonError};

use zstd::stream::raw::{Encoder as RawZstdEncoder, InBuffer, Operation, OutBuffer};

use crate::brotli_tables::{BrotliWriter, brotli_writer};
use crate::encoding::{Encoding, Levels, zstd_window_log};

/// (#326) Accumulate this many bytes of upstream input before writing them into
/// the encoder and flushing a block. Bounds both the compression-block size
/// (ratio) and the worst-case latency added while a slow upstream fills the
/// buffer; the terminal `finish()` always flushes whatever remains.
const FLUSH_THRESHOLD: usize = 32 * 1024;
/// Size zstd is told to expect of a progressive body (an HTML page). A stream has no
/// length, so zstd sizes its match tables for a large input: at level 3 twice the tables
/// it uses for the same page encoded whole, and its match search took 37% more cycles on
/// progressive template pages (115 KiB, aarch64). A larger body is still encoded correctly, with
/// the smaller window.
const PROGRESSIVE_SIZE_HINT: u32 = 128 * 1024;

thread_local! {
    static STREAM_OUT_LOCAL: std::cell::RefCell<Vec<Vec<u8>>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

/// Encoder sinks and input batches. Every streamed response used to grow fresh
/// ones per block; pooled, they stay resident and each emitted block returns its
/// buffer once the client side has written it.
static STREAM_OUT: hj_core::TieredPool<Vec<u8>> =
    hj_core::TieredPool::new(&STREAM_OUT_LOCAL, 8, 32);

/// Largest pooled sink or batch buffer; a block that grew past it frees it.
const STREAM_OUT_KEEP: usize = 64 * 1024;

/// Initial room for the next encoder sink (compressed output of one batch).
const SINK_ROOM: usize = 16 * 1024;

fn next_sink(input_len: usize) -> Vec<u8> {
    STREAM_OUT.take_buf(input_len.min(SINK_ROOM), SINK_ROOM)
}

fn block_bytes(buf: Vec<u8>) -> Bytes {
    STREAM_OUT.freeze(buf, STREAM_OUT_KEEP)
}

/// The last block and the codec's end in one buffer; the other one goes back to the pool.
fn join_end(block: Vec<u8>, end: Vec<u8>) -> Vec<u8> {
    if block.is_empty() {
        STREAM_OUT.give_buf(block, STREAM_OUT_KEEP);
        return end;
    }
    let mut out = block;
    out.extend_from_slice(&end);
    STREAM_OUT.give_buf(end, STREAM_OUT_KEEP);
    out
}

/// Always-ready empty DATA frames make no compression or wire progress. Return
/// `Pending` after this many so a faulty producer cannot monopolize one runtime
/// thread inside a single [`Body::poll_frame`] call.
const READY_EMPTY_YIELD_INTERVAL: usize = 64;

/// A codec-agnostic incremental encoder over a `Vec<u8>` sink. Each call to
/// [`BlockEncoder::write_block`] compresses + flushes a chunk and returns the
/// bytes produced so far; [`BlockEncoder::finish`] consumes the encoder and
/// returns the final trailer/epilogue bytes (mandatory — skipping it truncates
/// the stream).
pub(crate) trait BlockEncoder: Send + Sync {
    /// An encoder with its own input buffer can absorb the first small
    /// progressive frames without emitting a block or retaining their leases.
    fn stage_prefix(&mut self, _input: &[u8]) -> io::Result<bool> {
        Ok(false)
    }

    /// Compress `buf`, flush, and return any bytes the encoder produced.
    fn write_block(&mut self, buf: &[u8]) -> io::Result<Vec<u8>>;
    /// Compress `buf` without closing a block; returns what the encoder chose to emit.
    fn write(&mut self, buf: &[u8]) -> io::Result<Vec<u8>> {
        self.write_block(buf)
    }
    /// Compress `buf` and leave every flush decision to the codec, so a body fed in
    /// slices encodes as it would in one call.
    fn write_unflushed(&mut self, buf: &[u8]) -> io::Result<Vec<u8>> {
        self.write(buf)
    }
    /// Advisory only, before the first write. No promised frame length.
    fn expect_size(&mut self, _bytes: u32, _fast_html: bool) {}
    /// Finalize the stream, returning the trailing bytes.
    fn finish(self: Box<Self>) -> io::Result<Vec<u8>>;
}

/// Pooled `flate2::Compress` deflate states reused across streamed gzip responses
/// (avoids allocating + zeroing ~256 KiB of miniz_oxide hash tables per stream). The one
/// returned last goes out first: its tables may still be in the CPU's cache.
static GZIP_STREAM_POOL: Mutex<Vec<(u32, FlateCompress)>> = Mutex::new(Vec::new());
const GZIP_STREAM_POOL_CAP: usize = 8;

/// Standard 10-byte RFC 1952 gzip header (deflate, no flags, mtime=0, OS=unknown).
const GZIP_HEADER: [u8; 10] = [0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 255];

fn take_gzip_compress(level: u32) -> FlateCompress {
    let pooled = {
        let mut pool = GZIP_STREAM_POOL
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        pool.iter()
            .rposition(|(l, _)| *l == level)
            .map(|i| pool.swap_remove(i).1)
    };
    if let Some(mut comp) = pooled {
        comp.reset();
        return comp;
    }
    FlateCompress::new(Compression::new(level), false)
}

fn return_gzip_compress(level: u32, comp: FlateCompress) {
    let mut pool = GZIP_STREAM_POOL
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    if pool.len() < GZIP_STREAM_POOL_CAP {
        pool.push((level, comp));
    }
}

struct GzipEnc {
    level: u32,
    compress: Option<FlateCompress>,
    crc: Crc,
    sink: Vec<u8>,
}

impl GzipEnc {
    fn new(level: u32) -> Self {
        let mut sink = next_sink(SINK_ROOM);
        sink.extend_from_slice(&GZIP_HEADER);
        Self {
            level,
            compress: Some(take_gzip_compress(level)),
            crc: Crc::new(),
            sink,
        }
    }

    fn pump(&mut self, mut input: &[u8], flush: FlushCompress) -> io::Result<()> {
        let Some(comp) = self.compress.as_mut() else {
            return Err(io::Error::other("gzip compressor missing"));
        };
        loop {
            let before_in = comp.total_in();
            let before_out = comp.total_out();
            // Ensure room for compressed output so compress_vec can make progress.
            if self.sink.capacity() - self.sink.len() < 1024 {
                self.sink.reserve(input.len().max(4096));
            }
            let status = comp
                .compress_vec(input, &mut self.sink, flush)
                .map_err(io::Error::other)?;
            let consumed = (comp.total_in() - before_in) as usize;
            let produced = (comp.total_out() - before_out) as usize;
            input = input.get(consumed..).unwrap_or(&[]);
            match flush {
                FlushCompress::None => {
                    if input.is_empty() && produced == 0 {
                        break;
                    }
                    if input.is_empty() && self.sink.capacity() - self.sink.len() >= 1024 {
                        break;
                    }
                }
                FlushCompress::Sync => {
                    if status == FlateStatus::StreamEnd {
                        break;
                    }
                    if input.is_empty()
                        && ((status == FlateStatus::Ok
                            && self.sink.capacity() - self.sink.len() >= 1024)
                            || (produced == 0 && status == FlateStatus::BufError))
                    {
                        break;
                    }
                }
                FlushCompress::Finish => {
                    if status == FlateStatus::StreamEnd {
                        break;
                    }
                }
                _ => break,
            }
        }
        Ok(())
    }
}

impl Drop for GzipEnc {
    fn drop(&mut self) {
        if let Some(comp) = self.compress.take() {
            return_gzip_compress(self.level, comp);
        }
        let sink = std::mem::take(&mut self.sink);
        if sink.capacity() > 0 {
            STREAM_OUT.give_buf(sink, STREAM_OUT_KEEP);
        }
    }
}

impl BlockEncoder for GzipEnc {
    fn write_block(&mut self, buf: &[u8]) -> io::Result<Vec<u8>> {
        self.crc.update(buf);
        self.pump(buf, FlushCompress::Sync)?;
        Ok(std::mem::replace(&mut self.sink, next_sink(buf.len())))
    }
    fn write_unflushed(&mut self, buf: &[u8]) -> io::Result<Vec<u8>> {
        self.crc.update(buf);
        self.pump(buf, FlushCompress::None)?;
        if self.sink.is_empty() {
            return Ok(Vec::new());
        }
        Ok(std::mem::replace(&mut self.sink, next_sink(buf.len())))
    }
    fn finish(mut self: Box<Self>) -> io::Result<Vec<u8>> {
        self.pump(&[], FlushCompress::Finish)?;
        self.sink.extend_from_slice(&self.crc.sum().to_le_bytes());
        self.sink
            .extend_from_slice(&self.crc.amount().to_le_bytes());
        Ok(std::mem::take(&mut self.sink))
    }
}

/// zstd contexts reused across streamed responses. A fresh streaming context at the egress
/// level allocates a multi-MiB window buffer and zeroes its match tables, and under the
/// prod allocator settings those pages are decommitted on free and faulted back in for the
/// next response. Global (not per-thread) and small: streamed responses are a few per second,
/// and a per-thread pool would keep a multi-MiB context resident on every runtime thread.
/// Last in, first out, as for gzip.
static ZSTD_STREAM_POOL: Mutex<Vec<(i32, RawZstdEncoder<'static>)>> = Mutex::new(Vec::new());
const ZSTD_STREAM_POOL_CAP: usize = 8;

fn take_zstd_stream_encoder(level: i32) -> io::Result<RawZstdEncoder<'static>> {
    let pooled = {
        let mut pool = ZSTD_STREAM_POOL
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        pool.iter()
            .rposition(|(l, _)| *l == level)
            .map(|i| pool.swap_remove(i).1)
    };
    if let Some(enc) = pooled {
        return Ok(enc);
    }
    let mut enc = RawZstdEncoder::new(level)?;
    // Pooled per level and kept across `reinit`, so the cap is set once here.
    if let Some(window_log) = zstd_window_log(level) {
        enc.set_parameter(zstd::zstd_safe::CParameter::WindowLog(window_log))?;
    }
    Ok(enc)
}

/// Return a context whose frame finished cleanly; `reinit` resets the session and keeps the
/// level. One dropped mid-stream (client gone) is simply freed.
fn return_zstd_stream_encoder(
    level: i32,
    mut enc: RawZstdEncoder<'static>,
    hinted: bool,
    long_matches: bool,
) {
    if enc.reinit().is_err()
        || (hinted
            && enc
                .set_parameter(zstd::zstd_safe::CParameter::SrcSizeHint(0))
                .is_err())
        || (long_matches
            && enc
                .set_parameter(zstd::zstd_safe::CParameter::MinMatch(0))
                .is_err())
    {
        return;
    }
    let mut pool = ZSTD_STREAM_POOL
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    if pool.len() < ZSTD_STREAM_POOL_CAP {
        pool.push((level, enc));
    }
}

/// A pooled raw encoder that writes into its sink directly. `zstd::stream::write::Encoder`
/// makes the same frames, but through a 32 KiB buffer that every stream allocates anew.
struct ZstdEnc {
    enc: Option<RawZstdEncoder<'static>>,
    sink: Vec<u8>,
    level: i32,
    /// Both parameters survive a session reset. Undo only those set
    /// on this stream before making the encoder available for reuse.
    hinted: bool,
    long_matches: bool,
}

impl Drop for ZstdEnc {
    fn drop(&mut self) {
        if let Some(enc) = self.enc.take() {
            return_zstd_stream_encoder(self.level, enc, self.hinted, self.long_matches);
        }
        let sink = std::mem::take(&mut self.sink);
        if sink.capacity() > 0 {
            STREAM_OUT.give_buf(sink, STREAM_OUT_KEEP);
        }
    }
}

impl ZstdEnc {
    /// One call of the codec, with room for output behind what the sink holds.
    fn step(
        &mut self,
        call: impl FnOnce(
            &mut RawZstdEncoder<'static>,
            &mut OutBuffer<'_, Vec<u8>>,
        ) -> io::Result<usize>,
    ) -> io::Result<usize> {
        let Some(enc) = self.enc.as_mut() else {
            return Err(io::Error::other("zstd encoder missing"));
        };
        if self.sink.capacity() - self.sink.len() < 1024 {
            self.sink.reserve(SINK_ROOM);
        }
        let at = self.sink.len();
        call(enc, &mut OutBuffer::around_pos(&mut self.sink, at))
    }

    fn feed(&mut self, buf: &[u8]) -> io::Result<()> {
        let mut input = InBuffer::around(buf);
        while input.pos() < buf.len() {
            self.step(|enc, out| enc.run(&mut input, out))?;
        }
        Ok(())
    }
}

impl BlockEncoder for ZstdEnc {
    fn stage_prefix(&mut self, input: &[u8]) -> io::Result<bool> {
        self.feed(input)?;
        Ok(true)
    }

    fn write_block(&mut self, buf: &[u8]) -> io::Result<Vec<u8>> {
        self.feed(buf)?;
        while self.step(|enc, out| enc.flush(out))? != 0 {}
        Ok(std::mem::replace(&mut self.sink, next_sink(buf.len())))
    }
    fn write(&mut self, buf: &[u8]) -> io::Result<Vec<u8>> {
        self.feed(buf)?;
        if self.sink.is_empty() {
            return Ok(Vec::new());
        }
        Ok(std::mem::replace(&mut self.sink, next_sink(buf.len())))
    }
    fn expect_size(&mut self, bytes: u32, fast_html: bool) {
        let Some(enc) = self.enc.as_mut() else {
            return;
        };
        self.hinted |= enc
            .set_parameter(zstd::zstd_safe::CParameter::SrcSizeHint(bytes))
            .is_ok();
        if fast_html {
            self.long_matches |= enc
                .set_parameter(zstd::zstd_safe::CParameter::MinMatch(7))
                .is_ok();
        }
    }
    fn finish(mut self: Box<Self>) -> io::Result<Vec<u8>> {
        while self.step(|enc, out| enc.finish(out, false))? != 0 {}
        if let Some(enc) = self.enc.take() {
            return_zstd_stream_encoder(self.level, enc, self.hinted, self.long_matches);
        }
        Ok(std::mem::take(&mut self.sink))
    }
}

/// Sink for [`BrotliEnc`] that returns its pooled `Vec<u8>` to [`STREAM_OUT`]
/// on drop and suppresses writes from `BrotliWriter::drop`'s abandoned FINISH
/// flush when a streaming response is cancelled mid-body.
struct BrotliSink {
    buf: Vec<u8>,
    active: bool,
}

impl io::Write for BrotliSink {
    #[inline]
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.active {
            self.buf.extend_from_slice(data);
        }
        Ok(data.len())
    }

    #[inline]
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for BrotliSink {
    fn drop(&mut self) {
        let sink = std::mem::take(&mut self.buf);
        if sink.capacity() > 0 {
            STREAM_OUT.give_buf(sink, STREAM_OUT_KEEP);
        }
    }
}

struct BrotliEnc(BrotliWriter<BrotliSink>);
impl BlockEncoder for BrotliEnc {
    fn write_block(&mut self, buf: &[u8]) -> io::Result<Vec<u8>> {
        self.0.get_mut().active = true;
        let res = self.0.write_all(buf).and_then(|()| self.0.flush());
        self.0.get_mut().active = false;
        res?;
        Ok(std::mem::replace(
            &mut self.0.get_mut().buf,
            next_sink(buf.len()),
        ))
    }
    fn write_unflushed(&mut self, buf: &[u8]) -> io::Result<Vec<u8>> {
        self.0.get_mut().active = true;
        let res = self.0.write_all(buf);
        self.0.get_mut().active = false;
        res?;
        if self.0.get_ref().buf.is_empty() {
            return Ok(Vec::new());
        }
        Ok(std::mem::replace(
            &mut self.0.get_mut().buf,
            next_sink(buf.len()),
        ))
    }
    fn finish(mut self: Box<Self>) -> io::Result<Vec<u8>> {
        // `into_inner` performs the brotli FINISH operation before returning.
        self.0.get_mut().active = true;
        let BrotliEnc(w) = *self;
        let mut sink = w.into_inner();
        Ok(std::mem::take(&mut sink.buf))
    }
}

/// Input given to the codec between two yields of [`encode_in_slices`].
const ENCODE_SLICE: usize = 64 * 1024;

fn block_encoder(enc: Encoding, levels: &Levels) -> Option<Box<dyn BlockEncoder>> {
    match enc {
        Encoding::Gzip => Some(Box::new(GzipEnc::new(levels.gzip))),
        Encoding::Zstd => Some(Box::new(ZstdEnc {
            enc: Some(take_zstd_stream_encoder(levels.zstd).ok()?),
            sink: next_sink(SINK_ROOM),
            level: levels.zstd,
            hinted: false,
            long_matches: false,
        })),
        Encoding::Brotli => Some(Box::new(BrotliEnc(brotli_writer(
            BrotliSink {
                buf: next_sink(SINK_ROOM),
                active: false,
            },
            levels.brotli_q,
            levels.brotli_lgwin,
        )))),
    }
}

/// Encode a whole body `ENCODE_SLICE` bytes at a time, giving the runtime worker back
/// between slices. A multi-megabyte one-shot encode holds its worker for the whole
/// encode and stalls every request queued behind it; this keeps the work on the same
/// task and thread, so no allocator heap or codec context is created for it.
pub(crate) async fn encode_in_slices(
    enc: Encoding,
    input: &[u8],
    levels: &Levels,
) -> Option<Vec<u8>> {
    let mut encoder = block_encoder(enc, levels)?;
    let mut out = Vec::with_capacity(input.len() / 4 + 64);
    let mut slices = input.chunks(ENCODE_SLICE).peekable();
    while let Some(slice) = slices.next() {
        let chunk = encoder.write_unflushed(slice).ok()?;
        out.extend_from_slice(&chunk);
        STREAM_OUT.give_buf(chunk, STREAM_OUT_KEEP);
        if slices.peek().is_some() {
            // Not a bare self-wake: that re-queues this task on its own worker ahead of
            // requests arriving from other threads, which the worker then reaches only
            // every 61 polls. The runtime's yield runs those first.
            tokio::task::yield_now().await;
        }
    }
    let tail = encoder.finish().ok()?;
    out.extend_from_slice(&tail);
    STREAM_OUT.give_buf(tail, STREAM_OUT_KEEP);
    Some(out)
}

/// State of the encoder driving an upstream body.
enum EncState {
    /// Actively reading upstream frames and compressing them.
    Active(Box<dyn BlockEncoder>),
    /// Upstream yielded a trailers (non-data) frame while the codec was still active. The codec
    /// has been finished and its epilogue emitted; this frame must be sent NEXT (before EOF) so
    /// the order is [compressed data] → [codec epilogue] → [trailers], never the reverse (a
    /// truncated compressed body + an illegal DATA-after-trailers frame — RFC 7540/9114).
    PendingTrailers(Frame<Bytes>),
    /// Everything has been emitted.
    Done,
}

/// `http_body::Body` adapter that compresses an inner [`StreamBody`] with a
/// chosen [`Encoding`].
pub struct CompressStream {
    inner: StreamBody,
    state: EncState,
    /// (#326) Upstream bytes accumulated but not yet written to the encoder;
    /// flushed as one block once it reaches [`FLUSH_THRESHOLD`] or at EOF.
    pending_in: Vec<u8>,
    /// Initial bytes already copied into the codec, still awaiting a flush.
    staged_prefix_len: usize,
    /// Emit the first block as soon as the upstream stalls instead of waiting for a
    /// full batch (see [`CompressStream::flush_first_when_idle`]).
    flush_first_when_idle: bool,
    /// Emit the pending block every time the upstream stalls (see
    /// [`CompressStream::flush_when_idle`]).
    flush_when_idle: bool,
    /// After the first block, hand upstream frames straight to the encoder and let it
    /// close blocks itself (see [`CompressStream::flush_first_when_idle`]).
    unbatched_rest: bool,
    /// Consecutive always-ready empty DATA frames skipped since real payload.
    skipped_empty_frames: usize,
}

impl CompressStream {
    /// Wrap `inner` with an incremental encoder for `enc` at the given `levels`,
    /// returning the unmodified `inner` stream if encoder creation fails (e.g. OOM).
    pub fn try_new(inner: StreamBody, enc: Encoding, levels: &Levels) -> Result<Self, StreamBody> {
        let Some(encoder) = block_encoder(enc, levels) else {
            return Err(inner);
        };
        Ok(CompressStream {
            inner,
            state: EncState::Active(encoder),
            pending_in: Vec::new(),
            staged_prefix_len: 0,
            flush_first_when_idle: false,
            flush_when_idle: false,
            unbatched_rest: false,
            skipped_empty_frames: 0,
        })
    }

    #[cfg(test)]
    pub fn new(inner: StreamBody, enc: Encoding, levels: &Levels) -> Self {
        Self::try_new(inner, enc, levels)
            .ok()
            .expect("test block_encoder init")
    }

    /// For a body the backend is still producing (`crate::ProgressiveBody`): its first
    /// bytes usually carry the page head, which a browser acts on before the rest arrives,
    /// so they go out when the upstream first stalls. The rest is not flushed early: its
    /// reader gains nothing from the middle of the page arriving in pieces, and on
    /// progressive template pages (115 KiB, aarch64) batching it here in 32 KiB blocks cost a
    /// fifth more CPU than the buffered miss, in cache misses on a second copy of the
    /// body. The encoder takes each frame as it arrives and closes its own blocks.
    pub fn flush_first_when_idle(self) -> Self {
        self.progressive(PROGRESSIVE_SIZE_HINT, false)
    }

    pub(super) fn flush_fast_html(self) -> Self {
        self.progressive(256 * 1024, true)
    }

    fn progressive(mut self, size_hint: u32, fast_html: bool) -> Self {
        if let EncState::Active(enc) = &mut self.state {
            enc.expect_size(size_hint, fast_html);
        }
        self.flush_first_when_idle = true;
        self.unbatched_rest = true;
        self
    }

    pub(crate) fn with_size_hint(mut self, bytes: u64) -> Self {
        if (1..=8 * 1024 * 1024).contains(&bytes)
            && let EncState::Active(encoder) = &mut self.state
        {
            encoder.expect_size(bytes as u32, false);
        }
        self
    }

    /// For a proxied feed (`hj_core::ProxiedBody`): a client may be consuming it as it
    /// arrives, so whatever is pending goes out whenever the upstream stalls. A fast
    /// upstream still batches, since nothing is pending-and-idle between its frames.
    pub fn flush_when_idle(mut self) -> Self {
        self.flush_when_idle = true;
        self
    }

    /// Box this into the workspace [`StreamBody`] type.
    pub fn boxed_stream(self) -> StreamBody {
        BodyExt::boxed(self)
    }
}

impl Drop for CompressStream {
    fn drop(&mut self) {
        STREAM_OUT.give_buf(std::mem::take(&mut self.pending_in), STREAM_OUT_KEEP);
    }
}

impl Body for CompressStream {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        loop {
            match &mut self.state {
                EncState::Active(_) => {
                    // Pull the next upstream frame.
                    match Pin::new(&mut self.inner).poll_frame(cx) {
                        Poll::Pending => {
                            if !(self.flush_first_when_idle || self.flush_when_idle)
                                || (self.pending_in.is_empty() && self.staged_prefix_len == 0)
                            {
                                return Poll::Pending;
                            }
                            let this = &mut *self;
                            this.flush_first_when_idle = false;
                            this.staged_prefix_len = 0;
                            let EncState::Active(enc) = &mut this.state else {
                                unreachable!("state is Active in this arm");
                            };
                            let written = enc.write_block(&this.pending_in);
                            this.pending_in.clear();
                            // The upstream registered the waker, so an empty write can wait.
                            return match written {
                                Ok(buf) if buf.is_empty() => Poll::Pending,
                                Ok(buf) => Poll::Ready(Some(Ok(Frame::data(block_bytes(buf))))),
                                Err(e) => Poll::Ready(Some(Err(Box::new(e) as BoxError))),
                            };
                        }
                        Poll::Ready(Some(Err(e))) => return Poll::Ready(Some(Err(e))),
                        Poll::Ready(Some(Ok(frame))) => {
                            let data = match frame.into_data() {
                                Ok(d) => d,
                                Err(non_data) => {
                                    // A trailers (non-data) frame. The codec epilogue MUST be
                                    // emitted BEFORE the trailers (and no DATA may follow a
                                    // trailers frame — RFC 7540/9114). Finish the codec now, send
                                    // its epilogue, and stash the trailers for the next poll —
                                    // never forward them with the encoder still open (which would
                                    // truncate the body and emit an illegal post-trailers DATA).
                                    let EncState::Active(mut enc) =
                                        std::mem::replace(&mut self.state, EncState::Done)
                                    else {
                                        return Poll::Ready(None);
                                    };
                                    // (#326) Drain any buffered input into the encoder, then
                                    // finish; concatenate both outputs into the single terminal
                                    // chunk ([final block][epilogue]) before the trailers.
                                    let pending = std::mem::take(&mut self.pending_in);
                                    let written =
                                        if pending.is_empty() && self.staged_prefix_len == 0 {
                                            Ok(Vec::new())
                                        } else {
                                            enc.write_block(&pending)
                                        };
                                    STREAM_OUT.give_buf(pending, STREAM_OUT_KEEP);
                                    let block = match written {
                                        Ok(b) => b,
                                        Err(e) => {
                                            return Poll::Ready(Some(Err(Box::new(e) as BoxError)));
                                        }
                                    };
                                    match enc.finish() {
                                        Ok(end) => {
                                            let out = join_end(block, end);
                                            if out.is_empty() {
                                                // Nothing to emit ⇒ send the trailers now, then EOF.
                                                return Poll::Ready(Some(Ok(non_data)));
                                            }
                                            self.state = EncState::PendingTrailers(non_data);
                                            return Poll::Ready(Some(Ok(Frame::data(
                                                block_bytes(out),
                                            ))));
                                        }
                                        Err(e) => {
                                            return Poll::Ready(Some(Err(Box::new(e) as BoxError)));
                                        }
                                    }
                                }
                            };
                            if data.is_empty() {
                                self.skipped_empty_frames += 1;
                                if self.skipped_empty_frames == READY_EMPTY_YIELD_INTERVAL {
                                    self.skipped_empty_frames = 0;
                                    cx.waker().wake_by_ref();
                                    return Poll::Pending;
                                }
                                continue;
                            }
                            self.skipped_empty_frames = 0;
                            // (#326) Accumulate upstream frames; only compress + flush a block
                            // once FLUSH_THRESHOLD is reached, the upstream stalls on a
                            // `flush_when_idle` feed, or at EOF/trailers. SSE is never routed here.
                            if self.unbatched_rest && !self.flush_first_when_idle {
                                let EncState::Active(enc) = &mut self.state else {
                                    unreachable!("state is Active in this arm");
                                };
                                match enc.write(&data) {
                                    Ok(buf) if buf.is_empty() => continue,
                                    Ok(buf) => {
                                        return Poll::Ready(Some(Ok(Frame::data(block_bytes(
                                            buf,
                                        )))));
                                    }
                                    Err(e) => {
                                        return Poll::Ready(Some(Err(Box::new(e) as BoxError)));
                                    }
                                }
                            }
                            // Preserve the original flush boundary (including the
                            // entire frame which crosses it). Zstd can consume a
                            // short prefix now, freeing the upstream slab immediately.
                            let reaches_block =
                                data.len() >= FLUSH_THRESHOLD - self.staged_prefix_len;
                            let direct = self.pending_in.is_empty() && reaches_block;
                            if self.flush_first_when_idle
                                && !direct
                                && self.pending_in.is_empty()
                                && let EncState::Active(enc) = &mut self.state
                            {
                                match enc.stage_prefix(&data) {
                                    Ok(true) => {
                                        self.staged_prefix_len += data.len();
                                        continue;
                                    }
                                    Ok(false) => {}
                                    Err(e) => return Poll::Ready(Some(Err(Box::new(e)))),
                                }
                            }
                            if !direct {
                                if self.pending_in.capacity() == 0 {
                                    self.pending_in =
                                        STREAM_OUT.take_buf(FLUSH_THRESHOLD, FLUSH_THRESHOLD);
                                }
                                self.pending_in.extend_from_slice(&data);
                                if self.pending_in.len() < FLUSH_THRESHOLD {
                                    continue;
                                }
                            }
                            let this = &mut *self;
                            this.flush_first_when_idle = false;
                            this.staged_prefix_len = 0;
                            let EncState::Active(enc) = &mut this.state else {
                                unreachable!("state is Active in this arm");
                            };
                            // A complete block already has contiguous storage. Borrow
                            // it for the encoder instead of copying the whole frame.
                            let written = if direct {
                                enc.write_block(&data)
                            } else {
                                let block = enc.write_block(&this.pending_in);
                                this.pending_in.clear();
                                block
                            };
                            match written {
                                Ok(buf) if buf.is_empty() => continue, // encoder buffering
                                Ok(buf) => {
                                    return Poll::Ready(Some(Ok(Frame::data(block_bytes(buf)))));
                                }
                                Err(e) => return Poll::Ready(Some(Err(Box::new(e) as BoxError))),
                            }
                        }
                        Poll::Ready(None) => {
                            // Upstream done: drain buffered input, then finish the compressed
                            // stream; the terminal chunk is [final block][epilogue] concatenated.
                            if let EncState::Active(mut enc) =
                                std::mem::replace(&mut self.state, EncState::Done)
                            {
                                let pending = std::mem::take(&mut self.pending_in);
                                let written = if pending.is_empty() && self.staged_prefix_len == 0 {
                                    Ok(Vec::new())
                                } else {
                                    enc.write_block(&pending)
                                };
                                STREAM_OUT.give_buf(pending, STREAM_OUT_KEEP);
                                let block = match written {
                                    Ok(b) => b,
                                    Err(e) => {
                                        return Poll::Ready(Some(Err(Box::new(e) as BoxError)));
                                    }
                                };
                                match enc.finish() {
                                    Ok(end) => {
                                        let out = join_end(block, end);
                                        if out.is_empty() {
                                            return Poll::Ready(None);
                                        }
                                        return Poll::Ready(Some(Ok(Frame::data(block_bytes(
                                            out,
                                        )))));
                                    }
                                    Err(e) => {
                                        return Poll::Ready(Some(Err(Box::new(e) as BoxError)));
                                    }
                                }
                            }
                            return Poll::Ready(None);
                        }
                    }
                }
                EncState::PendingTrailers(_) => {
                    // The epilogue was already emitted; deliver the stashed trailers, then EOF.
                    if let EncState::PendingTrailers(frame) =
                        std::mem::replace(&mut self.state, EncState::Done)
                    {
                        return Poll::Ready(Some(Ok(frame)));
                    }
                    return Poll::Ready(None);
                }
                EncState::Done => return Poll::Ready(None),
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        matches!(self.state, EncState::Done)
    }

    fn size_hint(&self) -> SizeHint {
        // Compressed length is unknown up front.
        SizeHint::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sliced_encode_yields_between_slices_and_matches_one_shot_size() {
        use std::task::Waker;

        let mut input = Vec::new();
        for i in 0..(5 * ENCODE_SLICE / 16 + 3) {
            input.extend_from_slice(format!("<li>row {i:08}</li>").as_bytes());
        }
        let levels = Levels::default();
        for enc in [Encoding::Gzip, Encoding::Zstd, Encoding::Brotli] {
            let mut fut = std::pin::pin!(encode_in_slices(enc, &input, &levels));
            let mut cx = Context::from_waker(Waker::noop());
            let mut yields = 0;
            let out = loop {
                match fut.as_mut().poll(&mut cx) {
                    Poll::Ready(out) => break out.expect("encode"),
                    Poll::Pending => yields += 1,
                }
            };
            assert_eq!(yields, input.len().div_ceil(ENCODE_SLICE) - 1, "{enc:?}");
            assert_eq!(
                crate::encoding::decode_bytes(enc, &out).as_deref(),
                Some(&input[..]),
                "{enc:?}"
            );
            let one_shot = crate::encoding::encode_bytes(enc, &input, &levels).expect("one shot");
            assert!(
                out.len() <= one_shot.len() + one_shot.len() / 20,
                "{enc:?}: sliced {} vs one-shot {}",
                out.len(),
                one_shot.len()
            );
        }
    }
    use crate::test_util::{gunzip, unbrotli, unzstd};
    use http_body_util::{BodyExt, Full};
    use std::io::Read;

    fn decode(enc: Encoding, data: &[u8]) -> Vec<u8> {
        match enc {
            Encoding::Gzip => gunzip(data),
            Encoding::Zstd => unzstd(data),
            Encoding::Brotli => unbrotli(data),
        }
    }

    fn into_stream_body<B>(b: B) -> StreamBody
    where
        B: Body<Data = Bytes> + Send + Sync + 'static,
        B::Error: std::error::Error + Send + Sync + 'static,
    {
        b.map_err(|e| Box::new(e) as BoxError).boxed()
    }

    #[tokio::test]
    async fn full_sized_frames_skip_input_copy_and_reset_advisory_size() {
        let data = Bytes::from(vec![b'x'; FLUSH_THRESHOLD * 4]);
        for coding in [Encoding::Zstd, Encoding::Gzip, Encoding::Brotli] {
            let source = || into_stream_body(http_body_util::Full::new(data.clone()));
            let mut stream = CompressStream::new(source(), coding, &Levels::default())
                .with_size_hint(data.len() as u64);
            let mut wire = Vec::new();
            while let Some(f) = stream.frame().await {
                wire.extend_from_slice(f.unwrap().data_ref().unwrap());
                assert_eq!(stream.pending_in.capacity(), 0);
            }
            assert_eq!(decode(coding, &wire), data.as_ref());
        }
    }

    /// A progressive body is encoded with the match tables zstd picks for a page-sized
    /// input, as the buffered encode of the same page is: its output is the size of that
    /// encode, not of an unhinted stream's.
    #[tokio::test]
    async fn progressive_zstd_stream_is_sized_like_a_page() {
        let mut page = Vec::new();
        let mut x = 0x2545_f491_4f6c_dd1du64;
        while page.len() < 115 * 1024 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            page.extend_from_slice(
                format!(
                    "<li class=\"row r{}\"><a href=\"/moon/{}\">{}</a></li>\n",
                    x % 7,
                    x % 9973,
                    x % 100_003
                )
                .as_bytes(),
            );
        }
        let levels = Levels::default();
        let collect = |stream: CompressStream| async move {
            let mut out = Vec::new();
            let mut body = stream.boxed_stream();
            while let Some(frame) = body.frame().await {
                if let Ok(data) = frame.unwrap().into_data() {
                    out.extend_from_slice(&data);
                }
            }
            out
        };
        let source = || into_stream_body(Full::new(Bytes::from(page.clone())));
        let plain = collect(CompressStream::new(source(), Encoding::Zstd, &levels)).await;
        let hinted =
            collect(CompressStream::new(source(), Encoding::Zstd, &levels).flush_first_when_idle())
                .await;
        let whole = crate::encoding::zstd_bytes_level(&page, levels.zstd).unwrap();
        assert_eq!(zstd::decode_all(hinted.as_slice()).unwrap(), page);
        assert_eq!(hinted.len(), whole.len(), "the page-sized parameters");
        assert_ne!(plain.len(), hinted.len(), "an unhinted stream differs");
        // A later stream from the pool is unhinted again.
        let again = collect(CompressStream::new(source(), Encoding::Zstd, &levels)).await;
        assert_eq!(again.len(), plain.len());
    }

    async fn compress(enc: Encoding, inner: StreamBody) -> Vec<u8> {
        CompressStream::new(inner, enc, &Levels::default())
            .boxed_stream()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec()
    }

    async fn single_frame(enc: Encoding) {
        let payload = b"hello streaming world ".repeat(50);
        let inner = into_stream_body(Full::new(Bytes::from(payload.clone())));
        let comp = compress(enc, inner).await;
        assert_eq!(decode(enc, &comp), payload, "single-frame {enc:?}");
    }

    async fn multi_frame(enc: Encoding) {
        use futures_like::iter_body;
        let chunks: Vec<Bytes> = (0..10)
            .map(|i| Bytes::from(format!("chunk-{i}-").repeat(40)))
            .collect();
        let expected: Vec<u8> = chunks.iter().flat_map(|c| c.to_vec()).collect();

        let inner = into_stream_body(iter_body(chunks));
        let comp = compress(enc, inner).await;
        assert_eq!(decode(enc, &comp), expected, "multi-frame {enc:?}");
    }

    #[tokio::test]
    async fn ready_empty_frames_yield_before_payload() {
        use futures_like::iter_body;
        use std::task::Waker;

        for enc in [Encoding::Gzip, Encoding::Zstd, Encoding::Brotli] {
            let payload = Bytes::from_static(b"payload after ready empty frames");
            let mut frames = vec![Bytes::new(); READY_EMPTY_YIELD_INTERVAL + 1];
            frames.push(payload.clone());
            let inner = into_stream_body(iter_body(frames));
            let mut body = CompressStream::new(inner, enc, &Levels::default()).boxed_stream();
            let mut cx = Context::from_waker(Waker::noop());

            assert!(
                matches!(Pin::new(&mut body).poll_frame(&mut cx), Poll::Pending),
                "{enc:?}: a long ready empty run must yield before its payload"
            );
            let compressed = body.collect().await.unwrap().to_bytes();
            assert_eq!(decode(enc, &compressed), payload, "{enc:?}");
        }
    }

    #[tokio::test]
    async fn many_ready_empty_frames_reach_clean_eof() {
        use futures_like::iter_body;

        for enc in [Encoding::Gzip, Encoding::Zstd, Encoding::Brotli] {
            let inner = into_stream_body(iter_body(vec![Bytes::new(); 10_000]));
            let compressed =
                tokio::time::timeout(std::time::Duration::from_secs(2), compress(enc, inner))
                    .await
                    .expect("finite empty stream must reach EOF");
            assert!(decode(enc, &compressed).is_empty(), "{enc:?}");
        }
    }

    #[tokio::test]
    async fn gzip_single_frame_round_trips() {
        single_frame(Encoding::Gzip).await;
    }
    #[tokio::test]
    async fn gzip_multi_frame_round_trips() {
        multi_frame(Encoding::Gzip).await;
    }
    #[tokio::test]
    async fn zstd_single_frame_round_trips() {
        single_frame(Encoding::Zstd).await;
    }
    #[tokio::test]
    async fn zstd_multi_frame_round_trips() {
        multi_frame(Encoding::Zstd).await;
    }
    #[tokio::test]
    async fn brotli_single_frame_round_trips() {
        single_frame(Encoding::Brotli).await;
    }
    #[tokio::test]
    async fn brotli_multi_frame_round_trips() {
        multi_frame(Encoding::Brotli).await;
    }

    /// (#497) Streamed zstd responses reuse pooled contexts. A reused context must start a clean
    /// frame: back-to-back responses with the same input produce identical, decodable output
    /// (and match a fresh `zstd::stream::write::Encoder`), and the pool stays capped.
    #[tokio::test]
    async fn pooled_zstd_stream_contexts_start_clean_frames() {
        use futures_like::iter_body;
        let chunks: Vec<Bytes> = (0..40)
            .map(|i| Bytes::from(format!("<div class=\"row-{i}\">stream</div>").repeat(60)))
            .collect();
        let expected: Vec<u8> = chunks.iter().flat_map(|c| c.to_vec()).collect();
        let first = compress(Encoding::Zstd, into_stream_body(iter_body(chunks.clone()))).await;
        let second = compress(Encoding::Zstd, into_stream_body(iter_body(chunks.clone()))).await;
        assert_eq!(unzstd(&first), expected);
        assert_eq!(
            first, second,
            "a reused context must not carry state between frames"
        );
        assert!(ZSTD_STREAM_POOL.lock().unwrap().len() <= ZSTD_STREAM_POOL_CAP);
    }

    async fn compress_zstd_at(level: i32, payload: &[u8]) -> Vec<u8> {
        let levels = Levels {
            zstd: level,
            ..Levels::default()
        };
        let inner = into_stream_body(Full::new(Bytes::copy_from_slice(payload)));
        CompressStream::new(inner, Encoding::Zstd, &levels)
            .boxed_stream()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec()
    }

    /// Regression (#1020): a streamed frame has no content size, so levels 20-22
    /// declared their full 32-128 MiB window, past RFC 9659's 8 MiB decoder limit.
    #[tokio::test]
    async fn ultra_zstd_stream_fits_the_http_window() {
        let payload = b"<p>ultra level stream</p>".repeat(400);
        for level in [20, 22, 22] {
            let frame = compress_zstd_at(level, &payload).await;
            let mut dec = zstd::stream::read::Decoder::new(&frame[..]).unwrap();
            dec.window_log_max(23).unwrap();
            let mut out = Vec::new();
            dec.read_to_end(&mut out)
                .expect("frame fits an 8 MiB window");
            assert_eq!(out, payload, "level {level}");
        }
    }

    /// Through level 19 the streamed frame keeps zstd's own parameters: it is the
    /// frame a fresh `zstd::stream::write::Encoder` writes for the same
    /// write/flush/finish sequence.
    #[tokio::test]
    async fn zstd_stream_bytes_unchanged_through_level_19() {
        use std::io::Write;
        let payload = b"<div class=\"row\">unchanged frame</div>".repeat(300);
        for level in [1, 3, 9, 19] {
            let mut reference = zstd::stream::write::Encoder::new(Vec::new(), level).unwrap();
            reference.write_all(&payload).unwrap();
            reference.flush().unwrap();
            let want = reference.finish().unwrap();
            assert_eq!(
                compress_zstd_at(level, &payload).await,
                want,
                "level {level}"
            );
        }
    }

    /// The encoder writes into its sink directly; the frame is the one the crate's own writer
    /// makes from the same calls, for output that is smaller and larger than the sink's room.
    #[test]
    fn zstd_writes_the_same_frame_as_the_buffered_writer() {
        use std::io::Write;
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        let mut next = || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        let noise: Vec<u8> = (0..700_000).map(|_| next() as u8).collect();
        let text: Vec<u8> = (0..700_000 / 24)
            .flat_map(|i| {
                format!("<li id=\"{:>5}\">{:>5}</li>", i % 977, next() % 977).into_bytes()
            })
            .collect();
        for body in [&noise, &text] {
            for (piece, flush_every) in [(700, 3), (16 * 1024, 2), (100_000, 1), (400_000, 9)] {
                for level in [1, 3, 9] {
                    let mut reference =
                        zstd::stream::write::Encoder::new(Vec::new(), level).unwrap();
                    let mut ours = ZstdEnc {
                        enc: Some(RawZstdEncoder::new(level).unwrap()),
                        sink: Vec::new(),
                        level,
                        hinted: false,
                        long_matches: false,
                    };
                    let mut got = Vec::new();
                    for (i, chunk) in body.chunks(piece).enumerate() {
                        reference.write_all(chunk).unwrap();
                        if i % flush_every == 0 {
                            reference.flush().unwrap();
                            got.extend(ours.write_block(chunk).unwrap());
                        } else {
                            got.extend(BlockEncoder::write(&mut ours, chunk).unwrap());
                        }
                    }
                    got.extend(Box::new(ours).finish().unwrap());
                    assert!(
                        got == reference.finish().unwrap(),
                        "level {level}, pieces of {piece}, a flush every {flush_every}"
                    );
                }
            }
        }
    }

    /// Runs on a thread of its own, so the thread's pool starts empty.
    #[test]
    fn a_streamed_page_returns_every_buffer_it_took() {
        std::thread::spawn(|| {
            let frame = Bytes::from(b"<li>a row of the page</li>\n".repeat(150));
            for enc in [Encoding::Zstd, Encoding::Gzip, Encoding::Brotli] {
                for progressive in [true, false] {
                    let run = || {
                        let inner =
                            into_stream_body(futures_like::iter_body(vec![frame.clone(); 24]));
                        let mut page = CompressStream::new(inner, enc, &Levels::default());
                        if progressive {
                            page = page.flush_first_when_idle();
                        }
                        let mut cx = Context::from_waker(std::task::Waker::noop());
                        while let Poll::Ready(Some(piece)) = Pin::new(&mut page).poll_frame(&mut cx)
                        {
                            drop(piece.unwrap());
                        }
                        drop(page);
                        let mut kept: Vec<_> = STREAM_OUT_LOCAL.with_borrow(|bufs| {
                            bufs.iter()
                                .map(|b| (b.as_ptr() as usize, b.capacity()))
                                .collect()
                        });
                        kept.sort_unstable();
                        kept
                    };
                    run();
                    let after_two = run();
                    assert!(!after_two.is_empty());
                    for _ in 0..3 {
                        assert_eq!(run(), after_two, "{enc:?}, progressive {progressive}");
                    }
                }
            }
        })
        .join()
        .unwrap();
    }

    /// (#326) Many small upstream frames must (a) still round-trip exactly, and
    /// (b) compress better than the old per-frame-flush shape did, because the
    /// input is now batched into >=FLUSH_THRESHOLD blocks before a flush.
    #[tokio::test]
    async fn small_frames_are_batched_before_flush() {
        use futures_like::iter_body;
        // ~256 KiB of compressible HTML delivered in 1 KiB frames — the shape
        // (small LSAPI DATA frames) that made per-frame flush expensive.
        let unit = b"<div class=\"message\"><a href=\"/t/x.1/\">reply</a> user time</div>\n";
        let mut whole = Vec::new();
        while whole.len() < 256 * 1024 {
            whole.extend_from_slice(unit);
        }
        let chunks: Vec<Bytes> = whole.chunks(1024).map(Bytes::copy_from_slice).collect();
        let frame_count = chunks.len();

        for enc in [Encoding::Gzip, Encoding::Zstd, Encoding::Brotli] {
            let inner = into_stream_body(iter_body(chunks.clone()));
            let comp = compress(enc, inner).await;
            assert_eq!(decode(enc, &comp), whole, "batched round-trip {enc:?}");

            // Reference: the pre-#326 per-frame-flush encoding of the same frames.
            let mut per_frame: Box<dyn BlockEncoder> = match enc {
                Encoding::Gzip => Box::new(GzipEnc::new(6)),
                Encoding::Zstd => Box::new(ZstdEnc {
                    enc: Some(RawZstdEncoder::new(3).unwrap()),
                    sink: Vec::new(),
                    level: 3,
                    hinted: false,
                    long_matches: false,
                }),
                Encoding::Brotli => Box::new(BrotliEnc(brotli_writer(
                    BrotliSink {
                        buf: Vec::new(),
                        active: false,
                    },
                    5,
                    19,
                ))),
            };
            let mut ref_len = 0usize;
            for c in &chunks {
                ref_len += per_frame.write_block(c).unwrap().len();
            }
            ref_len += per_frame.finish().unwrap().len();

            assert!(
                comp.len() < ref_len,
                "{enc:?}: batched {} B should beat per-frame {} B over {} frames",
                comp.len(),
                ref_len,
                frame_count
            );
        }
    }

    #[derive(Debug)]
    enum Ev {
        Data(Bytes),
        Trailers(http::HeaderMap),
    }

    /// Drive a body to EOF synchronously (our test bodies are always Ready), recording the
    /// ORDERED sequence of frames so we can assert no DATA follows a trailers frame.
    fn drive(mut body: StreamBody) -> Vec<Ev> {
        use std::task::{Context, Poll, Waker};
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        let mut out = Vec::new();
        loop {
            match Pin::new(&mut body).poll_frame(&mut cx) {
                Poll::Ready(Some(Ok(f))) => {
                    if let Some(d) = f.data_ref() {
                        out.push(Ev::Data(d.clone()));
                    } else if let Some(t) = f.trailers_ref() {
                        out.push(Ev::Trailers(t.clone()));
                    }
                }
                Poll::Ready(Some(Err(e))) => panic!("unexpected stream error: {e}"),
                Poll::Ready(None) => break,
                Poll::Pending => panic!("test bodies are always ready"),
            }
        }
        out
    }

    struct DataThenTrailers {
        chunks: std::collections::VecDeque<Bytes>,
        trailers: Option<http::HeaderMap>,
    }
    impl Body for DataThenTrailers {
        type Data = Bytes;
        type Error = std::convert::Infallible;
        fn poll_frame(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
            if let Some(b) = self.chunks.pop_front() {
                return Poll::Ready(Some(Ok(Frame::data(b))));
            }
            if let Some(t) = self.trailers.take() {
                return Poll::Ready(Some(Ok(Frame::trailers(t))));
            }
            Poll::Ready(None)
        }
    }

    #[tokio::test]
    async fn staged_zstd_prefix_releases_the_slab_and_survives_yield_or_cancellation() {
        let prefix = Bytes::from(vec![0x5a; 1024]);
        for cancel in [true, false] {
            let mut frames = vec![prefix.clone()];
            frames.extend(std::iter::repeat_n(
                Bytes::new(),
                READY_EMPTY_YIELD_INTERVAL,
            ));
            frames.push(Bytes::from_static(b"tail"));
            let inner = into_stream_body(futures_like::iter_body(frames));
            let mut stream = CompressStream::new(inner, Encoding::Zstd, &Levels::default())
                .flush_first_when_idle();
            let mut cx = Context::from_waker(std::task::Waker::noop());
            assert!(Pin::new(&mut stream).poll_frame(&mut cx).is_pending());
            assert!(prefix.is_unique(), "the producer can reuse its slab");
            assert_eq!(stream.staged_prefix_len, prefix.len());
            assert_eq!(stream.pending_in.capacity(), 0);
            if cancel {
                drop(stream);
            } else {
                let wire = stream.collect().await.unwrap().to_bytes();
                assert_eq!(unzstd(&wire), [prefix.as_ref(), b"tail"].concat());
            }
        }
    }

    #[test]
    fn progressive_zstd_short_prefix_keeps_wire_boundaries_without_a_second_buffer() {
        for chunks in [
            vec![800, 400, 700],
            vec![4096, 8192, FLUSH_THRESHOLD - 12288],
            vec![4096, FLUSH_THRESHOLD * 2, 144],
        ] {
            let payload: Vec<u8> = (0..chunks.iter().sum::<usize>())
                .map(|i| (i % 241) as u8)
                .collect();
            for trailers in [false, true] {
                let mut pos = 0;
                let source = DataThenTrailers {
                    chunks: chunks
                        .iter()
                        .map(|&len| {
                            let from = pos;
                            pos += len;
                            Bytes::copy_from_slice(&payload[from..pos])
                        })
                        .collect(),
                    trailers: trailers.then(http::HeaderMap::new),
                };
                let levels = Levels::default();
                let mut body =
                    CompressStream::new(into_stream_body(source), Encoding::Zstd, &levels)
                        .flush_first_when_idle();
                let mut cx = Context::from_waker(std::task::Waker::noop());
                let mut wire = Vec::new();
                let mut seen_trailers = false;
                while let Poll::Ready(Some(frame)) = Pin::new(&mut body).poll_frame(&mut cx) {
                    assert_eq!(body.pending_in.capacity(), 0);
                    assert!(!seen_trailers);
                    let f = frame.unwrap();
                    if let Some(bytes) = f.data_ref() {
                        wire.extend_from_slice(bytes);
                    } else {
                        seen_trailers = f.is_trailers();
                    }
                }
                assert_eq!(seen_trailers, trailers);
                assert_eq!(unzstd(&wire), payload);
                // Reference the prior path: a single contiguous first batch.
                let mut encoder = block_encoder(Encoding::Zstd, &levels).unwrap();
                encoder.expect_size(PROGRESSIVE_SIZE_HINT, false);
                let mut boundary = 0;
                for &n in &chunks {
                    boundary += n;
                    if boundary >= FLUSH_THRESHOLD {
                        break;
                    }
                }
                let (head, tail) = payload.split_at(boundary);
                let mut expected = encoder.write_block(head).unwrap();
                if !tail.is_empty() {
                    expected.extend(encoder.write(tail).unwrap());
                }
                expected.extend(encoder.finish().unwrap());
                assert_eq!(wire, expected);
            }
        }
    }

    #[test]
    fn trailers_emitted_after_codec_epilogue() {
        // Regression (#89): when the upstream carries HTTP trailers, the codec epilogue MUST be
        // emitted BEFORE the trailers and no DATA may follow them — otherwise the compressed body
        // is truncated (epilogue stranded behind the trailers) and a DATA-after-trailers frame is
        // illegal (RFC 7540/9114). Assert for every codec: trailers are the LAST frame, and the
        // concatenated DATA still round-trips (proving the epilogue was emitted, not stranded).
        for enc in [Encoding::Gzip, Encoding::Zstd, Encoding::Brotli] {
            let payload = b"compress me then a trailer ".repeat(40);
            let mut tr = http::HeaderMap::new();
            tr.insert("x-checksum", http::HeaderValue::from_static("abc123"));
            let inner = into_stream_body(DataThenTrailers {
                chunks: std::iter::once(Bytes::from(payload.clone())).collect(),
                trailers: Some(tr),
            });
            let evs = drive(CompressStream::new(inner, enc, &Levels::default()).boxed_stream());

            let tpos = evs
                .iter()
                .position(|e| matches!(e, Ev::Trailers(_)))
                .unwrap_or_else(|| panic!("{enc:?}: trailers must be preserved"));
            assert_eq!(
                tpos,
                evs.len() - 1,
                "{enc:?}: no frame may follow the trailers"
            );
            assert_eq!(
                evs.iter().filter(|e| matches!(e, Ev::Trailers(_))).count(),
                1,
                "{enc:?}: exactly one trailers frame"
            );

            let data: Vec<u8> = evs
                .iter()
                .filter_map(|e| {
                    if let Ev::Data(b) = e {
                        Some(b.to_vec())
                    } else {
                        None
                    }
                })
                .flatten()
                .collect();
            assert_eq!(
                decode(enc, &data),
                payload,
                "{enc:?}: body must round-trip (epilogue not stranded behind trailers)"
            );
            if let Ev::Trailers(t) = &evs[tpos] {
                assert_eq!(
                    t.get("x-checksum").unwrap(),
                    "abc123",
                    "{enc:?}: trailer preserved"
                );
            }
        }
    }

    /// Yields `first`, stalls once, then yields `rest` and ends.
    struct StallAfterFirst {
        step: u8,
        first: Bytes,
        rest: Bytes,
    }
    impl Body for StallAfterFirst {
        type Data = Bytes;
        type Error = std::convert::Infallible;
        fn poll_frame(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
            self.step += 1;
            match self.step {
                1 => Poll::Ready(Some(Ok(Frame::data(self.first.clone())))),
                2 => {
                    cx.waker().wake_by_ref();
                    Poll::Pending
                }
                3 => Poll::Ready(Some(Ok(Frame::data(self.rest.clone())))),
                _ => Poll::Ready(None),
            }
        }
    }

    #[test]
    fn progressive_body_emits_its_first_block_when_the_upstream_stalls() {
        use std::task::Waker;
        let first = Bytes::from(b"<head>early</head>".repeat(100));
        let rest = Bytes::from(b"<p>late body</p>".repeat(3000));
        for (idle_flush, fast) in [(true, true), (true, false), (false, false)] {
            let inner = into_stream_body(StallAfterFirst {
                step: 0,
                first: first.clone(),
                rest: rest.clone(),
            });
            let levels = if fast {
                Levels {
                    zstd: 1,
                    ..Levels::default()
                }
            } else {
                Levels::default()
            };
            let stream = CompressStream::new(inner, Encoding::Zstd, &levels);
            let mut body = if fast {
                stream.flush_fast_html()
            } else if idle_flush {
                stream.flush_first_when_idle()
            } else {
                stream
            }
            .boxed_stream();
            let mut cx = Context::from_waker(Waker::noop());
            let first_poll = Pin::new(&mut body).poll_frame(&mut cx);
            assert_eq!(
                matches!(first_poll, Poll::Ready(Some(Ok(_)))),
                idle_flush,
                "idle_flush={idle_flush} fast={fast}: first block before the stall ends"
            );
            let mut out = match first_poll {
                Poll::Ready(Some(Ok(f))) => f.into_data().unwrap().to_vec(),
                _ => Vec::new(),
            };
            loop {
                match Pin::new(&mut body).poll_frame(&mut cx) {
                    Poll::Ready(Some(Ok(f))) => out.extend_from_slice(&f.into_data().unwrap()),
                    Poll::Ready(None) => break,
                    Poll::Ready(Some(Err(e))) => panic!("stream error: {e}"),
                    Poll::Pending => panic!("only the first poll stalls"),
                }
            }
            let expected: Vec<u8> = [first.as_ref(), rest.as_ref()].concat();
            assert_eq!(unzstd(&out), expected, "idle_flush={idle_flush}");
        }
    }

    /// An upstream that stalls between each of its frames.
    struct StallBetween {
        frames: Vec<Bytes>,
        stalled: bool,
    }

    impl Body for StallBetween {
        type Data = Bytes;
        type Error = std::convert::Infallible;
        fn poll_frame(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
            if self.frames.is_empty() {
                return Poll::Ready(None);
            }
            if !self.stalled {
                self.stalled = true;
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            self.stalled = false;
            Poll::Ready(Some(Ok(Frame::data(self.frames.remove(0)))))
        }
    }

    /// Regression (#889): a proxied feed's small bursts each reach the client when
    /// the upstream stalls, not batched until EOF.
    #[test]
    fn proxied_feed_flushes_every_burst_when_the_upstream_stalls() {
        use std::task::Waker;
        let lines: Vec<Bytes> = (0..3)
            .map(|i| Bytes::from(format!("token line {i}\n")))
            .collect();
        let inner = into_stream_body(StallBetween {
            frames: lines.clone(),
            stalled: true,
        });
        let mut body = CompressStream::new(inner, Encoding::Gzip, &Levels::default())
            .flush_when_idle()
            .boxed_stream();
        let mut cx = Context::from_waker(Waker::noop());
        let mut out = Vec::new();
        let mut early_blocks = 0;
        loop {
            match Pin::new(&mut body).poll_frame(&mut cx) {
                Poll::Ready(Some(Ok(f))) => {
                    out.extend_from_slice(&f.into_data().unwrap());
                    early_blocks += 1;
                }
                Poll::Ready(None) => break,
                Poll::Ready(Some(Err(e))) => panic!("stream error: {e}"),
                Poll::Pending => {}
            }
        }
        assert!(early_blocks >= 3, "each burst flushed: {early_blocks}");
        let mut plain = Vec::new();
        flate2::read::GzDecoder::new(out.as_slice())
            .read_to_end(&mut plain)
            .unwrap();
        assert_eq!(plain, lines.concat());
    }

    #[test]
    fn dropped_mid_stream_zstd_and_gzip_encoders_return_to_pool_and_reinit_cleanly() {
        let level_zstd = 3;
        let level_gzip = 6;
        // Drop a mid-stream ZstdEnc after setting size hints and feeding partial data.
        {
            let mut enc = block_encoder(
                Encoding::Zstd,
                &Levels {
                    zstd: level_zstd,
                    ..Levels::default()
                },
            )
            .unwrap();
            enc.expect_size(64 * 1024, true);
            let _ = enc.write(b"partial aborted stream payload").unwrap();
            drop(enc);
        }
        assert!(
            ZSTD_STREAM_POOL
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .iter()
                .any(|(l, _)| *l == level_zstd),
            "mid-stream dropped ZstdEnc must return its encoder to ZSTD_STREAM_POOL"
        );
        // Subsequent stream reusing that encoder must produce a valid independent frame.
        let mut enc2 = block_encoder(
            Encoding::Zstd,
            &Levels {
                zstd: level_zstd,
                ..Levels::default()
            },
        )
        .unwrap();
        let mut out = enc2.write_block(b"fresh zstd frame after abort").unwrap();
        out.extend_from_slice(&enc2.finish().unwrap());
        let decoded = zstd::stream::decode_all(out.as_slice()).unwrap();
        assert_eq!(decoded, b"fresh zstd frame after abort");

        // Same for GzipEnc: mid-stream drop returns both compressor and sink cleanly.
        {
            let mut gz = block_encoder(
                Encoding::Gzip,
                &Levels {
                    gzip: level_gzip,
                    ..Levels::default()
                },
            )
            .unwrap();
            let _ = gz.write_unflushed(b"aborted gzip payload").unwrap();
            drop(gz);
        }
        assert!(
            GZIP_STREAM_POOL
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .iter()
                .any(|(l, _)| *l == level_gzip),
            "mid-stream dropped GzipEnc must return its compressor to GZIP_STREAM_POOL"
        );
        let mut gz2 = block_encoder(
            Encoding::Gzip,
            &Levels {
                gzip: level_gzip,
                ..Levels::default()
            },
        )
        .unwrap();
        let mut gout = gz2.write_block(b"fresh gzip frame after abort").unwrap();
        gout.extend_from_slice(&gz2.finish().unwrap());
        let mut gplain = Vec::new();
        flate2::read::GzDecoder::new(gout.as_slice())
            .read_to_end(&mut gplain)
            .unwrap();
        assert_eq!(gplain, b"fresh gzip frame after abort");
    }

    /// Minimal frame-stream helper to avoid pulling in `futures` as a dep.
    mod futures_like {
        use super::*;
        use std::collections::VecDeque;

        pub fn iter_body(chunks: Vec<Bytes>) -> IterBody {
            IterBody {
                chunks: chunks.into(),
            }
        }

        pub struct IterBody {
            chunks: VecDeque<Bytes>,
        }

        impl Body for IterBody {
            type Data = Bytes;
            type Error = std::convert::Infallible;

            fn poll_frame(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
                match self.chunks.pop_front() {
                    Some(b) => Poll::Ready(Some(Ok(Frame::data(b)))),
                    None => Poll::Ready(None),
                }
            }
        }
    }
}
