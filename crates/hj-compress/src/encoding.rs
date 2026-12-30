//! Content-coding negotiation and the per-codec byte helpers.
//!
//! This crate can produce three response content-codings, preferred in this
//! order by [`DEFAULT_PRIORITY`]: **zstd** (RFC 8878) > **brotli** (RFC 7932) >
//! **gzip** (RFC 1952). [`negotiate_with`] picks the first coding in a server
//! priority list that the client also accepts (q>0), honoring per-coding
//! q-values, the `*` wildcard, and explicit `q=0` refusals.

use bytes::Bytes;

/// Keep the common single field borrowed. Wildcards and explicit exclusions
/// have to be resolved over the full list, before selecting any encoding.
pub fn combined_accept_encoding(headers: &http::HeaderMap) -> Option<std::borrow::Cow<'_, str>> {
    use std::borrow::Cow;
    let mut fields = headers.get_all(http::header::ACCEPT_ENCODING).iter();
    let first = fields.next()?.to_str().ok()?;
    let Some(next) = fields.next() else {
        return Some(Cow::Borrowed(first));
    };
    let mut joined = first.to_owned();
    for field in std::iter::once(next).chain(fields) {
        joined.push_str(", ");
        joined.push_str(field.to_str().ok()?);
    }
    Some(Cow::Owned(joined))
}

/// A response content-coding this crate can produce.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Encoding {
    /// zstd (RFC 8878).
    Zstd,
    /// brotli (RFC 7932).
    Brotli,
    /// gzip (RFC 1952).
    Gzip,
}

impl Encoding {
    /// The token used in the `Content-Encoding` / `Accept-Encoding` headers.
    pub fn token(self) -> &'static str {
        match self {
            Encoding::Zstd => "zstd",
            Encoding::Brotli => "br",
            Encoding::Gzip => "gzip",
        }
    }

    /// Parse a single `Content-Encoding` token (e.g. from a backend response).
    /// Returns `None` for `identity`, an empty/unknown token, or a multi-value
    /// list (which the caller should treat as "can't canonicalize").
    pub fn from_token(token: &str) -> Option<Encoding> {
        let t = token.trim();
        if t.eq_ignore_ascii_case("gzip") || t.eq_ignore_ascii_case("x-gzip") {
            Some(Encoding::Gzip)
        } else if t.eq_ignore_ascii_case("br") {
            Some(Encoding::Brotli)
        } else if t.eq_ignore_ascii_case("zstd") {
            Some(Encoding::Zstd)
        } else {
            None
        }
    }
}

/// Server codec preference, best first. Single source of truth for ordering:
/// [`negotiate_with`] returns the first entry the client also accepts. To
/// reorder globally, change this slice; to disable a codec at runtime,
/// `Compress` filters it out of its per-instance priority list.
pub const DEFAULT_PRIORITY: &[Encoding] = &[Encoding::Zstd, Encoding::Brotli, Encoding::Gzip];

/// Per-codec compression levels carried by the transform.
#[derive(Debug, Clone, Copy)]
pub struct Levels {
    /// gzip level (flate2, 0-9).
    pub gzip: u32,
    /// zstd level (1-22; zstd's own default is 3).
    pub zstd: i32,
    /// brotli quality (0-11).
    pub brotli_q: u32,
    /// brotli window log (10-24). httpjet defaults to 19 (512 KiB): dynamic
    /// pages are 20-80 KB, so a larger window only inflates per-stream encoder
    /// state without improving the ratio (matches Pingora's lgwin=19).
    pub brotli_lgwin: u32,
}

impl Default for Levels {
    fn default() -> Self {
        // gzip 6 matches `DEFAULT_LEVEL`; zstd 3 / brotli q5 are throughput-
        // friendly defaults for on-the-fly compression on a busy origin.
        Levels {
            gzip: 6,
            zstd: 3,
            brotli_q: 5,
            brotli_lgwin: 19,
        }
    }
}

/// Parse an `Accept-Encoding` header value and return the first coding in
/// `priority` that the client accepts (effective q>0), honoring q-values per
/// RFC 9110 §12.5.3.
///
/// zstd and brotli are acceptable only when the client names them with q > 0.
/// gzip is acceptable when named with q > 0, or, when it is not named, through a
/// `*` wildcard with q > 0: a wildcard stands for gzip alone, as on LiteSpeed and
/// Apache, because a client that sends `*` has not said it can decode a newer
/// coding. An explicit listing always overrides the wildcard, so `gzip;q=0, *`
/// yields `None`. A missing/empty header yields `None` (send identity).
///
/// Selection is by **server priority**, not client q ordering: among all
/// codings the client accepts, the highest-priority one wins (mirrors
/// OpenLiteSpeed preferring brotli over gzip, and pingora's first-acceptable
/// pick). Codings absent from `priority` (e.g. one disabled by config) are
/// never selected.
pub fn negotiate_with(accept_encoding: &str, priority: &[Encoding]) -> Option<Encoding> {
    AcceptEncoding::parse(accept_encoding).negotiate(priority)
}

/// (#275) One-pass `Accept-Encoding` verdicts for the codings the server can
/// produce. [`negotiate_with`] re-parses the header on every call, and the
/// page-cache hit/store paths invoked it up to ~6× per request over the same
/// bytes (3× inside `pick_variant` alone); parsing once into this `Copy`
/// struct makes every subsequent check O(1). Semantics are IDENTICAL to the
/// original `negotiate_with` — the parity test checks a corpus against a
/// verbatim reference copy of the old implementation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AcceptEncoding {
    zstd: bool,
    brotli: bool,
    gzip: bool,
    /// Header absent/blank: [`Self::negotiate`] yields `None` (serve
    /// identity), while the page-cache store path's brotli default keys off
    /// this distinct state.
    empty: bool,
}

impl AcceptEncoding {
    pub fn parse(accept_encoding: &str) -> Self {
        let trimmed = accept_encoding.trim();
        if trimmed.is_empty() {
            // No preference expressed: do not compress (safe default).
            return AcceptEncoding {
                zstd: false,
                brotli: false,
                gzip: false,
                empty: true,
            };
        }
        // O(1) fast path for canonical edge (`CF_SEND_ZSTD=1` -> "zstd") and browser strings.
        match trimmed {
            "zstd" => {
                return AcceptEncoding {
                    zstd: true,
                    brotli: false,
                    gzip: false,
                    empty: false,
                };
            }
            "gzip" => {
                return AcceptEncoding {
                    zstd: false,
                    brotli: false,
                    gzip: true,
                    empty: false,
                };
            }
            "br" => {
                return AcceptEncoding {
                    zstd: false,
                    brotli: true,
                    gzip: false,
                    empty: false,
                };
            }
            "gzip, deflate, br, zstd" | "gzip, br, zstd" | "zstd, br, gzip" => {
                return AcceptEncoding {
                    zstd: true,
                    brotli: true,
                    gzip: true,
                    empty: false,
                };
            }
            "gzip, deflate, br" | "br, gzip" | "gzip, br" => {
                return AcceptEncoding {
                    zstd: false,
                    brotli: true,
                    gzip: true,
                    empty: false,
                };
            }
            "gzip, deflate" => {
                return AcceptEncoding {
                    zstd: false,
                    brotli: false,
                    gzip: true,
                    empty: false,
                };
            }
            "identity" => {
                return AcceptEncoding {
                    zstd: false,
                    brotli: false,
                    gzip: false,
                    empty: false,
                };
            }
            _ => {}
        }

        // q for each coding if named explicitly; q for "*" if a wildcard appears.
        let mut zstd_q: Option<f32> = None;
        let mut br_q: Option<f32> = None;
        let mut gzip_q: Option<f32> = None;
        let mut star_q: Option<f32> = None;

        for part in trimmed.split(',') {
            let part = part.trim();
            if part.is_empty() {
                continue;
            }
            let (coding, q) = parse_coding(part);
            let coding = coding.trim();
            // Keep the most permissive q if a coding is duplicated (rare/malformed).
            if coding.eq_ignore_ascii_case("zstd") {
                zstd_q = Some(zstd_q.map_or(q, |prev| prev.max(q)));
            } else if coding.eq_ignore_ascii_case("br") {
                br_q = Some(br_q.map_or(q, |prev| prev.max(q)));
            } else if coding.eq_ignore_ascii_case("gzip") || coding.eq_ignore_ascii_case("x-gzip") {
                gzip_q = Some(gzip_q.map_or(q, |prev| prev.max(q)));
            } else if coding == "*" {
                star_q = Some(star_q.map_or(q, |prev| prev.max(q)));
            }
        }

        // zstd and brotli need the client to name them. A wildcard stands for gzip
        // only (LiteSpeed and Apache never infer a newer coding from `*`): a client
        // that sends `*` is not promising it can decode zstd.
        let named = |explicit: Option<f32>| -> bool { matches!(explicit, Some(q) if q > 0.0) };

        AcceptEncoding {
            zstd: named(zstd_q),
            brotli: named(br_q),
            gzip: matches!(gzip_q.or(star_q), Some(q) if q > 0.0),
            empty: false,
        }
    }

    /// Header was absent or blank.
    pub fn is_empty(&self) -> bool {
        self.empty
    }

    pub fn accepts(&self, enc: Encoding) -> bool {
        match enc {
            Encoding::Zstd => self.zstd,
            Encoding::Brotli => self.brotli,
            Encoding::Gzip => self.gzip,
        }
    }

    /// First coding in `priority` the client accepts — see [`negotiate_with`]
    /// for the selection semantics.
    pub fn negotiate(&self, priority: &[Encoding]) -> Option<Encoding> {
        priority.iter().copied().find(|enc| self.accepts(*enc))
    }
}

/// Split a single `Accept-Encoding` element into `(coding, q)`. A missing
/// `q=` parameter defaults to `1.0`; an unparseable q defaults to `1.0` as
/// well (be lenient on input, strict only on `q=0`).
fn parse_coding(part: &str) -> (&str, f32) {
    let mut iter = part.split(';');
    let coding = iter.next().unwrap_or("").trim();
    let mut q = 1.0_f32;
    for param in iter {
        let param = param.trim();
        if let Some((name, rest)) = param.split_once('=')
            && name.trim().eq_ignore_ascii_case("q")
        {
            q = match rest.trim().parse::<f32>() {
                Ok(v) if v.is_finite() => v.clamp(0.0, 1.0),
                _ => 1.0,
            };
        }
    }
    (coding, q)
}

/// One-shot compress `input` with `enc` at the configured `levels`.
///
/// Returns `None` only if a codec genuinely fails (in practice only on
/// allocation failure for zstd), so the caller can leave the body uncompressed
/// instead of emitting a `Content-Encoding` that doesn't match the bytes.
pub fn encode_bytes(enc: Encoding, input: &[u8], levels: &Levels) -> Option<Vec<u8>> {
    match enc {
        Encoding::Gzip => Some(gzip_bytes_level(input, levels.gzip)),
        Encoding::Zstd => zstd_bytes_level(input, levels.zstd),
        Encoding::Brotli => Some(brotli_bytes(input, levels.brotli_q, levels.brotli_lgwin)),
    }
}

/// [`encode_bytes`] for a body that is sent and dropped (an egress response): the
/// codec writes straight into a pooled buffer that returns to the pool once the
/// response is written, instead of into a scratch copied out to a fresh exact-size
/// allocation per response. Anything that keeps the result (a cache entry, a
/// memoized response) must copy it out or use [`encode_bytes`].
pub fn encode_bytes_transient(enc: Encoding, input: &[u8], levels: &Levels) -> Option<Bytes> {
    let pool = &hj_core::BODY_BUFS;
    let out = match enc {
        Encoding::Gzip => {
            let mut out = pool.take_buf(gzip_bound(input.len()), hj_core::BODY_BUF_CAP);
            gzip_into(input, levels.gzip, &mut out);
            out
        }
        Encoding::Zstd => {
            let bound = zstd::zstd_safe::compress_bound(input.len());
            let mut out = hj_core::recycle::take_sized_body(bound);
            if zstd_into(input, levels.zstd, &mut out).is_none() {
                pool.give_buf(out, hj_core::BODY_BUF_CAP);
                return None;
            }
            out
        }
        Encoding::Brotli => {
            let mut out = pool.take_buf(input.len() / 2 + 64, hj_core::BODY_BUF_CAP);
            brotli_into(input, levels.brotli_q, levels.brotli_lgwin, &mut out);
            out
        }
    };
    Some(pool.freeze(out, hj_core::BODY_BUF_CAP))
}

/// Reuse the worker's zstd workspace. A burst on an otherwise quiet
/// worker must not fault in another complete set of tables.
pub(super) fn encode_fast_html(input: &[u8]) -> Option<Bytes> {
    let pool = &hj_core::BODY_BUFS;
    let mut out = hj_core::recycle::take_sized_body(zstd::zstd_safe::compress_bound(input.len()));
    if zstd_configured(input, 1, 0, true, &mut out).is_none() {
        pool.give_buf(out, hj_core::BODY_BUF_CAP);
        return None;
    }
    Some(pool.freeze(out, hj_core::BODY_BUF_CAP))
}

/// Maximum bytes [`decode_bytes`] will expand a compressed body to.
///
/// Set well above a realistic max cacheable object so normal content never
/// hits the cap, but a decompression bomb (gzip of zeros, etc.) from a
/// misbehaving upstream is stopped before it can exhaust both nodes' RAM.
/// Callers with an independently enforced object limit can use
/// [`decode_bytes_bounded`] instead. The default stays deliberately conservative
/// for request bodies and other inputs without that stronger surrounding bound.
pub const MAX_DECODE: u64 = 16 * 1024 * 1024; // 16 MiB

/// Decompress a buffer encoded with `enc` back to identity bytes. Returns `None`
/// on malformed input or when the decompressed size would exceed [`MAX_DECODE`]
/// (so the caller can fall back to caching/serving the original encoded body
/// rather than allocating unbounded memory from a hostile upstream).
pub fn decode_bytes(enc: Encoding, input: &[u8]) -> Option<Vec<u8>> {
    decode_bytes_bounded(enc, input, MAX_DECODE)
}

/// Decompress a buffer with an explicit output limit. `max` is inclusive: an
/// identity body exactly at the caller's already-enforced object cap is valid,
/// while one byte more is rejected without materializing the remaining stream.
pub fn decode_bytes_bounded(enc: Encoding, input: &[u8], max: u64) -> Option<Vec<u8>> {
    decode_bytes_sized(enc, input, max, input.len().saturating_mul(3).max(64))
}

/// Process-wide pool of plain `ZSTD_DCtx` instances for streaming zstd decodes
/// (frames without `Frame_Content_Size`, such as stream-filled page-cache entries).
/// Using `zstd::stream::read::Decoder::with_context(input, &mut dctx)` eliminates
/// both the ~160 KiB `DCtx` allocation and the 128 KiB `BufReader` allocation on
/// every background variant decode across tokio's blocking thread pool.
const ZSTD_STREAM_DECODE_POOL_CAP: usize = 32;
static ZSTD_STREAM_DECODE_POOL: std::sync::Mutex<Vec<zstd::zstd_safe::DCtx<'static>>> =
    std::sync::Mutex::new(Vec::new());

/// Decode a zstd slice into `out` using a pooled `DCtx<'static>` without wrapping
/// `&[u8]` in an extra 128 KiB `BufReader`. Enforces `window_log_max(24)` and
/// `out.len() <= cap`, and returns the `DCtx` to the pool on every exit path
/// (`Decoder::with_context` resets `SessionOnly` on the next checkout).
fn zstd_stream_decode_into(input: &[u8], cap: usize, out: &mut Vec<u8>) -> bool {
    use std::io::Read;
    let mut dctx = {
        let mut pool = ZSTD_STREAM_DECODE_POOL
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        pool.pop()
    }
    .or_else(zstd::zstd_safe::DCtx::try_create);
    let Some(mut dctx) = dctx.take() else {
        return false;
    };
    let read_cap = cap.saturating_add(1);
    let ok = {
        let mut reader = zstd::stream::read::Decoder::with_context(input, &mut dctx);
        // (L5) Cap the back-reference window the decoder will pre-allocate at 16 MiB
        // (2^24). Every caller feeds httpjet's OWN encoder output (trusted) and zstd's
        // default cap (2^27 = 128 MiB) already bounds it, so this is defense-in-depth
        // against a malformed frame declaring an outsized window.
        reader.window_log_max(24).is_ok()
            && reader.take(read_cap as u64).read_to_end(out).is_ok()
            && out.len() <= cap
    };
    let mut pool = ZSTD_STREAM_DECODE_POOL
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if pool.len() < ZSTD_STREAM_DECODE_POOL_CAP {
        pool.push(dctx);
    }
    ok
}

/// [`decode_bytes_sized`] for a transient egress or re-encode buffer: decodes into a
/// pre-faulted [`hj_core::BODY_BUFS`] buffer that returns to the thread-local pool when
/// the returned [`Bytes`] drops, eliminating minor page faults under `MIMALLOC_PURGE_DELAY=0`.
/// Never store the returned `Bytes` in a long-lived cache.
pub fn decode_bytes_transient(
    enc: Encoding,
    input: &[u8],
    max: u64,
    expected: usize,
) -> Option<Bytes> {
    use std::io::Read;
    let cap = usize::try_from(max).unwrap_or(usize::MAX);
    let read_cap = cap.saturating_add(1);
    let pool = &hj_core::BODY_BUFS;
    match enc {
        Encoding::Zstd => {
            match crate::dict::decompress_plain_tls_pooled(input, cap, expected) {
                Ok(Some(decoded)) => return Some(decoded),
                Err(()) => return None,
                Ok(None) => {}
            }
            let mut out = pool.take_buf(expected.min(cap), hj_core::BODY_BUF_CAP);
            if !zstd_stream_decode_into(input, cap, &mut out) {
                pool.give_buf(out, hj_core::BODY_BUF_CAP);
                return None;
            }
            Some(pool.freeze(out, hj_core::BODY_BUF_CAP))
        }
        Encoding::Gzip => {
            let mut out = pool.take_buf(expected.min(cap), hj_core::BODY_BUF_CAP);
            let mut decoder = flate2::read::MultiGzDecoder::new(input).take(read_cap as u64);
            if decoder.read_to_end(&mut out).is_err() || out.len() > cap {
                pool.give_buf(out, hj_core::BODY_BUF_CAP);
                return None;
            }
            Some(pool.freeze(out, hj_core::BODY_BUF_CAP))
        }
        Encoding::Brotli => {
            let mut out = pool.take_buf(expected.min(cap), hj_core::BODY_BUF_CAP);
            if !brotli_decode_exact(input, cap, &mut out) {
                pool.give_buf(out, hj_core::BODY_BUF_CAP);
                return None;
            }
            Some(pool.freeze(out, hj_core::BODY_BUF_CAP))
        }
    }
}

/// [`decode_bytes_bounded`] for an output whose length is already known (`expected`):
/// the buffer is sized once instead of growing by doubling from a guess, which on a
/// large body faulted in and copied several intermediate buffers. A wrong `expected`
/// only costs growth; the bound is still `max`.
pub fn decode_bytes_sized(
    enc: Encoding,
    input: &[u8],
    max: u64,
    expected: usize,
) -> Option<Vec<u8>> {
    use std::io::Read;
    let cap = usize::try_from(max).unwrap_or(usize::MAX);
    let read_cap = cap.saturating_add(1);
    let mut out = Vec::with_capacity(expected.min(cap));
    match enc {
        Encoding::Gzip => {
            // RFC 1952 allows concatenated members; `GzDecoder` stops after the first
            // and ignores whatever follows, so a multi-member body decoded short and
            // the short identity was cached. `MultiGzDecoder` reads every member and
            // fails on trailing bytes that are not one.
            let mut decoder = flate2::read::MultiGzDecoder::new(input).take(read_cap as u64);
            decoder.read_to_end(&mut out).ok()?;
            if out.len() > cap {
                return None;
            }
            Some(out)
        }
        Encoding::Brotli => {
            if !brotli_decode_exact(input, cap, &mut out) {
                return None;
            }
            Some(out)
        }
        Encoding::Zstd => {
            // Fast path: framed zstd with a known content size <= cap reuses the
            // thread-local DCtx (avoiding a ~100 KiB context alloc + page-fault per call).
            match crate::dict::decompress_plain_tls(input, cap, expected) {
                Ok(Some(decoded)) => return Some(decoded),
                Err(()) => return None,
                Ok(None) => {}
            }
            // Streaming fallback for frames without a declared size (or > cap).
            if !zstd_stream_decode_into(input, cap, &mut out) {
                return None;
            }
            Some(out)
        }
    }
}

/// Decode exactly one complete brotli stream into `out` (empty, pre-sized by the
/// caller). Returns `false` for a malformed or truncated stream, for more than `cap`
/// output bytes, and for input left over after the stream's end: the `Read` adapter
/// stops at the end of the stream and cannot report unread input. Borrows `&mut Vec<u8>`
/// so pooled callers can return `out` on error instead of leaking it, and grows the
/// zero-initialized window in bounded `4..64 KiB` chunks rather than faulting a full
/// 512 KiB pooled buffer upfront.
fn brotli_decode_exact(input: &[u8], cap: usize, out: &mut Vec<u8>) -> bool {
    use brotli::enc::StandardAlloc;
    use brotli::{BrotliDecompressStream, BrotliResult, BrotliState};

    let limit = cap.saturating_add(1);
    let mut state = BrotliState::new(
        StandardAlloc::default(),
        StandardAlloc::default(),
        StandardAlloc::default(),
    );
    let initial = input.len().saturating_mul(2).clamp(4096, 65_536).min(limit);
    out.clear();
    out.resize(initial, 0);
    let (mut available_in, mut input_offset) = (input.len(), 0);
    let (mut filled, mut total_out) = (0, 0);
    loop {
        let mut available_out = out.len() - filled;
        match BrotliDecompressStream(
            &mut available_in,
            &mut input_offset,
            input,
            &mut available_out,
            &mut filled,
            out,
            &mut total_out,
            &mut state,
        ) {
            BrotliResult::ResultSuccess => {
                if filled > cap || available_in != 0 {
                    return false;
                }
                out.truncate(filled);
                return true;
            }
            BrotliResult::NeedsMoreOutput => {
                if out.len() >= limit {
                    return false;
                }
                let step = out.len().clamp(4096, 65_536);
                let grown = out.len().saturating_add(step).min(limit);
                out.resize(grown, 0);
            }
            BrotliResult::NeedsMoreInput | BrotliResult::ResultFailure => return false,
        }
    }
}

fn gzip_bound(input_len: usize) -> usize {
    input_len + input_len / 8 + 286
}

/// Compress a buffer with gzip at the given compression level, returning the
/// gzip stream. Thin wrapper over `flate2` used by the buffered (`Body::Full`)
/// path and tests.
pub(crate) fn gzip_bytes_level(input: &[u8], level: u32) -> Vec<u8> {
    let bound = gzip_bound(input.len());
    exact_output(bound, |out| {
        gzip_into(input, level, out);
        Some(())
    })
    .unwrap_or_default()
}

/// Pre-initialize and touch the calling thread's pooled raw-deflate workspace for
/// `level` so worker startup pays the one-time ~256 KiB `zlib-rs` state page faults
/// instead of the first live gzip request.
pub fn prewarm_gzip_ctx(level: u32) {
    use flate2::{Compress, Compression};
    GZIP_CCTX.with(|cell| {
        let mut pool = cell.borrow_mut();
        if !pool.iter().any(|(l, _)| *l == level) {
            pool.push((level, Compress::new(Compression::new(level), false)));
        }
    });
}

fn gzip_into(input: &[u8], level: u32, out: &mut Vec<u8>) {
    use flate2::{Compress, Compression, FlushCompress, Status};

    // (#309) The raw-deflate workspace is pooled per thread (zstd already pooled
    // its context; GzEncoder built a fresh one per call). We emit the 10-byte gzip
    // header ourselves, run a Finish pass against a pre-reserved output bound,
    // then append CRC32 + ISIZE. Output is a standard RFC 1952 stream.
    out.extend_from_slice(&[0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff]);
    let mut crc = flate2::Crc::new();
    crc.update(input);

    GZIP_CCTX.with(|cell| {
        let mut pool = cell.borrow_mut();
        let idx = match pool.iter().position(|(l, _)| *l == level) {
            Some(i) => i,
            None => {
                pool.push((level, Compress::new(Compression::new(level), false)));
                pool.len() - 1
            }
        };
        let comp = &mut pool[idx].1;
        // reset() rewinds the stream (total_in back to 0) while keeping the
        // allocated workspace — reusing an ended stream is corrupt/panic.
        comp.reset();

        loop {
            let consumed = comp.total_in() as usize;
            let status = comp
                .compress_vec(&input[consumed..], out, FlushCompress::Finish)
                .expect("raw deflate into a Vec cannot fail");
            match status {
                Status::StreamEnd => break,
                // Out of output room (Ok mid-stream, or BufError with no spare
                // capacity): grow and continue from total_in.
                Status::Ok | Status::BufError => out.reserve(out.capacity().max(128)),
            }
        }
    });
    out.extend_from_slice(&crc.sum().to_le_bytes());
    out.extend_from_slice(&(input.len() as u32).to_le_bytes());
}

/// Largest output bound [`exact_output`] serves from its per-thread scratch buffer;
/// bigger outputs allocate their bound directly, as before.
const SCRATCH_MAX: usize = 512 * 1024;

thread_local! {
    static OUT_SCRATCH: std::cell::RefCell<Vec<u8>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// Run `fill` against an empty buffer with at least `bound` bytes of room and return what it
/// wrote. Codecs need room for their worst case (about the input size) but write only the
/// compressed bytes: a fresh bound-sized output faulted in new pages on every response under
/// prod's immediate mimalloc purge, and the body then pinned the whole bound. A resident
/// per-thread scratch takes the writes and the result is copied out at its exact size.
pub(crate) fn exact_output<F>(bound: usize, fill: F) -> Option<Vec<u8>>
where
    F: FnOnce(&mut Vec<u8>) -> Option<()>,
{
    let mut fill = Some(fill);
    if bound <= SCRATCH_MAX {
        let pooled = OUT_SCRATCH
            .try_with(|cell| {
                let mut scratch = cell.try_borrow_mut().ok()?;
                let fill = fill.take()?;
                scratch.clear();
                scratch.reserve(bound);
                Some(fill(&mut scratch).map(|()| scratch.as_slice().to_vec()))
            })
            .ok()
            .flatten();
        if let Some(out) = pooled {
            return out;
        }
    }
    let fill = fill.take()?;
    let mut out = Vec::with_capacity(bound);
    fill(&mut out)?;
    Some(out)
}

thread_local! {
    /// (#309) Per-thread reused raw-deflate workspaces for the gzip container
    /// path, one per compression level (the miniz backend fixes the level at
    /// construction — no `set_level`). The level set is config-bounded (the
    /// per-serve `Levels.gzip` plus the variant-fill 9), so the pool stays tiny.
    static GZIP_CCTX: std::cell::RefCell<Vec<(u32, flate2::Compress)>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

struct ZstdContext {
    compressor: zstd::bulk::Compressor<'static>,
    level: i32,
    capped: bool,
    search_log: u32,
    fast_html: bool,
}

impl ZstdContext {
    fn switch_profile(&mut self, fast_html: bool, level: i32) -> Option<()> {
        use zstd::zstd_safe::{CParameter, ResetDirective, Strategy};
        // A level change alone retains explicit hash, search and match
        // parameters. Reset those on both transitions, including after a
        // context has moved between threads through the spare pool.
        self.compressor
            .context_mut()
            .reset(ResetDirective::SessionAndParameters)
            .ok()?;
        self.compressor.set_compression_level(level).ok()?;
        if fast_html {
            for parameter in [
                CParameter::Strategy(Strategy::ZSTD_fast),
                CParameter::HashLog(14),
                CParameter::MinMatch(7),
            ] {
                self.compressor.set_parameter(parameter).ok()?;
            }
        }
        self.fast_html = fast_html;
        self.level = level;
        self.capped = false;
        self.search_log = 0;
        Some(())
    }
}

/// Contexts of ended threads. The blocking pool ends its threads after ten idle seconds, and
/// at the levels of a stored variant each new one then built up to 5 MB of tables again.
static SPARE_ZSTD: std::sync::Mutex<Vec<ZstdContext>> = std::sync::Mutex::new(Vec::new());
const SPARE_ZSTD_KEPT: usize = 4;

/// The calling thread's context, passed on when the thread ends.
#[derive(Default)]
struct ThreadZstd(Option<ZstdContext>);

impl ThreadZstd {
    fn get(&mut self, level: i32) -> Option<&mut ZstdContext> {
        if self.0.is_none() {
            let spare = SPARE_ZSTD.lock().ok().and_then(|mut spare| spare.pop());
            self.0 = match spare {
                Some(ctx) => Some(ctx),
                None => Some(ZstdContext {
                    compressor: zstd::bulk::Compressor::new(level).ok()?,
                    level,
                    capped: false,
                    search_log: 0,
                    fast_html: false,
                }),
            };
        }
        self.0.as_mut()
    }
}

impl Drop for ThreadZstd {
    fn drop(&mut self) {
        if let Some(ctx) = self.0.take()
            && let Ok(mut spare) = SPARE_ZSTD.lock()
            && spare.len() < SPARE_ZSTD_KEPT
        {
            spare.push(ctx);
        }
    }
}

thread_local! {
    /// Per-thread reused zstd compression context. zstd's `bulk::Compressor`
    /// "re-uses the zstd context between jobs to avoid re-allocations", so the
    /// CCtx workspace (tens-to-hundreds of KiB at level 3) is allocated ONCE per
    /// worker thread instead of once per response. This is what removes the
    /// per-request allocation churn on the force-zstd egress path (the heavy-vhost
    /// concurrent-miss allocator contention). `compress()` is one-shot per call
    /// (zstd `compress2`, which resets the session), so the output is byte-identical
    /// to a fresh `zstd::bulk::compress` at the same level — verified by the
    /// `zstd_bytes_pooled_matches_oneshot` test. The level is refreshed on changes
    /// because the pooled context outlives any single `Levels`; so is the window
    /// cap (the `bool`: whether [`zstd_window_log`] is applied), which a level
    /// change does not clear.
    static ZSTD_CCTX: std::cell::RefCell<ThreadZstd> =
        const { std::cell::RefCell::new(ThreadZstd(None)) };
}

/// RFC 9659 §3: HTTP `zstd` decoders need not support a window above 8 MiB,
/// and browsers refuse one. zstd itself picks at most 2^23 through level 19;
/// levels 20-22 pick up to 2^27, so only they are capped, and every other
/// level keeps zstd's own parameters byte for byte.
pub(crate) fn zstd_window_log(level: i32) -> Option<u32> {
    (level > 19).then_some(23)
}

/// Compress a buffer with zstd at the given level (1-22), reusing a per-thread
/// compression context (see [`ZSTD_CCTX`]) instead of allocating one per call.
/// Returns `None` if the compressor fails (allocation only, in practice).
pub(crate) fn zstd_bytes_level(input: &[u8], level: i32) -> Option<Vec<u8>> {
    exact_output(zstd::zstd_safe::compress_bound(input.len()), |out| {
        zstd_into(input, level, out)
    })
}

/// Encode a stored page variant with the level-15 strategy and a shorter
/// match search. Keeping the search override scoped preserves ordinary frames.
pub fn encode_compact_zstd_short_search(input: &[u8]) -> Option<Vec<u8>> {
    exact_output(zstd::zstd_safe::compress_bound(input.len()), |out| {
        zstd_configured(input, 15, 2, false, out)
    })
}

/// Append the zstd frame of `input` to `out`, which must have room for
/// `compress_bound(input.len())` more bytes.
fn zstd_into(input: &[u8], level: i32, out: &mut Vec<u8>) -> Option<()> {
    zstd_configured(input, level, 0, false, out)
}

fn zstd_configured(
    input: &[u8],
    level: i32,
    search_log: u32,
    fast_html: bool,
    out: &mut Vec<u8>,
) -> Option<()> {
    use zstd::zstd_safe::CParameter;
    ZSTD_CCTX.with(|cell| {
        let mut slot = cell.borrow_mut();
        let ctx = slot.get(level)?;
        if ctx.fast_html != fast_html && ctx.switch_profile(fast_html, level).is_none() {
            // Never lend a partially configured context to another response.
            slot.0 = None;
            return None;
        }
        if ctx.level != level {
            ctx.compressor.set_compression_level(level).ok()?;
            ctx.level = level;
        }
        let window = zstd_window_log(level);
        if window.is_some() != ctx.capped {
            ctx.compressor
                .set_parameter(CParameter::WindowLog(window.unwrap_or(0)))
                .ok()?;
            ctx.capped = window.is_some();
        }
        if search_log != ctx.search_log {
            // Zero resets the override to the selected level's default.
            ctx.compressor
                .set_parameter(CParameter::SearchLog(search_log))
                .ok()?;
            ctx.search_log = search_log;
        }
        ctx.compressor.compress_to_buffer(input, out).ok().map(drop)
    })
}

/// Compress a buffer with brotli at the given quality (0-11) and window log.
/// Routes writes through the thread-local `OUT_SCRATCH` via `exact_output` so
/// the returned `Vec<u8>` is sized exactly to the compressed stream with zero
/// oversized heap allocation or `shrink_to_fit` copy.
pub(crate) fn brotli_bytes(input: &[u8], quality: u32, lgwin: u32) -> Vec<u8> {
    let bound = input.len() / 2 + 64;
    exact_output(bound, |out| {
        brotli_into(input, quality, lgwin, out);
        Some(())
    })
    .unwrap_or_default()
}

fn brotli_into(input: &[u8], quality: u32, lgwin: u32, out: &mut Vec<u8>) {
    use std::io::Write;
    let mut w = crate::brotli_tables::brotli_writer(out, quality, lgwin);
    // Writing to a Vec sink is infallible.
    let _ = w.write_all(input);
    let _ = w.into_inner();
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    #[test]
    fn transient_encodes_round_trip_and_return_their_buffer() {
        let input = b"<li>transient egress body</li>".repeat(3000);
        for enc in [Encoding::Zstd, Encoding::Gzip, Encoding::Brotli] {
            let out = encode_bytes_transient(enc, &input, &Levels::default()).unwrap();
            assert_eq!(decode_bytes(enc, &out).unwrap(), input, "{enc:?}");
            assert_eq!(
                out,
                encode_bytes(enc, &input, &Levels::default()).unwrap(),
                "{enc:?}"
            );
            let addr = out.as_ptr() as usize;
            drop(out);
            let again = hj_core::BODY_BUFS.take_buf(16, hj_core::BODY_BUF_CAP);
            assert_eq!(
                again.as_ptr() as usize,
                addr,
                "{enc:?} buffer was not pooled"
            );
            hj_core::BODY_BUFS.give_buf(again, hj_core::BODY_BUF_CAP);
        }
    }

    #[test]
    fn a_sized_decode_allocates_its_known_length_once() {
        let identity = b"<p>known length</p>".repeat(20_000);
        let z = zstd_bytes_level(&identity, 3).unwrap();
        let out = decode_bytes_sized(Encoding::Zstd, &z, MAX_DECODE, identity.len()).unwrap();
        assert_eq!(out, identity);
        let pooled =
            decode_bytes_transient(Encoding::Zstd, &z, MAX_DECODE, identity.len()).unwrap();
        assert_eq!(pooled.as_ref(), identity.as_slice());
        assert_eq!(out.capacity(), identity.len());
        // A wrong guess only changes the growth; the bound is still enforced.
        let small = decode_bytes_sized(Encoding::Zstd, &z, MAX_DECODE, 16).unwrap();
        assert_eq!(small, identity);
        assert!(decode_bytes_sized(Encoding::Zstd, &z, 1000, identity.len()).is_none());
    }

    #[test]
    fn gzip_decode_reads_every_member_and_rejects_trailing_bytes() {
        let mut two = gzip_bytes_level(b"hello ", 6);
        two.extend_from_slice(&gzip_bytes_level(b"world", 6));
        assert_eq!(
            decode_bytes(Encoding::Gzip, &two).as_deref(),
            Some(&b"hello world"[..]),
            "a second member must not be dropped"
        );

        let mut trailing = gzip_bytes_level(b"clean-body", 6);
        trailing.extend_from_slice(b"GARBAGE");
        assert_eq!(decode_bytes(Encoding::Gzip, &trailing), None);

        // The output bound covers the members together.
        assert_eq!(
            decode_bytes_bounded(Encoding::Gzip, &two, 11).map(|b| b.len()),
            Some(11)
        );
        assert_eq!(decode_bytes_bounded(Encoding::Gzip, &two, 10), None);
    }

    #[test]
    fn brotli_decode_is_exact_and_rejects_trailing_bytes() {
        let identity = b"<p>brotli body</p>".repeat(3000);
        let br = brotli_bytes(&identity, 5, 22);
        assert_eq!(
            decode_bytes(Encoding::Brotli, &br).as_deref(),
            Some(&identity[..])
        );
        // A known length decodes in one pass; a wrong guess only grows.
        for expected in [identity.len(), 16, identity.len() * 2] {
            assert_eq!(
                decode_bytes_sized(Encoding::Brotli, &br, MAX_DECODE, expected).as_deref(),
                Some(&identity[..])
            );
        }
        let exact = identity.len() as u64;
        assert!(decode_bytes_bounded(Encoding::Brotli, &br, exact).is_some());
        assert!(decode_bytes_bounded(Encoding::Brotli, &br, exact - 1).is_none());

        let mut trailing = br.clone();
        trailing.extend_from_slice(b"GARBAGE");
        assert_eq!(decode_bytes(Encoding::Brotli, &trailing), None);
        let mut doubled = br.clone();
        doubled.extend_from_slice(&br);
        assert_eq!(decode_bytes(Encoding::Brotli, &doubled), None);
        assert_eq!(decode_bytes(Encoding::Brotli, &br[..br.len() - 1]), None);
        assert_eq!(decode_bytes(Encoding::Brotli, b""), None);
    }

    #[test]
    fn compressed_output_is_exact_sized() {
        let input = b"<p>hello world</p>".repeat(4000);
        let z = zstd_bytes_level(&input, 3).unwrap();
        assert_eq!(z.capacity(), z.len());
        assert_eq!(decode_bytes(Encoding::Zstd, &z).unwrap(), input);
        let g = gzip_bytes_level(&input, 6);
        assert_eq!(g.capacity(), g.len());
        assert_eq!(decode_bytes(Encoding::Gzip, &g).unwrap(), input);
    }

    #[test]
    fn switching_html_preset_preserves_the_ordinary_and_compact_frames() {
        use zstd::zstd_safe::{CParameter, Strategy};
        let input: Vec<u8> = (0..3000)
            .flat_map(|n| format!("<article id=\"{n}\">entry {}</article>\n", n % 29).into_bytes())
            .collect();
        let mut fresh = zstd::bulk::Compressor::new(1).unwrap();
        fresh
            .set_parameter(CParameter::Strategy(Strategy::ZSTD_fast))
            .unwrap();
        fresh.set_parameter(CParameter::HashLog(14)).unwrap();
        fresh.set_parameter(CParameter::MinMatch(7)).unwrap();
        let fast = fresh.compress(&input).unwrap();
        let compact = encode_compact_zstd_short_search(&input).unwrap();
        for level in [1, 3, 2, 15, 20, 3, 1] {
            let mut reference = zstd::bulk::Compressor::new(level).unwrap();
            if let Some(window) = zstd_window_log(level) {
                reference
                    .set_parameter(CParameter::WindowLog(window))
                    .unwrap();
            }
            let ordinary = reference.compress(&input).unwrap();
            assert_eq!(encode_fast_html(&input).unwrap().as_ref(), fast);
            assert_eq!(zstd_bytes_level(&input, level).unwrap(), ordinary);
            assert_eq!(encode_fast_html(&input).unwrap().as_ref(), fast);
            assert_eq!(encode_compact_zstd_short_search(&input).unwrap(), compact);
        }
    }

    #[test]
    fn a_context_of_an_ended_thread_encodes_like_a_new_one() {
        let input = b"<li>a page encoded on several threads</li>".repeat(2000);
        let expect = |level| zstd::bulk::compress(&input, level).unwrap();
        for level in [15, 3, 9, 1] {
            let encoded = std::thread::scope(|scope| {
                let encode = || zstd_bytes_level(&input, level);
                scope.spawn(encode).join().unwrap()
            });
            assert_eq!(encoded.unwrap(), expect(level), "level {level}");
        }
        let short = std::thread::scope(|scope| {
            let encode = || encode_compact_zstd_short_search(&input);
            scope.spawn(encode).join().unwrap()
        });
        assert_eq!(unzstd(&short.unwrap()), input);
        assert_eq!(zstd_bytes_level(&input, 15).unwrap(), expect(15));
        assert!(SPARE_ZSTD.lock().unwrap().len() <= SPARE_ZSTD_KEPT);
    }

    #[test]
    fn exact_output_nests_and_falls_back_above_the_scratch_cap() {
        let out = exact_output(64, |outer| {
            outer.extend_from_slice(b"a");
            let inner = exact_output(64, |i| {
                i.extend_from_slice(b"b");
                Some(())
            })?;
            outer.extend_from_slice(&inner);
            Some(())
        });
        assert_eq!(out.as_deref(), Some(&b"ab"[..]));
        let big = exact_output(SCRATCH_MAX + 1, |o| {
            o.push(1);
            Some(())
        })
        .unwrap();
        assert_eq!(big, [1]);
        assert!(exact_output(8, |_| None).is_none());
    }

    /// (#275) `AcceptEncoding::parse(..).negotiate(..)` (and the
    /// `negotiate_with` wrapper) must agree with a VERBATIM reference copy of
    /// the pre-#275 single-pass implementation across a corpus of real,
    /// malformed, and adversarial header shapes — content negotiation feeds
    /// the page cache's variant selection, so a divergence is a wrong-encoding
    /// serve, not just a perf bug.
    #[test]
    fn a_wildcard_stands_for_gzip_only() {
        let all = [Encoding::Zstd, Encoding::Brotli, Encoding::Gzip];
        assert_eq!(negotiate_with("*", &all), Some(Encoding::Gzip));
        assert_eq!(negotiate_with("gzip, *;q=0.1", &all), Some(Encoding::Gzip));
        assert_eq!(
            negotiate_with("*", &[Encoding::Zstd, Encoding::Brotli]),
            None
        );
        assert_eq!(negotiate_with("gzip;q=0, *", &all), None);
        assert_eq!(negotiate_with("zstd, *", &all), Some(Encoding::Zstd));
        // Whitespace around `=` still reads as a refusal.
        assert_eq!(negotiate_with("gzip;q = 0", &all), None);
    }

    #[test]
    fn accept_encoding_parse_matches_reference() {
        fn reference(accept_encoding: &str, priority: &[Encoding]) -> Option<Encoding> {
            let mut zstd_q: Option<f32> = None;
            let mut br_q: Option<f32> = None;
            let mut gzip_q: Option<f32> = None;
            let mut star_q: Option<f32> = None;
            let trimmed = accept_encoding.trim();
            if trimmed.is_empty() {
                return None;
            }
            for part in trimmed.split(',') {
                let part = part.trim();
                if part.is_empty() {
                    continue;
                }
                let (coding, q) = parse_coding(part);
                let coding = coding.trim();
                if coding.eq_ignore_ascii_case("zstd") {
                    zstd_q = Some(zstd_q.map_or(q, |prev| prev.max(q)));
                } else if coding.eq_ignore_ascii_case("br") {
                    br_q = Some(br_q.map_or(q, |prev| prev.max(q)));
                } else if coding.eq_ignore_ascii_case("gzip")
                    || coding.eq_ignore_ascii_case("x-gzip")
                {
                    gzip_q = Some(gzip_q.map_or(q, |prev| prev.max(q)));
                } else if coding == "*" {
                    star_q = Some(star_q.map_or(q, |prev| prev.max(q)));
                }
            }
            let named = |explicit: Option<f32>| -> bool { matches!(explicit, Some(q) if q > 0.0) };
            for &enc in priority {
                let ok = match enc {
                    Encoding::Zstd => named(zstd_q),
                    Encoding::Brotli => named(br_q),
                    Encoding::Gzip => matches!(gzip_q.or(star_q), Some(q) if q > 0.0),
                };
                if ok {
                    return Some(enc);
                }
            }
            None
        }

        let corpus = [
            "",
            "   ",
            "gzip",
            "GZIP",
            "x-gzip",
            "br",
            "zstd",
            "identity",
            "deflate",
            "gzip, deflate, br",
            "gzip, deflate, br, zstd",
            "gzip;q=0, *",
            "*;q=0",
            "*",
            "br;q=0.001",
            "gzip;q=0.000",
            "zstd;q=0.5, br;q=0.8, gzip",
            "gzip;q=badvalue",
            ";,;",
            "br;Q=0",
            "gzip ; q=0.5",
            "gzip;q = 0",
            "zstd, *;q=0",
            "br, *",
            "*;q=1, gzip;q=0",
            "gzip, gzip;q=0",
            "zstd;q=0, br;q=0, gzip;q=0, *;q=1",
        ];
        let priorities: &[&[Encoding]] = &[
            &[Encoding::Zstd, Encoding::Brotli, Encoding::Gzip],
            &[Encoding::Brotli, Encoding::Gzip],
            &[Encoding::Gzip],
            &[Encoding::Zstd],
            &[Encoding::Brotli],
            &[],
        ];
        for ae in corpus {
            let parsed = AcceptEncoding::parse(ae);
            for p in priorities {
                assert_eq!(parsed.negotiate(p), reference(ae, p), "ae={ae:?} p={p:?}");
                assert_eq!(negotiate_with(ae, p), reference(ae, p), "wrapper ae={ae:?}");
            }
            assert_eq!(parsed.is_empty(), ae.trim().is_empty(), "ae={ae:?}");
        }
    }

    #[test]
    fn compact_search_keeps_the_ordinary_encoder_byte_identical() {
        let input: Vec<u8> = (0..30000u64)
            .flat_map(|n| n.wrapping_mul(0x9e3779b97f4a7c15).to_le_bytes())
            .collect();
        let mut reference = zstd::bulk::Compressor::new(15).unwrap();
        reference
            .set_parameter(zstd::zstd_safe::CParameter::SearchLog(2))
            .unwrap();
        let expected = reference.compress(&input).unwrap();
        for level in [9, 15, 19] {
            let tuned = encode_compact_zstd_short_search(&input).unwrap();
            assert_eq!(tuned, expected);
            assert_eq!(decode_bytes(Encoding::Zstd, &tuned).unwrap(), input);
            assert_eq!(
                zstd_bytes_level(&input, level).unwrap(),
                zstd::bulk::compress(&input, level).unwrap()
            );
        }
    }

    #[test]
    fn zstd_bytes_pooled_matches_oneshot() {
        // Stage-2 safety: the per-thread pooled Compressor must produce BYTE-IDENTICAL
        // output to a fresh `zstd::bulk::compress` (the old path) at the same level —
        // across sizes, levels, and repeated calls (which exercise context reuse) — and
        // round-trip back to identity. Wire-identical ⇒ this is a pure allocation win.
        let inputs: Vec<Vec<u8>> = vec![
            b"".to_vec(),
            b"User-agent: *\nDisallow:\n".to_vec(),
            vec![b'a'; 446],
            (0..5000u32).flat_map(|i| i.to_le_bytes()).collect(),
            b"the quick brown fox jumps over the lazy dog ".repeat(64),
        ];
        for level in [3i32, 9, 19] {
            for inp in &inputs {
                let pooled = zstd_bytes_level(inp, level).expect("pooled compress");
                let oneshot = zstd::bulk::compress(inp, level).expect("oneshot compress");
                assert_eq!(
                    pooled,
                    oneshot,
                    "pooled != oneshot (len {}, level {level})",
                    inp.len()
                );
                assert_eq!(
                    &decode_bytes(Encoding::Zstd, &pooled).expect("decode"),
                    inp,
                    "round-trip (len {}, level {level})",
                    inp.len()
                );
            }
        }
        // Many repeats on the same thread (context reuse) stay correct.
        for _ in 0..200 {
            let p = zstd_bytes_level(b"context-reuse-check", 3).unwrap();
            assert_eq!(
                decode_bytes(Encoding::Zstd, &p).unwrap(),
                b"context-reuse-check"
            );
        }
    }

    fn decode_within_http_window(frame: &[u8]) -> std::io::Result<Vec<u8>> {
        let mut dec = zstd::stream::read::Decoder::new(frame)?;
        dec.window_log_max(23)?;
        let mut out = Vec::new();
        dec.read_to_end(&mut out)?;
        Ok(out)
    }

    /// Regression (#1020): above 8 MiB a level 20-22 buffer framed a window
    /// past RFC 9659's 8 MiB decoder limit. The cap is the pooled context's
    /// state, so the next level-3 body must again match zstd's own parameters.
    #[test]
    fn ultra_zstd_buffer_fits_the_http_window() {
        let input: Vec<u8> = (0..(9u32 << 20) / 4)
            .flat_map(|i| (i % 4099).to_le_bytes())
            .collect();
        let ultra = zstd_bytes_level(&input, 22).expect("level 22");
        assert_eq!(
            decode_within_http_window(&ultra).expect("8 MiB window"),
            input
        );
        let pooled = zstd_bytes_level(&input, 3).expect("level 3");
        assert_eq!(pooled, zstd::bulk::compress(&input, 3).unwrap());
        let small = b"the quick brown fox jumps over the lazy dog ".repeat(64);
        for level in [1, 3, 9, 19] {
            zstd_bytes_level(&small, 22).expect("level 22");
            assert_eq!(
                zstd_bytes_level(&small, level).unwrap(),
                zstd::bulk::compress(&small, level).unwrap(),
                "level {level}"
            );
        }
        assert_eq!(zstd_window_log(19), None);
        assert_eq!(zstd_window_log(20), Some(23));
    }

    #[test]
    fn decode_bytes_round_trips_each_codec() {
        let data = b"identity payload that the page cache must recover ".repeat(40);
        let levels = Levels::default();
        for enc in [Encoding::Gzip, Encoding::Brotli, Encoding::Zstd] {
            let encoded = encode_bytes(enc, &data, &levels).expect("encode");
            let decoded = decode_bytes(enc, &encoded).expect("decode");
            assert_eq!(decoded, data, "{:?} round-trip", enc);
        }
        // Malformed input → None, not a panic.
        assert!(decode_bytes(Encoding::Gzip, b"not gzip").is_none());
        // Token parsing.
        assert_eq!(Encoding::from_token("gzip"), Some(Encoding::Gzip));
        assert_eq!(Encoding::from_token("br"), Some(Encoding::Brotli));
        assert_eq!(Encoding::from_token(" ZSTD "), Some(Encoding::Zstd));
        assert_eq!(Encoding::from_token("identity"), None);
        assert_eq!(Encoding::from_token("gzip, br"), None);
    }

    use crate::test_util::{gunzip, unbrotli, unzstd};

    #[test]
    fn token_strings() {
        assert_eq!(Encoding::Zstd.token(), "zstd");
        assert_eq!(Encoding::Brotli.token(), "br");
        assert_eq!(Encoding::Gzip.token(), "gzip");
    }

    #[test]
    fn gzip_round_trips() {
        let original = b"the quick brown fox jumps over the lazy dog".repeat(20);
        let comp = gzip_bytes_level(&original, 6);
        assert!(
            comp.len() < original.len(),
            "expected compression to shrink data"
        );
        assert_eq!(gunzip(&comp), original);
    }

    #[test]
    fn gzip_bytes_pooled_repeated_calls_round_trip() {
        // (#309) regression: the pooled deflate context must be reset between
        // calls — without reset() a second same-thread call reuses an ENDED
        // stream (cumulative total_in slices the input wrong / compress errors).
        // Exercise many repeats with interleaved levels and varied inputs,
        // validating the full RFC 1952 container each time (magic + CRC32 +
        // ISIZE trailer), not just the decoder's tolerance.
        let inputs: Vec<Vec<u8>> = vec![
            b"".to_vec(),
            b"x".to_vec(),
            b"the quick brown fox jumps over the lazy dog ".repeat(64),
            (0..5000u32).flat_map(|i| i.to_le_bytes()).collect(),
            vec![0u8; 70_000],
        ];
        for round in 0..3 {
            for level in [1u32, 6, 9] {
                for inp in &inputs {
                    let comp = gzip_bytes_level(inp, level);
                    assert_eq!(
                        &comp[..3],
                        &[0x1f, 0x8b, 8],
                        "gzip magic/method (round {round}, level {level})"
                    );
                    let n = comp.len();
                    let isize_field = u32::from_le_bytes(comp[n - 4..].try_into().unwrap());
                    assert_eq!(isize_field, inp.len() as u32, "ISIZE trailer");
                    let mut crc = flate2::Crc::new();
                    crc.update(inp);
                    let crc_field = u32::from_le_bytes(comp[n - 8..n - 4].try_into().unwrap());
                    assert_eq!(crc_field, crc.sum(), "CRC32 trailer");
                    assert_eq!(
                        gunzip(&comp),
                        *inp,
                        "round-trip (len {}, level {level})",
                        inp.len()
                    );
                }
            }
        }
    }

    #[test]
    fn zstd_round_trips() {
        let original = b"the quick brown fox jumps over the lazy dog".repeat(20);
        let comp = zstd_bytes_level(&original, 3).expect("zstd compress");
        assert!(
            comp.len() < original.len(),
            "expected compression to shrink data"
        );
        assert_eq!(unzstd(&comp), original);
    }

    #[test]
    fn brotli_round_trips() {
        let original = b"the quick brown fox jumps over the lazy dog".repeat(20);
        let comp = brotli_bytes(&original, 5, 22);
        assert!(
            comp.len() < original.len(),
            "expected compression to shrink data"
        );
        assert_eq!(unbrotli(&comp), original);
    }

    #[test]
    fn brotli_lgwin_default_is_19() {
        // 512 KiB window: enough for 20-80 KB dynamic pages, avoids oversized
        // per-stream encoder state (matches Pingora). See CMP2.
        assert_eq!(Levels::default().brotli_lgwin, 19);
    }

    #[test]
    fn encode_bytes_dispatches_each_codec() {
        let original = b"abcabcabc repeated content for compression".repeat(10);
        let lv = Levels::default();
        assert_eq!(
            unzstd(&encode_bytes(Encoding::Zstd, &original, &lv).unwrap()),
            original
        );
        assert_eq!(
            unbrotli(&encode_bytes(Encoding::Brotli, &original, &lv).unwrap()),
            original
        );
        assert_eq!(
            gunzip(&encode_bytes(Encoding::Gzip, &original, &lv).unwrap()),
            original
        );
    }

    // --- negotiation -------------------------------------------------------

    #[test]
    fn negotiate_respects_custom_priority() {
        // gzip-first priority forces gzip even when zstd/br are offered.
        assert_eq!(
            negotiate_with("gzip, br, zstd", &[Encoding::Gzip]),
            Some(Encoding::Gzip)
        );
        assert_eq!(
            negotiate_with("gzip, zstd", &[Encoding::Gzip, Encoding::Zstd]),
            Some(Encoding::Gzip)
        );
        // A priority list that omits the only offered coding -> None.
        assert_eq!(
            negotiate_with("gzip", &[Encoding::Zstd, Encoding::Brotli]),
            None
        );
    }

    #[test]
    fn refusing_identity_negotiates_no_coding() {
        // `None` means "send the body uncoded": a refusal of identity is not turned
        // into a 406 (see the crate docs).
        for ae in ["identity;q=0", "gzip;q=0, identity;q=0, *;q=0", "*;q=0"] {
            assert_eq!(negotiate_with(ae, DEFAULT_PRIORITY), None, "{ae}");
        }
        // Refusing identity does not refuse a coding offered beside it.
        assert_eq!(
            negotiate_with("identity;q=0, gzip", DEFAULT_PRIORITY),
            Some(Encoding::Gzip)
        );
    }

    #[test]
    fn non_finite_qvalues_never_leak_nan() {
        assert_eq!(
            negotiate_with("gzip;q=NaN", DEFAULT_PRIORITY),
            Some(Encoding::Gzip)
        );
        assert_eq!(
            negotiate_with("gzip;q=inf", DEFAULT_PRIORITY),
            Some(Encoding::Gzip)
        );
        assert_eq!(
            negotiate_with("gzip;q=-inf", DEFAULT_PRIORITY),
            Some(Encoding::Gzip)
        );
    }

    #[test]
    fn pooled_zstd_stream_decode_handles_frameless_concat_corrupt_and_cap() {
        use std::io::Write as _;
        let make_streamed = |payload: &[u8]| -> Vec<u8> {
            let mut enc = zstd::stream::write::Encoder::new(Vec::new(), 3).unwrap();
            let mid = payload.len() / 2;
            enc.write_all(&payload[..mid]).unwrap();
            enc.flush().unwrap();
            enc.write_all(&payload[mid..]).unwrap();
            enc.finish().unwrap()
        };

        let a = b"streamed-without-content-size-header ".repeat(512);
        let b = b"second-concatenated-frame-payload ".repeat(256);
        let fa = make_streamed(&a);
        let fb = make_streamed(&b);
        assert!(
            crate::dict::decompress_plain_tls_pooled(&fa, MAX_DECODE as usize, a.len())
                .unwrap()
                .is_none(),
            "streaming frame must fall back to pooled zstd_stream_decode_into"
        );

        // Single streamed frame across both transient and owned APIs.
        let dec_t = decode_bytes_transient(Encoding::Zstd, &fa, MAX_DECODE, a.len()).unwrap();
        assert_eq!(&dec_t[..], &a[..]);
        let dec_s = decode_bytes_sized(Encoding::Zstd, &fa, MAX_DECODE, a.len()).unwrap();
        assert_eq!(dec_s, a);

        // Concatenated frames decode end-to-end.
        let mut concat = fa.clone();
        concat.extend_from_slice(&fb);
        let mut expected_concat = a.clone();
        expected_concat.extend_from_slice(&b);
        let dec_c =
            decode_bytes_transient(Encoding::Zstd, &concat, MAX_DECODE, expected_concat.len())
                .unwrap();
        assert_eq!(&dec_c[..], &expected_concat[..]);

        // Corrupt and truncated inputs return None and leave the pooled DCtx reusable.
        assert!(
            decode_bytes_transient(Encoding::Zstd, b"not zstd at all", MAX_DECODE, 64).is_none()
        );
        assert!(
            decode_bytes_transient(Encoding::Zstd, &fa[..fa.len() / 2], MAX_DECODE, a.len())
                .is_none()
        );
        assert!(
            decode_bytes_sized(Encoding::Zstd, &fa[..fa.len() / 2], MAX_DECODE, a.len()).is_none()
        );

        // Max cap enforcement: exact cap succeeds, cap - 1 fails cleanly.
        assert!(decode_bytes_transient(Encoding::Zstd, &fa, a.len() as u64, a.len()).is_some());
        assert!(
            decode_bytes_transient(Encoding::Zstd, &fa, (a.len() - 1) as u64, a.len()).is_none()
        );
        assert!(decode_bytes_sized(Encoding::Zstd, &fa, (a.len() - 1) as u64, a.len()).is_none());

        // Valid decode immediately after error/cap-reject still succeeds via pooled DCtx.
        let after = decode_bytes_transient(Encoding::Zstd, &fb, MAX_DECODE, b.len()).unwrap();
        assert_eq!(&after[..], &b[..]);
    }
}
