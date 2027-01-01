//! Outbound HTTP/2 response writing.
//!
//! Encodes the response head (HPACK) and writes the body under send flow control:
//! [`begin_response`] registers each response, [`pump_streams`]/[`pump_one_frame`] write
//! DATA frames as the connection + per-stream windows allow, and streaming bodies (LSAPI /
//! proxy / SSE) and async-streamed files are pulled chunk-by-chunk ([`pull_next`] /
//! [`file_stream_body`]) into their stream buffers ([`apply_pull`]).

use rustc_hash::FxHashMap;
use std::collections::VecDeque;
use std::future::Future;

use crate::hpack::Encoder;
use bytes::Bytes;
use hj_core::{Body, Response};

use super::OutQueue;
use super::state::{OutStream, PeerSettings, SendStall};
use crate::frame::{self, FrameHeader, error_code, flags, kind};

/// Result of pulling one frame from a streaming body: the body handed back (so the next
/// chunk can be pulled), and either a data chunk, an error, or EOF (`None`).
pub(super) type PullResult = (
    u32,
    hj_core::StreamBody,
    Option<Result<http_body::Frame<Bytes>, hj_core::BoxError>>,
);

/// Keep the concrete pull future inside the ready queue's own pinned node.
/// The constructor carries its opaque type through both connection drivers.
pub(super) struct Pulls<F> {
    pending: futures_util::stream::FuturesUnordered<F>,
    start: fn(u32, hj_core::StreamBody, tokio_util::sync::CancellationToken) -> F,
}

pub(super) fn new_pulls() -> Pulls<impl Future<Output = PullResult> + Send> {
    Pulls {
        pending: futures_util::stream::FuturesUnordered::new(),
        start: pull_next,
    }
}

impl<F: Future<Output = PullResult>> Pulls<F> {
    pub(super) fn is_empty(&self) -> bool {
        self.pending.is_empty()
    }

    pub(super) fn next(&mut self) -> impl Future<Output = Option<PullResult>> + '_ {
        futures_util::StreamExt::next(&mut self.pending)
    }

    fn push(
        &self,
        sid: u32,
        body: hj_core::StreamBody,
        cancel: tokio_util::sync::CancellationToken,
    ) {
        self.pending.push((self.start)(sid, body, cancel));
    }
}

/// Pull a data or trailer frame, yielding periodically over empty DATA frames.
async fn pull_next(
    sid: u32,
    mut body: hj_core::StreamBody,
    cancel: tokio_util::sync::CancellationToken,
) -> PullResult {
    use http_body_util::BodyExt;
    let mut skipped_frames = 0usize;
    loop {
        let frame = tokio::select! {
            biased;
            _ = cancel.cancelled() => return (sid, body, None),
            frame = body.frame() => frame,
        };
        match frame {
            Some(Ok(frame)) => {
                if frame.data_ref().is_none_or(|data| !data.is_empty()) {
                    return (sid, body, Some(Ok(frame)));
                }
                skipped_frames += 1;
                if skipped_frames == 64 {
                    skipped_frames = 0;
                    // A custom body can be permanently ready with empty DATA or
                    // metadata frames. Yield independently of the executor so one
                    // pull cannot keep a monoio core inside this loop forever.
                    let mut yielded = false;
                    std::future::poll_fn(|cx| {
                        if yielded {
                            std::task::Poll::Ready(())
                        } else {
                            yielded = true;
                            cx.waker().wake_by_ref();
                            std::task::Poll::Pending
                        }
                    })
                    .await;
                }
            }
            Some(Err(e)) => return (sid, body, Some(Err(e))),
            None => return (sid, body, None),
        }
    }
}

/// A `Link` header value worth sending as a 103 Early Hint — i.e. a `rel=preload` or
/// `rel=preconnect` resource hint (quoted or bare, case-insensitive). Other relations
/// (canonical, alternate, …) are not actionable preloads and stay out of the 103.
/// Scans the raw value bytes in place — the old `to_str` + `to_ascii_lowercase` did a
/// validation pass plus a heap copy of every Link value on every response. Every match
/// site of the four old substring needles starts with `rel=`, so anchoring there and
/// prefix-testing the (optionally quoted) relation is needle-for-needle equivalent.
/// The anchor is found by its `=`: a response carries kilobytes of Link values, and
/// comparing a 4-byte window at every offset was the hottest loop of the cache-hit path.
pub fn is_early_hint_link(v: &http::HeaderValue) -> bool {
    fn rel_at(rest: &[u8]) -> bool {
        for rel in [&b"preload"[..], b"preconnect"] {
            // Bare form: the old needle `rel=preload` matched as a substring, i.e. a
            // prefix here with no terminator required.
            if rest.len() >= rel.len() && rest[..rel.len()].eq_ignore_ascii_case(rel) {
                return true;
            }
            // Quoted form: the old needle `rel="preload"` included the closing quote.
            if rest.first() == Some(&b'"')
                && rest.len() > rel.len() + 1
                && rest[1..=rel.len()].eq_ignore_ascii_case(rel)
                && rest[rel.len() + 1] == b'"'
            {
                return true;
            }
        }
        false
    }
    let b = v.as_bytes();
    memchr::memchr_iter(b'=', b).any(|eq| {
        eq.checked_sub(3)
            .and_then(|start| b.get(start..eq))
            .is_some_and(|name| name.eq_ignore_ascii_case(b"rel"))
            && b.get(eq + 1..).is_some_and(rel_at)
    })
}

/// Write a field block as a HEADERS frame plus any CONTINUATION frames, never exceeding the
/// peer's SETTINGS_MAX_FRAME_SIZE (§4.2: an endpoint MUST NOT send a frame larger than that;
/// §4.3: a field block too large for one frame is continued in CONTINUATION frames). The
/// leading HEADERS frame carries `lead_flags` (e.g. END_STREAM); END_HEADERS rides the last
/// frame of the run. The common single-frame case keeps the original one-write fast path.
pub(super) fn write_field_block(
    b: &mut Vec<u8>,
    stream_id: u32,
    lead_flags: u8,
    block: &[u8],
    max_frame: usize,
) {
    let max = max_frame.max(1);
    if block.len() <= max {
        frame::write_frame(
            b,
            kind::HEADERS,
            lead_flags | flags::END_HEADERS,
            stream_id,
            block,
        );
        return;
    }
    let (first, mut rest) = block.split_at(max);
    frame::write_frame(b, kind::HEADERS, lead_flags, stream_id, first);
    while rest.len() > max {
        let (chunk, tail) = rest.split_at(max);
        frame::write_frame(b, kind::CONTINUATION, 0, stream_id, chunk);
        rest = tail;
    }
    frame::write_frame(b, kind::CONTINUATION, flags::END_HEADERS, stream_id, rest);
}

/// Encode the response head (HPACK) and register its body for incremental, flow-controlled
/// writing. Empty bodies finish immediately (END_STREAM on HEADERS); in-memory bodies are
/// queued whole; streaming bodies are registered for async chunk pulls. [`pump_streams`]
/// does the actual DATA writing.
#[allow(clippy::too_many_arguments)]
pub(super) fn begin_response(
    stream_id: u32,
    is_head: bool,
    response: Response,
    enc: &mut Encoder,
    out: &mut OutQueue,
    outstreams: &mut FxHashMap<u32, OutStream>,
    send_schedule: &mut SendSchedule,
    pending_window: &mut FxHashMap<u32, i64>,
    send_conn: &mut i64,
    peer: &PeerSettings,
    block_scratch: &mut Vec<u8>,
) {
    begin_ready_response(
        stream_id,
        is_head,
        super::ReadyResponse::Ordinary(response),
        enc,
        out,
        outstreams,
        send_schedule,
        pending_window,
        send_conn,
        peer,
        block_scratch,
    );
}

/// Upper bound on complete in-memory response bodies emitted directly into
/// `OutQueue` (up to 3 standard 16 KiB HTTP/2 DATA frames, capped at 44 KiB)
/// without round-robin interleaving across sibling streams. Covers cached
/// HTML/JSON pages (`cache-h2` / `cache-cookie-h2` 40.5 KiB) while leaving
/// `64 KiB` (`big-h2`) and larger / streaming bodies on 16 KiB round-robin
/// fairness.
pub(super) const DIRECT_EMIT_MAX_BYTES: usize = 49_152;

/// Emit `1..=N` `mf`-sized DATA frames for an already-registered `backing`
/// slice directly into `out`, marking the final frame `END_STREAM`.
#[inline]
pub(super) fn emit_direct_backing_frames(
    out: &mut OutQueue,
    stream_id: u32,
    backing: usize,
    total: usize,
    mf: usize,
) {
    let mut off = 0usize;
    while off < total {
        let chunk_len = (total - off).min(mf);
        let is_last = off + chunk_len == total;
        let dflags = if is_last { flags::END_STREAM } else { 0 };
        out.frames(|b| {
            FrameHeader {
                length: chunk_len as u32,
                kind: kind::DATA,
                flags: dflags,
                stream_id,
            }
            .write(b)
        });
        out.body_slice(backing, off, chunk_len);
        off += chunk_len;
    }
}

/// Emit `1..=N` `mf`-sized DATA frames for an owned `Bytes` body directly into
/// `out`, preserving the zero-backing single-frame fast path when `bytes.len() <= mf`.
#[inline]
pub(super) fn emit_direct_data_frames(out: &mut OutQueue, stream_id: u32, bytes: Bytes, mf: usize) {
    let total = bytes.len();
    if total <= mf {
        out.frames(|b| {
            FrameHeader {
                length: total as u32,
                kind: kind::DATA,
                flags: flags::END_STREAM,
                stream_id,
            }
            .write(b)
        });
        out.body(bytes);
    } else {
        let backing = out.push_body_backing_dedup(&bytes);
        emit_direct_backing_frames(out, stream_id, backing, total, mf);
    }
}

pub(super) fn begin_ready_response(
    stream_id: u32,
    is_head: bool,
    response: super::ReadyResponse,
    enc: &mut Encoder,
    out: &mut OutQueue,
    outstreams: &mut FxHashMap<u32, OutStream>,
    send_schedule: &mut SendSchedule,
    pending_window: &mut FxHashMap<u32, i64>,
    send_conn: &mut i64,
    peer: &PeerSettings,
    block_scratch: &mut Vec<u8>,
) {
    // Ultra-fast path for warm borrowed-memo H2 hits (`SharedFull` + HPACK replay hit):
    // skips `Response::new().into_parts()`, `HeaderMap::get_all(LINK)`, and `OnceLock`
    // checks because `remember_shared_response` only caches status-200, pre-sanitized
    // header maps (with the 103 Early Hints block they were sent with, if any).
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    let response = match response {
        super::ReadyResponse::SharedFull(shared, None) if !is_head => {
            if let Some((hints, wire)) = enc.replay_shared_response_with_hints_and_date(
                &shared.headers,
                shared.date_override.as_ref(),
            ) {
                let mf = (peer.max_frame_size as usize).max(1);
                // The encode path sends a response's preload hints as a 103 first; so
                // does its replay.
                if !hints.is_empty() {
                    out.frames(|b| write_field_block(b, stream_id, 0, hints, mf));
                }
                let bytes = shared.body;
                // Taken before the empty-body return: credit left behind would outlive its
                // stream and keep this connection off the batched replay path.
                let credit = if pending_window.is_empty() {
                    0
                } else {
                    pending_window.remove(&stream_id).unwrap_or(0)
                };
                if bytes.is_empty() {
                    out.frames(|b| write_field_block(b, stream_id, flags::END_STREAM, wire, mf));
                    return;
                }
                let window = (peer.initial_window + credit).min(i32::MAX as i64);
                let total = bytes.len();
                if outstreams.is_empty()
                    && total <= DIRECT_EMIT_MAX_BYTES
                    && total <= out.remaining_data_for(total)
                    && (total as i64) <= (*send_conn).min(window)
                {
                    out.reserve_bulk_headroom(total);
                    out.frames(|b| write_field_block(b, stream_id, 0, wire, mf));
                    emit_direct_data_frames(out, stream_id, bytes, mf);
                    *send_conn -= total as i64;
                    return;
                }
                out.frames(|b| write_field_block(b, stream_id, 0, wire, mf));
                outstreams.insert(
                    stream_id,
                    OutStream {
                        completion: None,
                        pending: bytes,
                        pending_off: 0,
                        out_backing: None,
                        body: None,
                        pulling: false,
                        eof: true,
                        done: false,
                        window,
                        cancel: None,
                        stall: None,
                        send_blocked: false,
                        send_queued: true,
                    },
                );
                send_schedule.ready.push_back(stream_id);
                return;
            }
            super::ReadyResponse::SharedFull(shared, None)
        }
        super::ReadyResponse::Ordinary(resp)
            if !is_head
                && !resp.status().is_informational()
                && matches!(resp.body(), Body::Empty | Body::Full(_))
                && !resp.extensions().is_empty()
                && resp.extensions().get::<hj_core::SharedHeaders>().is_some()
                && resp
                    .extensions()
                    .get::<hj_core::ResponseCompletion>()
                    .is_none()
                && resp
                    .extensions()
                    .get::<hj_core::SuppressH2EarlyHints>()
                    .is_none() =>
        {
            if let Some(shared_hdrs) = resp.extensions().get::<hj_core::SharedHeaders>()
                && let Some((hints, wire)) =
                    enc.replay_shared_response_with_status(resp.status(), &shared_hdrs.0)
            {
                let mf = (peer.max_frame_size as usize).max(1);
                if !hints.is_empty() {
                    out.frames(|b| write_field_block(b, stream_id, 0, hints, mf));
                }
                let bytes = match resp.into_body() {
                    Body::Full(b) => b,
                    _ => Bytes::new(),
                };
                // Taken before the empty-body return: credit left behind would outlive its
                // stream and keep this connection off the batched replay path.
                let credit = if pending_window.is_empty() {
                    0
                } else {
                    pending_window.remove(&stream_id).unwrap_or(0)
                };
                if bytes.is_empty() {
                    out.frames(|b| write_field_block(b, stream_id, flags::END_STREAM, wire, mf));
                    return;
                }
                let window = (peer.initial_window + credit).min(i32::MAX as i64);
                let total = bytes.len();
                if outstreams.is_empty()
                    && total <= DIRECT_EMIT_MAX_BYTES
                    && total <= out.remaining_data_for(total)
                    && (total as i64) <= (*send_conn).min(window)
                {
                    out.reserve_bulk_headroom(total);
                    out.frames(|b| write_field_block(b, stream_id, 0, wire, mf));
                    emit_direct_data_frames(out, stream_id, bytes, mf);
                    *send_conn -= total as i64;
                    return;
                }
                out.frames(|b| write_field_block(b, stream_id, 0, wire, mf));
                outstreams.insert(
                    stream_id,
                    OutStream {
                        completion: None,
                        pending: bytes,
                        pending_off: 0,
                        out_backing: None,
                        body: None,
                        pulling: false,
                        eof: true,
                        done: false,
                        window,
                        cancel: None,
                        stall: None,
                        send_blocked: false,
                        send_queued: true,
                    },
                );
                send_schedule.ready.push_back(stream_id);
                return;
            }
            super::ReadyResponse::Ordinary(resp)
        }
        other => other,
    };

    let (mut head, body, shared_override, shared_date_override, shared_completion) = match response
    {
        super::ReadyResponse::Ordinary(response) => {
            let (head, body) = response.into_parts();
            (head, body, None, None, None)
        }
        super::ReadyResponse::SharedFull(response, done) => {
            // A plain Response creates empty stack parts; no extension map is
            // allocated. All remaining sender logic is the existing path.
            let (head, body) = Response::new(Body::Full(response.body)).into_parts();
            (
                head,
                body,
                Some(hj_core::SharedHeaders(response.headers)),
                response.date_override,
                done,
            )
        }
    };
    // ResponseCompletion is opt-in (currently OpenTelemetry). The normal
    // production response has no extensions, so avoid a TypeId/hash-table
    // lookup on every H2 response.
    let (mut completion, shared_headers) = if let Some(shared) = shared_override {
        (shared_completion, Some(shared))
    } else if head.extensions.is_empty() {
        (None, None)
    } else {
        (
            head.extensions.remove::<hj_core::ResponseCompletion>(),
            head.extensions.remove::<hj_core::SharedHeaders>(),
        )
    };
    if let Some(done) = completion.as_ref() {
        out.observe_write(done);
    }
    if let Some(first) = completion
        .as_ref()
        .and_then(hj_core::ResponseCompletion::first_write_clock)
    {
        out.first_writes.push(first.clone());
    }
    let streaming_unknown_len = match &body {
        // A stream keeps its Content-Length only when the body's exact size
        // hint confirms it (a bridged file of known length).
        Body::Stream(s) => {
            use http_body::Body as _;
            s.size_hint().exact().is_none_or(|n| {
                // A shared response normally has an empty ordinary map.
                // Check the header block selected for transmission.
                shared_headers
                    .as_ref()
                    .map_or(&head.headers, |shared| shared.0.as_ref())
                    .get(http::header::CONTENT_LENGTH)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|v| v.parse::<u64>().ok())
                    != Some(n)
            })
        }
        _ => false,
    };
    let body_forbidden = hj_core::response_body_forbidden(is_head, head.status);
    // Fast-memo hits carry pre-sanitized GET headers in `SharedHeaders` (200, 304,
    // 301/302/307/308, 404/410) so we encode straight from `&Arc<HeaderMap>` without
    // cloning `HeaderMap`.
    let (headers_ref, shared_for_replay) = if let Some(ref shared) = shared_headers
        && !is_head
        && !streaming_unknown_len
        && !head.status.is_informational()
        && (!body_forbidden || !shared.0.contains_key(http::header::CONTENT_LENGTH))
    {
        (&*shared.0, Some(&shared.0))
    } else {
        if let Some(shared) = shared_headers
            && head.headers.is_empty()
        {
            head.headers = (*shared.0).clone();
        }
        // §8.2.2: connection-specific ("hop-by-hop") fields are illegal on an h2 response — strip
        // them before encoding so a backend that emits e.g. `Connection`/`Transfer-Encoding`
        // (PHP over LSAPI, a proxied upstream) can't produce a malformed frame stream.
        hj_core::strip_hop_by_hop_response(&mut head.headers);
        hj_core::sanitize_h2_h3_body_headers(
            &mut head.headers,
            is_head,
            head.status,
            streaming_unknown_len,
        );
        (&head.headers, None)
    };
    // §4.2: every frame we emit for this response (HEADERS/CONTINUATION/DATA) is bounded by the
    // peer's advertised max frame size.
    let mf = (peer.max_frame_size as usize).max(1);

    // 103 Early Hints (RFC 8297): if the response declares preload/preconnect `Link` hints,
    // send them as an interim 103 over this stream BEFORE the final response, so the client —
    // and Cloudflare, which forwards origin 103s to browsers — can start fetching critical
    // assets while the (often large/slow) body is still in flight. The hints stay on the
    // final response too. Same connection HPACK encoder; END_HEADERS but NOT END_STREAM
    // (§8.1 allows one or more interim 1xx HEADERS before the final response HEADERS).
    // A shared (memoized) header map is remembered with its 103 block once an encode left
    // the dynamic table where it was, and replayed from the top of this function after that.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    let replay_candidate =
        shared_for_replay.filter(|_| matches!(&body, Body::Empty | Body::Full(_)));
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    let replay_before = replay_candidate.and_then(|_| enc.table_position());
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    let mut hint_copy: Vec<u8> = Vec::new();
    let mut any_hint = false;
    if head.status.is_success()
        && (head.extensions.is_empty()
            || head
                .extensions
                .get::<hj_core::SuppressH2EarlyHints>()
                .is_none())
    {
        // One scan decides hint-ness per Link value (bit i ⇒ value i is a hint), so the
        // emit loop below doesn't re-scan ~2.5 KB of Link values a second time per
        // response. Single pass avoids a duplicate `get_all(LINK)` probe when absent.
        let mut hints: u64 = 0;
        for (i, v) in headers_ref.get_all(http::header::LINK).iter().enumerate() {
            if is_early_hint_link(v) {
                any_hint = true;
                if i < 64 {
                    hints |= 1 << i;
                }
            }
        }
        if any_hint {
            // Encode the interim 103 block into the per-connection scratch (reused; write_field_block
            // copies it into OutQueue.inline before we touch the scratch again for the final block).
            block_scratch.clear();
            enc.encode_header(block_scratch, ":status", "103");
            for (i, v) in headers_ref.get_all(http::header::LINK).iter().enumerate() {
                if (i < 64 && hints & (1 << i) != 0) || (i >= 64 && is_early_hint_link(v)) {
                    enc.encode_header(block_scratch, "link", v.as_bytes());
                }
            }
            #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
            if replay_candidate.is_some() {
                hint_copy.extend_from_slice(block_scratch);
            }
            out.frames(|b| write_field_block(b, stream_id, 0, block_scratch, mf));
        }
    }

    // Here only a block without hints is replayed: a response that already sent its 103
    // above is encoded, and remembered together with that 103.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    let replay_headers = replay_candidate.filter(|_| !any_hint);
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    let _ = shared_for_replay;

    // Encode the HPACK header block directly into `out.inline` (reserving a 9-byte
    // FrameHeader prefix and backfilling it in place when the block fits in one frame,
    // which is 99.99% of responses — zero `block_scratch` memcpy). Oversized blocks
    // (> peer.max_frame_size) copy out to `block_scratch` and split into CONTINUATIONs.
    let mut emit_headers = |out: &mut OutQueue, lead_flags: u8| {
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        if shared_date_override.is_none()
            && let Some(shared) = replay_headers
            && let Some(wire) = enc.replay_shared_response_for_status(head.status, shared)
        {
            out.frames(|b| write_field_block(b, stream_id, lead_flags, wire, mf));
            return;
        }
        out.frames(|b| {
            let hdr_pos = b.len();
            b.resize(hdr_pos + 9, 0);
            enc.encode_header(b, ":status", head.status.as_str());
            let mut deferred_date: Option<&http::HeaderValue> = None;
            let mut duplicate_date = false;
            for (name, value) in headers_ref.iter() {
                if name == http::header::DATE {
                    if deferred_date.is_none() {
                        deferred_date = Some(value);
                        continue;
                    }
                    duplicate_date = true;
                }
                enc.encode_header(b, name.as_str(), value.as_bytes());
            }
            let mut wire_date_offset: Option<u16> = None;
            let mut original_date = [0u8; 29];
            let mut applied_date = [0u8; 29];
            if let Some(date_val) = deferred_date {
                let raw_orig = date_val.as_bytes();
                let raw_emit: &[u8] = match shared_date_override.as_ref() {
                    Some(d) => d.as_slice(),
                    None => raw_orig,
                };
                enc.encode_header(b, "date", raw_emit);
                if !duplicate_date
                    && raw_orig.len() == 29
                    && raw_emit.len() == 29
                    && let Some(off) = (b.len() - (hdr_pos + 9)).checked_sub(29)
                    && let Ok(off_u16) = u16::try_from(off)
                    && b.get(hdr_pos + 9 + off..b.len()) == Some(raw_emit)
                {
                    wire_date_offset = Some(off_u16);
                    original_date.copy_from_slice(raw_orig);
                    applied_date.copy_from_slice(raw_emit);
                }
            }
            let block_len = b.len() - (hdr_pos + 9);
            #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
            if let Some(shared) = replay_candidate {
                enc.remember_shared_response_with_status(
                    head.status,
                    shared,
                    replay_before,
                    &hint_copy,
                    &b[hdr_pos + 9..],
                    wire_date_offset,
                    original_date,
                    applied_date,
                );
            }
            if block_len <= mf {
                let mut hdr_bytes = [0u8; 9];
                let len = block_len as u32;
                hdr_bytes[0] = (len >> 16) as u8;
                hdr_bytes[1] = (len >> 8) as u8;
                hdr_bytes[2] = len as u8;
                hdr_bytes[3] = kind::HEADERS;
                hdr_bytes[4] = lead_flags | flags::END_HEADERS;
                let sid_bytes = (stream_id & 0x7fff_ffff).to_be_bytes();
                hdr_bytes[5..9].copy_from_slice(&sid_bytes);
                if let Some(slot) = b.get_mut(hdr_pos..hdr_pos + 9) {
                    slot.copy_from_slice(&hdr_bytes);
                }
            } else {
                block_scratch.clear();
                if let Some(encoded) = b.get(hdr_pos + 9..) {
                    block_scratch.extend_from_slice(encoded);
                }
                b.truncate(hdr_pos);
                write_field_block(b, stream_id, lead_flags, block_scratch, mf);
            }
        });
    };
    // Initial send window = the peer's INITIAL_WINDOW_SIZE plus any WINDOW_UPDATE credit
    // that arrived for this stream before we got here (always consume it, even for bodies
    // that need no stream, so the map stays bounded to in-flight streams).
    let credit = if pending_window.is_empty() {
        0
    } else {
        pending_window.remove(&stream_id).unwrap_or(0)
    };
    let window = (peer.initial_window + credit).min(i32::MAX as i64);

    let mut headers_only = |out: &mut OutQueue, completion: Option<hj_core::ResponseCompletion>| {
        emit_headers(out, flags::END_STREAM);
        if let Some(completion) = completion {
            out.completions.push(completion);
        }
    };
    let register = |outstreams: &mut FxHashMap<u32, OutStream>,
                    send_schedule: &mut SendSchedule,
                    pending,
                    body,
                    eof,
                    completion| {
        outstreams.insert(
            stream_id,
            OutStream {
                completion,
                pending,
                pending_off: 0,
                out_backing: None,
                body,
                pulling: false,
                eof,
                done: false,
                window,
                cancel: None,
                stall: None,
                send_blocked: false,
                send_queued: true,
            },
        );
        send_schedule.ready.push_back(stream_id);
    };

    // HEAD and body-forbidden statuses send the header block only. HEAD keeps the
    // representation headers a GET would have; body-forbidden statuses are sanitized above.
    if body_forbidden {
        headers_only(out, completion.take());
        return;
    }

    match body {
        Body::Empty => headers_only(out, completion.take()),
        Body::Stream(s) => {
            emit_headers(out, 0);
            register(
                outstreams,
                send_schedule,
                Bytes::new(),
                Some(s),
                false,
                completion.take(),
            );
        }
        // Uncached file: stream it asynchronously (64 KiB chunks off tokio's blocking
        // pool) so a large file never blocks the connection task or its other streams.
        Body::File(f) if f.cached.is_none() => {
            if f.len == 0 {
                headers_only(out, completion.take());
            } else {
                emit_headers(out, 0);
                register(
                    outstreams,
                    send_schedule,
                    Bytes::new(),
                    Some(file_stream_body(f.path, f.file, f.range, f.len)),
                    false,
                    completion.take(),
                );
            }
        }
        other => {
            let bytes = body_to_bytes(other); // Body::Full or a cached file — already in memory
            if bytes.is_empty() {
                headers_only(out, completion.take());
            } else if outstreams.is_empty()
                && bytes.len() <= DIRECT_EMIT_MAX_BYTES
                && bytes.len() <= out.remaining_data_for(bytes.len())
                && (bytes.len() as i64) <= (*send_conn).min(window)
            {
                // Direct-emit fast path: when no other stream is queued and the
                // complete in-memory body fits within `DIRECT_EMIT_MAX_BYTES` (<= 64 KiB),
                // emit HEADERS + 1..=4 DATA frames (END_STREAM on last) directly without
                // inserting/removing an OutStream.
                let total = bytes.len();
                out.reserve_bulk_headroom(total);
                emit_headers(out, 0);
                emit_direct_data_frames(out, stream_id, bytes, mf);
                *send_conn -= total as i64;
                if let Some(completion) = completion.take() {
                    completion.add_sent(total as u64);
                    out.completions.push(completion);
                }
            } else {
                emit_headers(out, 0);
                register(
                    outstreams,
                    send_schedule,
                    bytes,
                    None,
                    true,
                    completion.take(),
                );
            }
        }
    }
}

/// Tokio runtime handle for file-body blocking reads. The h2 send loop also runs on the
/// io_uring (monoio) transport threads, where `tokio::runtime::Handle::current()` would
/// panic (and `panic = "abort"` takes the whole process down — the 2026-07-11 crash-loop
/// incident). The binary plants its ambient tokio runtime here at startup so file chunks
/// are read off that runtime's blocking pool regardless of which thread polls the body.
static IO_HANDLE: std::sync::OnceLock<tokio::runtime::Handle> = std::sync::OnceLock::new();

/// Plant the tokio runtime used for file-body blocking reads. Idempotent; call before
/// serving connections on non-tokio (monoio) threads.
pub fn set_io_handle(handle: tokio::runtime::Handle) {
    let _ = IO_HANDLE.set(handle);
}

/// Ambient runtime first (a live runtime always beats the planted one, and a test that
/// planted a since-dropped runtime must not poison every later caller), planted second
/// (the monoio serve path, where there is no ambient runtime).
fn io_handle() -> Option<tokio::runtime::Handle> {
    tokio::runtime::Handle::try_current()
        .ok()
        .or_else(|| IO_HANDLE.get().cloned())
}

/// Run a blocking file operation on the planted tokio blocking pool, or inline on the
/// polling thread when no runtime is available. Both arms are correct on any thread;
/// the inline fallback trades a short stall for never panicking off-runtime.
async fn run_blocking<T: Send + 'static>(
    op: impl FnOnce() -> std::io::Result<T> + Send + 'static,
) -> std::io::Result<T> {
    match io_handle() {
        Some(h) => h
            .spawn_blocking(op)
            .await
            .unwrap_or_else(|join| Err(std::io::Error::other(join))),
        None => op(),
    }
}

/// Stream an uncached file body asynchronously, in 64 KiB chunks read off the planted
/// tokio blocking pool, so a large file never blocks the connection task (or the other
/// streams multiplexed on it). Honors an optional inclusive byte range. A read error ends
/// the stream with an error frame, which [`apply_pull`] turns into RST_STREAM.
fn read_file_chunk(reader: &std::fs::File, off: u64, want: usize) -> std::io::Result<Vec<u8>> {
    // Reuse a warm buffer from `BODY_BUFS` (avoids 16 minor page faults +
    // `madvise(MADV_DONTNEED)` per 64 KiB chunk under `MIMALLOC_PURGE_DELAY=0`)
    // and read into uninitialized spare capacity capped to `want` bytes. EINTR
    // retries instead of resetting the stream (parity with the bridge read loop).
    let mut buf = hj_core::recycle::BODY_BUFS.take_buf(want, want);
    let read_len = loop {
        let Some(spare) = buf.spare_capacity_mut().get_mut(..want) else {
            hj_core::recycle::BODY_BUFS.give_buf(buf, hj_core::recycle::BODY_BUF_CAP);
            return Err(std::io::Error::other("buffer capacity shorter than want"));
        };
        match rustix::io::pread(reader, spare, off) {
            Ok((init, _)) => break init.len(),
            Err(rustix::io::Errno::INTR) => continue,
            Err(e) => {
                hj_core::recycle::BODY_BUFS.give_buf(buf, hj_core::recycle::BODY_BUF_CAP);
                return Err(std::io::Error::from(e));
            }
        }
    };
    // SAFETY: `rustix::io::pread` initialized the first `read_len` bytes of
    // `buf.spare_capacity_mut()[..want]`, and `buf` was empty (`len == 0`) with
    // `capacity >= want >= read_len`.
    unsafe { buf.set_len(read_len) };
    Ok(buf)
}

/// Non-blocking page-cache fast path (`preadv2(..., RWF_NOWAIT)`) so resident H2
/// file chunks `#2..#N` avoid Tokio `spawn_blocking` thread-pool hops completely.
/// Returns `Ok(Some(buf))` on a complete resident read (or EOF), `Ok(None)` when
/// the kernel reports `EAGAIN`/`EOPNOTSUPP`/`ENOSYS` or a short resident read
/// (caller falls back to `run_blocking(read_file_chunk)`).
fn try_read_file_chunk_nowait(
    reader: &std::fs::File,
    off: u64,
    want: usize,
) -> std::io::Result<Option<Vec<u8>>> {
    let mut buf = hj_core::recycle::BODY_BUFS.take_buf(want, hj_core::recycle::BODY_BUF_CAP);
    let read = hj_core::read_resident(reader, &mut buf, off, want);
    if let Ok(Some(_)) = read {
        return Ok(Some(buf));
    }
    hj_core::recycle::BODY_BUFS.give_buf(buf, hj_core::recycle::BODY_BUF_CAP);
    read.map(|_| None)
}

fn file_stream_body(
    path: std::path::PathBuf,
    file: Option<std::fs::File>,
    range: Option<(u64, u64)>,
    len: u64,
) -> hj_core::StreamBody {
    use http_body::Frame;
    use http_body_util::{BodyExt, StreamBody};
    use std::sync::Arc;

    const CHUNK: usize = 64 * 1024;
    // Mid-sized uncached files (256 KiB ..= 4 MiB) read in 256 KiB chunks (4x fewer
    // Tokio blocking-pool hops than 64 KiB); very large downloads (> 4 MiB) use 1 MiB.
    const MEDIUM: u64 = 256 * 1024;
    const MEDIUM_CHUNK: usize = 256 * 1024;
    const LARGE: u64 = 4 * 1024 * 1024;
    const LARGE_CHUNK: usize = 1024 * 1024;
    let (start, total) = match range {
        Some((s, e)) => {
            let s = s.min(len);
            (s, e.saturating_add(1).min(len).saturating_sub(s))
        }
        None => (0, len),
    };
    let chunk = if total > LARGE {
        LARGE_CHUNK
    } else if total >= MEDIUM {
        MEDIUM_CHUNK
    } else {
        CHUNK
    };
    let file = file.map(Arc::new);
    let path_opt = if file.is_some() { None } else { Some(path) };
    // State: (the open file once we have it, optional path until opened, current offset, bytes still to send).
    // Positional reads (pread) never touch the descriptor's cursor, so a pinned
    // `FileBody.file` fd shared with other in-flight responses stays undisturbed.
    let stream = futures_util::stream::unfold(
        (file, path_opt, start, total),
        move |(file, path_opt, off, remaining)| async move {
            if remaining == 0 {
                return None;
            }
            let read = async {
                let want = (remaining as usize).min(chunk);
                let (f, buf) = match file {
                    Some(f) => {
                        let buf = match try_read_file_chunk_nowait(&f, off, want)? {
                            Some(buf) => buf,
                            None => {
                                let reader = f.clone();
                                run_blocking(move || read_file_chunk(&reader, off, want)).await?
                            }
                        };
                        (f, buf)
                    }
                    None => {
                        let open_path = path_opt.ok_or_else(|| {
                            std::io::Error::new(std::io::ErrorKind::Other, "missing file path")
                        })?;
                        // Fuse `File::open` (+ optional sequential fadvise) and the
                        // first chunk `pread` into one blocking-pool hop to cut a
                        // full Tokio wake/schedule round-trip off uncached TTFB.
                        run_blocking(move || {
                            let f = std::fs::File::open(&open_path)?;
                            if total > LARGE {
                                // Kernel readahead for the sequential scan; advisory, errors ignored.
                                let _ = rustix::fs::fadvise(
                                    &f,
                                    0,
                                    None,
                                    rustix::fs::Advice::Sequential,
                                );
                            }
                            let buf = read_file_chunk(&f, off, want)?;
                            Ok::<_, std::io::Error>((Arc::new(f), buf))
                        })
                        .await?
                    }
                };
                Ok::<_, std::io::Error>((
                    f,
                    hj_core::recycle::BODY_BUFS.freeze(buf, hj_core::recycle::BODY_BUF_CAP),
                ))
            }
            .await;
            match read {
                Ok((_, chunk)) if chunk.is_empty() => {
                    let err = std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "file shortened while streaming response",
                    );
                    let item: Result<Frame<Bytes>, hj_core::BoxError> = Err(Box::new(err));
                    Some((item, (None, None, off, 0)))
                }
                Ok((f, chunk)) => {
                    let n = chunk.len() as u64;
                    let item: Result<Frame<Bytes>, hj_core::BoxError> = Ok(Frame::data(chunk));
                    Some((item, (Some(f), None, off + n, remaining - n)))
                }
                Err(e) => {
                    let item: Result<Frame<Bytes>, hj_core::BoxError> = Err(Box::new(e));
                    Some((item, (None, None, off, 0))) // yield the error, then end next poll
                }
            }
        },
    );
    StreamBody::new(stream).boxed()
}

/// Write at most one DATA frame for `st`. The caller rotates the stream to the back of the
/// connection schedule before granting another frame, so a large response cannot consume the
/// whole connection window ahead of its peers.
fn pump_one_frame(
    stream_id: u32,
    st: &mut OutStream,
    out: &mut OutQueue,
    send_conn: &mut i64,
    max_frame: usize,
) -> bool {
    let rem = st.pending_len();
    if rem > 0 {
        let frame_limit = max_frame.min(out.remaining_data()) as i64;
        let allow = (*send_conn).min(st.window).min(frame_limit);
        if allow <= 0 {
            if *send_conn <= 0 || st.window <= 0 {
                note_send_blocked(st, *send_conn <= 0);
            }
            return false;
        }
        if let Some(done) = &st.completion {
            if st.send_blocked
                && let Some(t) = done.trace()
            {
                t.credit(false);
            }
            out.observe_write(done);
        }
        st.send_blocked = false;
        let proposed = (allow as usize).min(rem);
        out.reserve_bulk_headroom(proposed);
        let n = proposed.min(out.remaining_data());
        let off = st.pending_off;
        let is_final_pending = n == rem;
        let last = st.eof && is_final_pending;
        let dflags = if last { flags::END_STREAM } else { 0 };
        out.frames(|b| {
            FrameHeader {
                length: n as u32,
                kind: kind::DATA,
                flags: dflags,
                stream_id,
            }
            .write(b)
        });
        if is_final_pending {
            if let Some((fgen, idx)) = st.out_backing
                && fgen == out.flush_gen()
            {
                // Already pinned in this flush batch: emit slice and drop `st.pending`
                // with zero additional `Bytes` clones.
                out.body_slice(idx, off, n);
                st.pending = Bytes::new();
                st.pending_off = 0;
                st.out_backing = None;
            } else {
                let b = std::mem::take(&mut st.pending);
                st.pending_off = 0;
                st.out_backing = None;
                if off == 0 {
                    out.body(b);
                } else {
                    let idx = out.push_body_backing(b);
                    out.body_slice(idx, off, n);
                }
            }
        } else {
            let idx = match st.out_backing {
                Some((fgen, idx)) if fgen == out.flush_gen() => idx,
                _ => {
                    let idx = out.push_body_backing_dedup(&st.pending);
                    st.out_backing = Some((out.flush_gen(), idx));
                    idx
                }
            };
            out.body_slice(idx, off, n);
            st.pending_off = off + n;
        }
        *send_conn -= n as i64;
        st.window -= n as i64;
        // Present only on a response whose owner asked how much of it was sent.
        if let Some(completion) = &st.completion {
            completion.add_sent(n as u64);
        }
        if last {
            st.done = true;
            if let Some(completion) = st.completion.take() {
                out.completions.push(completion);
            }
        }
        return true;
    }
    // Drained and the body is exhausted but END_STREAM was never sent (a zero-length body,
    // or EOF discovered after the last chunk flushed): emit a final empty DATA.
    if st.eof && !st.done {
        out.frames(|b| {
            FrameHeader {
                length: 0,
                kind: kind::DATA,
                flags: flags::END_STREAM,
                stream_id,
            }
            .write(b)
        });
        st.done = true;
        if let Some(completion) = st.completion.take() {
            out.completions.push(completion);
        }
        return true;
    }
    false
}

/// Count `st` entering a flow-control-blocked state with bytes pending, once per
/// transition: the pump revisits a blocked stream on every wake until credit arrives.
/// Returns whether this call counted.
fn note_send_blocked(st: &mut OutStream, conn_starved: bool) -> bool {
    if st.send_blocked {
        return false;
    }
    st.send_blocked = true;
    if let Some(t) = st
        .completion
        .as_ref()
        .and_then(hj_core::ResponseCompletion::trace)
    {
        t.credit(true);
    }
    let counter = if conn_starved {
        &super::SEND_BLOCKED_CONN
    } else {
        &super::SEND_BLOCKED_STREAM
    };
    counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    true
}

/// Round-robin DATA among runnable streams. Backend and per-stream waits have
/// no queue entry until their event occurs. A drained connection window parks
/// its waiters together, in send order.
#[derive(Default)]
pub(super) struct SendSchedule {
    pub(super) ready: VecDeque<u32>,
    connection_wait: VecDeque<u32>,
    /// True once any stream in `outstreams` has acquired a send-stall timer.
    /// Cleared when `reset_stalled_streams` observes no remaining stalled streams,
    /// avoiding an O(active_streams) scan on every healthy `pump_streams_merged` pass.
    pub(super) has_stalled: bool,
}

impl SendSchedule {
    pub(super) fn wake(&mut self, sid: u32, st: &mut OutStream) {
        if !st.send_queued {
            st.send_queued = true;
            self.ready.push_back(sid);
        }
    }
}

/// Flush runnable DATA and start body pulls. Returns whether the batch limit
/// interrupted a runnable queue that the loop must revisit after flushing.
pub(super) fn pump_streams(
    outstreams: &mut FxHashMap<u32, OutStream>,
    send_schedule: &mut SendSchedule,
    out: &mut OutQueue,
    send_conn: &mut i64,
    pulls: &mut Pulls<impl Future<Output = PullResult>>,
    peer: &PeerSettings,
) -> bool {
    if *send_conn > 0 && !send_schedule.connection_wait.is_empty() {
        let mut woken = std::mem::take(&mut send_schedule.connection_wait);
        woken.append(&mut send_schedule.ready);
        send_schedule.connection_wait = std::mem::replace(&mut send_schedule.ready, woken);
    } else if send_schedule.connection_wait.len() > outstreams.len() + 32 {
        // RST or expiry can remove a parked response without restoring credit.
        send_schedule
            .connection_wait
            .retain(|sid| outstreams.contains_key(sid));
    }
    let max_frame = (peer.max_frame_size as usize).max(1);
    while out.remaining_data() > 0 {
        let Some(sid) = send_schedule.ready.pop_front() else {
            break;
        };
        let Some(st) = outstreams.get_mut(&sid) else {
            continue;
        };
        st.send_queued = false;
        if !st.done {
            let window_before = st.window;
            pump_one_frame(sid, st, out, send_conn, max_frame);
            // Small responses can finish in one turn. A larger response
            // must rotate if its tail could exhaust shared credit. Reserve
            // a frame per other ready stream before allowing three extras.
            // ARM receivers also benefit from rotation with ample credit.
            let finish_quantum = st.eof
                && (st.pending.len() <= 64 * 1024
                    || (!cfg!(target_arch = "aarch64")
                        && st.pending_len() <= 64 * 1024
                        && (*send_conn).max(0) as usize
                            >= (send_schedule.ready.len() + 3).saturating_mul(max_frame)));
            let mut extra_frames = 0usize;
            while !st.done
                && (send_schedule.ready.is_empty() || (finish_quantum && extra_frames < 3))
                && out.remaining_data() > 0
                && !st.pending_is_empty()
                && st.window > 0
                && *send_conn > 0
            {
                if !pump_one_frame(sid, st, out, send_conn, max_frame) {
                    break;
                }
                extra_frames += 1;
            }
            if !st.done && st.pending_is_empty() && !st.eof && !st.pulling {
                if let Some(body) = st.body.take() {
                    st.pulling = true;
                    let cancel = st
                        .cancel
                        .get_or_insert_with(tokio_util::sync::CancellationToken::new)
                        .clone();
                    pulls.push(sid, body, cancel);
                }
            }
            if !st.done {
                let sent = (window_before - st.window).max(0) as u64;
                let has_pending = !st.pending_is_empty();
                // Only consider the stream blocked when it lacks peer flow-control
                // credit; hitting `out.remaining_data() == 0` is our own flush batch
                // boundary and will be re-pumped immediately after `paced_flush`.
                let still_runnable = has_pending && st.window > 0 && (*send_conn > 0 || sent > 0);
                // Only touch `Instant::now()` when the stream is actually blocked, hit the
                // batch limit, or already has an active stall timer — avoids 3x `clock_gettime`
                // per healthy 64 KiB response that completes inside one `pump_streams` pass.
                if st.stall.is_some() || (has_pending && !still_runnable) {
                    st.stall = advance_stall(st.stall, sent, has_pending);
                    if st.stall.is_some() {
                        send_schedule.has_stalled = true;
                    }
                }
                if has_pending && st.window > 0 {
                    // A stream that spent the last credit goes behind
                    // streams that have not yet had their turn this round.
                    if *send_conn <= 0 && sent == 0 {
                        note_send_blocked(st, true);
                        st.send_queued = true;
                        send_schedule.connection_wait.push_back(sid);
                    } else {
                        send_schedule.wake(sid, st);
                    }
                } else if has_pending {
                    note_send_blocked(st, false);
                }
            }
        }
        if st.done {
            outstreams.remove(&sid);
        }
    }
    !send_schedule.ready.is_empty()
}

/// DATA bytes a response must deliver per send-stall window while it has bytes waiting
/// on the peer's credit (~273 B/s at 60 s). Granting a byte at a time would otherwise
/// restart the deadline forever and keep the response pinned (#599).
pub(super) const SEND_STALL_MIN_PROGRESS: u64 = 16 * 1024;

/// Advance one response's send-stall clock after it delivered `sent` DATA bytes. The
/// clock runs only while the response has bytes `waiting` on credit (a merely slow
/// backend leaves `pending` empty and never counts) and restarts only after
/// [`SEND_STALL_MIN_PROGRESS`] bytes of real progress.
fn advance_stall(stall: Option<SendStall>, sent: u64, waiting: bool) -> Option<SendStall> {
    if !waiting {
        return None;
    }
    match stall {
        Some(s) if s.progressed.saturating_add(sent) < SEND_STALL_MIN_PROGRESS => Some(SendStall {
            since: s.since,
            progressed: s.progressed + sent,
        }),
        _ => Some(SendStall {
            since: std::time::Instant::now(),
            progressed: 0,
        }),
    }
}

/// Reset (RST_STREAM CANCEL) every response whose send-stall window expired, releasing
/// its pinned body and streaming backend, and return the earliest remaining deadline.
pub(super) fn reset_stalled_streams(
    outstreams: &mut FxHashMap<u32, OutStream>,
    out: &mut OutQueue,
    timeout: Option<std::time::Duration>,
) -> Option<std::time::Instant> {
    let timeout = timeout?;
    // The clock is read only once some response actually has a stall clock: the
    // common pass (nothing waiting on credit) costs one scan and no clock read.
    let mut now: Option<std::time::Instant> = None;
    let mut earliest: Option<std::time::Instant> = None;
    let mut expired = Vec::new();
    for (&sid, st) in outstreams.iter() {
        if let Some(stall) = st.stall {
            let deadline = stall.since + timeout;
            if deadline <= *now.get_or_insert_with(std::time::Instant::now) {
                expired.push(sid);
            } else {
                earliest = Some(earliest.map_or(deadline, |e| e.min(deadline)));
            }
        }
    }
    for sid in expired {
        super::SEND_STALL_RESETS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        out.frames(|b| frame::write_rst_stream(b, sid, error_code::CANCEL));
        cancel_outstream(outstreams, sid);
    }
    earliest
}

/// (#1034) Shutdown drain: reset (RST_STREAM CANCEL) every response that has waited
/// `grace` on its backend with nothing left to send — an SSE or long-poll body would
/// otherwise hold the drain to the transport's bound. Responses still producing, bodies
/// waiting on the peer's credit and handlers yet to answer are left alone. Returns the
/// earliest remaining deadline.
///
/// `idle_since` holds each waiting response's start (the serve loop clears an entry when
/// that stream's pull completes); it lives beside `OutStream` rather than in it because a
/// larger per-stream entry moved the stream map into an allocation class that, under
/// `MIMALLOC_PURGE_DELAY=0`, re-faulted pages on every h2 cache hit (+10% CPU).
pub(super) fn reset_drain_idle_streams(
    outstreams: &mut FxHashMap<u32, OutStream>,
    idle_since: &mut FxHashMap<u32, std::time::Instant>,
    out: &mut OutQueue,
    grace: std::time::Duration,
) -> Option<std::time::Instant> {
    let mut now: Option<std::time::Instant> = None;
    let mut earliest: Option<std::time::Instant> = None;
    let mut expired = Vec::new();
    for (&sid, st) in outstreams.iter() {
        if st.done || !st.pulling || !st.pending_is_empty() {
            idle_since.remove(&sid);
            continue;
        }
        let now = *now.get_or_insert_with(std::time::Instant::now);
        let deadline = *idle_since.entry(sid).or_insert(now) + grace;
        if deadline <= now {
            expired.push(sid);
        } else {
            earliest = Some(earliest.map_or(deadline, |e| e.min(deadline)));
        }
    }
    idle_since.retain(|sid, _| outstreams.contains_key(sid));
    for sid in expired {
        idle_since.remove(&sid);
        out.frames(|b| frame::write_rst_stream(b, sid, error_code::CANCEL));
        cancel_outstream(outstreams, sid);
    }
    earliest
}

pub(super) fn cancel_outstream(outstreams: &mut FxHashMap<u32, OutStream>, sid: u32) {
    if let Some(st) = outstreams.remove(&sid)
        && let Some(cancel) = &st.cancel
    {
        cancel.cancel();
    }
}

/// Most passes [`pump_streams_merged`] makes over chunks that are already queued.
const MERGE_PASSES: usize = 8;
/// A pass is worth making only while a whole frame still fits in the flush's DATA budget.
const MERGE_MIN_BUDGET: usize = 16 * 1024;

/// [`pump_streams`], then, when it started a body read, further passes over the chunks that are
/// already queued behind it. A response head is flushed with whatever DATA is ready by the end
/// of the passes; the bridge sends the head and the first chunks back to back, but each read
/// only starts in `pump_streams`, after the previous drain, so the head used to leave in a flush
/// of its own and every further chunk in one more. Merging saves one TLS record, one write and
/// one TCP segment per chunk that was ready. The passes stop when no read has resolved, when
/// the flush's DATA budget is spent, or after [`MERGE_PASSES`], so a body that is always ready
/// cannot hold the connection loop.
pub(super) fn pump_streams_merged(
    outstreams: &mut FxHashMap<u32, OutStream>,
    send_schedule: &mut SendSchedule,
    out: &mut OutQueue,
    send_conn: &mut i64,
    pulls: &mut Pulls<impl Future<Output = PullResult>>,
    drain_idle: &mut FxHashMap<u32, std::time::Instant>,
    peer: &PeerSettings,
    enc: &mut Encoder,
) -> bool {
    let before = pulls.pending.len();
    let mut again = pump_streams(outstreams, send_schedule, out, send_conn, pulls, peer);
    if pulls.pending.len() <= before {
        return again;
    }
    for _ in 0..MERGE_PASSES {
        let mut applied = false;
        while let Some((sid, body, res)) =
            futures_util::FutureExt::now_or_never(pulls.next()).flatten()
        {
            if !drain_idle.is_empty() {
                drain_idle.remove(&sid);
            }
            apply_pull(sid, body, res, outstreams, out, send_schedule, enc, peer);
            applied = true;
        }
        if !applied {
            break;
        }
        again = pump_streams(outstreams, send_schedule, out, send_conn, pulls, peer);
        if out.remaining_data() < MERGE_MIN_BUDGET {
            break;
        }
    }
    again
}

/// Apply a completed chunk pull to its stream: re-home the body and buffer the chunk, mark
/// EOF, or reset the stream on a body error.
pub(super) fn apply_pull(
    sid: u32,
    body: hj_core::StreamBody,
    res: Option<Result<http_body::Frame<Bytes>, hj_core::BoxError>>,
    outstreams: &mut FxHashMap<u32, OutStream>,
    out: &mut OutQueue,
    schedule: &mut SendSchedule,
    enc: &mut Encoder,
    peer: &PeerSettings,
) {
    let Some(st) = outstreams.get_mut(&sid) else {
        return; // stream was reset/dropped while the pull was in flight
    };
    st.pulling = false;
    schedule.wake(sid, st);
    match res {
        Some(Ok(frame)) => match frame.into_data() {
            Ok(data) => {
                st.body = Some(body);
                // We only pull when `pending` is empty, so this just sets the next chunk.
                if st.pending_is_empty() {
                    st.pending = data;
                    st.pending_off = 0;
                    st.out_backing = None;
                } else {
                    // Rare coalesce (we normally only pull with `pending` empty). This Vec is NOT a
                    // poolable scratch: it becomes `st.pending` and is written to the wire by
                    // `pump_streams` (zero-copy `Bytes`), so it escapes the request — it must own.
                    let slice = st.pending_slice();
                    let mut v = Vec::with_capacity(slice.len() + data.len());
                    v.extend_from_slice(slice);
                    v.extend_from_slice(&data);
                    st.pending = Bytes::from(v);
                    st.pending_off = 0;
                    st.out_backing = None;
                }
            }
            Err(frame) => {
                let trailers = frame.into_trailers().ok();
                if let Some(trailers) = trailers
                    && st.pending_is_empty()
                    && hj_core::trailers::validate_trailers(
                        &trailers,
                        peer.max_header_list_size.min(64 * 1024),
                    )
                    .is_ok()
                {
                    let mut block = Vec::new();
                    enc.begin_block(&mut block);
                    for (name, value) in &trailers {
                        enc.encode_header(&mut block, name.as_str(), value.as_bytes());
                    }
                    out.frames(|bytes| {
                        write_field_block(
                            bytes,
                            sid,
                            flags::END_STREAM,
                            &block,
                            peer.max_frame_size as usize,
                        )
                    });
                    st.done = true;
                    out.trailer_bodies.push(body);
                    if let Some(completion) = st.completion.take() {
                        out.completions.push(completion);
                    }
                } else {
                    if let Some(completion) = st.completion.take() {
                        completion.finish(hj_core::ResponseEnd::Error);
                    }
                    out.frames(|bytes| {
                        frame::write_rst_stream(bytes, sid, error_code::INTERNAL_ERROR)
                    });
                    st.done = true;
                }
            }
        },
        None => st.eof = true,
        Some(Err(_e)) => {
            if let Some(completion) = st.completion.take() {
                completion.finish(hj_core::ResponseEnd::Error);
            }
            out.frames(|b| frame::write_rst_stream(b, sid, error_code::INTERNAL_ERROR));
            st.done = true; // dropped by the next pump_streams pass
        }
    }
}

/// Materialize an already-in-memory response [`Body`] to bytes: `Body::Full` and *cached*
/// files (zero-copy slices). `Body::Stream` and *uncached* files are handled by the async
/// streaming path (`begin_response` → `file_stream_body` / `pull_next`) and never reach
/// this function — their arms below are defensive fallbacks only (never a blocking read).
fn body_to_bytes(body: Body) -> Bytes {
    match body {
        Body::Empty => Bytes::new(),
        Body::Full(b) => b,
        // `cached` holds the WHOLE file; apply the range via the single-sourced, bounds-clamped
        // hj-core helper so this native-H2 path and the io_uring bridge slice cached identically.
        Body::File(f) => f.cached_ranged().unwrap_or_default(),
        Body::Stream(_) => Bytes::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn pull_next_skips_empty_data_before_payload() {
        use http_body_util::BodyExt;

        let source = futures_util::stream::iter([
            Ok::<_, hj_core::BoxError>(http_body::Frame::data(Bytes::new())),
            Ok(http_body::Frame::data(Bytes::new())),
            Ok(http_body::Frame::data(Bytes::from_static(b"payload"))),
        ]);
        let body = BodyExt::boxed(http_body_util::StreamBody::new(source));
        let (sid, body, result) =
            pull_next(7, body, tokio_util::sync::CancellationToken::new()).await;

        assert_eq!(sid, 7);
        assert_eq!(
            result.unwrap().unwrap().into_data().unwrap(),
            Bytes::from_static(b"payload")
        );
        let (_, _, eof) = pull_next(sid, body, tokio_util::sync::CancellationToken::new()).await;
        assert!(eof.is_none());
    }

    #[tokio::test]
    async fn pull_next_many_empty_frames_reaches_eof_in_one_pull() {
        use http_body_util::BodyExt;

        let source = futures_util::stream::iter(
            (0..10_000).map(|_| Ok::<_, hj_core::BoxError>(http_body::Frame::data(Bytes::new()))),
        );
        let body = BodyExt::boxed(http_body_util::StreamBody::new(source));
        let (sid, _, result) = pull_next(9, body, tokio_util::sync::CancellationToken::new()).await;

        assert_eq!(sid, 9);
        assert!(result.is_none());
    }

    #[tokio::test]
    async fn pull_next_yields_during_a_long_ready_empty_run() {
        use futures_util::FutureExt;
        use http_body_util::BodyExt;

        let empty =
            (0..65).map(|_| Ok::<_, hj_core::BoxError>(http_body::Frame::data(Bytes::new())));
        let payload = std::iter::once(Ok(http_body::Frame::data(Bytes::from_static(b"done"))));
        let source = futures_util::stream::iter(empty.chain(payload));
        let body = BodyExt::boxed(http_body_util::StreamBody::new(source));
        let mut pull = Box::pin(pull_next(
            11,
            body,
            tokio_util::sync::CancellationToken::new(),
        ));

        assert!(
            pull.as_mut().now_or_never().is_none(),
            "a long ready run must yield to the connection loop"
        );
        let (sid, _, result) = pull.await;
        assert_eq!(sid, 11);
        assert_eq!(
            result.unwrap().unwrap().into_data().unwrap(),
            Bytes::from_static(b"done")
        );
    }

    #[test]
    fn early_hint_link_matcher_semantics() {
        // Byte-for-byte the same accept/reject set as the old lowercase+contains version
        // over the four needles (bare = prefix after `rel=`; quoted = closing quote required).
        let hv = |s: &str| http::HeaderValue::from_str(s).unwrap();
        for yes in [
            "</a.css>; rel=preload; as=style",
            "</a.css>; rel=\"preload\"; as=style",
            "<https://x>; rel=preconnect",
            "<https://x>; rel=\"preconnect\"",
            "</a.css>; REL=PRELOAD",
            "</a.css>; Rel=\"Preconnect\"",
            "</a.css>; rel=preloadextra", // old contains("rel=preload") matched this too
        ] {
            assert!(is_early_hint_link(&hv(yes)), "should hint: {yes}");
        }
        for no in [
            "</p>; rel=canonical",
            "</p>; rel=alternate",
            "</p>; rel=prefetch",
            "</p>; rel=\"preload", // unterminated quote — old needle required the close
            "</p>; rel= preload",  // space after = — old needles had none
            "</p>; preload",       // no rel=
            "",
        ] {
            assert!(!is_early_hint_link(&hv(no)), "should NOT hint: {no}");
        }
    }

    #[test]
    fn early_hint_link_matcher_agrees_with_the_window_scan() {
        fn window_scan(b: &[u8]) -> bool {
            fn rel_at(rest: &[u8]) -> bool {
                [&b"preload"[..], b"preconnect"].iter().any(|rel| {
                    (rest.len() >= rel.len() && rest[..rel.len()].eq_ignore_ascii_case(rel))
                        || (rest.first() == Some(&b'"')
                            && rest.len() > rel.len() + 1
                            && rest[1..=rel.len()].eq_ignore_ascii_case(rel)
                            && rest[rel.len() + 1] == b'"')
                })
            }
            b.windows(4)
                .enumerate()
                .any(|(i, w)| w.eq_ignore_ascii_case(b"rel=") && rel_at(&b[i + 4..]))
        }
        // Fragments that make matches, near misses and `=` in every position likely.
        let parts: [&[u8]; 16] = [
            b"rel=",
            b"REL=",
            b"el=",
            b"=",
            b"r",
            b"\"",
            b"preload",
            b"PreConnect",
            b"preloa",
            b"; ",
            b"</a.css?v=1&s=2>",
            b"as=style",
            b"rel",
            b"=rel=",
            b"canonical",
            b" ",
        ];
        let mut state = 0x9E37_79B9_7F4A_7C15_u64;
        let mut next = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let (mut hints, mut plain) = (0u32, 0u32);
        for _ in 0..20_000 {
            let mut value = Vec::new();
            for _ in 0..next() % 9 {
                value.extend_from_slice(parts[(next() % 16) as usize]);
            }
            let expected = window_scan(&value);
            let header = http::HeaderValue::from_bytes(&value).unwrap();
            assert_eq!(
                is_early_hint_link(&header),
                expected,
                "{}",
                String::from_utf8_lossy(&value)
            );
            if expected {
                hints += 1;
            } else {
                plain += 1;
            }
        }
        assert!(hints > 500 && plain > 500, "{hints} hints, {plain} plain");
    }

    #[test]
    fn write_field_block_fragments_to_max_frame_size() {
        // §4.2/§4.3: a block larger than max_frame splits into HEADERS + CONTINUATION(s);
        // lead_flags ride only the first frame, END_HEADERS only the last, payload reassembles.
        let block: Vec<u8> = (0..25u8).collect();
        let mut out = Vec::new();
        write_field_block(&mut out, 1, flags::END_STREAM, &block, 10);
        let mut frames = Vec::new();
        let mut p = 0;
        while p < out.len() {
            let h = FrameHeader::parse(&out[p..]).unwrap();
            let start = p + FrameHeader::LEN;
            frames.push((h, out[start..start + h.length as usize].to_vec()));
            p = start + h.length as usize;
        }
        assert_eq!(frames.len(), 3); // 10 + 10 + 5
        assert_eq!(frames[0].0.kind, kind::HEADERS);
        assert_eq!(frames[0].0.flags & flags::END_STREAM, flags::END_STREAM);
        assert_eq!(
            frames[0].0.flags & flags::END_HEADERS,
            0,
            "END_HEADERS must NOT be on the first frame"
        );
        assert_eq!(frames[1].0.kind, kind::CONTINUATION);
        assert_eq!(frames[1].0.flags, 0);
        assert_eq!(frames[2].0.kind, kind::CONTINUATION);
        assert_eq!(frames[2].0.flags & flags::END_HEADERS, flags::END_HEADERS);
        assert!(frames.iter().all(|(h, _)| h.stream_id == 1));
        let reassembled: Vec<u8> = frames.iter().flat_map(|(_, pl)| pl.clone()).collect();
        assert_eq!(reassembled, block);
        assert!(
            frames.iter().all(|(h, _)| h.length as usize <= 10),
            "no frame exceeds max_frame"
        );

        // Single-frame fast path: block ≤ max → one HEADERS with END_HEADERS.
        let mut out2 = Vec::new();
        write_field_block(&mut out2, 3, 0, &[1, 2, 3], 10);
        let h = FrameHeader::parse(&out2).unwrap();
        assert_eq!((h.kind, h.length), (kind::HEADERS, 3));
        assert_eq!(h.flags & flags::END_HEADERS, flags::END_HEADERS);
        assert_eq!(out2.len(), FrameHeader::LEN + 3, "one frame only");
    }

    #[test]
    fn send_flow_control_rotates_before_reusing_connection_credit() {
        fn stream(body: &'static [u8]) -> OutStream {
            OutStream {
                completion: None,
                pending: Bytes::from_static(body),
                pending_off: 0,
                out_backing: None,
                body: None,
                pulling: false,
                eof: true,
                done: false,
                window: 64,
                cancel: None,
                stall: None,
                send_blocked: false,
                send_queued: false,
            }
        }
        fn data_stream_ids(out: &OutQueue) -> Vec<u32> {
            let mut wire = Vec::new();
            for seg in &out.segs {
                match seg {
                    super::super::Seg::Inline(offset, len) => {
                        wire.extend_from_slice(&out.inline[*offset..*offset + *len]);
                    }
                    super::super::Seg::Body(b) => wire.extend_from_slice(b),
                    super::super::Seg::BodySlice {
                        backing,
                        offset,
                        len,
                    } => {
                        if let Some(s) = out
                            .body_backings
                            .get(*backing)
                            .and_then(|b| b.get(*offset..*offset + *len))
                        {
                            wire.extend_from_slice(s);
                        }
                    }
                }
            }
            let mut ids = Vec::new();
            let mut pos = 0;
            while pos + FrameHeader::LEN <= wire.len() {
                let header = FrameHeader::parse(&wire[pos..pos + FrameHeader::LEN]).unwrap();
                if header.kind == kind::DATA {
                    ids.push(header.stream_id);
                }
                pos += FrameHeader::LEN + header.length as usize;
            }
            ids
        }

        let mut streams = FxHashMap::default();
        streams.insert(1, stream(b"aaaaaaaa"));
        streams.insert(3, stream(b"bbbbbbbb"));
        let mut schedule = SendSchedule {
            ready: VecDeque::from([1, 3]),
            ..Default::default()
        };
        let mut out = OutQueue::default();
        let mut pulls = new_pulls();
        let peer = PeerSettings {
            max_frame_size: 4,
            initial_window: 64,
            ..PeerSettings::default()
        };

        let mut connection_window = 4;
        pump_streams(
            &mut streams,
            &mut schedule,
            &mut out,
            &mut connection_window,
            &mut pulls,
            &peer,
        );
        assert_eq!(data_stream_ids(&out), [1]);

        out.clear();
        connection_window += 4;
        pump_streams(
            &mut streams,
            &mut schedule,
            &mut out,
            &mut connection_window,
            &mut pulls,
            &peer,
        );
        assert_eq!(
            data_stream_ids(&out),
            [3],
            "new connection credit must go to the stream skipped in the prior round"
        );
    }

    #[test]
    fn large_responses_share_limited_credit_even_when_the_tail_fits_in_four_frames() {
        const FRAME: usize = 16 * 1024;
        for (len, frames) in [
            (4 * FRAME, 4),
            (4 * FRAME + 1, 4),
            (6 * FRAME, 4),
            (4 * FRAME + 1, 5),
        ] {
            let mut streams = FxHashMap::default();
            for sid in [1, 3] {
                streams.insert(
                    sid,
                    OutStream {
                        completion: None,
                        pending: Bytes::from(vec![0; len]),
                        pending_off: 0,
                        out_backing: None,
                        body: None,
                        pulling: false,
                        eof: true,
                        done: false,
                        window: len as i64,
                        cancel: None,
                        stall: None,
                        send_blocked: false,
                        send_queued: true,
                    },
                );
            }
            let mut schedule = SendSchedule {
                ready: VecDeque::from([1, 3]),
                ..Default::default()
            };
            let mut out = OutQueue::default();
            let mut credit = (frames * FRAME) as i64;
            let mut pulls = new_pulls();
            pump_streams(
                &mut streams,
                &mut schedule,
                &mut out,
                &mut credit,
                &mut pulls,
                &PeerSettings::default(),
            );
            assert_eq!(credit, 0);
            if len == 4 * FRAME {
                assert!(!streams.contains_key(&1));
                assert_eq!(streams[&3].pending_off, 0);
            } else if frames == 5 {
                let first = if cfg!(target_arch = "aarch64") { 3 } else { 4 };
                assert_eq!(streams[&1].pending_off, first * FRAME);
                assert_eq!(streams[&3].pending_off, (frames - first) * FRAME);
            } else {
                for sid in [1, 3] {
                    assert_eq!(streams[&sid].pending_off, 2 * FRAME, "len={len} sid={sid}");
                }
            }
        }
    }

    #[test]
    fn stream_credit_wakes_just_the_parked_stream() {
        let mut streams = FxHashMap::default();
        for (sid, window) in [(1, 0), (3, 4)] {
            streams.insert(
                sid,
                OutStream {
                    completion: None,
                    pending: Bytes::from_static(b"data"),
                    pending_off: 0,
                    out_backing: None,
                    body: None,
                    pulling: false,
                    eof: true,
                    done: false,
                    window,
                    cancel: None,
                    stall: None,
                    send_blocked: false,
                    send_queued: true,
                },
            );
        }
        let mut schedule = SendSchedule {
            ready: VecDeque::from([1, 3]),
            ..Default::default()
        };
        let mut out = OutQueue::default();
        let mut credit = 8;
        let mut pulls = new_pulls();
        let peer = PeerSettings::default();
        assert!(!pump_streams(
            &mut streams,
            &mut schedule,
            &mut out,
            &mut credit,
            &mut pulls,
            &peer
        ));
        assert!(schedule.ready.is_empty());
        assert!(schedule.connection_wait.is_empty());
        assert_eq!(credit, 4);
        assert!(!streams.contains_key(&3));
        let parked = streams.get_mut(&1).unwrap();
        assert!(parked.stall.is_some());
        parked.window = 4;
        schedule.wake(1, parked);
        schedule.wake(1, parked);
        assert_eq!(schedule.ready.len(), 1);
        assert!(!pump_streams(
            &mut streams,
            &mut schedule,
            &mut out,
            &mut credit,
            &mut pulls,
            &peer
        ));
        assert!(streams.is_empty());
        assert_eq!(credit, 0);
    }

    #[test]
    fn capped_send_batches_continue_without_more_credit() {
        let mut streams = FxHashMap::default();
        streams.insert(
            1,
            OutStream {
                completion: None,
                pending: Bytes::from_static(b"abcdefghij"),
                pending_off: 0,
                out_backing: None,
                body: None,
                pulling: false,
                eof: true,
                done: false,
                window: 10,
                cancel: None,
                stall: None,
                send_blocked: false,
                send_queued: false,
            },
        );
        let mut schedule = SendSchedule {
            ready: VecDeque::from([1]),
            ..Default::default()
        };
        let mut out = OutQueue {
            data_remaining: 6,
            ..Default::default()
        };
        let mut conn_window = 10;
        let mut pulls = new_pulls();
        let peer = PeerSettings::default();
        assert!(pump_streams(
            &mut streams,
            &mut schedule,
            &mut out,
            &mut conn_window,
            &mut pulls,
            &peer
        ));
        assert_eq!(out.remaining_data(), 0);
        assert_eq!(conn_window, 4);
        assert_eq!(streams[&1].pending_slice(), b"ghij");
        out.clear();
        out.data_remaining = 6;
        assert!(!pump_streams(
            &mut streams,
            &mut schedule,
            &mut out,
            &mut conn_window,
            &mut pulls,
            &peer
        ));
        assert_eq!(out.remaining_data(), 2);
        assert_eq!(conn_window, 0);
        assert!(streams.is_empty());
    }

    #[test]
    fn send_blocked_counts_once_per_transition_by_starved_window() {
        let blocked = super::super::send_blocked_counts;
        let mut st = OutStream {
            completion: None,
            pending: Bytes::from_static(b"abcdefgh"),
            pending_off: 0,
            out_backing: None,
            body: None,
            pulling: false,
            eof: true,
            done: false,
            window: 0,
            cancel: None,
            stall: None,
            send_blocked: false,
            send_queued: false,
        };
        let mut out = OutQueue::default();
        let (conn0, stream0) = blocked();

        // Stream window exhausted: counted once, however many pump passes spin on it.
        let mut conn_window = 100;
        for _ in 0..5 {
            assert!(!pump_one_frame(1, &mut st, &mut out, &mut conn_window, 16));
        }
        assert!(st.send_blocked);
        assert!(!note_send_blocked(&mut st, false), "already counted");
        assert!(blocked().1 > stream0);

        // A DATA frame clears the state; the next stall is a new transition.
        st.window = 4;
        assert!(pump_one_frame(1, &mut st, &mut out, &mut conn_window, 16));
        assert!(!st.send_blocked);
        st.window = 100;
        conn_window = 0;
        for _ in 0..5 {
            assert!(!pump_one_frame(1, &mut st, &mut out, &mut conn_window, 16));
        }
        assert!(st.send_blocked);
        assert!(blocked().0 > conn0);

        st.send_blocked = false;
        assert!(note_send_blocked(&mut st, true));
        assert!(!note_send_blocked(&mut st, true));
    }

    #[tokio::test]
    async fn file_stream_body_honors_an_inclusive_range_across_chunks() {
        // Validates the ranged async file streamer (used for uncached Body::File): it must
        // seek to `start`, deliver exactly `end-start+1` bytes, and stop dead on the range
        // end — including the final partial chunk where `want < CHUNK`, which is the case
        // the `.limit(want)` read bound exists to keep from over-reading.
        use http_body_util::BodyExt;
        use std::io::Write;
        let path = std::env::temp_dir().join(format!("hj-h2-range-{}.bin", std::process::id()));
        let content: Vec<u8> = (0..200 * 1024).map(|i| (i % 251) as u8).collect();
        std::fs::File::create(&path)
            .unwrap()
            .write_all(&content)
            .unwrap();
        let len = content.len() as u64;

        // start mid-file; end spans two full 64 KiB chunks + a short remainder.
        let (start, end) = (100usize, 150_000usize);
        let collected = file_stream_body(path.clone(), None, Some((start as u64, end as u64)), len)
            .collect()
            .await
            .expect("ranged stream must not error")
            .to_bytes();
        assert_eq!(
            &collected[..],
            &content[start..=end],
            "ranged stream must return exactly the inclusive range, no over-read"
        );
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn short_file_stream_yields_error_instead_of_clean_eof() {
        use http_body_util::BodyExt;
        use std::io::Write;

        let path =
            std::env::temp_dir().join(format!("hj-h2-short-file-{}.bin", std::process::id()));
        std::fs::File::create(&path)
            .unwrap()
            .write_all(b"short")
            .unwrap();

        let mut body = file_stream_body(path.clone(), None, None, 10);
        let first = body
            .frame()
            .await
            .expect("first frame")
            .expect("first read")
            .into_data()
            .expect("data frame");
        assert_eq!(&first[..], b"short");
        let err = body
            .frame()
            .await
            .expect("short read must yield an error frame")
            .expect_err("short read must not become clean EOF");
        assert!(err.to_string().contains("shortened"));
        let _ = std::fs::remove_file(&path);
    }

    #[tokio::test]
    async fn pinned_file_stream_survives_path_unlink() {
        use http_body_util::BodyExt;

        let path = std::env::temp_dir().join(format!(
            "hj-h2-pinned-file-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let payload = b"selected-cache-version";
        std::fs::write(&path, payload).unwrap();
        let file = std::fs::File::open(&path).unwrap();
        std::fs::remove_file(&path).unwrap();

        let collected = file_stream_body(path, Some(file), None, payload.len() as u64)
            .collect()
            .await
            .expect("open descriptor remains readable after unlink")
            .to_bytes();
        assert_eq!(&collected[..], payload);
    }

    #[tokio::test]
    async fn cancelling_outstream_drops_body_without_disturbing_other_pulls() {
        use http_body_util::BodyExt;
        use std::pin::Pin;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::task::{Context, Poll};

        struct QuietBody(Arc<AtomicBool>);
        impl Drop for QuietBody {
            fn drop(&mut self) {
                self.0.store(true, Ordering::Release);
            }
        }
        impl http_body::Body for QuietBody {
            type Data = Bytes;
            type Error = hj_core::BoxError;

            fn poll_frame(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
            ) -> Poll<Option<Result<http_body::Frame<Bytes>, Self::Error>>> {
                Poll::Pending
            }
        }

        let dropped = Arc::new(AtomicBool::new(false));
        let cancelled_body = BodyExt::boxed(QuietBody(dropped.clone()));
        let cancelled_token = tokio_util::sync::CancellationToken::new();
        let other_source = futures_util::stream::iter([Ok::<_, hj_core::BoxError>(
            http_body::Frame::data(Bytes::from_static(b"other-stream")),
        )]);
        let other_body = BodyExt::boxed(http_body_util::StreamBody::new(other_source));
        let other_token = tokio_util::sync::CancellationToken::new();
        let mut pulls = new_pulls();
        pulls.push(1, cancelled_body, cancelled_token.clone());
        pulls.push(3, other_body, other_token.clone());

        let mut outstreams = FxHashMap::default();
        for (sid, cancel) in [(1, cancelled_token), (3, other_token)] {
            outstreams.insert(
                sid,
                OutStream {
                    completion: None,
                    pending: Bytes::new(),
                    pending_off: 0,
                    out_backing: None,
                    body: None,
                    pulling: true,
                    eof: false,
                    done: false,
                    window: 0,
                    cancel: Some(cancel),
                    stall: None,
                    send_blocked: false,
                    send_queued: false,
                },
            );
        }
        cancel_outstream(&mut outstreams, 1);

        let mut out = OutQueue::default();
        let mut saw_cancelled = false;
        let mut saw_other = false;
        for _ in 0..2 {
            let (sid, body, result) =
                tokio::time::timeout(std::time::Duration::from_millis(100), pulls.next())
                    .await
                    .expect("reset and unrelated pull must both complete")
                    .expect("pull result");
            apply_pull(
                sid,
                body,
                result,
                &mut outstreams,
                &mut out,
                &mut SendSchedule::default(),
                &mut Encoder::new(),
                &PeerSettings::default(),
            );
            match sid {
                1 => {
                    saw_cancelled = true;
                    assert!(!outstreams.contains_key(&1));
                    assert!(
                        dropped.load(Ordering::Acquire),
                        "cancelled quiet body must be dropped when its pull result is discarded"
                    );
                }
                3 => {
                    saw_other = true;
                    let stream = outstreams.get(&3).expect("unrelated stream remains live");
                    assert_eq!(&stream.pending[..], b"other-stream");
                    assert!(stream.body.is_some(), "unrelated body is re-homed");
                }
                _ => unreachable!(),
            }
        }
        assert!(saw_cancelled && saw_other);
        assert!(
            !outstreams.contains_key(&1),
            "late pull cannot resurrect reset stream"
        );
    }

    /// Only a body that is pulled gets a cancellation token, and a reset still cancels
    /// that pull; an in-memory body is sent without one.
    #[tokio::test]
    async fn pull_cancel_token_exists_only_for_pulled_bodies() {
        use http_body_util::BodyExt;

        let pending = BodyExt::boxed(http_body_util::StreamBody::new(
            futures_util::stream::pending::<Result<http_body::Frame<Bytes>, hj_core::BoxError>>(),
        ));
        let mut outstreams = FxHashMap::default();
        for (sid, body, payload) in [(1, None, &b"in-memory"[..]), (3, Some(pending), b"")] {
            outstreams.insert(
                sid,
                OutStream {
                    completion: None,
                    pending: Bytes::from_static(payload),
                    pending_off: 0,
                    out_backing: None,
                    eof: body.is_none(),
                    body,
                    pulling: false,
                    done: false,
                    window: 65_535,
                    cancel: None,
                    stall: None,
                    send_blocked: false,
                    send_queued: false,
                },
            );
        }
        let mut schedule = SendSchedule {
            ready: VecDeque::from([1, 3]),
            ..Default::default()
        };
        let mut out = OutQueue::default();
        let mut pulls = new_pulls();
        let mut connection_window = 65_535;
        pump_streams(
            &mut outstreams,
            &mut schedule,
            &mut out,
            &mut connection_window,
            &mut pulls,
            &PeerSettings::default(),
        );
        assert!(!outstreams.contains_key(&1), "the in-memory body finished");
        let streaming = outstreams.get(&3).expect("streaming body stays registered");
        assert!(streaming.pulling && streaming.cancel.is_some());
        assert_eq!(pulls.pending.len(), 1);

        cancel_outstream(&mut outstreams, 3);
        let (sid, _, result) =
            tokio::time::timeout(std::time::Duration::from_millis(100), pulls.next())
                .await
                .expect("a reset cancels the in-flight pull")
                .expect("pull result");
        assert_eq!(sid, 3);
        assert!(result.is_none());
    }

    #[test]
    fn a_full_batch_keeps_arrival_order_across_long_and_short_responses() {
        const FRAME: usize = 16 * 1024;
        let mut enc = Encoder::new();
        let mut out = OutQueue {
            data_remaining: 4 * FRAME,
            ..Default::default()
        };
        let mut outstreams = FxHashMap::default();
        let mut schedule = SendSchedule::default();
        let mut pending_window = FxHashMap::default();
        let mut send_conn = 16 * 1024 * 1024;
        let peer = PeerSettings {
            max_frame_size: FRAME as u32,
            initial_window: 16 * 1024 * 1024,
            ..PeerSettings::default()
        };
        let mut scratch = Vec::new();
        for (sid, len) in [
            (1, 8 * FRAME),
            (3, 8 * FRAME),
            (5, 8 * FRAME),
            (7, 8 * FRAME),
            (9, 1024),
        ] {
            begin_response(
                sid,
                false,
                Response::new(Body::Full(Bytes::from(vec![sid as u8; len]))),
                &mut enc,
                &mut out,
                &mut outstreams,
                &mut schedule,
                &mut pending_window,
                &mut send_conn,
                &peer,
                &mut scratch,
            );
        }
        assert!(pump_streams_merged(
            &mut outstreams,
            &mut schedule,
            &mut out,
            &mut send_conn,
            &mut new_pulls(),
            &mut FxHashMap::default(),
            &peer,
            &mut enc,
        ));
        for sid in [1, 3, 5, 7] {
            assert_eq!(outstreams[&sid].pending_len(), 7 * FRAME, "stream {sid}");
        }
        assert_eq!(outstreams[&9].pending_len(), 1024);
        assert_eq!(schedule.ready, [9, 1, 3, 5, 7]);
    }

    #[test]
    fn cancelled_connection_waiters_are_dropped_before_credit_returns() {
        let mut enc = Encoder::new();
        let mut out = OutQueue::default();
        let mut outstreams = FxHashMap::default();
        let mut schedule = SendSchedule::default();
        let mut pending_window = FxHashMap::default();
        let mut send_conn = 0;
        let peer = PeerSettings::default();
        let mut scratch = Vec::new();
        let mut pulls = new_pulls();
        let sids = || (0..40u32).map(|n| 1 + 2 * n);
        for sid in sids() {
            begin_response(
                sid,
                false,
                Response::new(Body::Full(Bytes::from(vec![sid as u8; 1024]))),
                &mut enc,
                &mut out,
                &mut outstreams,
                &mut schedule,
                &mut pending_window,
                &mut send_conn,
                &peer,
                &mut scratch,
            );
        }
        let mut pump = |streams: &mut _, schedule: &mut _, conn: &mut _| {
            pump_streams(streams, schedule, &mut out, conn, &mut pulls, &peer)
        };
        assert!(!pump(&mut outstreams, &mut schedule, &mut send_conn));
        assert_eq!(schedule.connection_wait.len(), 40);
        for sid in sids().skip(1) {
            cancel_outstream(&mut outstreams, sid);
        }
        assert!(!pump(&mut outstreams, &mut schedule, &mut send_conn));
        assert_eq!(schedule.connection_wait, [1]);
        send_conn = 65_535;
        assert!(!pump(&mut outstreams, &mut schedule, &mut send_conn));
        assert!(outstreams.is_empty());
        assert_eq!(send_conn, 65_535 - 1024);
    }
}
