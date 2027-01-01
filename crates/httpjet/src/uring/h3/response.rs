//! Writing a whole response into its QUIC stream.

use super::*;

/// How the bytes of a response count against the egress budget.
pub(super) enum Charge {
    /// They are charged already, until the client has acknowledged the response.
    Held(Option<H3EgressLease>),
    /// Only what must wait for flow-control credit is charged, the body as shared.
    OnBlock,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Outcome {
    /// The stream is answered: complete, queued, or given up.
    Written,
    /// `OnBlock` found no room in the budget and nothing was written.
    Refused,
}

/// Write `chunks` (head, DATA frame header, body) and the FIN. What the stream does not take
/// now is queued in `st.pending`.
pub(super) fn write_response(
    conn: &mut quinn_proto::Connection,
    st: &mut H3State,
    stream: StreamId,
    mut chunks: [Bytes; 3],
    charge: Charge,
    completion: Option<hj_core::ResponseCompletion>,
) -> Outcome {
    let mut ss = conn.send_stream(stream);
    let mut sent = 0u64;
    let mut waiting = false;
    let mut failed = None;
    // A partial write goes on until `Blocked`: see `PendingPart::write_capped`.
    while !waiting && failed.is_none() && chunks.iter().any(|chunk| !chunk.is_empty()) {
        match ss.write_chunks(&mut chunks) {
            Ok(written) if written.bytes > 0 => sent += written.bytes as u64,
            Ok(_) | Err(WriteError::Blocked) => waiting = true,
            Err(error) => failed = Some(error),
        }
    }
    count_sent(&completion, sent);
    if let Some(error) = failed {
        if sent == 0 {
            st.qpack_dyn.rollback_stream_ric(u64::from(stream));
        }
        // STOP_SENDING also arrives as `StreamEvent::Stopped`, which cancels the request and
        // charges the peer for it.
        if !matches!(error, WriteError::Stopped(_)) {
            cancel_dispatched_request(st, stream);
        }
        return Outcome::Written;
    }
    if !waiting {
        let finished = ss.finish().is_ok();
        if let Some(completion) = completion {
            completion.finish(if finished {
                hj_core::ResponseEnd::Complete
            } else {
                hj_core::ResponseEnd::Cancelled
            });
        }
        if !finished {
            cancel_dispatched_request(st, stream);
        } else if stream.dir() == Dir::Bi && stream.initiator() == quinn_proto::Side::Client {
            let lease = match charge {
                Charge::Held(lease) => lease,
                Charge::OnBlock => None,
            };
            st.insert_response_fin(stream, ResponseFin::new(fin_coarse_now(), lease));
        }
        return Outcome::Written;
    }
    let mut lease = match charge {
        Charge::Held(lease) => lease,
        Charge::OnBlock => {
            let [head, frame, body] = &chunks;
            let owned = head.len() + frame.len();
            match &st.egress_budget {
                None => None,
                Some(budget) => match budget.reserve_with_shared(owned, body.len()) {
                    Some(lease) => Some(lease),
                    None if sent == 0 => {
                        st.qpack_dyn.rollback_stream_ric(u64::from(stream));
                        return Outcome::Refused;
                    }
                    None => {
                        // A second answer would follow the first bytes of this one.
                        let _ = ss.reset(quinn_proto::VarInt::from_u32(H3_INTERNAL_ERROR));
                        cancel_dispatched_request(st, stream);
                        return Outcome::Written;
                    }
                },
            }
        }
    };
    credit(&completion, true);
    let waiting = chunks.iter().filter(|chunk| !chunk.is_empty()).count();
    let mut parts = std::collections::VecDeque::with_capacity(waiting);
    // quinn can release the chunks in any order, so each holds the whole lease.
    let shared = (waiting > 1).then(|| lease.take().map(Arc::new)).flatten();
    for chunk in chunks.into_iter().filter(|chunk| !chunk.is_empty()) {
        let data = match &shared {
            Some(shared) => h3_bytes_with_lease(chunk, shared.clone()),
            None => leased_h3_bytes(chunk, lease.take()),
        };
        parts.push_back(PendingPart::Contiguous { data, ack: None });
    }
    st.pending.insert(
        stream,
        PendingSend {
            completion,
            parts,
            fin: true,
            headers_on_wire: sent > 0,
            stall: advance_send_stall(None, sent, true, Instant::now()),
        },
    );
    Outcome::Written
}

/// The header of the DATA frame that holds `body`, and nothing for an empty body.
pub(super) fn data_frame_header(body: &Bytes) -> Bytes {
    if body.is_empty() {
        return Bytes::new();
    }
    let mut header = [0u8; 16];
    let mut len = 0;
    write_varint_fixed(&mut header, &mut len, 0x00);
    write_varint_fixed(&mut header, &mut len, body.len() as u64);
    Bytes::copy_from_slice(header.get(..len).unwrap_or_default())
}

/// Answer a stream from the memo without a task or a channel. False if nothing was written
/// and the caller has to answer.
pub(super) fn write_h3_memo_hit_direct(
    conn: &mut quinn_proto::Connection,
    st: &mut H3State,
    stream: StreamId,
    shared_headers: &Arc<http::HeaderMap>,
    body: &Bytes,
    date_override: Option<&[u8; 29]>,
) -> bool {
    let (head, body) = if st.control_setup
        && st.qpack_dyn.is_enabled()
        && shared_headers.len() >= qpack_dyn::MIN_DYNAMIC_HEADERS
    {
        let head = st.qpack_dyn.encode_shared_200_with_body_len_and_date(
            u64::from(stream),
            shared_headers,
            body.len(),
            date_override,
        );
        let _ = flush_qpack_encoder_stream(conn, st);
        (head, body.clone())
    } else if body.len() > H3_COALESCE_BODY_MAX {
        let suffix = Suffix::DataHeader(body.len());
        (
            shared_frames(shared_headers, suffix, date_override),
            body.clone(),
        )
    } else {
        let suffix = if body.is_empty() {
            Suffix::None
        } else {
            Suffix::Body(body)
        };
        (
            shared_frames(shared_headers, suffix, date_override),
            Bytes::new(),
        )
    };
    let chunks = [head, Bytes::new(), body];
    write_response(conn, st, stream, chunks, Charge::OnBlock, None) == Outcome::Written
}

/// Answer a bodiless request whose raw field section the memo knows. False if it does not.
///
/// The memo charges and counts the request, so nothing is left for the normal path: a page
/// that this connection cannot take gets the error that path would send.
#[allow(clippy::too_many_arguments)]
pub(super) fn serve_from_raw_memo(
    conn: &mut quinn_proto::Connection,
    st: &mut H3State,
    stream: StreamId,
    state: &crate::state::ServerState,
    listener: &str,
    peer: std::net::IpAddr,
    raw_field: &[u8],
    now: Instant,
) -> bool {
    use hj_core::ResponseEnd::{Cancelled, Complete};
    let started = hj_core::timing::probe_start();
    let served = crate::pipeline::probe_borrowed_h3_raw_memo(
        state,
        listener,
        peer,
        st.client_auth.requested(),
        st.client_leaf.is_some(),
        raw_field,
        now,
        &mut |headers, body, date_override| {
            let max_fields = st.peer_max_field_section_size.get();
            let error = if max_fields.is_some_and(|max| shared_field_section_size(headers) > max) {
                Some(http::StatusCode::INTERNAL_SERVER_ERROR)
            } else if write_h3_memo_hit_direct(conn, st, stream, headers, body, date_override) {
                None
            } else {
                Some(http::StatusCode::SERVICE_UNAVAILABLE)
            };
            if let Some(status) = error {
                let chunks = [h3_error(status).into(), Bytes::new(), Bytes::new()];
                write_response(conn, st, stream, chunks, Charge::Held(None), None);
            }
            if let Some(done) = state.telemetry.borrowed_path(
                Proto::Http3,
                started,
                if error.is_some() { 0 } else { body.len() },
            ) {
                if error.is_some() {
                    done.finish(Cancelled);
                } else if let Some(entry) = st.pending.get_mut(&stream) {
                    if let Some(trace) = done.trace() {
                        trace.credit(true);
                    }
                    entry.completion = Some(done);
                } else if st.response_fins.contains_key(&stream) {
                    done.mark_written();
                    done.finish(Complete);
                } else {
                    done.finish(Cancelled);
                }
            }
            error.unwrap_or(http::StatusCode::OK).as_u16()
        },
    );
    if served {
        request_engine::record_on_core_response();
    }
    served
}
