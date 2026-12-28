use super::*;

/// Emit a validated status-200 fast-memo hit directly into QUIC from
/// `drive_one_conn`, bypassing `Recycled<F>`, `CancellationToken`, and `flume`.
struct CachedH3CoalescedWire {
    headers: std::sync::Weak<http::HeaderMap>,
    body_ref: Bytes,
    template: Box<[u8]>,
    date_offset: Option<u16>,
    original_date: [u8; 29],
    applied_date: [u8; 29],
    wire: Bytes,
}

const H3_COALESCED_WIRE_SLOTS: usize = 64;

thread_local! {
    static H3_COALESCED_WIRE: std::cell::RefCell<[Option<CachedH3CoalescedWire>; H3_COALESCED_WIRE_SLOTS]> =
        const { std::cell::RefCell::new([const { None }; H3_COALESCED_WIRE_SLOTS]) };
}

fn with_cached_h3_coalesced_wire<R>(
    shared_headers: &Arc<http::HeaderMap>,
    body: &Bytes,
    date_override: Option<&[u8; 29]>,
    f: impl FnOnce(&Bytes) -> R,
) -> R {
    let hdr_ptr = Arc::as_ptr(shared_headers) as usize;
    let body_ptr = body.as_ptr() as usize;
    let body_len = body.len();
    let idx = ((hdr_ptr >> 4) ^ (body_ptr >> 4) ^ body_len) & (H3_COALESCED_WIRE_SLOTS - 1);
    H3_COALESCED_WIRE.with(|cell| {
        let mut table = cell.borrow_mut();
        if let Some(slot) = table.get_mut(idx).and_then(Option::as_mut)
            && slot.headers.as_ptr() as usize == hdr_ptr
            && slot.body_ref.as_ptr() as usize == body_ptr
            && slot.body_ref.len() == body_len
        {
            if let Some(off) = slot.date_offset {
                let desired = date_override.unwrap_or(&slot.original_date);
                if *desired != slot.applied_date
                    && let Some(dst) = slot
                        .template
                        .get_mut(usize::from(off)..usize::from(off) + 29)
                {
                    dst.copy_from_slice(desired);
                    slot.applied_date = *desired;
                    slot.wire = Bytes::copy_from_slice(&slot.template);
                }
                return f(&slot.wire);
            } else if date_override.is_none() {
                return f(&slot.wire);
            }
        }
        let (mut data, date_offset, original_date, applied_date) =
            encode_cached_h3_shared_headers_with_meta(shared_headers, body_len + 4, date_override);
        encode_h3_data_frame(&mut data, body);
        let template: Box<[u8]> = data.as_slice().into();
        let wire = Bytes::from(data);
        if let Some(slot) = table.get_mut(idx) {
            let inserted = slot.insert(CachedH3CoalescedWire {
                headers: Arc::downgrade(shared_headers),
                body_ref: body.clone(),
                template,
                date_offset,
                original_date,
                applied_date,
                wire,
            });
            return f(&inserted.wire);
        }
        f(&wire)
    })
}

struct CachedH3FramedHead {
    headers: std::sync::Weak<http::HeaderMap>,
    body_len: usize,
    template: Box<[u8]>,
    date_offset: Option<u16>,
    original_date: [u8; 29],
    applied_date: [u8; 29],
    framed_head: Bytes,
}

const H3_FRAMED_HEAD_SLOTS: usize = 64;

thread_local! {
    static H3_FRAMED_HEAD: std::cell::RefCell<[Option<CachedH3FramedHead>; H3_FRAMED_HEAD_SLOTS]> =
        const { std::cell::RefCell::new([const { None }; H3_FRAMED_HEAD_SLOTS]) };
}

fn with_cached_h3_framed_head_bytes<R>(
    shared_headers: &Arc<http::HeaderMap>,
    body_len: usize,
    date_override: Option<&[u8; 29]>,
    f: impl FnOnce(&Bytes) -> R,
) -> R {
    let hdr_ptr = Arc::as_ptr(shared_headers) as usize;
    let idx = ((hdr_ptr >> 4) ^ body_len) & (H3_FRAMED_HEAD_SLOTS - 1);
    H3_FRAMED_HEAD.with(|cell| {
        let mut table = cell.borrow_mut();
        if let Some(slot) = table.get_mut(idx).and_then(Option::as_mut)
            && slot.headers.as_ptr() as usize == hdr_ptr
            && slot.body_len == body_len
        {
            if let Some(off) = slot.date_offset {
                let desired = date_override.unwrap_or(&slot.original_date);
                if *desired != slot.applied_date
                    && let Some(dst) = slot
                        .template
                        .get_mut(usize::from(off)..usize::from(off) + 29)
                {
                    dst.copy_from_slice(desired);
                    slot.applied_date = *desired;
                    slot.framed_head = Bytes::copy_from_slice(&slot.template);
                }
                return f(&slot.framed_head);
            } else if date_override.is_none() {
                return f(&slot.framed_head);
            }
        }
        let (mut data, date_offset, original_date, applied_date) =
            encode_cached_h3_shared_headers_with_meta(shared_headers, 16, date_override);
        write_varint(&mut data, 0x00);
        write_varint(&mut data, body_len as u64);
        let template: Box<[u8]> = data.as_slice().into();
        let framed_head = Bytes::from(data);
        if let Some(slot) = table.get_mut(idx) {
            let inserted = slot.insert(CachedH3FramedHead {
                headers: Arc::downgrade(shared_headers),
                body_len,
                template,
                date_offset,
                original_date,
                applied_date,
                framed_head,
            });
            return f(&inserted.framed_head);
        }
        f(&framed_head)
    })
}

pub(super) fn write_h3_memo_hit_direct(
    conn: &mut quinn_proto::Connection,
    st: &mut H3State,
    stream: StreamId,
    shared_headers: &Arc<http::HeaderMap>,
    body: &Bytes,
    date_override: Option<&[u8; 29]>,
) -> bool {
    if st.control_setup
        && st.qpack_dyn.is_enabled()
        && shared_headers.len() >= qpack_dyn::MIN_DYNAMIC_HEADERS
    {
        let stream_u64 = u64::from(stream);
        let head = st.qpack_dyn.encode_shared_200_with_body_len_and_date(
            stream_u64,
            shared_headers,
            body.len(),
            date_override,
        );
        let _ = flush_qpack_encoder_stream(conn, st);
        if body.is_empty() {
            let mut ss = conn.send_stream(stream);
            let mut chunk = [head];
            let res = ss.write_chunks(&mut chunk);
            let [rem] = chunk;
            match res {
                Ok(_) if rem.is_empty() => {
                    if ss.finish().is_ok() {
                        st.insert_response_fin(stream, ResponseFin::new(fin_coarse_now(), None));
                    } else {
                        cancel_dispatched_request(st, stream);
                    }
                    return true;
                }
                Ok(written) => {
                    let Ok(lease) = reserve_h3_egress(st.egress_budget.as_ref(), rem.len()) else {
                        if written.bytes > 0 {
                            let _ = ss.reset(quinn_proto::VarInt::from_u32(H3_INTERNAL_ERROR));
                            cancel_dispatched_request(st, stream);
                            return true;
                        }
                        st.qpack_dyn.rollback_stream_ric(stream_u64);
                        return false;
                    };
                    write_direct_or_queue(
                        conn,
                        st,
                        stream,
                        PendingPart::contiguous(rem, lease),
                        None,
                        None,
                    );
                    return true;
                }
                Err(WriteError::Blocked) => {
                    let Ok(lease) = reserve_h3_egress(st.egress_budget.as_ref(), rem.len()) else {
                        st.qpack_dyn.rollback_stream_ric(stream_u64);
                        return false;
                    };
                    write_direct_or_queue(
                        conn,
                        st,
                        stream,
                        PendingPart::contiguous(rem, lease),
                        None,
                        None,
                    );
                    return true;
                }
                Err(WriteError::Stopped(_)) => {
                    st.qpack_dyn.rollback_stream_ric(stream_u64);
                    return true;
                }
                Err(_) => {
                    st.qpack_dyn.rollback_stream_ric(stream_u64);
                    cancel_dispatched_request(st, stream);
                    return true;
                }
            }
        }
        let mut ss = conn.send_stream(stream);
        let mut chunks = [head, body.clone()];
        match ss.write_chunks(&mut chunks) {
            Ok(_) if chunks.iter().all(Bytes::is_empty) => {
                if ss.finish().is_ok() {
                    st.insert_response_fin(stream, ResponseFin::new(fin_coarse_now(), None));
                } else {
                    cancel_dispatched_request(st, stream);
                }
                return true;
            }
            res @ (Ok(_) | Err(WriteError::Blocked)) => {
                let wrote_any = matches!(res, Ok(w) if w.bytes > 0);
                let [h_rem, b_rem] = chunks;
                let mut parts = std::collections::VecDeque::with_capacity(2);
                if !h_rem.is_empty() {
                    let Ok(lease) = reserve_h3_egress(st.egress_budget.as_ref(), h_rem.len())
                    else {
                        if wrote_any {
                            let _ = ss.reset(quinn_proto::VarInt::from_u32(H3_INTERNAL_ERROR));
                            cancel_dispatched_request(st, stream);
                            return true;
                        }
                        st.qpack_dyn.rollback_stream_ric(stream_u64);
                        return false;
                    };
                    parts.push_back(PendingPart::contiguous(h_rem, lease));
                }
                if !b_rem.is_empty() {
                    let lease = match st.egress_budget.as_ref() {
                        Some(budget) => match budget.reserve_with_shared(0, b_rem.len()) {
                            Some(l) => Some(l),
                            None => {
                                if wrote_any {
                                    let _ =
                                        ss.reset(quinn_proto::VarInt::from_u32(H3_INTERNAL_ERROR));
                                    cancel_dispatched_request(st, stream);
                                    return true;
                                }
                                st.qpack_dyn.rollback_stream_ric(stream_u64);
                                return false;
                            }
                        },
                        None => None,
                    };
                    parts.push_back(PendingPart::contiguous(b_rem, lease));
                }
                if parts.is_empty() {
                    if ss.finish().is_ok() {
                        st.insert_response_fin(stream, ResponseFin::new(fin_coarse_now(), None));
                    } else {
                        cancel_dispatched_request(st, stream);
                    }
                } else {
                    st.pending.insert(
                        stream,
                        PendingSend {
                            completion: None,
                            parts,
                            fin: true,
                            headers_on_wire: wrote_any,
                            stall: advance_send_stall(None, 0, true, Instant::now()),
                        },
                    );
                }
                return true;
            }
            Err(WriteError::Stopped(_)) => {
                st.qpack_dyn.rollback_stream_ric(stream_u64);
                return true;
            }
            Err(_) => {
                st.qpack_dyn.rollback_stream_ric(stream_u64);
                cancel_dispatched_request(st, stream);
                return true;
            }
        }
    }
    const H3_COALESCE_BODY_MAX: usize = 4096;
    if body.len() <= H3_COALESCE_BODY_MAX {
        enum SmallWrite {
            Done,
            Partial { rem: Bytes, wrote_any: bool },
            Blocked(Bytes),
            Stopped,
            Error,
        }
        let outcome = {
            let mut try_write = |wire: &Bytes| -> SmallWrite {
                let mut ss = conn.send_stream(stream);
                let mut chunk = [wire.clone()];
                let res = ss.write_chunks(&mut chunk);
                let [rem] = chunk;
                match res {
                    Ok(_) if rem.is_empty() => {
                        if ss.finish().is_ok() {
                            SmallWrite::Done
                        } else {
                            SmallWrite::Error
                        }
                    }
                    Ok(written) => SmallWrite::Partial {
                        rem,
                        wrote_any: written.bytes > 0,
                    },
                    Err(WriteError::Blocked) => SmallWrite::Blocked(rem),
                    Err(WriteError::Stopped(_)) => SmallWrite::Stopped,
                    Err(_) => SmallWrite::Error,
                }
            };
            if body.is_empty() {
                with_cached_h3_shared_headers_bytes_with_date(
                    shared_headers,
                    date_override,
                    &mut try_write,
                )
            } else {
                with_cached_h3_coalesced_wire(shared_headers, body, date_override, &mut try_write)
            }
        };
        match outcome {
            SmallWrite::Done => {
                st.insert_response_fin(stream, ResponseFin::new(fin_coarse_now(), None));
                true
            }
            SmallWrite::Stopped => true,
            SmallWrite::Partial { rem, wrote_any } => {
                let Ok(lease) = reserve_h3_egress(st.egress_budget.as_ref(), rem.len()) else {
                    if wrote_any {
                        // Bytes were already written onto `stream`: reset the stream
                        // instead of falling back (which would emit a second HEADERS frame).
                        let mut ss = conn.send_stream(stream);
                        let _ = ss.reset(quinn_proto::VarInt::from_u32(H3_INTERNAL_ERROR));
                        cancel_dispatched_request(st, stream);
                        return true;
                    }
                    return false;
                };
                write_direct_or_queue(
                    conn,
                    st,
                    stream,
                    PendingPart::contiguous(rem, lease),
                    None,
                    None,
                );
                true
            }
            SmallWrite::Blocked(wire) => {
                let Ok(lease) = reserve_h3_egress(st.egress_budget.as_ref(), wire.len()) else {
                    return false;
                };
                write_direct_or_queue(
                    conn,
                    st,
                    stream,
                    PendingPart::contiguous(wire, lease),
                    None,
                    None,
                );
                true
            }
            SmallWrite::Error => {
                cancel_dispatched_request(st, stream);
                true
            }
        }
    } else {
        // Large memo hit (> 4 KiB, e.g. cache-h3 / big-h3): write cached
        // `[HEADERS + DATA frame header]` + shared `body` in a SINGLE zero-copy
        // `ss.write_chunks` call. Avoids `SendStream::write(&[u8])` allocating
        // and `memcpy`ing a fresh 64 KiB `Vec<u8>` per hit while reducing stream
        // map lookups from 3 to 1.
        enum LargeWrite {
            Done,
            Stopped,
            Error,
            Remaining {
                head_rem: Bytes,
                body_rem: Bytes,
                wrote_any: bool,
            },
        }

        let outcome = with_cached_h3_framed_head_bytes(
            shared_headers,
            body.len(),
            date_override,
            |framed_head| {
                let mut ss = conn.send_stream(stream);
                let mut chunks = [framed_head.clone(), body.clone()];
                let res = ss.write_chunks(&mut chunks);
                let [head_rem, body_rem] = chunks;
                match res {
                    Ok(_) if head_rem.is_empty() && body_rem.is_empty() => {
                        if ss.finish().is_ok() {
                            LargeWrite::Done
                        } else {
                            LargeWrite::Error
                        }
                    }
                    Ok(written) => LargeWrite::Remaining {
                        head_rem,
                        body_rem,
                        wrote_any: written.bytes > 0,
                    },
                    Err(WriteError::Blocked) => LargeWrite::Remaining {
                        head_rem,
                        body_rem,
                        wrote_any: false,
                    },
                    Err(WriteError::Stopped(_)) => LargeWrite::Stopped,
                    Err(_) => LargeWrite::Error,
                }
            },
        );

        match outcome {
            LargeWrite::Done => {
                st.insert_response_fin(stream, ResponseFin::new(fin_coarse_now(), None));
                true
            }
            LargeWrite::Stopped => true,
            LargeWrite::Error => {
                cancel_dispatched_request(st, stream);
                true
            }
            LargeWrite::Remaining {
                head_rem,
                body_rem,
                wrote_any,
            } => {
                if head_rem.is_empty() {
                    let lease = match st.egress_budget.as_ref() {
                        Some(budget) => match budget.reserve_with_shared(0, body_rem.len()) {
                            Some(l) => Some(l),
                            None => {
                                let mut ss = conn.send_stream(stream);
                                let _ = ss.reset(quinn_proto::VarInt::from_u32(H3_INTERNAL_ERROR));
                                cancel_dispatched_request(st, stream);
                                return true;
                            }
                        },
                        None => None,
                    };
                    write_direct_or_queue(
                        conn,
                        st,
                        stream,
                        PendingPart::contiguous(body_rem, lease),
                        None,
                        None,
                    );
                    true
                } else {
                    let lease = match st.egress_budget.as_ref() {
                        Some(budget) => {
                            match budget.reserve_with_shared(head_rem.len(), body_rem.len()) {
                                Some(l) => Some(l),
                                None => {
                                    if wrote_any {
                                        let mut ss = conn.send_stream(stream);
                                        let _ = ss.reset(quinn_proto::VarInt::from_u32(
                                            H3_INTERNAL_ERROR,
                                        ));
                                        cancel_dispatched_request(st, stream);
                                        return true;
                                    }
                                    return false;
                                }
                            }
                        }
                        None => None,
                    };
                    let (head_rem, body_rem) = match lease {
                        Some(lease) => {
                            let lease = Arc::new(lease);
                            (
                                h3_bytes_with_lease(head_rem, lease.clone()),
                                h3_bytes_with_lease(body_rem, lease),
                            )
                        }
                        None => (head_rem, body_rem),
                    };
                    write_direct_or_queue(
                        conn,
                        st,
                        stream,
                        PendingPart::Contiguous {
                            data: head_rem,
                            ack: None,
                        },
                        Some(PendingPart::Contiguous {
                            data: body_rem,
                            ack: None,
                        }),
                        None,
                    );
                    true
                }
            }
        }
    }
}
