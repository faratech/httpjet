//! RFC 9204 non-blocking QPACK dynamic-table response encoder (`SETTINGS_QPACK_BLOCKED_STREAMS = 0`).
//!
//! Only activates when the peer advertises `SETTINGS_QPACK_MAX_TABLE_CAPACITY >= 1024`
//! and a response carries at least `MIN_DYNAMIC_HEADERS` headers (so tiny 4–5 header
//! responses stay on the cross-connection `H3_COALESCED_WIRE` fast path).
//!
//! Non-blocking invariant: a stream field section ONLY references dynamic entries whose
//! absolute index is strictly less than `known_received_count` (acknowledged by the peer
//! via `Insert Count Increment` or `Section Acknowledgement` on peer decoder stream `0x03`).
//! Unacknowledged headers are emitted as static/literal on the current stream while their
//! insertions are queued onto server encoder stream `0x02`.

use std::collections::VecDeque;
use std::sync::{Arc, Weak};

use bytes::Bytes;
use rustc_hash::FxHashMap;

use super::{
    QpackStaticMatch, qpack_field, qpack_int, qpack_static_lookup, write_varint, write_varint_fixed,
};

pub(super) const QPACK_DECODER_STREAM_ERROR: u32 = 0x0202;
const MAX_SERVER_DYNAMIC_CAP: usize = 16 * 1024;
const MIN_PEER_DYNAMIC_CAP: u64 = 1024;
pub(super) const MIN_DYNAMIC_HEADERS: usize = 8;
const SHARED_SLOTS: usize = 4;
const MAX_UNACKED_STREAMS: usize = 256;
const MAX_PENDING_ENCODER_BYTES: usize = 32 * 1024;

#[inline]
fn entry_hash(name: &[u8], value: &[u8]) -> u64 {
    use std::hash::Hasher;
    let mut h = rustc_hash::FxHasher::default();
    h.write(name);
    h.write_u8(0xff);
    h.write(value);
    h.finish()
}

struct DynEntry {
    name: Box<[u8]>,
    value: Box<[u8]>,
    hash: u64,
    size: usize,
    abs_index: u64,
}

struct SharedDynamicBlock {
    headers: Weak<http::HeaderMap>,
    krc_snapshot: u64,
    table_gen: u64,
    ric: u64,
    min_ref: u64,
    body_len: usize,
    template: Box<[u8]>,
    date_offset: Option<u16>,
    original_date: [u8; 29],
    applied_date: [u8; 29],
    framed_headers: Bytes,
}

/// Per-stream FIFO of unacknowledged dynamic field sections `(ric, min_ref)`.
/// The common single-section case stays inline without allocating `rest`.
#[derive(Debug, PartialEq, Eq)]
struct StreamRics {
    first: (u64, u64),
    rest: VecDeque<(u64, u64)>,
}

impl StreamRics {
    #[inline]
    fn new(entry: (u64, u64)) -> Self {
        Self {
            first: entry,
            rest: VecDeque::new(),
        }
    }

    #[inline]
    fn push(&mut self, entry: (u64, u64)) {
        self.rest.push_back(entry);
    }

    /// Pop the oldest unacknowledged section (RFC 9204 §4.4.1 Section Ack).
    /// Returns `(popped, is_now_empty)`.
    #[inline]
    fn pop_front(&mut self) -> ((u64, u64), bool) {
        let out = self.first;
        if let Some(next) = self.rest.pop_front() {
            self.first = next;
            (out, false)
        } else {
            (out, true)
        }
    }

    /// Pop the most recently pushed unsent section on rollback.
    /// Returns `true` when the stream has no remaining reservations.
    #[inline]
    fn pop_back_is_empty(&mut self) -> bool {
        if self.rest.pop_back().is_some() {
            false
        } else {
            true
        }
    }

    #[inline]
    fn min_ref(&self) -> u64 {
        let mut floor = self.first.1;
        for &(_, min_ref) in &self.rest {
            floor = floor.min(min_ref);
        }
        floor
    }
}

#[derive(Default)]
pub(super) struct QpackDynamicEncoder {
    peer_max_capacity: u64,
    max_capacity: usize,
    used_bytes: usize,
    capacity_sent: bool,
    insert_count: u64,
    known_received_count: u64,
    dropped_count: u64,
    table_gen: u64,
    entries: VecDeque<DynEntry>,
    /// `entry_hash(name, value) -> abs_index` for zero-allocation O(1) lookup.
    lookup: FxHashMap<u64, u64>,
    /// Unacknowledged dynamic sections per stream ID in FIFO send order.
    stream_rics: FxHashMap<u64, StreamRics>,
    /// Pending QPACK encoder instructions waiting to be flushed onto uni stream `0x02`.
    encoder_out: Vec<u8>,
    encoder_off: usize,
    /// Partial bytes accumulated from peer QPACK decoder stream `0x03`.
    decoder_buf: Vec<u8>,
    shared: [Option<SharedDynamicBlock>; SHARED_SLOTS],
    shared_next: usize,
}

impl QpackDynamicEncoder {
    #[inline]
    pub(super) fn is_enabled(&self) -> bool {
        self.max_capacity >= MIN_PEER_DYNAMIC_CAP as usize
    }

    pub(super) fn configure_peer_capacity(&mut self, peer_cap: u64) {
        if peer_cap < MIN_PEER_DYNAMIC_CAP || self.max_capacity != 0 {
            return;
        }
        self.peer_max_capacity = peer_cap;
        self.max_capacity = (peer_cap as usize).min(MAX_SERVER_DYNAMIC_CAP);
    }

    #[inline]
    fn record_stream_ric(&mut self, stream_id: u64, ric: u64, min_ref: u64) {
        self.stream_rics
            .entry(stream_id)
            .and_modify(|entry| entry.push((ric, min_ref)))
            .or_insert_with(|| StreamRics::new((ric, min_ref)));
    }

    /// Roll back a stream's most recently queued `stream_rics` reservation when 0 bytes
    /// of its HEADERS frame were written to QUIC (e.g. `WriteError::Stopped` / `Blocked`).
    #[inline]
    pub(super) fn rollback_stream_ric(&mut self, stream_id: u64) {
        let remove = self
            .stream_rics
            .get_mut(&stream_id)
            .is_some_and(StreamRics::pop_back_is_empty);
        if remove {
            self.stream_rics.remove(&stream_id);
        }
    }

    #[inline]
    fn lookup_abs_index(&self, name: &[u8], value: &[u8]) -> Option<u64> {
        let h = entry_hash(name, value);
        let &abs_idx = self.lookup.get(&h)?;
        if abs_idx < self.dropped_count {
            return None;
        }
        let offset = (abs_idx - self.dropped_count) as usize;
        let entry = self.entries.get(offset)?;
        if entry.abs_index == abs_idx
            && entry.name.as_ref() == name
            && entry.value.as_ref() == value
        {
            Some(abs_idx)
        } else {
            None
        }
    }

    #[inline]
    pub(super) fn has_pending_encoder_bytes(&self) -> bool {
        self.encoder_off < self.encoder_out.len()
    }

    #[inline]
    pub(super) fn pending_encoder_bytes(&self) -> &[u8] {
        self.encoder_out.get(self.encoder_off..).unwrap_or_default()
    }

    #[cfg(test)]
    #[inline]
    pub(super) fn insert_count(&self) -> u64 {
        self.insert_count
    }

    #[cfg(test)]
    #[inline]
    pub(super) fn stream_rics_len(&self) -> usize {
        self.stream_rics.len()
    }

    #[cfg(test)]
    #[inline]
    pub(super) fn dropped_count(&self) -> u64 {
        self.dropped_count
    }

    #[inline]
    pub(super) fn advance_encoder_bytes(&mut self, n: usize) {
        self.encoder_off = self
            .encoder_off
            .saturating_add(n)
            .min(self.encoder_out.len());
        if self.encoder_off == self.encoder_out.len() {
            self.encoder_out.clear();
            self.encoder_off = 0;
            if self.encoder_out.capacity() > 16 * 1024 {
                self.encoder_out.shrink_to(4096);
            }
        }
    }

    fn ensure_capacity_instruction(&mut self) {
        if !self.capacity_sent && self.max_capacity > 0 {
            self.capacity_sent = true;
            // RFC 9204 §4.3.1: Set Dynamic Table Capacity (001 + 5-bit prefix int)
            qpack_int(
                &mut self.encoder_out,
                0b0010_0000,
                5,
                self.max_capacity as u64,
            );
        }
    }

    /// Consume bytes from the peer's QPACK decoder stream (`0x03`).
    pub(super) fn consume_decoder_bytes(&mut self, input: &[u8]) -> Result<(), u32> {
        if input.is_empty() {
            return Ok(());
        }
        if self.decoder_buf.len().saturating_add(input.len()) > 64 * 1024 {
            return Err(QPACK_DECODER_STREAM_ERROR);
        }
        self.decoder_buf.extend_from_slice(input);
        let mut pos = 0usize;
        while pos < self.decoder_buf.len() {
            let Some(&first) = self.decoder_buf.get(pos) else {
                break;
            };
            let start = pos;
            if first & 0x80 != 0 {
                // RFC 9204 §4.4.1: Section Acknowledgement (1 + 7-bit stream_id)
                let Some(stream_id) = read_prefixed_int(&self.decoder_buf, &mut pos, 7)? else {
                    pos = start;
                    break;
                };
                let acked = match self.stream_rics.get_mut(&stream_id) {
                    Some(entry) => {
                        let ((ric, _min_ref), empty) = entry.pop_front();
                        if empty {
                            self.stream_rics.remove(&stream_id);
                        }
                        Some(ric)
                    }
                    None => None,
                };
                if let Some(ric) = acked {
                    if ric > self.known_received_count {
                        self.known_received_count = ric;
                    }
                } else {
                    return Err(QPACK_DECODER_STREAM_ERROR);
                }
            } else if first & 0x40 != 0 {
                // RFC 9204 §4.4.2: Stream Cancellation (01 + 6-bit stream_id)
                let Some(stream_id) = read_prefixed_int(&self.decoder_buf, &mut pos, 6)? else {
                    pos = start;
                    break;
                };
                self.stream_rics.remove(&stream_id);
            } else {
                // RFC 9204 §4.4.3: Insert Count Increment (00 + 6-bit increment)
                let Some(inc) = read_prefixed_int(&self.decoder_buf, &mut pos, 6)? else {
                    pos = start;
                    break;
                };
                if inc == 0 {
                    return Err(QPACK_DECODER_STREAM_ERROR);
                }
                let next_krc = self
                    .known_received_count
                    .checked_add(inc)
                    .ok_or(QPACK_DECODER_STREAM_ERROR)?;
                if next_krc > self.insert_count {
                    return Err(QPACK_DECODER_STREAM_ERROR);
                }
                self.known_received_count = next_krc;
            }
        }
        if pos > 0 {
            self.decoder_buf.drain(..pos);
        }
        Ok(())
    }

    fn should_insert(name: &str, value: &[u8], max_cap: usize) -> bool {
        if matches!(
            name,
            "set-cookie"
                | "cookie"
                | "authorization"
                | "proxy-authorization"
                | "date"
                | "age"
                | "content-length"
                | "etag"
        ) {
            return false;
        }
        let entry_size = name.len().saturating_add(value.len()).saturating_add(32);
        entry_size <= max_cap / 2
    }

    fn try_insert(&mut self, name: &str, value: &[u8], protected_floor: u64) {
        if self.pending_encoder_bytes().len() >= MAX_PENDING_ENCODER_BYTES {
            return;
        }
        let entry_size = name.len().saturating_add(value.len()).saturating_add(32);
        if entry_size > self.max_capacity {
            return;
        }
        // Only evict entries strictly below `protected_floor` (already acknowledged by
        // the peer and not referenced by any in-flight stream or the current block).
        if self.used_bytes.saturating_add(entry_size) > self.max_capacity {
            while self.used_bytes.saturating_add(entry_size) > self.max_capacity {
                let Some(front) = self.entries.front() else {
                    break;
                };
                if front.abs_index >= protected_floor {
                    break;
                }
                let Some(evicted) = self.entries.pop_front() else {
                    break;
                };
                self.used_bytes = self.used_bytes.saturating_sub(evicted.size);
                self.dropped_count = evicted.abs_index + 1;
                if self.lookup.get(&evicted.hash).copied() == Some(evicted.abs_index) {
                    self.lookup.remove(&evicted.hash);
                }
                self.table_gen = self.table_gen.wrapping_add(1);
            }
            if self.used_bytes.saturating_add(entry_size) > self.max_capacity {
                return;
            }
        }
        self.ensure_capacity_instruction();
        match qpack_static_lookup(name, value) {
            QpackStaticMatch::Exact(_) => return,
            QpackStaticMatch::NameOnly(static_name_idx) => {
                // RFC 9204 §4.3.2: Insert With Name Reference (1 T=1 + 6-bit static idx)
                qpack_int(
                    &mut self.encoder_out,
                    0b1100_0000,
                    6,
                    static_name_idx as u64,
                );
                qpack_str_with_prefix(&mut self.encoder_out, 0x00, 7, value);
            }
            QpackStaticMatch::None => {
                // RFC 9204 §4.3.3: Insert With Literal Name (01 H + 5-bit name len)
                qpack_str_with_prefix(&mut self.encoder_out, 0b0100_0000, 5, name.as_bytes());
                qpack_str_with_prefix(&mut self.encoder_out, 0x00, 7, value);
            }
        }
        let abs_index = self.insert_count;
        self.insert_count += 1;
        let hash = entry_hash(name.as_bytes(), value);
        let name_box: Box<[u8]> = name.as_bytes().into();
        let val_box: Box<[u8]> = value.into();
        self.lookup.insert(hash, abs_index);
        self.entries.push_back(DynEntry {
            name: name_box,
            value: val_box,
            hash,
            size: entry_size,
            abs_index,
        });
        self.used_bytes += entry_size;
    }

    /// Encode (or replay from the 4-slot per-connection cache) a status-200 H3
    /// `HEADERS` frame for `shared_headers` using acknowledged dynamic entries.
    /// When `body_len > 0`, appends the `DATA` frame varint header directly into
    /// the cached `Bytes` so callers avoid a per-hit `Bytes::copy_from_slice`.
    pub(super) fn encode_shared_200_with_body_len(
        &mut self,
        stream_id: u64,
        shared_headers: &Arc<http::HeaderMap>,
        body_len: usize,
    ) -> Bytes {
        self.encode_shared_200_with_body_len_and_date(stream_id, shared_headers, body_len, None)
    }

    pub(super) fn encode_shared_200_with_body_len_and_date(
        &mut self,
        stream_id: u64,
        shared_headers: &Arc<http::HeaderMap>,
        body_len: usize,
        date_override: Option<&[u8; 29]>,
    ) -> Bytes {
        let can_ref_dynamic = self.stream_rics.len() < MAX_UNACKED_STREAMS;
        let ptr = Arc::as_ptr(shared_headers);
        let krc = self.known_received_count;
        let tgen = self.table_gen;
        if can_ref_dynamic {
            for slot in &mut self.shared {
                if let Some(cached) = slot.as_mut()
                    && cached.krc_snapshot == krc
                    && cached.table_gen == tgen
                    && cached.body_len == body_len
                    && std::ptr::eq(cached.headers.as_ptr(), ptr)
                {
                    if let Some(off) = cached.date_offset {
                        let desired = date_override.unwrap_or(&cached.original_date);
                        if *desired != cached.applied_date {
                            let start = usize::from(off);
                            if let Some(dst) = cached.template.get_mut(start..start + 29) {
                                dst.copy_from_slice(desired);
                                cached.applied_date = *desired;
                                cached.framed_headers = Bytes::copy_from_slice(&cached.template);
                            } else {
                                continue;
                            }
                        }
                    } else if date_override.is_some() {
                        continue;
                    }
                    let (ric, min_ref, out) =
                        (cached.ric, cached.min_ref, cached.framed_headers.clone());
                    if ric > 0 {
                        self.record_stream_ric(stream_id, ric, min_ref);
                    }
                    return out;
                }
            }
        }

        // Pass 1a: find max & min acknowledged dynamic abs_index referenced by this
        // block BEFORE performing any insertions/evictions so `ric` stays exact.
        let mut ric = 0u64;
        let mut min_block_ref = u64::MAX;
        if can_ref_dynamic && krc > self.dropped_count {
            for (name, value) in shared_headers.iter() {
                let n = name.as_str();
                let v = value.as_bytes();
                if matches!(qpack_static_lookup(n, v), QpackStaticMatch::Exact(_)) {
                    continue;
                }
                if let Some(abs_idx) = self.lookup_abs_index(n.as_bytes(), v)
                    && abs_idx < krc
                {
                    ric = ric.max(abs_idx + 1);
                    min_block_ref = min_block_ref.min(abs_idx);
                }
            }
        }

        // Pass 1b: insert unindexed headers without evicting any entry needed by
        // this block, any in-flight unacknowledged stream, or unacknowledged inserts.
        if self.pending_encoder_bytes().len() < MAX_PENDING_ENCODER_BYTES {
            let mut protected_floor = self.known_received_count.min(min_block_ref);
            for refs in self.stream_rics.values() {
                protected_floor = protected_floor.min(refs.min_ref());
            }
            for (name, value) in shared_headers.iter() {
                let n = name.as_str();
                let v = value.as_bytes();
                if matches!(qpack_static_lookup(n, v), QpackStaticMatch::Exact(_)) {
                    continue;
                }
                if self.lookup_abs_index(n.as_bytes(), v).is_none()
                    && Self::should_insert(n, v, self.max_capacity)
                {
                    self.try_insert(n, v, protected_floor);
                }
            }
        }

        // Pass 2: encode QPACK field section with Encoded RIC + Delta Base = 0
        // directly into one framed buffer (reserving a 9-byte prefix slot so
        // HEADERS type + QUIC varint length are patched in place without a
        // second Vec allocation or copy).
        const PREFIX_RESERVE: usize = 9;
        let mut buf = Vec::with_capacity(shared_headers.len() * 12 + 48 + PREFIX_RESERVE);
        buf.resize(PREFIX_RESERVE, 0);
        if ric == 0 {
            buf.push(0x00);
            buf.push(0x00);
        } else {
            // RFC 9204 §3.2.1 & §4.5.1.1: MaxEntries uses the PEER's advertised
            // SETTINGS_QPACK_MAX_TABLE_CAPACITY, NOT the encoder's clamped cap.
            let max_entries = (self.peer_max_capacity / 32).max(1);
            let encoded_ric = (ric % (2 * max_entries)) + 1;
            qpack_int(&mut buf, 0x00, 8, encoded_ric);
            // Delta Base = 0, Sign = 0 => Base = RIC
            buf.push(0x00);
        }
        // `:status: 200` is static index 25 (1 T=1 + 6-bit 25 = 0xd9).
        buf.push(0xc0 | 25);
        let mut date_pos_in_buf: Option<usize> = None;
        let mut dup_date = false;
        let mut original_date = [0u8; 29];
        let mut applied_date = [0u8; 29];
        for (name, value) in shared_headers.iter() {
            let n = name.as_str();
            let v = value.as_bytes();
            if name == http::header::DATE {
                let emit_v = if date_pos_in_buf.is_none() && !dup_date {
                    date_override.map_or(v, <[u8; 29]>::as_slice)
                } else {
                    v
                };
                qpack_field(&mut buf, n, emit_v);
                if date_pos_in_buf.is_none() && !dup_date && v.len() == 29 && emit_v.len() == 29 {
                    let pos = buf.len().saturating_sub(29);
                    if buf.get(pos..buf.len()) == Some(emit_v) {
                        date_pos_in_buf = Some(pos);
                        original_date.copy_from_slice(v);
                        applied_date.copy_from_slice(emit_v);
                    }
                } else {
                    dup_date = true;
                    date_pos_in_buf = None;
                }
                continue;
            }
            if matches!(qpack_static_lookup(n, v), QpackStaticMatch::Exact(_)) {
                qpack_field(&mut buf, n, v);
                continue;
            }
            if ric > 0
                && let Some(abs_idx) = self.lookup_abs_index(n.as_bytes(), v)
                && abs_idx < ric
            {
                // RFC 9204 §4.5.2: Indexed Field Line, dynamic (1 T=0 + 6-bit rel_idx)
                let rel_idx = ric - abs_idx - 1;
                qpack_int(&mut buf, 0b1000_0000, 6, rel_idx);
            } else {
                qpack_field(&mut buf, n, v);
            }
        }
        let field_len = buf.len() - PREFIX_RESERVE;
        let mut hdr = [0u8; 16];
        let mut hlen = 0usize;
        write_varint_fixed(&mut hdr, &mut hlen, 0x01); // HEADERS frame type
        write_varint_fixed(&mut hdr, &mut hlen, field_len as u64);
        let start = PREFIX_RESERVE - hlen;
        if let Some(dst) = buf.get_mut(start..PREFIX_RESERVE)
            && let Some(src) = hdr.get(..hlen)
        {
            dst.copy_from_slice(src);
        }
        if body_len > 0 {
            write_varint(&mut buf, 0x00); // DATA frame type
            write_varint(&mut buf, body_len as u64);
        }
        let date_offset = date_pos_in_buf
            .and_then(|p| p.checked_sub(start))
            .and_then(|rel| u16::try_from(rel).ok());
        let template_opt: Option<Box<[u8]>> = if ric > 0 {
            buf.get(start..).map(Box::from)
        } else {
            None
        };
        let framed_headers = Bytes::from(buf).slice(start..);

        if ric > 0 {
            self.record_stream_ric(stream_id, ric, min_block_ref);
            let post_tgen = self.table_gen;
            let idx = self.shared_next % SHARED_SLOTS;
            self.shared_next = self.shared_next.wrapping_add(1);
            if let Some(slot) = self.shared.get_mut(idx)
                && let Some(template) = template_opt
            {
                let verified_offset = date_offset.filter(|&off| {
                    template.get(usize::from(off)..usize::from(off) + 29) == Some(&applied_date[..])
                });
                *slot = Some(SharedDynamicBlock {
                    headers: Arc::downgrade(shared_headers),
                    krc_snapshot: krc,
                    table_gen: post_tgen,
                    ric,
                    min_ref: min_block_ref,
                    body_len,
                    template,
                    date_offset: verified_offset,
                    original_date,
                    applied_date,
                    framed_headers: framed_headers.clone(),
                });
            }
        }
        framed_headers
    }

    /// Encode a non-shared (or non-200) H3 `HEADERS` frame using acknowledged
    /// dynamic entries, inserting eligible unindexed headers for subsequent streams.
    pub(super) fn encode_response(
        &mut self,
        stream_id: u64,
        status: http::StatusCode,
        headers: &http::HeaderMap,
    ) -> Bytes {
        let can_ref_dynamic = self.stream_rics.len() < MAX_UNACKED_STREAMS;
        let krc = self.known_received_count;

        let mut ric = 0u64;
        let mut min_block_ref = u64::MAX;
        if can_ref_dynamic && krc > self.dropped_count {
            for (name, value) in headers.iter() {
                let n = name.as_str();
                let v = value.as_bytes();
                if matches!(qpack_static_lookup(n, v), QpackStaticMatch::Exact(_)) {
                    continue;
                }
                if let Some(abs_idx) = self.lookup_abs_index(n.as_bytes(), v)
                    && abs_idx < krc
                {
                    ric = ric.max(abs_idx + 1);
                    min_block_ref = min_block_ref.min(abs_idx);
                }
            }
        }

        if self.pending_encoder_bytes().len() < MAX_PENDING_ENCODER_BYTES {
            let mut protected_floor = self.known_received_count.min(min_block_ref);
            for refs in self.stream_rics.values() {
                protected_floor = protected_floor.min(refs.min_ref());
            }
            for (name, value) in headers.iter() {
                let n = name.as_str();
                let v = value.as_bytes();
                if !matches!(qpack_static_lookup(n, v), QpackStaticMatch::Exact(_))
                    && self.lookup_abs_index(n.as_bytes(), v).is_none()
                    && Self::should_insert(n, v, self.max_capacity)
                {
                    let _ = self.try_insert(n, v, protected_floor);
                }
            }
        }

        const PREFIX_RESERVE: usize = 9;
        let mut buf = Vec::with_capacity(headers.len() * 14 + 32 + PREFIX_RESERVE);
        buf.resize(PREFIX_RESERVE, 0);
        let encoded_ric = if ric == 0 {
            0
        } else {
            let max_entries = (self.peer_max_capacity / 32).max(1);
            (ric % (2 * max_entries)) + 1
        };
        qpack_int(&mut buf, 0x00, 8, encoded_ric);
        qpack_int(&mut buf, 0x00, 7, 0);

        qpack_field(&mut buf, ":status", status.as_str().as_bytes());
        for (name, value) in headers.iter() {
            let n = name.as_str();
            let v = value.as_bytes();
            if matches!(qpack_static_lookup(n, v), QpackStaticMatch::Exact(_)) {
                qpack_field(&mut buf, n, v);
                continue;
            }
            if ric > 0
                && let Some(abs_idx) = self.lookup_abs_index(n.as_bytes(), v)
                && abs_idx < ric
            {
                let rel_idx = ric - 1 - abs_idx;
                qpack_int(&mut buf, 0x80, 6, rel_idx);
                continue;
            }
            qpack_field(&mut buf, n, v);
        }

        let field_len = buf.len() - PREFIX_RESERVE;
        let mut hdr = [0u8; 16];
        let mut hlen = 0usize;
        write_varint_fixed(&mut hdr, &mut hlen, 0x01);
        write_varint_fixed(&mut hdr, &mut hlen, field_len as u64);
        let start = PREFIX_RESERVE - hlen;
        if let Some(dst) = buf.get_mut(start..PREFIX_RESERVE)
            && let Some(src) = hdr.get(..hlen)
        {
            dst.copy_from_slice(src);
        }
        let framed_headers = Bytes::from(buf).slice(start..);

        if ric > 0 {
            self.record_stream_ric(stream_id, ric, min_block_ref);
        }
        framed_headers
    }

    #[cfg(test)]
    pub(super) fn encode_shared_200(
        &mut self,
        stream_id: u64,
        shared_headers: &Arc<http::HeaderMap>,
    ) -> Bytes {
        self.encode_shared_200_with_body_len(stream_id, shared_headers, 0)
    }
}

fn qpack_str_with_prefix(out: &mut Vec<u8>, first_mask: u8, prefix_bits: u8, data: &[u8]) {
    let hlen = hj_h2::hpack::huffman::encoded_len(data);
    if hlen < data.len() {
        qpack_int(
            out,
            first_mask | (1u8 << prefix_bits),
            u32::from(prefix_bits),
            hlen as u64,
        );
        hj_h2::hpack::huffman::encode_sized(out, data, hlen);
    } else {
        qpack_int(out, first_mask, u32::from(prefix_bits), data.len() as u64);
        out.extend_from_slice(data);
    }
}

fn read_prefixed_int(buf: &[u8], pos: &mut usize, prefix_bits: u32) -> Result<Option<u64>, u32> {
    let Some(&first) = buf.get(*pos) else {
        return Ok(None);
    };
    *pos += 1;
    let max = (1u64 << prefix_bits) - 1;
    let mut val = (first as u64) & max;
    if val < max {
        return Ok(Some(val));
    }
    let mut m = 0u32;
    loop {
        let Some(&b) = buf.get(*pos) else {
            return Ok(None);
        };
        *pos += 1;
        val = val
            .checked_add(((b & 0x7f) as u64) << m)
            .ok_or(QPACK_DECODER_STREAM_ERROR)?;
        if b & 0x80 == 0 {
            return Ok(Some(val));
        }
        m += 7;
        if m > 62 {
            return Err(QPACK_DECODER_STREAM_ERROR);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn non_blocking_dynamic_encoder_compresses_after_krc_ack() {
        let mut enc = QpackDynamicEncoder::default();
        enc.configure_peer_capacity(4096);
        assert!(enc.is_enabled());

        let mut map = http::HeaderMap::new();
        for i in 0..16 {
            let name =
                http::header::HeaderName::from_bytes(format!("x-custom-{i}").as_bytes()).unwrap();
            let val = http::header::HeaderValue::from_str(&format!(
                "repeated-header-payload-value-for-testing-{i:04}"
            ))
            .unwrap();
            map.insert(name, val);
        }
        let shared = Arc::new(map);

        // Stream 0: krc == 0 -> non-blocking literal encoding + queues encoder inserts.
        let frame0 = enc.encode_shared_200(0, &shared);
        assert!(enc.has_pending_encoder_bytes());
        assert_eq!(enc.insert_count, 16);
        assert_eq!(enc.known_received_count, 0);

        // Peer acknowledges all 16 insertions via Insert Count Increment (00 + 16).
        enc.consume_decoder_bytes(&[16u8]).unwrap();
        assert_eq!(enc.known_received_count, 16);

        // Stream 4: all 16 custom headers now encode as 1-byte dynamic references.
        let frame4 = enc.encode_shared_200(4, &shared);
        assert!(
            frame4.len() * 4 < frame0.len(),
            "dynamic frame ({} B) should be >4x smaller than literal frame ({} B)",
            frame4.len(),
            frame0.len()
        );
        // Peer sends Section Acknowledgement for stream 4 (1 + 4 = 0x84).
        enc.consume_decoder_bytes(&[0x80 | 4]).unwrap();
        assert!(enc.stream_rics.is_empty());

        // Stream 8 hits the 4-slot shared cache in O(1).
        let frame8 = enc.encode_shared_200(8, &shared);
        assert_eq!(frame8, frame4);
    }

    #[test]
    fn decoder_stream_rejects_zero_or_overflowing_increment() {
        let mut enc = QpackDynamicEncoder::default();
        enc.configure_peer_capacity(4096);
        assert_eq!(
            enc.consume_decoder_bytes(&[0x00]),
            Err(QPACK_DECODER_STREAM_ERROR)
        );
        assert_eq!(
            enc.consume_decoder_bytes(&[0x01]),
            Err(QPACK_DECODER_STREAM_ERROR)
        );
        // Unknown Section Acknowledgement for stream 0 -> error.
        assert_eq!(
            enc.consume_decoder_bytes(&[0x80]),
            Err(QPACK_DECODER_STREAM_ERROR)
        );
    }

    #[test]
    fn encoded_ric_uses_peer_max_capacity_not_clamped_server_cap() {
        // RFC 9204 §4.5.1.1: peer advertises 65536 (MaxEntries = 2048, 2*MaxEntries = 4096),
        // server clamps active table to 16384 (2*MaxEntries = 1024). Once insert_count > 1024,
        // EncodedRIC MUST still be computed mod 4096, not mod 1024.
        let mut enc = QpackDynamicEncoder::default();
        enc.configure_peer_capacity(65_536);
        assert_eq!(enc.peer_max_capacity, 65_536);
        assert_eq!(enc.max_capacity, MAX_SERVER_DYNAMIC_CAP);

        // Simulate 1025 acknowledged entries by advancing insert_count/krc and
        // inserting one fresh entry at abs_index = 1024 (ric = 1025).
        enc.insert_count = 1024;
        enc.dropped_count = 1024;
        enc.known_received_count = 1024;
        let mut map = http::HeaderMap::new();
        map.insert("x-wrap-test", http::HeaderValue::from_static("wrap-value"));
        let shared = Arc::new(map);
        let _ = enc.encode_shared_200(0, &shared);
        enc.advance_encoder_bytes(enc.pending_encoder_bytes().len());
        enc.consume_decoder_bytes(&[0x01]).unwrap(); // krc = 1025
        let frame = enc.encode_shared_200(4, &shared);
        // Frame: [0x01, len_varint, EncodedRIC...]
        // Expected EncodedRIC = (1025 % 4096) + 1 = 1026 -> 8-bit prefix int: 0xff, (1026-255)=771 => 0x83, 0x06.
        let payload_start = if frame[1] < 64 { 2 } else { 3 };
        let mut pos = payload_start;
        let encoded_ric = read_prefixed_int(&frame, &mut pos, 8).unwrap().unwrap();
        assert_eq!(encoded_ric, 1026);
    }

    #[test]
    fn intra_block_eviction_never_drops_referenced_entry() {
        // Minimal enabled table capacity (1024 B) where newly inserted headers in
        // the SAME response exceed table capacity. Pass 1b MUST NOT evict the
        // earlier acknowledged entry referenced by Pass 1a in the same block.
        let mut enc = QpackDynamicEncoder::default();
        enc.configure_peer_capacity(1024);

        let mut seed = http::HeaderMap::new();
        seed.insert(
            "x-keep-one",
            http::HeaderValue::from_static("alpha-value-0001"),
        );
        let seed_arc = Arc::new(seed);
        let _ = enc.encode_shared_200(0, &seed_arc);
        enc.advance_encoder_bytes(enc.pending_encoder_bytes().len());
        enc.consume_decoder_bytes(&[0x01]).unwrap(); // krc = 1 (abs_index 0 acknowledged)

        // Now encode a response containing BOTH the acknowledged entry AND 5 ~250 B
        // new entries (> 1024 B total) that would otherwise force eviction of abs_index 0.
        let mut mixed = http::HeaderMap::new();
        mixed.insert(
            "x-keep-one",
            http::HeaderValue::from_static("alpha-value-0001"),
        );
        for i in 0..5 {
            let name =
                http::header::HeaderName::from_bytes(format!("x-overflow-{i}").as_bytes()).unwrap();
            let val = http::HeaderValue::from_str(&"x".repeat(220)).unwrap();
            mixed.insert(name, val);
        }
        let mixed_arc = Arc::new(mixed);
        let frame = enc.encode_shared_200(4, &mixed_arc);

        // abs_index 0 must still be live in the table (not evicted mid-block).
        assert_eq!(enc.dropped_count, 0);
        assert!(
            enc.lookup_abs_index(b"x-keep-one", b"alpha-value-0001")
                .is_some()
        );
        // Stream 4 recorded RIC = 1 and min_ref = 0.
        assert_eq!(enc.stream_rics.get(&4), Some(&StreamRics::new((1, 0))));
        assert!(!frame.is_empty());
    }

    #[test]
    fn multiple_dynamic_sections_on_one_stream_ack_in_fifo_and_rollback_lifo() {
        let mut enc = QpackDynamicEncoder::default();
        enc.configure_peer_capacity(4096);

        let mut h1 = http::HeaderMap::new();
        h1.insert("x-first", http::HeaderValue::from_static("alpha-value"));
        let h1 = Arc::new(h1);
        let _ = enc.encode_shared_200(0, &h1);
        enc.advance_encoder_bytes(enc.pending_encoder_bytes().len());
        enc.consume_decoder_bytes(&[0x01]).unwrap(); // krc = 1

        let mut h2 = http::HeaderMap::new();
        h2.insert("x-second", http::HeaderValue::from_static("beta-value"));
        let h2 = Arc::new(h2);
        let _ = enc.encode_shared_200(4, &h2);
        enc.advance_encoder_bytes(enc.pending_encoder_bytes().len());
        enc.consume_decoder_bytes(&[0x01]).unwrap(); // krc = 2

        // Emit two dynamic sections on stream 8 (e.g. interim + final), plus a third unsent one rolled back.
        let _ = enc.encode_shared_200(8, &h1); // ric = 1
        let _ = enc.encode_shared_200(8, &h2); // ric = 2
        let _ = enc.encode_shared_200(8, &h2); // ric = 2 (unsent)
        enc.rollback_stream_ric(8);

        // Two Section Acknowledgements for stream 8 must both succeed in FIFO order.
        enc.consume_decoder_bytes(&[0x80 | 8]).unwrap();
        assert!(enc.stream_rics.contains_key(&8));
        enc.consume_decoder_bytes(&[0x80 | 8]).unwrap();
        assert!(!enc.stream_rics.contains_key(&8));
        // Third ack has no remaining section -> decoder stream error.
        assert_eq!(
            enc.consume_decoder_bytes(&[0x80 | 8]),
            Err(QPACK_DECODER_STREAM_ERROR)
        );
    }
}
