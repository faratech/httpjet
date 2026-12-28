//! HPACK (RFC 7541) codec for httpjet's native h2 stack — zero-allocation encode into a caller buffer.
//!
//! The [`Encoder`] writes header fields directly into a caller-supplied buffer with
//! no per-call heap allocation: a header whose `(name, value)` is in the static table
//! (e.g. `:status: 200`) becomes a single indexed byte; a known name (e.g. `etag`,
//! `content-type`) becomes an indexed-name literal; everything else a literal with a
//! literal name. The static table is pre-tuned to httpjet's actual response headers
//! (see [`static_table`]), so a typical static/cached response encodes to a few bytes.
//!
//! The [`Decoder`] parses a peer's header block (indexed, literal with/without/never
//! indexing, dynamic-table size updates) maintaining the dynamic table per RFC 7541.
//!
//! String literals use Huffman (§5.2) whenever it is strictly smaller than the raw
//! octets, on both encode and decode. Values are treated as raw octet strings
//! end-to-end (HPACK strings are not text): the decoder's dynamic table and
//! [`Decoder::decode_octets`] are byte-based, so obs-text (0x80-0xFF) in a field never
//! desyncs the table or fails the connection.

#![forbid(unsafe_op_in_unsafe_fn)]

use std::collections::VecDeque;
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
use std::sync::{Arc, Weak};

use rustc_hash::FxHashMap;

pub mod huffman; // QPACK (RFC 9204) reuses the RFC 7541 Huffman table — exposed for hj-http3/uring
mod integer;
pub(crate) mod static_table;

/// HPACK decode error.
#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    /// Truncated input / malformed varint.
    Truncated,
    /// An index referenced an entry outside the static+dynamic table.
    BadIndex,
    /// A string literal was not valid Huffman (EOS/padding errors). From the `str`-based
    /// [`Decoder::decode`] wrapper only, also a field that was not UTF-8 — reported after
    /// the whole block was consumed, so the dynamic table stays in sync.
    BadString,
    /// A dynamic table size update was illegal: either it exceeded the protocol limit
    /// (SETTINGS_HEADER_TABLE_SIZE, RFC 7541 §6.3) or it did not appear at the very start
    /// of the header block (§4.2). Both are HPACK decoding errors → COMPRESSION_ERROR.
    InvalidSizeUpdate,
    /// The decoded header list exceeded `SETTINGS_MAX_HEADER_LIST_SIZE` (RFC 7540 §6.5.2),
    /// accounted per field as `name.len() + value.len() + 32` (RFC 7541 §4.1). This is the
    /// "HTTP/2 Bomb" guard: a block of near-empty indexed entries amplifies 1 wire byte into
    /// a full header field, so the wire-size cap never fires — this trips on the decoded size
    /// instead. The block is still decoded to the end with emission suppressed past the cap,
    /// so the connection-scoped dynamic table stays in sync and the caller can refuse just
    /// the one stream (a decode error proper stays connection-fatal).
    HeaderListTooLarge,
}

// ── String literals (RFC 7541 §5.2) ──────────────────────────────────────────

fn encode_string(out: &mut Vec<u8>, s: &str) {
    encode_string_bytes(out, s.as_bytes())
}

/// Shortest string literal [`LONG_LITERALS`] remembers: anything longer is never put
/// in the dynamic table (see `Encoder::indexable`), so it is re-encoded on every message.
const LONG_LITERAL_MIN: usize = 257;
const LONG_LITERAL_SLOTS: usize = 8;

std::thread_local! {
    /// The encoded form (length prefix included) of the last few long string literals
    /// this thread emitted, keyed by their raw octets. A page's preload `Link` set runs to
    /// kilobytes, repeats verbatim on every response of that template (and again in its
    /// 103), and Huffman coding it is a serial bit-packing chain; comparing and copying
    /// the remembered encoding costs a small fraction of that.
    static LONG_LITERALS: std::cell::RefCell<(usize, Vec<(Box<[u8]>, Box<[u8]>)>)> =
        const { std::cell::RefCell::new((0, Vec::new())) };
}

fn encode_string_bytes(out: &mut Vec<u8>, raw: &[u8]) {
    if raw.len() < LONG_LITERAL_MIN {
        return encode_string_literal(out, raw);
    }
    LONG_LITERALS.with(|memo| {
        let Ok(mut memo) = memo.try_borrow_mut() else {
            return encode_string_literal(out, raw);
        };
        if let Some((_, encoded)) = memo.1.iter().find(|(key, _)| key.as_ref() == raw) {
            out.extend_from_slice(encoded);
            return;
        }
        let start = out.len();
        encode_string_literal(out, raw);
        let Some(encoded) = out.get(start..) else {
            return;
        };
        let entry = (Box::from(raw), Box::from(encoded));
        let (next, slots) = &mut *memo;
        if let Some(slot) = slots.get_mut(*next) {
            *slot = entry;
        } else {
            slots.push(entry);
        }
        *next = (*next + 1) % LONG_LITERAL_SLOTS;
    })
}

/// Header values [`LONG_LITERALS`] must not keep: credentials and session cookies are
/// secrets, and differ per message anyway.
fn value_is_secret(name: &str) -> bool {
    matches!(
        name,
        "authorization" | "cookie" | "proxy-authorization" | "set-cookie"
    )
}

fn encode_string_literal(out: &mut Vec<u8>, raw: &[u8]) {
    // Huffman-encode when it is strictly smaller than the raw literal (what
    // compliant encoders do); otherwise emit the raw bytes. The H bit is the top bit
    // of the 7-bit length prefix.
    let hlen = huffman::encoded_len(raw);
    if hlen < raw.len() {
        integer::encode(out, hlen as u64, 7, 0x80); // H=1
        huffman::encode_sized(out, raw, hlen);
    } else {
        integer::encode(out, raw.len() as u64, 7, 0x00); // H=0
        out.extend_from_slice(raw);
    }
}

// HTTP-date is 29 octets and is deliberately never inserted into HPACK's
// dynamic table. Its literal bytes repeat across responses and connections
// during a clock second. Remember only the string literal, which has no table
// indices or protocol state. Fixed arrays avoid retaining a large allocation
// through a small HeaderValue/Bytes slice.
const HTTP_DATE_BYTES: usize = 29;
const DATE_LITERAL_BYTES: usize = HTTP_DATE_BYTES + 1;
struct DateLiteral {
    raw: [u8; HTTP_DATE_BYTES],
    encoded: [u8; DATE_LITERAL_BYTES],
    len: usize,
}

std::thread_local! {
    static DATE_LITERAL: std::cell::RefCell<Option<DateLiteral>> =
        const { std::cell::RefCell::new(None) };
}

fn encode_date_literal(out: &mut Vec<u8>, raw: &[u8]) {
    if raw.len() != HTTP_DATE_BYTES {
        return encode_string_bytes(out, raw);
    }
    DATE_LITERAL.with(|memo| {
        let Ok(mut memo) = memo.try_borrow_mut() else {
            return encode_string_literal(out, raw);
        };
        if let Some(entry) = memo.as_ref()
            && entry.raw == raw
            && let Some(encoded) = entry.encoded.get(..entry.len)
        {
            out.extend_from_slice(encoded);
            return;
        }
        let start = out.len();
        encode_string_literal(out, raw);
        let Some(encoded) = out.get(start..) else {
            return;
        };
        // The ordinary writer chooses Huffman only when shorter. A 29-byte
        // raw value has a one-byte length prefix, so 30 bytes is the maximum.
        if encoded.len() > DATE_LITERAL_BYTES {
            return;
        }
        let mut entry = DateLiteral {
            raw: [0; HTTP_DATE_BYTES],
            encoded: [0; DATE_LITERAL_BYTES],
            len: encoded.len(),
        };
        entry.raw.copy_from_slice(raw);
        let Some(destination) = entry.encoded.get_mut(..encoded.len()) else {
            return;
        };
        destination.copy_from_slice(encoded);
        *memo = Some(entry);
    });
}

/// Borrow uncompressed wire bytes or decode a Huffman literal into reusable
/// scratch space. The incremental-indexing case stores its own copy.
fn decode_string_into<'s>(
    buf: &'s [u8],
    pos: &mut usize,
    scratch: &'s mut Vec<u8>,
) -> Result<&'s [u8], Error> {
    let huff = buf.get(*pos).ok_or(Error::Truncated)? & 0x80 != 0;
    let len = integer::decode(buf, pos, 7).ok_or(Error::Truncated)? as usize;
    let end = pos.checked_add(len).ok_or(Error::Truncated)?;
    let bytes = buf.get(*pos..end).ok_or(Error::Truncated)?;
    *pos = end;
    if huff {
        huffman::decode_into(scratch, bytes).ok_or(Error::BadString)?;
        Ok(scratch)
    } else {
        Ok(bytes)
    }
}

std::thread_local! {
    /// Reused (name, value) scratch for decoding TRANSIENT (literal-without/never-indexing) header
    /// fields — the decode loop emits straight from these instead of allocating a `String` per
    /// Huffman field. A decoded value is consumed by the `emit` closure (copied into the
    /// HeaderName/HeaderValue) before the next field reuses the buffer; decode is not re-entrant.
    static DECODE_SCRATCH: std::cell::RefCell<(Vec<u8>, Vec<u8>)> =
        std::cell::RefCell::new((Vec::new(), Vec::new()));
}

// ── Encoder ──────────────────────────────────────────────────────────────────

const ENTRY_OVERHEAD: usize = 32; // RFC 7541 §4.1
const STATIC_LEN: usize = 61; // static_table::TABLE.len()

/// Inline 1-element list for `Encoder::name_index` so unique header names never
/// heap-allocate a `Vec<u64>` when inserted into the HPACK dynamic table.
enum SeqList {
    One(u64),
    Many(Vec<u64>),
    Indexed(Box<ValueIndex>),
}

// Most names occur once. For a name with many values, keep a hint to
// the newest live sequence for each fingerprint. No header bytes are
// duplicated and every match still requires exact octet equality.
struct ValueIndex {
    latest: u64,
    live: usize,
    newest: FxHashMap<u64, u64>,
}

impl ValueIndex {
    const THRESHOLD: usize = 33;

    fn enabled() -> bool {
        static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        *ON.get_or_init(|| std::env::var_os("HJ_H2_FIELD_INDEX").is_none_or(|v| v != "0"))
    }

    #[inline]
    fn key(value: &[u8]) -> u64 {
        use std::hash::Hasher;
        let mut hash = rustc_hash::FxHasher::default();
        hash.write(value);
        hash.finish()
    }
}

impl SeqList {
    #[cfg(test)]
    fn len(&self) -> usize {
        match self {
            SeqList::One(_) => 1,
            SeqList::Many(v) => v.len(),
            SeqList::Indexed(index) => index.live,
        }
    }

    #[inline]
    fn newest(&self) -> Option<u64> {
        match self {
            SeqList::One(id) => Some(*id),
            SeqList::Many(v) => v.last().copied(),
            SeqList::Indexed(index) => Some(index.latest),
        }
    }

    #[inline]
    fn push(&mut self, seqno: u64, value: &[u8], dynamic: &VecDeque<(Box<str>, Box<[u8]>)>) {
        match self {
            SeqList::One(first) => {
                *self = SeqList::Many(vec![*first, seqno]);
            }
            SeqList::Many(v) => {
                v.push(seqno);
                if v.len() == ValueIndex::THRESHOLD && ValueIndex::enabled() {
                    self.promote(seqno, dynamic);
                }
            }
            SeqList::Indexed(index) => {
                index.live += 1;
                index.latest = seqno;
                index.newest.insert(ValueIndex::key(value), seqno);
            }
        }
    }

    #[cold]
    fn promote(&mut self, newest_seq: u64, dynamic: &VecDeque<(Box<str>, Box<[u8]>)>) {
        let SeqList::Many(ids) = self else { return };
        let Some(&latest) = ids.last() else { return };
        let mut newest = FxHashMap::default();
        newest.reserve(ids.len());
        for &id in ids.iter() {
            let Some((_, v)) = dynamic.get((newest_seq - id) as usize) else {
                return;
            };
            newest.insert(ValueIndex::key(v), id);
        }
        *self = SeqList::Indexed(Box::new(ValueIndex {
            live: ids.len(),
            latest,
            newest,
        }));
    }

    /// Remove `seqno` from the list. Returns `true` if the list is now empty.
    #[inline]
    fn remove(&mut self, seqno: u64, value: &[u8]) -> bool {
        let v = match self {
            SeqList::One(s) => return *s == seqno,
            SeqList::Many(v) => v,
            SeqList::Indexed(index) => {
                // Eviction is oldest first. If this is the newest value
                // for its key, all older duplicates have already gone.
                let key = ValueIndex::key(value);
                if index.newest.get(&key) == Some(&seqno) {
                    index.newest.remove(&key);
                }
                // The newest sequence cannot be evicted before every
                // older entry. Keep only the count and avoid moving a
                // vector of IDs on every insertion into a full table.
                index.live -= 1;
                if index.live == 1 {
                    *self = SeqList::One(index.latest);
                }
                return false;
            }
        };
        if let Some(pos) = v.iter().position(|s| *s == seqno) {
            v.remove(pos);
        }
        if let [only] = v.as_slice() {
            *self = SeqList::One(*only);
            false
        } else {
            v.is_empty()
        }
    }
}

enum DynMatch {
    Exact(usize),
    NameOnly(usize),
    None,
}

/// HPACK encoder with a connection-scoped dynamic table (incremental indexing), like
/// lshpack's history mode: headers that repeat across requests on a connection collapse
/// to a single index byte after their first appearance. Skip oversized values and
/// fields that vary per message, such as `date` and `age`. Resource validators and
/// lengths remain eligible for indexing when the value fits.
pub struct Encoder {
    /// Values are raw octets: HPACK string literals are byte strings (RFC 7541 §5.2),
    /// and `http::HeaderValue` already guarantees no NUL/CR/LF — so the encoder never
    /// needs the per-byte `to_str` text validation a `str` value type would force on
    /// every response header.
    dynamic: VecDeque<(Box<str>, Box<[u8]>)>,
    /// Seqno of each `dynamic` entry, parallel to `dynamic` (front = newest). The
    /// monotonic seqno lets the lookup maps compute an entry's current 1-based index
    /// (`hpack_index`) without rescanning, even though every insert/evict shifts
    /// position-from-front. See [`Self::hpack_index`].
    seqnos: VecDeque<u64>,
    /// Total inserts ever; the next entry's seqno. The front (newest) live entry has
    /// seqno `ins_count - 1`.
    ins_count: u64,
    /// Map each name to its live sequences, oldest first. Heavily reused
    /// names may instead index the newest sequence per value fingerprint.
    /// Compare values in place. The `Box<str>` key borrow-looks-up from `&str`
    /// with no allocation; the per-name list is ~1 entry for distinct-name responses
    /// (the heavy-vhost case). Kept exactly in sync with `dynamic` by eager delete in
    /// [`Self::evict_back`] (so a stale entry can never yield a wrong index → no header
    /// corruption). `find_dynamic`/`find_dynamic_name` are proven equal to the retained
    /// linear oracle by a property test. FxHash: the table holds ~100 entries whose names
    /// come from our own responses, so there is no flooding to defend against.
    name_index: FxHashMap<Box<str>, SeqList>,
    size: usize,
    /// The dynamic-table size currently in effect — kept in lock-step with the peer's
    /// decoder (it only changes when a size-update instruction is actually emitted).
    max_size: usize,
    /// The largest table size this encoder will ever use, regardless of how high the
    /// peer raises SETTINGS_HEADER_TABLE_SIZE — its construction value (4096 default).
    /// Caps growth so a generous peer can't make us hold a huge table.
    preferred_max: usize,
    /// RFC 7541 §4.2: if the peer changes SETTINGS_HEADER_TABLE_SIZE multiple times
    /// between our blocks, we must signal the minimum value seen in that interval before
    /// the final value. `pending_min_size` records that minimum; `pending_size_update`
    /// records the final (most-recent) target. Both are relative to the *currently active*
    /// `max_size` — we only emit a size-update instruction when the target differs from it.
    pending_size_update: Option<usize>,
    /// The minimum table size seen across all `set_peer_max_size` calls since the last
    /// header block was emitted. Must be signaled before `pending_size_update` when it
    /// is below the currently active `max_size` (RFC 7541 §4.2 intermediate-minimum rule).
    pending_min_size: Option<usize>,
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    shared_responses: SharedResponses,
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct TablePosition {
    insertions: u64,
    limit: usize,
    size: usize,
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
struct SharedHeaderBlock {
    status: http::StatusCode,
    headers: Weak<http::HeaderMap>,
    /// Early Hints, if present, precede the final header block.
    hints_len: u16,
    /// Offset of the 29-byte raw ASCII `date` value within `bytes` (including `hints_len`).
    date_offset: Option<u16>,
    original_date: [u8; HTTP_DATE_BYTES],
    applied_date: [u8; HTTP_DATE_BYTES],
    bytes: Vec<u8>,
}

/// All replayable blocks must belong to the same encoder table position.
/// Allocate slots only on demand. Short responses can use more entries
/// within the same 16 × 8 KiB limit on retained wire capacity.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[derive(Default)]
struct SharedResponses {
    position: Option<TablePosition>,
    blocks: VecDeque<SharedHeaderBlock>,
    reserved: usize,
    keep: u8,
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
impl SharedResponses {
    const MAX_BLOCK: usize = 8192;
    const MAX_BYTES: usize = 16 * Self::MAX_BLOCK;

    fn block_limit() -> usize {
        static LIMIT: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
        *LIMIT.get_or_init(|| match std::env::var("HJ_H2_SHORT_HEADERS").as_deref() {
            Ok("32") => 32,
            _ => 64,
        })
    }

    #[inline]
    fn lookup_mut(
        &mut self,
        position: TablePosition,
        status: http::StatusCode,
        headers: &Arc<http::HeaderMap>,
        date_override: Option<&[u8; HTTP_DATE_BYTES]>,
    ) -> Option<(&[u8], &[u8])> {
        if self.position != Some(position) {
            return None;
        }
        // The Weak keeps this address from being reused. Arc::make_mut
        // also dissociates it before the headers can change.
        let ptr = Arc::as_ptr(headers);
        let hit = self
            .blocks
            .iter_mut()
            .rev()
            .find(|b| std::ptr::eq(b.headers.as_ptr(), ptr) && b.status == status)?;
        if let Some(off) = hit.date_offset {
            let desired = date_override.unwrap_or(&hit.original_date);
            if *desired != hit.applied_date {
                let start = usize::from(off);
                let slot = hit.bytes.get_mut(start..start + HTTP_DATE_BYTES)?;
                slot.copy_from_slice(desired);
                hit.applied_date = *desired;
            }
        } else if date_override.is_some() {
            return None;
        }
        hit.bytes.split_at_checked(usize::from(hit.hints_len))
    }

    #[allow(clippy::too_many_arguments)]
    fn remember(
        &mut self,
        position: TablePosition,
        status: http::StatusCode,
        headers: &Arc<http::HeaderMap>,
        hints: &[u8],
        wire: &[u8],
        wire_date_offset: Option<u16>,
        original_date: [u8; HTTP_DATE_BYTES],
        applied_date: [u8; HTTP_DATE_BYTES],
    ) {
        let len = hints.len().saturating_add(wire.len());
        if len > Self::MAX_BLOCK {
            return;
        }
        if self.position != Some(position) {
            self.blocks.clear();
            self.reserved = 0;
            self.keep = 0;
            self.position = Some(position);
        }
        let mut bytes = Vec::new();
        if let Some(old) = self.take_slot(headers, status) {
            self.reserved -= old.bytes.capacity();
            bytes = old.bytes;
        }
        while self.reserved + len > Self::MAX_BYTES {
            let Some(old) = self.blocks.pop_front() else {
                return;
            };
            self.reserved -= old.bytes.capacity();
            bytes = old.bytes;
        }
        // Charge capacity, including slack when reusing a larger allocation.
        bytes.clear();
        // Release an oversized buffer when returning to small blocks.
        // Otherwise 16 former 8 KiB blocks can consume the entire budget
        // even after every payload has been replaced with a few bytes.
        let share = Self::MAX_BYTES / Self::block_limit();
        if bytes.capacity() < len
            || (bytes.capacity() > share && len <= share)
            || self.reserved + bytes.capacity() > Self::MAX_BYTES
        {
            bytes = Vec::with_capacity(len);
        }
        bytes.extend_from_slice(hints);
        bytes.extend_from_slice(wire);
        if bytes.capacity() > Self::MAX_BYTES - self.reserved {
            return;
        }
        self.reserved += bytes.capacity();
        let hints_len = hints.len() as u16;
        let date_offset = wire_date_offset
            .and_then(|off| hints_len.checked_add(off))
            .filter(|&off| usize::from(off) + HTTP_DATE_BYTES <= bytes.len());
        self.blocks.push_back(SharedHeaderBlock {
            status,
            headers: Arc::downgrade(headers),
            hints_len,
            date_offset,
            original_date,
            applied_date,
            bytes,
        });
    }

    // Keep the most recent block available even during a scan. At capacity
    // only one in four new blocks displaces the oldest live entry. Otherwise
    // a walk just beyond capacity misses every response on every pass.
    fn take_slot(
        &mut self,
        headers: &Arc<http::HeaderMap>,
        status: http::StatusCode,
    ) -> Option<SharedHeaderBlock> {
        let ptr = Arc::as_ptr(headers);
        if let Some(i) = self
            .blocks
            .iter()
            .position(|b| std::ptr::eq(b.headers.as_ptr(), ptr) && b.status == status)
        {
            return self.blocks.remove(i);
        }
        let latest = self.blocks.back()?;
        if latest.headers.strong_count() == 0 {
            return self.blocks.pop_back();
        }
        if self.blocks.len() < Self::block_limit() {
            return None;
        }
        if self.keep > 0
            && !std::ptr::eq(latest.headers.as_ptr(), ptr)
            && self.blocks.front()?.headers.strong_count() != 0
        {
            self.keep -= 1;
            self.blocks.pop_back()
        } else {
            self.keep = 3;
            self.blocks.pop_front()
        }
    }
}

impl Default for Encoder {
    fn default() -> Self {
        // 4096 is the HPACK default SETTINGS_HEADER_TABLE_SIZE most peers advertise.
        Encoder {
            dynamic: VecDeque::new(),
            seqnos: VecDeque::new(),
            ins_count: 0,
            name_index: FxHashMap::default(),
            size: 0,
            max_size: 4096,
            preferred_max: 16_384,
            pending_size_update: None,
            pending_min_size: None,
            #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
            shared_responses: SharedResponses::default(),
        }
    }
}

impl Encoder {
    pub fn new() -> Self {
        Self::default()
    }

    // With no queued size update, every insertion advances ins_count and
    // an eviction without an insertion reduces size. Those are the only
    // changes to dynamic indices. Limit is also part of the encoder state.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    pub(crate) fn table_position(&self) -> Option<TablePosition> {
        if self.pending_size_update.is_some() || self.pending_min_size.is_some() {
            return None;
        }
        Some(TablePosition {
            insertions: self.ins_count,
            limit: self.max_size,
            size: self.size,
        })
    }

    #[cfg(all(test, any(target_arch = "x86_64", target_arch = "aarch64")))]
    pub(crate) fn replay_shared_response(
        &mut self,
        headers: &Arc<http::HeaderMap>,
    ) -> Option<&[u8]> {
        self.replay_shared_response_with_status(http::StatusCode::OK, headers)
            .and_then(|(hints, wire)| hints.is_empty().then_some(wire))
    }

    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    pub(crate) fn replay_shared_response_for_status(
        &mut self,
        status: http::StatusCode,
        headers: &Arc<http::HeaderMap>,
    ) -> Option<&[u8]> {
        self.replay_shared_response_with_status(status, headers)
            .and_then(|(hints, wire)| hints.is_empty().then_some(wire))
    }

    /// The remembered 103 Early Hints block (empty when there is none) and final header
    /// block for `headers`, when the dynamic table is where it was when they were encoded.
    #[cfg(all(test, any(target_arch = "x86_64", target_arch = "aarch64")))]
    pub(crate) fn replay_shared_response_with_hints(
        &mut self,
        headers: &Arc<http::HeaderMap>,
    ) -> Option<(&[u8], &[u8])> {
        self.replay_shared_response_with_hints_and_date(headers, None)
    }

    /// Like [`Self::replay_shared_response_with_hints`], optionally patching the 29-byte
    /// non-Huffman ASCII `date` field in place without invalidating the cached entry.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    pub(crate) fn replay_shared_response_with_hints_and_date(
        &mut self,
        headers: &Arc<http::HeaderMap>,
        date_override: Option<&[u8; HTTP_DATE_BYTES]>,
    ) -> Option<(&[u8], &[u8])> {
        let pos = self.table_position()?;
        self.shared_responses
            .lookup_mut(pos, http::StatusCode::OK, headers, date_override)
    }

    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    pub(crate) fn replay_shared_response_with_status(
        &mut self,
        status: http::StatusCode,
        headers: &Arc<http::HeaderMap>,
    ) -> Option<(&[u8], &[u8])> {
        let pos = self.table_position()?;
        self.shared_responses.lookup_mut(pos, status, headers, None)
    }

    #[cfg(all(test, any(target_arch = "x86_64", target_arch = "aarch64")))]
    pub(crate) fn remember_shared_response(
        &mut self,
        headers: &Arc<http::HeaderMap>,
        before: Option<TablePosition>,
        hints: &[u8],
        wire: &[u8],
    ) {
        self.remember_shared_response_with_status(
            http::StatusCode::OK,
            headers,
            before,
            hints,
            wire,
            None,
            [0u8; HTTP_DATE_BYTES],
            [0u8; HTTP_DATE_BYTES],
        );
    }

    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn remember_shared_response_with_status(
        &mut self,
        status: http::StatusCode,
        headers: &Arc<http::HeaderMap>,
        before: Option<TablePosition>,
        hints: &[u8],
        wire: &[u8],
        wire_date_offset: Option<u16>,
        original_date: [u8; HTTP_DATE_BYTES],
        applied_date: [u8; HTTP_DATE_BYTES],
    ) {
        let Some(position) = before else { return };
        if self.table_position() == Some(position) {
            self.shared_responses.remember(
                position,
                status,
                headers,
                hints,
                wire,
                wire_date_offset,
                original_date,
                applied_date,
            );
        }
    }

    fn reset_for_pool(&mut self) {
        self.dynamic.clear();
        self.seqnos.clear();
        self.ins_count = 0;
        self.name_index.clear();
        self.size = 0;
        self.max_size = 4096;
        self.preferred_max = 16_384;
        self.pending_size_update = None;
        self.pending_min_size = None;
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        {
            self.shared_responses.position = None;
            self.shared_responses.blocks.clear();
            self.shared_responses.reserved = 0;
            self.shared_responses.keep = 0;
        }
    }

    /// Apply the peer's advertised SETTINGS_HEADER_TABLE_SIZE (RFC 7541 §6.3, RFC 7540
    /// §6.5.2) — the maximum dynamic-table size the peer's DECODER will maintain. We adopt
    /// `min(preferred, peer_max)` and, if that differs from the size currently in effect,
    /// queue a size-update instruction to lead the next header block; the table is resized
    /// (and any over-cap entries evicted) at emit time in [`Self::encode_header`], so the
    /// encoder and the peer's decoder always evict to the SAME final size and never desync —
    /// even if the peer changes the setting several times before we send a block.
    ///
    /// RFC 7541 §4.2: if the peer changes SETTINGS_HEADER_TABLE_SIZE multiple times between
    /// our blocks and the minimum observed is less than the final target, we must signal the
    /// minimum first (so the peer's decoder evicts to it) then the final. `pending_min_size`
    /// tracks that minimum; it is only relevant when we have a real pending change.
    pub(crate) fn set_peer_max_size(&mut self, peer_max: usize) {
        let target = peer_max.min(self.preferred_max);
        let min = self
            .pending_min_size
            .map_or(target, |prev| prev.min(target));
        if target == self.max_size && min >= target {
            self.pending_size_update = None;
            self.pending_min_size = None;
        } else {
            // A return to the active size after a lower value still needs min-then-final, or
            // the peer's decoder (which did evict to the minimum) desyncs from our table.
            self.pending_min_size = Some(min);
            self.pending_size_update = Some(target);
        }
    }

    /// 1-based HPACK index of a live entry from its insertion seqno. The front
    /// (newest, seqno = `ins_count - 1`) is `STATIC_LEN + 1`; an entry's position
    /// from the front is `ins_count - 1 - seqno` (every newer entry is still live,
    /// since eviction is strictly oldest-first), so the index is exactly what the old
    /// `position()`-from-front scan returned.
    fn hpack_index(&self, seqno: u64) -> usize {
        debug_assert!(seqno < self.ins_count);
        STATIC_LEN + 1 + (self.ins_count - 1 - seqno) as usize
    }

    /// Single-probe dynamic-table lookup: finds an exact `(name, value)` match when
    /// `check_value` is true, and otherwise returns the newest matching `name` entry
    /// from the SAME `name_index` lookup.
    #[inline]
    fn lookup_dynamic(&self, name: &str, value: &[u8], check_value: bool) -> DynMatch {
        let Some(list) = self.name_index.get(name) else {
            return DynMatch::None;
        };
        if check_value {
            let slice = match list {
                SeqList::One(id) => std::slice::from_ref(id),
                SeqList::Many(ids) => ids.as_slice(),
                SeqList::Indexed(index) => {
                    let Some(&id) = index.newest.get(&ValueIndex::key(value)) else {
                        return DynMatch::NameOnly(self.hpack_index(index.latest));
                    };
                    let pos = (self.ins_count - 1 - id) as usize;
                    if let Some((n, v)) = self.dynamic.get(pos)
                        && n.as_ref() == name
                        && v.as_ref() == value
                    {
                        return DynMatch::Exact(self.hpack_index(id));
                    }
                    // A fingerprint conflict needs the original search, in
                    // table order and with a full name and octet comparison.
                    return match self
                        .dynamic
                        .iter()
                        .position(|(n, v)| n.as_ref() == name && v.as_ref() == value)
                    {
                        Some(pos) => DynMatch::Exact(STATIC_LEN + 1 + pos),
                        None => DynMatch::NameOnly(self.hpack_index(index.latest)),
                    };
                }
            };
            // Ascending seqno order, so reverse = newest-first = front-most.
            // Length pre-check + slice equality (SIMD memcmp) avoids per-byte FNV hashing
            // on long multi-value headers like XenForo's Link/Origin-Trial sets.
            for &seqno in slice.iter().rev() {
                let pos = (self.ins_count - 1 - seqno) as usize;
                if let Some((_, v)) = self.dynamic.get(pos)
                    && v.len() == value.len()
                    && v.as_ref() == value
                {
                    return DynMatch::Exact(self.hpack_index(seqno));
                }
            }
        }
        match list.newest() {
            Some(seqno) => DynMatch::NameOnly(self.hpack_index(seqno)),
            None => DynMatch::None,
        }
    }

    #[cfg(test)]
    fn find_dynamic(&self, name: &str, value: &[u8]) -> Option<usize> {
        match self.lookup_dynamic(name, value, true) {
            DynMatch::Exact(idx) => Some(idx),
            _ => None,
        }
    }

    #[cfg(test)]
    fn find_dynamic_name(&self, name: &str) -> Option<usize> {
        match self.lookup_dynamic(name, &[], false) {
            DynMatch::Exact(idx) | DynMatch::NameOnly(idx) => Some(idx),
            DynMatch::None => None,
        }
    }

    /// Evict the oldest (back) dynamic entry, keeping `seqnos` and `name_index` in
    /// lock-step with `dynamic`. Returns `false` when the table is already empty.
    /// The evicted entry is the global oldest = the smallest seqno in its name's list
    /// (its front). Removing an older duplicate leaves the newer sequence
    /// reachable through either representation.
    fn evict_back(&mut self) -> bool {
        let (Some((n, v)), Some(seqno)) = (self.dynamic.pop_back(), self.seqnos.pop_back()) else {
            return false;
        };
        self.size -= n.len() + v.len() + ENTRY_OVERHEAD;
        let remove_key = self
            .name_index
            .get_mut(&n)
            .is_some_and(|list| list.remove(seqno, &v));
        if remove_key {
            self.name_index.remove(&n);
        }
        true
    }

    /// Insert `(name, value)` at the front of the dynamic table, evicting from the back
    /// to stay within `max_size` (RFC 7541 §4.4).
    fn insert(&mut self, name: &str, value: &[u8]) {
        let entry_size = name.len() + value.len() + ENTRY_OVERHEAD;
        while self.size + entry_size > self.max_size {
            if !self.evict_back() {
                break;
            }
        }
        if entry_size <= self.max_size {
            self.size += entry_size;
            let seqno = self.ins_count;
            self.ins_count += 1;
            self.dynamic.push_front((name.into(), value.into()));
            self.seqnos.push_front(seqno);
            // Borrow-lookup first so an existing name doesn't allocate a throwaway key.
            match self.name_index.get_mut(name) {
                Some(list) => list.push(seqno, value, &self.dynamic),
                None => {
                    self.name_index.insert(name.into(), SeqList::One(seqno));
                }
            }
        }
    }

    /// Whether a header is worth adding to the dynamic table. Excludes very large values
    /// and fields that change on every message (#1013): inserting each response's age or
    /// expiry turns the 4 KiB table over every few responses and evicts the stable
    /// security/CORS/Link headers that would otherwise repeat as one-byte indexes.
    /// A resource's length, validators and redirect target stay indexed: they repeat
    /// whenever that resource is served again on the connection.
    fn indexable(&self, name: &str, value: &[u8]) -> bool {
        value.len() <= 256
            && name.len() + value.len() + ENTRY_OVERHEAD <= self.max_size
            && !matches!(
                name,
                ":path"
                    | "age"
                    | "content-range"
                    | "date"
                    | "expires"
                    | "if-modified-since"
                    | "if-none-match"
                    | "set-cookie"
                    | "x-wf-shell-age"
            )
    }

    /// Encode one header field into `out`. `name` must be lowercase (HTTP/2 invariant).
    /// `value` is raw octets — pass `HeaderValue::as_bytes()` straight through; HPACK
    /// string literals are byte strings, so no text validation pass is needed (or done).
    pub fn encode_header(&mut self, out: &mut Vec<u8>, name: &str, value: impl AsRef<[u8]>) {
        self.encode_header_inner(out, name, value.as_ref());
    }

    /// Start a field section even when it contains no fields.
    #[inline]
    pub fn begin_block(&mut self, out: &mut Vec<u8>) {
        if let Some(new_max) = self.pending_size_update.take() {
            let min_size = self.pending_min_size.take().unwrap_or(new_max);
            if min_size < new_max {
                // Intermediate shrink: peer's decoder must evict to min_size first.
                integer::encode(out, min_size as u64, 5, 0x20);
                self.max_size = min_size;
                while self.size > self.max_size {
                    if !self.evict_back() {
                        break;
                    }
                }
            } else {
                self.pending_min_size = None; // clear any stale min that is >= new_max
            }
            // Final (or only) size-update instruction.
            integer::encode(out, new_max as u64, 5, 0x20);
            self.max_size = new_max;
            while self.size > self.max_size {
                if !self.evict_back() {
                    break;
                }
            }
        } else {
            self.pending_min_size = None; // no pending change, discard any stale min
        }
    }

    /// The non-generic body, so the `impl AsRef<[u8]>` convenience above never
    /// duplicates this (large) function per value type.
    fn encode_header_inner(&mut self, out: &mut Vec<u8>, name: &str, value: &[u8]) {
        // 0. §4.2/§6.3: a pending dynamic-table size update MUST lead the first header
        //    block after the change. `encode_header` is always the first call when building
        //    a block, so emit it here, adopt the new size, and evict to fit BEFORE the
        //    indexing logic below runs under the new limit.
        //
        //    RFC 7541 §4.2 intermediate-minimum rule: if the peer's SETTINGS lowered the
        //    limit at any point between blocks and then raised it to a different final value,
        //    we MUST first signal the minimum (so the peer's decoder evicts entries we already
        //    dropped) and then the final value. Only emit the intermediate when it is strictly
        //    less than the final target — if they are equal, one update suffices.
        self.begin_block(out);
        // 1. Single-pass static lookup + at most one dynamic lookup.
        //    Only an indexable pair can ever have been inserted, so when `!indexable`
        //    and the static table already gave us a name index, we skip `name_index`
        //    entirely.
        let static_match = static_table::lookup(name, value);
        if let static_table::StaticMatch::Exact(idx) = static_match {
            integer::encode(out, idx as u64, 7, 0x80);
            return;
        }
        let indexable = self.indexable(name, value);
        let dyn_match = if !self.dynamic.is_empty()
            && (indexable || matches!(static_match, static_table::StaticMatch::None))
        {
            self.lookup_dynamic(name, value, indexable)
        } else {
            DynMatch::None
        };
        if let DynMatch::Exact(idx) = dyn_match {
            integer::encode(out, idx as u64, 7, 0x80);
            return;
        }
        let name_idx = match (static_match, dyn_match) {
            (static_table::StaticMatch::NameOnly(i), _) => Some(i),
            (_, DynMatch::NameOnly(i)) => Some(i),
            _ => None,
        };
        // 2. Indexable -> literal WITH incremental indexing (6-bit name prefix), then add
        //    it so the next occurrence on this connection is a single index byte.
        if indexable {
            match name_idx {
                Some(i) => integer::encode(out, i as u64, 6, 0x40),
                None => {
                    out.push(0x40);
                    encode_string(out, name);
                }
            }
            encode_string_bytes(out, value);
            self.insert(name, value);
            return;
        }
        // 3. Not worth indexing -> literal WITHOUT indexing (indexed name if known).
        match name_idx {
            Some(i) => integer::encode(out, i as u64, 4, 0x00),
            None => {
                out.push(0x00);
                encode_string(out, name);
            }
        }
        if name == "date" && value.len() == HTTP_DATE_BYTES {
            // Emit fixed-width non-Huffman ASCII literal (H=0, len=29) so
            // `SharedHeaderBlock` can patch the 29-byte HTTP-date in place on
            // 1-second ticks without re-encoding or invalidating Weak caches.
            out.push(HTTP_DATE_BYTES as u8);
            out.extend_from_slice(value);
        } else if name == "date" || name == "expires" {
            encode_date_literal(out, value);
        } else if value_is_secret(name) {
            encode_string_literal(out, value);
        } else {
            encode_string_bytes(out, value);
        }
    }
}

const ENCODER_POOL_CAP: usize = 32;
const ENCODER_KEEP_ENTRIES: usize = 512;

std::thread_local! {
    static ENCODER_POOL: std::cell::RefCell<Vec<Encoder>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

/// Connection-scoped HPACK encoder backed by a thread-local pool so short-lived
/// H2 connections reuse `dynamic`/`seqnos`/`name_index`/`shared_responses`
/// allocations without per-connection page faults.
pub(crate) struct PooledEncoder(Encoder);

impl PooledEncoder {
    pub(crate) fn take() -> Self {
        let enc = ENCODER_POOL
            .try_with(|pool| pool.try_borrow_mut().ok()?.pop())
            .ok()
            .flatten()
            .unwrap_or_else(Encoder::new);
        Self(enc)
    }
}

impl std::ops::Deref for PooledEncoder {
    type Target = Encoder;
    #[inline]
    fn deref(&self) -> &Encoder {
        &self.0
    }
}

impl std::ops::DerefMut for PooledEncoder {
    #[inline]
    fn deref_mut(&mut self) -> &mut Encoder {
        &mut self.0
    }
}

impl Drop for PooledEncoder {
    fn drop(&mut self) {
        let mut enc = std::mem::take(&mut self.0);
        if enc.dynamic.capacity() > ENCODER_KEEP_ENTRIES
            || enc.seqnos.capacity() > ENCODER_KEEP_ENTRIES
            || enc.name_index.capacity() > ENCODER_KEEP_ENTRIES
        {
            return;
        }
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
        if enc.shared_responses.blocks.capacity() > 128 {
            return;
        }
        enc.reset_for_pool();
        let _ = ENCODER_POOL.try_with(|pool| {
            if let Ok(mut pool) = pool.try_borrow_mut()
                && pool.len() < ENCODER_POOL_CAP
            {
                pool.push(enc);
            }
        });
    }
}

// ── Decoder (with dynamic table) ─────────────────────────────────────────────

/// Validate `name` as a regular HTTP/2 request header name: non-empty, does not
/// start with `:`, all lowercase ASCII token bytes, not a connection-specific
/// request header (`connection`, `keep-alive`, `proxy-connection`,
/// `transfer-encoding`, `upgrade`), and convertible to [`http::HeaderName`].
#[inline]
pub fn validate_request_header_name(name: &[u8]) -> Option<http::HeaderName> {
    if name.first().is_none_or(|&b| b == b':') {
        return None;
    }
    if name.iter().any(|&b| b.is_ascii_uppercase()) {
        return None;
    }
    let s = std::str::from_utf8(name).ok()?;
    if hj_core::is_connection_specific_request_header(s) {
        return None;
    }
    http::HeaderName::from_bytes(name).ok()
}

/// Stored dynamic-table value: pre-validated [`http::HeaderValue`] when the
/// bytes satisfy RFC 9113 §8.2.1 (no NUL/CR/LF and no leading/trailing SP/HTAB),
/// or raw bytes otherwise so malformed entries still keep the table in sync and
/// trigger rejection when emitted.
enum DynValue {
    Valid(http::HeaderValue),
    Raw(Box<[u8]>),
}

impl DynValue {
    fn from_slice(bytes: &[u8]) -> Self {
        let edge_ws = matches!(bytes.first(), Some(b' ' | b'\t'))
            || matches!(bytes.last(), Some(b' ' | b'\t'));
        if !edge_ws && let Ok(v) = http::HeaderValue::from_bytes(bytes) {
            DynValue::Valid(v)
        } else {
            DynValue::Raw(bytes.into())
        }
    }

    #[inline]
    fn as_bytes(&self) -> &[u8] {
        match self {
            DynValue::Valid(v) => v.as_bytes(),
            DynValue::Raw(b) => b,
        }
    }

    #[inline]
    fn len(&self) -> usize {
        self.as_bytes().len()
    }

    #[inline]
    fn header_value(&self) -> Option<http::HeaderValue> {
        match self {
            DynValue::Valid(v) => Some(v.clone()),
            DynValue::Raw(_) => None,
        }
    }
}

type DynTable = VecDeque<(Box<[u8]>, DynValue, Option<http::HeaderName>)>;

/// Entries a decoder's table has room for from its first insert.
const DYN_TABLE_FIRST: usize = 32;
/// The largest table a closed connection leaves for the next one (~96 KiB: a full 64 KiB
/// table of typical request headers), and how many a thread keeps.
const DYN_TABLE_KEEP_ENTRIES: usize = 1024;
const DYN_TABLES_KEPT: usize = 16;

std::thread_local! {
    /// Empty table storage of closed connections. A table that grows by doubling faults in
    /// every size on the way, once per connection.
    static DYN_TABLES: std::cell::RefCell<Vec<DynTable>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

/// The smallest kept table with room for more than `entries`.
fn take_dyn_table(entries: usize) -> Option<DynTable> {
    DYN_TABLES
        .try_with(|tables| {
            let mut tables = tables.try_borrow_mut().ok()?;
            let (at, _) = tables
                .iter()
                .enumerate()
                .filter(|(_, table)| table.capacity() > entries)
                .min_by_key(|(_, table)| table.capacity())?;
            Some(tables.swap_remove(at))
        })
        .ok()
        .flatten()
}

fn keep_dyn_table(mut table: DynTable) {
    if table.capacity() == 0 || table.capacity() > DYN_TABLE_KEEP_ENTRIES {
        return;
    }
    table.clear();
    let _ = DYN_TABLES.try_with(|tables| {
        if let Ok(mut tables) = tables.try_borrow_mut()
            && tables.len() < DYN_TABLES_KEPT
        {
            tables.push(table);
        }
    });
}

/// Makes room for one more entry, in a kept table where there is one.
#[cold]
fn grow_dyn_table(table: &mut DynTable) {
    match take_dyn_table(table.len()) {
        Some(mut larger) => {
            larger.append(table);
            keep_dyn_table(std::mem::replace(table, larger));
        }
        None => table.reserve(DYN_TABLE_FIRST.max(table.len())),
    }
}

/// HPACK decoder maintaining the dynamic table per RFC 7541 §2.3.2 / §4.
pub struct Decoder {
    dynamic: DynTable,
    size: usize,
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64", test))]
    table_revision: u64,
    /// Current dynamic-table size limit (mutated by §6.3 size updates).
    max_size: usize,
    /// Hard protocol limit = the SETTINGS_HEADER_TABLE_SIZE we advertise. A size update
    /// may shrink `max_size` anywhere in `0..=hard_max`, but never above it (§6.3).
    hard_max: usize,
    /// SETTINGS_MAX_HEADER_LIST_SIZE we advertise (RFC 7540 §6.5.2): the maximum decoded
    /// header-list size, summed per field as `name.len() + value.len() + 32`. Bounds the
    /// "HTTP/2 Bomb" amplification; a block exceeding it is fully consumed (table kept in
    /// sync), emits nothing past the cap, and then fails with `HeaderListTooLarge`.
    max_list_size: usize,
}

impl Drop for Decoder {
    fn drop(&mut self) {
        keep_dyn_table(std::mem::take(&mut self.dynamic));
    }
}

impl Decoder {
    /// `max_size` is the SETTINGS_HEADER_TABLE_SIZE we advertise (default 4096); `max_list_size`
    /// is the SETTINGS_MAX_HEADER_LIST_SIZE bound on the *decoded* header list (anti-DoS).
    pub fn new(max_size: usize, max_list_size: usize) -> Self {
        Decoder {
            dynamic: VecDeque::new(),
            size: 0,
            #[cfg(any(target_arch = "x86_64", target_arch = "aarch64", test))]
            table_revision: 0,
            max_size,
            hard_max: max_size,
            max_list_size,
        }
    }

    #[inline]
    pub fn max_list_size(&self) -> usize {
        self.max_list_size
    }

    /// Dynamic indexed fields depend on the current table revision.
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64", test))]
    pub(crate) fn table_revision(&self) -> u64 {
        self.table_revision
    }

    /// Borrow only a table entry's `(name, pre_validated_header_name)` without
    /// cloning its `HeaderValue` (`Bytes` atomic RMW) when the caller only
    /// needs the indexed name for a literal header field.
    #[inline]
    fn entry_name_ref(&self, index: usize) -> Option<(&[u8], Option<http::HeaderName>)> {
        if let Some((n, _)) = static_table::get(index) {
            return Some((n.as_bytes(), static_table::request_header_name(index)));
        }
        let dyn_idx = index.checked_sub(static_table::TABLE.len() + 1)?;
        self.dynamic
            .get(dyn_idx)
            .map(|(n, _, hdr)| (&**n, hdr.clone()))
    }

    /// Borrow a table entry's `(name, pre_validated_header_name, value, pre_validated_header_value)`
    /// — static (`'static`) or dynamic (borrowing `self.dynamic`). Returning pre-validated
    /// `HeaderName` + `HeaderValue` lets indexed hits skip redundant byte validation and heap
    /// allocation on every request.
    #[inline]
    fn entry_ref(
        &self,
        index: usize,
    ) -> Option<(
        &[u8],
        Option<http::HeaderName>,
        &[u8],
        Option<http::HeaderValue>,
    )> {
        if let Some((n, v)) = static_table::get(index) {
            let hv = if v.is_empty() {
                None
            } else {
                Some(http::HeaderValue::from_static(v))
            };
            return Some((
                n.as_bytes(),
                static_table::request_header_name(index),
                v.as_bytes(),
                hv,
            ));
        }
        let dyn_idx = index.checked_sub(static_table::TABLE.len() + 1)?;
        self.dynamic
            .get(dyn_idx)
            .map(|(n, v, hdr)| (&**n, hdr.clone(), v.as_bytes(), v.header_value()))
    }

    fn insert_dyn(
        &mut self,
        name: Box<[u8]>,
        dyn_val: DynValue,
        hdr_name: Option<http::HeaderName>,
    ) {
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64", test))]
        {
            self.table_revision = self.table_revision.wrapping_add(1);
        }
        let entry_size = name.len() + dyn_val.len() + ENTRY_OVERHEAD;
        self.evict_to(self.max_size.saturating_sub(entry_size));
        if entry_size <= self.max_size {
            self.size += entry_size;
            if self.dynamic.len() == self.dynamic.capacity() {
                grow_dyn_table(&mut self.dynamic);
            }
            self.dynamic.push_front((name, dyn_val, hdr_name));
        }
        // If a single entry exceeds max_size, the table ends up empty (RFC §4.4).
    }

    fn evict_to(&mut self, target: usize) {
        while self.size > target {
            match self.dynamic.pop_back() {
                Some((n, v, _)) => self.size -= n.len() + v.len() + ENTRY_OVERHEAD,
                None => break,
            }
        }
    }

    fn set_max_size(&mut self, new_max: usize) -> Result<(), Error> {
        // §6.3: the new maximum size MUST be ≤ the limit determined by the protocol
        // (the SETTINGS_HEADER_TABLE_SIZE we advertised). Exceeding it is a decode error.
        if new_max > self.hard_max {
            return Err(Error::InvalidSizeUpdate);
        }
        #[cfg(any(target_arch = "x86_64", target_arch = "aarch64", test))]
        {
            self.table_revision = self.table_revision.wrapping_add(1);
        }
        self.max_size = new_max;
        self.evict_to(new_max);
        Ok(())
    }

    /// [`Self::decode_octets`] for callers that want text: a field that is not UTF-8 is
    /// skipped and the block then fails with [`Error::BadString`] (after it was consumed in
    /// full, so the table is still in sync). A more severe decode error wins.
    pub fn decode<F>(&mut self, buf: &[u8], mut emit: F) -> Result<(), Error>
    where
        F: FnMut(&str, &str),
    {
        let mut non_utf8 = false;
        self.decode_octets(buf, |n, v| {
            match (std::str::from_utf8(n), std::str::from_utf8(v)) {
                (Ok(n), Ok(v)) => emit(n, v),
                _ => non_utf8 = true,
            }
        })?;
        if non_utf8 {
            return Err(Error::BadString);
        }
        Ok(())
    }

    /// Decode a complete header block, invoking `emit(name, value)` with each field's raw
    /// octets in order. Returns `Err` on malformed input.
    pub fn decode_octets<F>(&mut self, buf: &[u8], mut emit: F) -> Result<(), Error>
    where
        F: FnMut(&[u8], &[u8]),
    {
        self.decode_octets_with_header_name(buf, |n, _, v, _| emit(n, v))
    }

    /// Decode a complete header block, passing any pre-validated request [`http::HeaderName`]
    /// and [`http::HeaderValue`] from the static or dynamic table alongside `(name, value)` so
    /// the HTTP/2 request builder can skip redundant validation and allocation on indexed hits.
    pub fn decode_octets_with_header_name<F>(
        &mut self,
        buf: &[u8],
        mut emit: F,
    ) -> Result<(), Error>
    where
        F: FnMut(&[u8], Option<http::HeaderName>, &[u8], Option<http::HeaderValue>),
    {
        let mut pos = 0;
        // §4.2: a dynamic table size update MUST occur at the beginning of a header block,
        // before any header field representation. Once we've emitted a field, a later size
        // update is a decoding error.
        let mut seen_field = false;
        // RFC 7540 §6.5.2 / RFC 7541 §4.1: account each emitted field as name+value+32 and
        // refuse the block once the running total exceeds the advertised MAX_HEADER_LIST_SIZE.
        // This bounds the "HTTP/2 Bomb" — a block of near-empty indexed entries that costs ~1
        // wire byte each but appends a full field — which the wire-size cap alone cannot catch.
        // Past the cap, keep decoding (so incremental-indexing inserts still land and the
        // dynamic table matches the peer's) but stop emitting; the error is reported once the
        // whole block is consumed. The wire block itself is bounded by the caller.
        let list_limit = self.max_list_size;
        let listed = std::cell::Cell::new(0usize);
        let mut emit_checked = |n: &[u8],
                                hdr: Option<http::HeaderName>,
                                v: &[u8],
                                hv: Option<http::HeaderValue>|
         -> Result<(), Error> {
            let total = listed
                .get()
                .saturating_add(n.len() + v.len() + ENTRY_OVERHEAD);
            listed.set(total);
            if total <= list_limit {
                emit(n, hdr, v, hv);
            }
            Ok(())
        };
        DECODE_SCRATCH.with(|cell| -> Result<(), Error> {
            let mut guard = cell.borrow_mut();
            let (nb, vb) = &mut *guard;
            while pos < buf.len() {
                let b = buf[pos];
                if b & 0x80 != 0 {
                    // §6.1 Indexed Header Field.
                    let idx = integer::decode(buf, &mut pos, 7).ok_or(Error::Truncated)? as usize;
                    let (n, hdr, v, hv) = self.entry_ref(idx).ok_or(Error::BadIndex)?;
                    seen_field = true;
                    emit_checked(n, hdr, v, hv)?;
                } else if b & 0x40 != 0 {
                    // §6.2.1 Literal with incremental indexing (6-bit name index prefix).
                    // Decode into reusable scratch first so valid values allocate once
                    // directly inside `http::HeaderValue::from_bytes` instead of
                    // `Vec -> Box<[u8]> -> Bytes`.
                    let name_idx =
                        integer::decode(buf, &mut pos, 6).ok_or(Error::Truncated)? as usize;
                    let (n, hdr): (Box<[u8]>, Option<http::HeaderName>) = if name_idx == 0 {
                        let raw = decode_string_into(buf, &mut pos, nb)?;
                        let hdr = validate_request_header_name(raw);
                        (raw.into(), hdr)
                    } else {
                        let (nr, hr) = self.entry_name_ref(name_idx).ok_or(Error::BadIndex)?;
                        (nr.into(), hr)
                    };
                    let val = decode_string_into(buf, &mut pos, vb)?;
                    seen_field = true;
                    let dyn_val = DynValue::from_slice(val);
                    emit_checked(&n, hdr.clone(), dyn_val.as_bytes(), dyn_val.header_value())?;
                    self.insert_dyn(n, dyn_val, hdr);
                } else if b & 0x20 != 0 {
                    // §6.3 Dynamic table size update (5-bit prefix).
                    if seen_field {
                        return Err(Error::InvalidSizeUpdate); // §4.2: not at block start
                    }
                    let new_max =
                        integer::decode(buf, &mut pos, 5).ok_or(Error::Truncated)? as usize;
                    self.set_max_size(new_max)?;
                } else {
                    // §6.2.2 without indexing / §6.2.3 never indexed (4-bit name prefix). The field
                    // is emitted and NEVER stored, so its name+value are TRANSIENT — decode them
                    // into the reused thread-local scratch (borrowed once per block) and emit
                    // straight from the borrow, avoiding per-field TLS borrows and `String` allocs.
                    let name_idx =
                        integer::decode(buf, &mut pos, 4).ok_or(Error::Truncated)? as usize;
                    seen_field = true;
                    let (name, hdr): (&[u8], Option<http::HeaderName>) = if name_idx == 0 {
                        (decode_string_into(buf, &mut pos, nb)?, None)
                    } else {
                        self.entry_name_ref(name_idx).ok_or(Error::BadIndex)?
                    };
                    let value: &[u8] = decode_string_into(buf, &mut pos, vb)?;
                    emit_checked(name, hdr, value, None)?;
                }
            }
            Ok(())
        })?;
        if listed.get() > list_limit {
            return Err(Error::HeaderListTooLarge);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Runs on a thread of its own, so the pool starts empty.
    #[test]
    fn a_decoder_reuses_the_table_storage_of_a_closed_connection() {
        std::thread::spawn(|| {
            let kept = || DYN_TABLES.with_borrow(Vec::len);
            let fill = |n: usize| {
                let mut dec = Decoder::new(1 << 20, 1 << 20);
                assert_eq!(dec.dynamic.capacity(), 0);
                for i in 0..n {
                    dec.insert_dyn(
                        format!("x-{i}").into_bytes().into(),
                        DynValue::from_slice(b"v"),
                        None,
                    );
                }
                dec
            };
            drop(fill(0));
            assert_eq!(
                kept(),
                0,
                "a connection that indexed nothing leaves nothing"
            );
            let first = fill(200);
            let room = first.dynamic.capacity();
            assert!(room >= 200);
            drop(first);
            assert_eq!(kept(), 1);
            let next = fill(1);
            assert_eq!(kept(), 0);
            assert_eq!(next.dynamic.capacity(), room);
            assert_eq!(
                next.dynamic.len(),
                1,
                "nothing of the last connection is left"
            );
            assert!(next.entry_ref(static_table::TABLE.len() + 2).is_none());
            drop(next);
            let grown = fill(DYN_TABLE_FIRST);
            assert_eq!(kept(), 0, "the kept table was large enough");
            let mut small = fill(DYN_TABLE_FIRST);
            assert_eq!(small.dynamic.capacity(), DYN_TABLE_FIRST);
            drop(grown);
            small.insert_dyn(b"x-last"[..].into(), DynValue::from_slice(b"v"), None);
            assert_eq!(
                small.dynamic.capacity(),
                room,
                "it grew into the kept table"
            );
            assert_eq!(kept(), 1, "and left its own");
            let names: Vec<_> = small.dynamic.iter().map(|(n, ..)| n.to_vec()).collect();
            let expect: Vec<_> = std::iter::once(b"x-last".to_vec())
                .chain(
                    (0..DYN_TABLE_FIRST)
                        .rev()
                        .map(|i| format!("x-{i}").into_bytes()),
                )
                .collect();
            assert_eq!(names, expect);
            drop(small);
            let many: Vec<_> = (0..DYN_TABLES_KEPT + 3).map(|_| fill(1)).collect();
            drop(many);
            assert_eq!(kept(), DYN_TABLES_KEPT);
            DYN_TABLES.with_borrow_mut(Vec::clear);
            drop(fill(DYN_TABLE_KEEP_ENTRIES + 1));
            assert_eq!(kept(), 0, "an outsized table goes back to the allocator");
        })
        .join()
        .unwrap();
    }

    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    #[test]
    fn shared_header_blocks_allocate_lazily_and_keep_status_hints_and_wire_separate() {
        use http::StatusCode;
        let mut enc = Encoder::new();
        let pos = enc.table_position();
        assert_eq!(enc.shared_responses.blocks.capacity(), 0);
        let maps: Vec<_> = (0..=SharedResponses::block_limit())
            .map(|_| Arc::new(http::HeaderMap::new()))
            .collect();
        for (i, map) in maps.iter().take(SharedResponses::block_limit()).enumerate() {
            let marker = i as u8;
            enc.remember_shared_response(map, pos, &[marker], &[marker, 99]);
        }
        for (i, map) in maps.iter().take(SharedResponses::block_limit()).enumerate() {
            let (hints, wire) = enc.replay_shared_response_with_hints(map).unwrap();
            assert_eq!(hints, [i as u8]);
            assert_eq!(wire, [i as u8, 99]);
            assert!(
                enc.replay_shared_response_with_status(StatusCode::FOUND, map)
                    .is_none()
            );
        }
        let last = maps.last().unwrap();
        enc.remember_shared_response(last, pos, &[], b"first");
        assert!(enc.replay_shared_response_with_hints(&maps[0]).is_none());
        enc.remember_shared_response_with_status(
            StatusCode::FOUND,
            last,
            pos,
            b"early",
            b"redirect",
            None,
            [0u8; HTTP_DATE_BYTES],
            [0u8; HTTP_DATE_BYTES],
        );
        enc.remember_shared_response(last, pos, b"other", b"second");
        let normal = enc.replay_shared_response_with_hints(last).unwrap();
        assert_eq!(normal, (&b"other"[..], &b"second"[..]));
        let found = enc
            .replay_shared_response_with_status(StatusCode::FOUND, last)
            .unwrap();
        assert_eq!(found, (&b"early"[..], &b"redirect"[..]));
        assert_eq!(
            enc.shared_responses.blocks.len(),
            SharedResponses::block_limit()
        );
        assert!(enc.replay_shared_response_with_hints(&maps[1]).is_none());
        assert!(enc.replay_shared_response_with_hints(&maps[2]).is_some());
    }

    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    #[test]
    fn a_single_shared_response_reuses_its_slot_on_a_date_refresh() {
        let mut encoder = Encoder::new();
        let mut fields = Arc::new(http::HeaderMap::new());
        for tick in 0..64u64 {
            Arc::make_mut(&mut fields).insert("date", http::HeaderValue::from(tick));
            assert!(encoder.replay_shared_response(&fields).is_none());
            let bytes = tick.to_be_bytes();
            encoder.remember_shared_response(&fields, encoder.table_position(), &[], &bytes);
            assert_eq!(encoder.replay_shared_response(&fields).unwrap(), &bytes);
            assert_eq!(encoder.shared_responses.blocks.len(), 1);
            assert_eq!(encoder.shared_responses.reserved, bytes.len());
        }
    }

    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    #[test]
    fn shared_header_block_patches_date_override_without_invalidating_weak_cache() {
        let mut enc = Encoder::new();
        let mut dec = Decoder::new(4096, 64 * 1024);
        let orig = *b"Wed, 21 Oct 2015 07:28:00 GMT";
        let tick1 = *b"Wed, 21 Oct 2015 07:28:01 GMT";
        let mut map = http::HeaderMap::new();
        map.insert(
            http::header::CONTENT_TYPE,
            http::HeaderValue::from_static("text/plain"),
        );
        map.insert(
            http::header::DATE,
            http::HeaderValue::from_bytes(&orig).unwrap(),
        );
        let shared = Arc::new(map);

        // Warm dynamic table so the second encode leaves table_position unchanged.
        let mut warm = Vec::new();
        enc.encode_header(&mut warm, ":status", "200");
        enc.encode_header(&mut warm, "content-type", "text/plain");
        enc.encode_header(&mut warm, "date", &orig);
        dec.decode_octets(&warm, |_, _| {}).unwrap();

        let before = enc.table_position();
        let mut wire = Vec::new();
        enc.encode_header(&mut wire, ":status", "200");
        enc.encode_header(&mut wire, "content-type", "text/plain");
        enc.encode_header(&mut wire, "date", &orig);
        let date_off = u16::try_from(wire.len() - HTTP_DATE_BYTES).unwrap();
        assert_eq!(&wire[usize::from(date_off)..], &orig);
        enc.remember_shared_response_with_status(
            http::StatusCode::OK,
            &shared,
            before,
            &[],
            &wire,
            Some(date_off),
            orig,
            orig,
        );
        assert_eq!(Arc::weak_count(&shared), 1);

        // Patch to tick1 in place without cloning/re-allocating `shared`.
        let (_, patched) = enc
            .replay_shared_response_with_hints_and_date(&shared, Some(&tick1))
            .expect("must hit cached SharedHeaderBlock");
        let mut decoded = Vec::new();
        dec.decode_octets(patched, |n, v| decoded.push((n.to_vec(), v.to_vec())))
            .unwrap();
        assert!(decoded.contains(&(b"date".to_vec(), tick1.to_vec())));
        assert_eq!(Arc::weak_count(&shared), 1);

        // Subsequent lookup without override restores `orig`.
        let (_, restored) = enc
            .replay_shared_response_with_hints_and_date(&shared, None)
            .expect("must hit cached SharedHeaderBlock");
        decoded.clear();
        dec.decode_octets(restored, |n, v| decoded.push((n.to_vec(), v.to_vec())))
            .unwrap();
        assert!(decoded.contains(&(b"date".to_vec(), orig.to_vec())));
    }

    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    #[test]
    fn cycling_over_capacity_preserves_replays_and_adapts_to_new_maps() {
        let mut encoder = Encoder::new();
        let limit = SharedResponses::block_limit();
        let pressure = limit + limit / 2;
        let fields: Vec<_> = (0..pressure + limit)
            .map(|_| Arc::new(http::HeaderMap::new()))
            .collect();
        let mut hits = 0;
        for i in (0..pressure).cycle().take(10 * pressure) {
            let bytes = i.to_be_bytes();
            if let Some(replay) = encoder.replay_shared_response(&fields[i]) {
                assert_eq!(replay, &bytes);
                hits += 1;
            } else {
                encoder.remember_shared_response(&fields[i], encoder.table_position(), &[], &bytes);
                assert_eq!(encoder.replay_shared_response(&fields[i]).unwrap(), &bytes);
            }
        }
        assert!(hits > 0);
        for _ in 0..32 {
            for (i, map) in fields.iter().enumerate().skip(pressure) {
                if encoder.replay_shared_response(map).is_none() {
                    encoder.remember_shared_response(
                        map,
                        encoder.table_position(),
                        &[],
                        &i.to_be_bytes(),
                    );
                }
            }
        }
        for (i, map) in fields.iter().enumerate().skip(pressure) {
            assert_eq!(
                encoder.replay_shared_response(map).unwrap(),
                &i.to_be_bytes()
            );
        }
    }

    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    #[test]
    fn short_responses_recover_capacity_after_large_encoded_headers() {
        let mut encoder = Encoder::new();
        let position = encoder.table_position();
        let large: Vec<_> = (0..16).map(|_| Arc::new(http::HeaderMap::new())).collect();
        for map in &large {
            encoder.remember_shared_response(map, position, &[], &[1; SharedResponses::MAX_BLOCK]);
        }
        assert_eq!(
            encoder.shared_responses.reserved,
            SharedResponses::MAX_BYTES
        );
        drop(large);
        let fields: Vec<_> = (0..SharedResponses::block_limit())
            .map(|_| Arc::new(http::HeaderMap::new()))
            .collect();
        for map in &fields {
            encoder.remember_shared_response(map, position, &[], b"new");
        }
        assert_eq!(
            encoder.shared_responses.blocks.len(),
            SharedResponses::block_limit()
        );
        for map in &fields {
            assert_eq!(encoder.replay_shared_response(map).unwrap(), b"new");
        }
        assert!(encoder.shared_responses.reserved < SharedResponses::MAX_BLOCK);
    }

    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    #[test]
    fn shared_header_blocks_charge_retained_capacity_across_eviction_and_table_changes() {
        let mut enc = Encoder::new();
        let pos = enc.table_position();
        let block = vec![0xab; SharedResponses::MAX_BLOCK];
        let too_large = Arc::new(http::HeaderMap::new());
        enc.remember_shared_response(&too_large, pos, b"x", &block);
        assert_eq!(enc.shared_responses.blocks.capacity(), 0);
        let mut identities = Vec::new();
        for len in [block.len(), 1, 5000, 0, 50, 8191] {
            for _ in 0..36 {
                let map = Arc::new(http::HeaderMap::new());
                enc.remember_shared_response(&map, pos, &[], &block[..len]);
                assert_eq!(enc.replay_shared_response(&map).unwrap(), &block[..len]);
                let cache = &enc.shared_responses;
                assert!(cache.blocks.len() <= SharedResponses::block_limit());
                assert!(cache.reserved <= SharedResponses::MAX_BYTES);
                assert_eq!(
                    cache.reserved,
                    cache
                        .blocks
                        .iter()
                        .map(|v| v.bytes.capacity())
                        .sum::<usize>()
                );
                identities.push(map);
            }
        }
        assert!(enc.replay_shared_response(&identities[0]).is_none());
        let prev = identities.last().unwrap();
        assert!(enc.replay_shared_response(prev).is_some());
        enc.encode_header(&mut Vec::new(), "x-fixture", "value");
        assert!(enc.replay_shared_response(prev).is_none());
        enc.remember_shared_response(&too_large, pos, &[], b"changed");
        assert!(enc.replay_shared_response(&too_large).is_none());
        enc.remember_shared_response(&too_large, enc.table_position(), &[], b"new");
        assert_eq!(enc.replay_shared_response(&too_large).unwrap(), b"new");
        assert_eq!(enc.shared_responses.blocks.len(), 1);
        assert!(enc.shared_responses.reserved < SharedResponses::MAX_BLOCK);
        assert!(enc.replay_shared_response(prev).is_none());
    }

    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    #[test]
    fn shared_response_block_requires_stable_table_and_header_identity() {
        let mut encoder = Encoder::new();
        let mut decoder = Decoder::new(4096, 65536);
        let mut fields = http::HeaderMap::new();
        fields.insert("x-fixture", http::HeaderValue::from_static("one"));
        let fields = Arc::new(fields);
        let mut bytes = Vec::new();
        let start = encoder.table_position();
        encoder.encode_header(&mut bytes, ":status", "200");
        encoder.encode_header(&mut bytes, "x-fixture", "one");
        decoder.decode(&bytes, |_, _| {}).unwrap();
        encoder.remember_shared_response(&fields, start, &[], &bytes);
        assert!(encoder.replay_shared_response(&fields).is_none());

        bytes.clear();
        let steady = encoder.table_position();
        encoder.encode_header(&mut bytes, ":status", "200");
        encoder.encode_header(&mut bytes, "x-fixture", "one");
        encoder.remember_shared_response(&fields, steady, &[], &bytes);
        let mut decoded = Vec::new();
        decoder
            .decode(encoder.replay_shared_response(&fields).unwrap(), |n, v| {
                decoded.push((n.to_owned(), v.to_owned()));
            })
            .unwrap();
        assert_eq!(decoded[1], ("x-fixture".into(), "one".into()));

        let mut different = fields.clone();
        Arc::make_mut(&mut different).insert("x-fixture", http::HeaderValue::from_static("two"));
        assert!(encoder.replay_shared_response(&different).is_none());
        assert!(encoder.replay_shared_response(&fields).is_some());

        encoder.set_peer_max_size(0);
        assert!(encoder.replay_shared_response(&fields).is_none());
        encoder.set_peer_max_size(4096);
        assert!(encoder.replay_shared_response(&fields).is_none());
        bytes.clear();
        encoder.encode_header(&mut bytes, ":status", "200");
        assert!(encoder.table_position().is_some());
        assert!(encoder.replay_shared_response(&fields).is_none());
    }

    fn check_date_block(enc: &mut Encoder, dec: &mut Decoder, date: &[u8], marker: &str) {
        let mut wire = Vec::new();
        enc.encode_header(&mut wire, ":status", "200");
        enc.encode_header(&mut wire, "x-state", marker);
        enc.encode_header(&mut wire, "date", date);
        let mut got = Vec::new();
        dec.decode_octets(&wire, |name, value| {
            got.push((name.to_vec(), value.to_vec()))
        })
        .unwrap();
        assert_eq!(
            got,
            vec![
                (b":status".to_vec(), b"200".to_vec()),
                (b"x-state".to_vec(), marker.as_bytes().to_vec()),
                (b"date".to_vec(), date.to_vec()),
            ]
        );
    }

    #[test]
    fn date_literal_reuse_preserves_connections_resizes_and_fresh_values() {
        let (mut a, mut da) = (Encoder::new(), Decoder::new(4096, 64 * 1024));
        let (mut b, mut db) = (Encoder::new(), Decoder::new(4096, 64 * 1024));
        let date = b"Wed, 21 Oct 2015 07:28:00 GMT";
        check_date_block(&mut a, &mut da, date, "connection-a");
        check_date_block(&mut b, &mut db, date, "connection-b");
        check_date_block(&mut a, &mut da, date, "connection-a");
        a.set_peer_max_size(0);
        check_date_block(&mut a, &mut da, b"Wed, 21 Oct 2015 07:28:01 GMT", "resized");
        a.set_peer_max_size(4096);
        check_date_block(&mut a, &mut da, date, "restored");
        check_date_block(&mut b, &mut db, &[0xff; HTTP_DATE_BYTES], "octets");
        check_date_block(&mut b, &mut db, b"unusual-date", "short");
    }

    #[test]
    fn date_literal_cache_does_not_retain_a_large_input_allocation() {
        use std::sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        };
        struct Tracked {
            bytes: Vec<u8>,
            dropped: Arc<AtomicBool>,
        }
        impl AsRef<[u8]> for Tracked {
            fn as_ref(&self) -> &[u8] {
                &self.bytes
            }
        }
        impl Drop for Tracked {
            fn drop(&mut self) {
                self.dropped.store(true, Ordering::Relaxed);
            }
        }
        let dropped = Arc::new(AtomicBool::new(false));
        let mut input = vec![0; 4 * 1024 * 1024];
        input[..HTTP_DATE_BYTES].copy_from_slice(b"Wed, 21 Oct 2015 07:28:00 GMT");
        let owner = bytes::Bytes::from_owner(Tracked {
            bytes: input,
            dropped: dropped.clone(),
        });
        let view = owner.slice(..HTTP_DATE_BYTES);
        drop(owner);
        let mut wire = Vec::new();
        Encoder::new().encode_header(&mut wire, "date", view.as_ref());
        drop(view);
        assert!(dropped.load(Ordering::Relaxed));
        let mut got = Vec::new();
        Decoder::new(4096, 64 * 1024)
            .decode_octets(&wire, |_, value| got.extend_from_slice(value))
            .unwrap();
        assert_eq!(got, b"Wed, 21 Oct 2015 07:28:00 GMT");
    }

    #[test]
    fn date_literal_cache_reentrant_use_falls_back_without_changing_bytes() {
        DATE_LITERAL.with(|memo| {
            let _held = memo.borrow_mut();
            let mut enc = Encoder::new();
            let mut dec = Decoder::new(4096, 64 * 1024);
            check_date_block(
                &mut enc,
                &mut dec,
                b"Wed, 21 Oct 2015 07:28:00 GMT",
                "nested",
            );
        });
    }

    #[test]
    fn date_literal_cache_never_remembers_cookie_values() {
        DATE_LITERAL.with(|memo| *memo.borrow_mut() = None);
        let mut wire = Vec::new();
        Encoder::new().encode_header(&mut wire, "cookie", b"Wed, 21 Oct 2015 07:28:00 GMT");
        DATE_LITERAL.with(|memo| assert!(memo.borrow().is_none()));
        let mut got = Vec::new();
        Decoder::new(4096, 64 * 1024)
            .decode_octets(&wire, |_, value| got.extend_from_slice(value))
            .unwrap();
        assert_eq!(got, b"Wed, 21 Oct 2015 07:28:00 GMT");
    }

    // ── Stage-2 safety net: the pre-optimization linear scans, kept as oracles so the
    //    O(1) `name_index` lookups are provably byte-identical (a wrong dynamic index =
    //    silent header corruption / GOAWAY, so this equivalence is load-bearing). ──
    fn fd_linear(enc: &Encoder, name: &str, value: &[u8]) -> Option<usize> {
        enc.dynamic
            .iter()
            .position(|(n, v)| &**n == name && &**v == value)
            .map(|p| STATIC_LEN + 1 + p)
    }
    fn fdn_linear(enc: &Encoder, name: &str) -> Option<usize> {
        enc.dynamic
            .iter()
            .position(|(n, _)| &**n == name)
            .map(|p| STATIC_LEN + 1 + p)
    }

    #[test]
    fn short_lists_do_not_allocate_a_value_index_and_shrinking_restores_one() {
        let mut enc = Encoder::new();
        for i in 0..32u32 {
            enc.insert("etag", &i.to_be_bytes());
        }
        assert!(matches!(enc.name_index.get("etag"), Some(SeqList::Many(_))));
        // A duplicate replaces its value hint, then another field becomes
        // newest globally. Evict down to this one remaining ETag.
        enc.insert("etag", &0u32.to_be_bytes());
        let last = enc.ins_count - 1;
        assert_eq!(
            matches!(enc.name_index.get("etag"), Some(SeqList::Indexed(_))),
            ValueIndex::enabled()
        );
        enc.insert("vary", b"accept");
        enc.name_index
            .get_mut("etag")
            .unwrap()
            .promote(enc.ins_count - 1, &enc.dynamic);
        for expected in (1..=32).rev() {
            assert!(enc.evict_back());
            let list = enc.name_index.get("etag").unwrap();
            assert_eq!(list.len(), expected);
            assert_eq!(list.newest(), Some(last));
            assert_eq!(
                enc.find_dynamic("etag", &0u32.to_be_bytes()),
                Some(STATIC_LEN + 2)
            );
        }
        assert!(matches!(enc.name_index.get("etag"), Some(SeqList::One(_))));
        assert!(enc.evict_back());
        assert!(enc.find_dynamic_name("etag").is_none());
        assert!(enc.find_dynamic_name("vary").is_some());
    }

    #[test]
    fn indexed_values_follow_the_linear_oracle_through_duplicate_eviction() {
        let mut enc = Encoder::new();
        for turn in 0..400u32 {
            let value = (turn % 67).to_be_bytes();
            enc.insert("etag", &value);
            if turn % 3 == 0 {
                enc.insert("content-length", &value);
            }
            if turn == 20 {
                enc.name_index
                    .get_mut("etag")
                    .unwrap()
                    .promote(enc.ins_count - 1, &enc.dynamic);
            }
            for query in [0, 1, turn % 67, (turn + 33) % 67, 1000] {
                let bytes = query.to_be_bytes();
                assert_eq!(
                    enc.find_dynamic("etag", &bytes),
                    fd_linear(&enc, "etag", &bytes)
                );
            }
            assert_eq!(enc.find_dynamic_name("etag"), fdn_linear(&enc, "etag"));
        }
        // Simulate a fingerprint that points to a different value.
        // The lookup must compare the actual header and resolve the
        // original value from the dynamic table.
        let Some(SeqList::Indexed(index)) = enc.name_index.get_mut("etag") else {
            panic!("no index")
        };
        let wanted = 20u32.to_be_bytes();
        index.newest.insert(ValueIndex::key(&wanted), index.latest);
        assert!(fd_linear(&enc, "etag", &wanted).is_some());
        assert_eq!(
            enc.find_dynamic("etag", &wanted),
            fd_linear(&enc, "etag", &wanted)
        );
        while enc.evict_back() {
            assert_eq!(
                enc.find_dynamic("etag", &wanted),
                fd_linear(&enc, "etag", &wanted)
            );
            assert_eq!(enc.find_dynamic_name("etag"), fdn_linear(&enc, "etag"));
        }
        assert!(enc.name_index.is_empty());
    }

    #[test]
    fn varied_validators_round_trip_across_table_resizes() {
        let mut encoder = Encoder::new();
        let mut decoder = Decoder::new(4096, 65536);
        for i in 0..1024u32 {
            if i % 128 == 0 {
                encoder.set_peer_max_size(if i % 256 == 0 { 4096 } else { 512 });
            }
            let value = format!("\"asset-{}\"", i % 77);
            let mut buf = Vec::new();
            encoder.encode_header(&mut buf, ":status", "200");
            encoder.encode_header(&mut buf, "etag", &value);
            let mut fields = Vec::new();
            decoder
                .decode(&buf, |k, v| fields.push((k.to_owned(), v.to_owned())))
                .unwrap();
            assert_eq!(
                fields,
                vec![(":status".into(), "200".into()), ("etag".into(), value)]
            );
            if i % 128 == 42 {
                encoder
                    .name_index
                    .get_mut("etag")
                    .unwrap()
                    .promote(encoder.ins_count - 1, &encoder.dynamic);
            }
        }
    }

    #[test]
    fn multi_entry_same_name_same_length_exact_and_name_only() {
        let mut enc = Encoder::new();
        enc.insert("link", b"<https://a.example/1>; rel=preload");
        enc.insert("link", b"<https://b.example/2>; rel=preload");
        enc.insert("link", b"<https://a.example/1>; rel=preload");
        // Newest exact match (front-most = STATIC_LEN + 1).
        assert_eq!(
            enc.find_dynamic("link", b"<https://a.example/1>; rel=preload"),
            Some(STATIC_LEN + 1)
        );
        // Middle entry exact match (same length, different bytes).
        assert_eq!(
            enc.find_dynamic("link", b"<https://b.example/2>; rel=preload"),
            Some(STATIC_LEN + 2)
        );
        // Same length, non-matching bytes -> NameOnly to newest entry.
        assert!(matches!(
            enc.lookup_dynamic("link", b"<https://c.example/3>; rel=preload", true),
            DynMatch::NameOnly(idx) if idx == STATIC_LEN + 1
        ));
    }

    /// Deterministic xorshift64 PRNG — the workspace has no `rand`/`proptest`.
    struct Rng(u64);
    impl Rng {
        fn next_u64(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
        fn below(&mut self, n: usize) -> usize {
            (self.next_u64() % n as u64) as usize
        }
    }

    #[test]
    fn dynamic_hash_matches_linear_oracle_under_random_ops() {
        // Random insert / size-shrink / encode streams over a tiny alphabet (forces
        // duplicates + same-name/different-value collisions + eviction), asserting the
        // hash lookups equal the linear oracle and the three table views stay in sync
        // after EVERY op.
        let big = "v".repeat(300); // >256 ⇒ not indexable via encode_header
        let names = ["x-a", "x-b", "content-type", "vary", "x-c", "date"];
        let values = [
            "1",
            "2",
            "application/octet-stream",
            "Accept",
            "",
            big.as_str(),
        ];
        let sizes = [0usize, 64, 200, 4096];

        let mut enc = Encoder::new();
        let mut rng = Rng(0x9E3779B97F4A7C15);
        let mut out = Vec::new();

        for _ in 0..6000 {
            match rng.below(4) {
                0 => {
                    out.clear();
                    enc.encode_header(
                        &mut out,
                        names[rng.below(names.len())],
                        values[rng.below(values.len())],
                    );
                }
                1 => enc.insert(
                    names[rng.below(names.len())],
                    values[rng.below(values.len())].as_bytes(),
                ),
                2 => enc.set_peer_max_size(sizes[rng.below(sizes.len())]),
                _ => {
                    out.clear();
                    enc.encode_header(&mut out, "x-flush", "z"); // applies any pending size update
                }
            }

            // The three views of the dynamic table must agree in size.
            assert_eq!(enc.seqnos.len(), enc.dynamic.len(), "seqnos vs dynamic len");
            let idx_total: usize = enc.name_index.values().map(|l| l.len()).sum();
            assert_eq!(
                idx_total,
                enc.dynamic.len(),
                "name_index total vs dynamic len"
            );

            // Byte-identical lookup vs the oracle for every query (incl. misses).
            for &n in names.iter().chain(["x-flush", "x-missing"].iter()) {
                assert_eq!(
                    enc.find_dynamic_name(n),
                    fdn_linear(&enc, n),
                    "find_dynamic_name({n:?})"
                );
                for &v in &values {
                    assert_eq!(
                        enc.find_dynamic(n, v.as_bytes()),
                        fd_linear(&enc, n, v.as_bytes()),
                        "find_dynamic({n:?},{v:?})"
                    );
                }
            }
        }
    }

    #[test]
    fn duplicate_and_same_name_lookup_semantics() {
        // (x,A) then (x,B) then (x,A) again: find_dynamic must return the FRONT-MOST
        // (newest) match, exactly like the old position()-from-front scan.
        let mut enc = Encoder::new();
        enc.insert("x", b"A"); // seqno 0
        enc.insert("x", b"B"); // seqno 1 (same name, different value)
        enc.insert("x", b"A"); // seqno 2 (duplicate of #0, now newest)
        assert_eq!(enc.find_dynamic_name("x"), Some(STATIC_LEN + 1)); // newest = front = 62
        assert_eq!(enc.find_dynamic("x", b"A"), Some(STATIC_LEN + 1)); // newest A (#2) = 62
        assert_eq!(enc.find_dynamic("x", b"B"), Some(STATIC_LEN + 2)); // #1 = 63
        assert_eq!(enc.find_dynamic("x", b"A"), fd_linear(&enc, "x", b"A"));
        assert_eq!(enc.find_dynamic("x", b"B"), fd_linear(&enc, "x", b"B"));
    }

    #[test]
    fn indexed_status_200_is_one_byte() {
        let mut enc = Encoder::new();
        let mut out = Vec::new();
        enc.encode_header(&mut out, ":status", "200");
        assert_eq!(out, vec![0x88]); // index 8, §6.1
    }

    #[test]
    fn indexed_name_literal_value() {
        // content-type with a literal value. With incremental indexing the encoder uses
        // the 6-bit-prefix "literal with indexing" form (representation byte 0x40|31);
        // verify it decodes back exactly (the byte form is an encoder choice).
        let mut enc = Encoder::new();
        let mut out = Vec::new();
        enc.encode_header(&mut out, "content-type", "text/html");
        let mut dec = Decoder::new(4096, 1 << 20);
        let mut got = Vec::new();
        dec.decode(&out, |n, v| got.push((n.to_owned(), v.to_owned())))
            .unwrap();
        assert_eq!(got, vec![("content-type".into(), "text/html".into())]);
    }

    #[test]
    fn new_name_literal() {
        let mut enc = Encoder::new();
        let mut out = Vec::new();
        enc.encode_header(&mut out, "x-custom", "yes");
        let mut dec = Decoder::new(4096, 1 << 20);
        let mut got = Vec::new();
        dec.decode(&out, |n, v| got.push((n.to_owned(), v.to_owned())))
            .unwrap();
        assert_eq!(got, vec![("x-custom".into(), "yes".into())]);
    }

    #[test]
    fn obs_text_value_encodes_as_octets_and_indexes() {
        // HPACK strings are octet strings: a value with obs-text (0x80+) — which a
        // `to_str()`-validating encoder would have dropped — must encode as a raw
        // literal and participate in dynamic-table indexing like any other value.
        let mut enc = Encoder::new();
        let mut first = Vec::new();
        enc.encode_header(&mut first, "x-o", &[0x61u8, 0xE9][..]);
        // Huffman inflates the 2-byte value (0xE9 is a long code), so the value must be
        // the H=0 raw literal at the block's tail.
        assert!(first.ends_with(&[0x02, 0x61, 0xE9]), "got {first:x?}");
        let mut second = Vec::new();
        enc.encode_header(&mut second, "x-o", &[0x61u8, 0xE9][..]);
        assert_eq!(
            second.len(),
            1,
            "repeat must collapse to one dynamic-table index byte"
        );
        assert_ne!(
            second[0] & 0x80,
            0,
            "repeat must be an indexed-field representation"
        );
    }

    #[test]
    fn dynamic_table_collapses_repeated_header_to_one_byte() {
        // A repeated header on the same encoder must encode to a single index byte the
        // second time (the connection-scoped dynamic-table win), and a single decoder
        // fed the concatenated stream reconstructs both occurrences.
        let mut enc = Encoder::new();
        let mut first = Vec::new();
        enc.encode_header(&mut first, "content-type", "application/octet-stream");
        let mut second = Vec::new();
        enc.encode_header(&mut second, "content-type", "application/octet-stream");
        assert_eq!(
            second.len(),
            1,
            "repeat should be one indexed byte, got {second:?}"
        );
        assert_ne!(
            second[0] & 0x80,
            0,
            "repeat should be an indexed-field representation"
        );

        let mut combined = first.clone();
        combined.extend_from_slice(&second);
        let mut dec = Decoder::new(4096, 1 << 20);
        let mut got = Vec::new();
        dec.decode(&combined, |n, v| got.push((n.to_owned(), v.to_owned())))
            .unwrap();
        assert_eq!(
            got,
            vec![
                ("content-type".into(), "application/octet-stream".into()),
                ("content-type".into(), "application/octet-stream".into()),
            ]
        );
    }

    #[test]
    fn date_is_not_indexed() {
        // `date` changes per second, so it must NOT enter the dynamic table (no churn).
        let mut enc = Encoder::new();
        let mut a = Vec::new();
        enc.encode_header(&mut a, "date", "Wed, 03 Jun 2026 09:49:05 GMT");
        assert!(enc.dynamic.is_empty(), "date must not be indexed");
        // A different date second still encodes as a literal (no false dynamic hit).
        let mut b = Vec::new();
        enc.encode_header(&mut b, "date", "Wed, 03 Jun 2026 09:49:06 GMT");
        assert!(b.len() > 1);
    }

    #[test]
    fn per_response_values_do_not_churn_the_dynamic_table() {
        // (#1013) A run of responses for one resource that differ only in per-message
        // fields must stop inserting after the first: the stable fields (including the
        // resource's length and validators) are indexed once, the varying ones never, and
        // one decoder fed every block in order reproduces each header list.
        let mut enc = Encoder::new();
        let mut dec = Decoder::new(4096, 1 << 20);
        let mut inserts_after_first = None;
        for i in 0..64u32 {
            let headers: Vec<(&str, String)> = vec![
                (":status", "200".into()),
                ("content-type", "text/html; charset=utf-8".into()),
                ("strict-transport-security", "max-age=31536000".into()),
                ("content-length", "10000".into()),
                ("age", i.to_string()),
                ("etag", "\"2710-6a1ce183;;;\"".into()),
                ("last-modified", "Mon, 01 Jun 2026 01:02:55 GMT".into()),
                (
                    "expires",
                    format!("Tue, 02 Jun 2026 01:{:02}:55 GMT", i % 60),
                ),
                ("location", "/threads/1/".into()),
                ("content-range", format!("bytes 0-{i}/4096")),
                ("x-wf-shell-age", i.to_string()),
                ("date", format!("Wed, 03 Jun 2026 09:49:{:02} GMT", i % 60)),
                ("set-cookie", format!("xf_csrf={i}; path=/")),
            ];
            let mut block = Vec::new();
            for (n, v) in &headers {
                enc.encode_header(&mut block, n, v);
            }
            let mut got = Vec::new();
            dec.decode(&block, |n, v| got.push((n.to_owned(), v.to_owned())))
                .unwrap();
            let want: Vec<(String, String)> = headers
                .iter()
                .map(|(n, v)| (n.to_string(), v.clone()))
                .collect();
            assert_eq!(got, want, "response {i} must decode identically");
            match inserts_after_first {
                None => inserts_after_first = Some(enc.ins_count),
                Some(n) => assert_eq!(enc.ins_count, n, "response {i} inserted"),
            }
        }
        assert_eq!(
            inserts_after_first,
            Some(6),
            "only the stable literal fields are indexed"
        );
        for name in [
            "content-type",
            "strict-transport-security",
            "content-length",
            "etag",
            "last-modified",
            "location",
        ] {
            assert!(
                enc.find_dynamic_name(name).is_some(),
                "{name} stays indexed"
            );
        }
    }

    #[test]
    fn repeated_resource_validators_cost_one_index_byte() {
        // (#1013) The same resource served twice on a connection: its length, ETag and
        // Last-Modified go out as literals once and as one-byte indexes after that.
        let mut enc = Encoder::new();
        let fields = [
            ("content-length", "1024"),
            ("etag", "\"400-6a1ce183;;;\""),
            ("last-modified", "Mon, 01 Jun 2026 01:02:55 GMT"),
        ];
        let mut first = Vec::new();
        for (n, v) in fields {
            enc.encode_header(&mut first, n, v);
        }
        let mut second = Vec::new();
        for (n, v) in fields {
            enc.encode_header(&mut second, n, v);
        }
        assert_eq!(second.len(), fields.len(), "{second:?}");
        assert!(second.iter().all(|b| b & 0x80 != 0), "{second:?}");
    }

    #[test]
    fn roundtrip_typical_static_response() {
        let headers = vec![
            (":status", "200"),
            ("content-type", "application/octet-stream"),
            ("content-length", "1024"),
            ("last-modified", "Mon, 01 Jun 2026 01:33:55 GMT"),
            ("accept-ranges", "bytes"),
            ("etag", "\"400-6a1ce183-3e6b8b;;;\""),
            ("vary", "Accept"),
            ("cache-control", "public, max-age=300"),
            ("date", "Wed, 03 Jun 2026 09:49:05 GMT"),
            ("x-litespeed-cache", "hit"),
        ];
        let mut enc = Encoder::new();
        let mut buf = Vec::new();
        for (n, v) in headers.iter().copied() {
            enc.encode_header(&mut buf, n, v);
        }

        let mut dec = Decoder::new(4096, 1 << 20);
        let mut got = Vec::new();
        dec.decode(&buf, |n, v| got.push((n.to_owned(), v.to_owned())))
            .unwrap();

        let want: Vec<(String, String)> = headers
            .iter()
            .map(|(n, v)| (n.to_string(), v.to_string()))
            .collect();
        assert_eq!(got, want);
    }

    #[test]
    fn decoder_handles_incremental_indexing_and_dynamic_refs() {
        // Hand-build: literal w/ incremental indexing, new name "x-a: 1", then an
        // indexed reference to it (first dynamic entry = index 62).
        let mut buf = Vec::new();
        buf.push(0x40); // literal w/ incremental indexing, new name
        super::encode_string(&mut buf, "x-a");
        super::encode_string(&mut buf, "1");
        integer::encode(&mut buf, 62, 7, 0x80); // indexed: first dynamic entry

        let mut dec = Decoder::new(4096, 1 << 20);
        let mut got = Vec::new();
        dec.decode(&buf, |n, v| got.push((n.to_owned(), v.to_owned())))
            .unwrap();
        assert_eq!(
            got,
            vec![("x-a".into(), "1".into()), ("x-a".into(), "1".into())]
        );
    }

    #[test]
    fn decoder_literal_without_and_never_indexed_do_not_index() {
        // §6.2.2 (without indexing) and §6.2.3 (never indexed) MUST emit the field but leave the
        // dynamic table untouched. A non-Huffman value can borrow the wire.
        let mut buf = Vec::new();
        // §6.2.2 without indexing, NEW name (4-bit name index 0): raw "x-test" / raw "v".
        buf.push(0x00);
        buf.push(6);
        buf.extend_from_slice(b"x-test");
        buf.push(1);
        buf.extend_from_slice(b"v");
        // §6.2.3 never indexed, INDEXED name (static index 1 = ":authority"): raw value "ex.com".
        buf.push(0x10 | 1);
        buf.push(6);
        buf.extend_from_slice(b"ex.com");

        let mut dec = Decoder::new(4096, 1 << 20);
        let mut got = Vec::new();
        dec.decode(&buf, |n, v| got.push((n.to_owned(), v.to_owned())))
            .unwrap();
        assert_eq!(
            got,
            vec![
                ("x-test".into(), "v".into()),
                (":authority".into(), "ex.com".into())
            ]
        );
        // Neither representation indexes — the table stays empty (the now-borrowing arm must not
        // leave a spurious entry behind).
        assert_eq!(
            dec.size, 0,
            "without/never-indexed literals must not grow the dynamic table"
        );
        assert!(dec.dynamic.is_empty());
    }

    #[test]
    fn size_update_larger_than_protocol_max_is_error() {
        // §6.3: a size update above the advertised SETTINGS_HEADER_TABLE_SIZE (here 4096)
        // is a decode error. 0x3f,0xe1,0x1f = dynamic-table-size-update of 4097.
        let mut dec = Decoder::new(4096, 1 << 20);
        let mut buf = Vec::new();
        integer::encode(&mut buf, 4097, 5, 0x20);
        assert_eq!(dec.decode(&buf, |_, _| {}), Err(Error::InvalidSizeUpdate));
    }

    #[test]
    fn size_update_not_at_block_start_is_error() {
        // §4.2: a size update after a header field representation is illegal.
        let mut buf = Vec::new();
        buf.push(0x88); // indexed field :status 200
        integer::encode(&mut buf, 0, 5, 0x20); // size update to 0, but mid-block
        let mut dec = Decoder::new(4096, 1 << 20);
        assert_eq!(dec.decode(&buf, |_, _| {}), Err(Error::InvalidSizeUpdate));
    }

    #[test]
    fn size_update_at_block_start_is_ok() {
        // A size update IS allowed at the very start, before any field.
        let mut buf = Vec::new();
        integer::encode(&mut buf, 0, 5, 0x20); // shrink table to 0
        buf.push(0x88); // then :status 200
        let mut dec = Decoder::new(4096, 1 << 20);
        let mut got = Vec::new();
        dec.decode(&buf, |n, v| got.push((n.to_owned(), v.to_owned())))
            .unwrap();
        assert_eq!(got, vec![(":status".into(), "200".into())]);
    }

    #[test]
    fn encoder_uses_huffman_when_smaller_and_roundtrips() {
        // A long compressible value should be Huffman-encoded (H bit set) and smaller
        // than raw, and still decode back exactly.
        let value = "Mozilla/5.0 (compatible; example) text/html application/json";
        let mut enc = Encoder::new();
        let mut out = Vec::new();
        enc.encode_header(&mut out, "user-agent", value);
        // Whole encoding (1-byte name index + Huffman value) is strictly smaller than a
        // raw literal would be (representation byte + raw value), proving Huffman applied.
        assert!(
            out.len() < 1 + value.len(),
            "value should be Huffman-coded (smaller)"
        );

        let mut dec = Decoder::new(4096, 1 << 20);
        let mut got = Vec::new();
        dec.decode(&out, |n, v| got.push((n.to_owned(), v.to_owned())))
            .unwrap();
        assert_eq!(got, vec![("user-agent".into(), value.to_owned())]);
    }

    #[test]
    fn rejects_indexed_header_bomb() {
        // The "HTTP/2 Bomb": a 64 KiB block of single-byte indexed references to static
        // index 32 (`cookie: ""`). Each byte costs ~nothing on the wire but appends a full
        // header field, so the 64 KiB *wire* cap never fires — a naive decoder expands this
        // to ~65 000 fields (~6.5 MB resident). The decoded-list cap (name+value+32 per
        // field, RFC 7541 §4.1) must trip it long before that.
        const COOKIE_INDEXED: u8 = 0x80 | 32; // §6.1 indexed header field, static index 32
        let bomb = vec![COOKIE_INDEXED; 64 * 1024];
        let mut dec = Decoder::new(4096, 128 * 1024);
        let mut emitted = 0usize;
        let res = dec.decode(&bomb, |n, v| {
            assert_eq!((n, v), ("cookie", ""));
            emitted += 1;
        });
        assert_eq!(res, Err(Error::HeaderListTooLarge));
        // 128 KiB / (6 + 0 + 32) ≈ 3449 entries trips the cap — far below the 65 536 on the wire.
        assert!(emitted > 0, "should decode some fields before tripping");
        assert!(
            emitted < 4096,
            "cap should trip early, but emitted {emitted} fields"
        );
    }

    #[test]
    fn over_cap_block_is_fully_consumed_and_keeps_the_table_in_sync() {
        // Regression (#595): an over-cap list is a stream error, so the connection's
        // dynamic table must end exactly as after a full decode. The insert of `x-dyn: v1`
        // (literal with incremental indexing) comes AFTER the bomb has crossed the cap: a
        // decoder that stopped at the cap would never make it, and a later block that
        // references dynamic index 62 would then fail instead of resolving it.
        let mut block: Vec<u8> = std::iter::repeat_n(0x80 | 32u8, 1024).collect();
        block.extend_from_slice(&[0x40, 0x05]);
        block.extend_from_slice(b"x-dyn");
        block.push(0x02);
        block.extend_from_slice(b"v1");
        let follow_up = [0x80 | 62u8];

        let mut capped = Decoder::new(4096, 1024);
        let mut emitted = 0usize;
        assert_eq!(
            capped.decode(&block, |_, _| emitted += 1),
            Err(Error::HeaderListTooLarge)
        );
        assert!(emitted < 1024, "emission stops at the cap");
        let mut uncapped = Decoder::new(4096, 1 << 20);
        uncapped.decode(&block, |_, _| {}).unwrap();

        let mut a = Vec::new();
        capped
            .decode(&follow_up, |n, v| a.push((n.to_owned(), v.to_owned())))
            .unwrap();
        let mut b = Vec::new();
        uncapped
            .decode(&follow_up, |n, v| b.push((n.to_owned(), v.to_owned())))
            .unwrap();
        assert_eq!(a, vec![("x-dyn".to_owned(), "v1".to_owned())]);
        assert_eq!(a, b);
    }

    #[test]
    fn realistic_block_stays_under_list_cap() {
        // A normal small request (a handful of indexed fields) decodes without tripping.
        const COOKIE_INDEXED: u8 = 0x80 | 32;
        let small = vec![COOKIE_INDEXED; 16];
        let mut dec = Decoder::new(4096, 128 * 1024);
        let mut got = 0usize;
        dec.decode(&small, |_, _| got += 1).unwrap();
        assert_eq!(got, 16);
    }

    #[test]
    fn peer_table_size_zero_emits_size_update_and_roundtrips() {
        // Peer advertises SETTINGS_HEADER_TABLE_SIZE=0 (disable the dynamic table). The next
        // block must lead with a §6.3 size update of 0, and a decoder must still read it back.
        let mut enc = Encoder::new();
        enc.set_peer_max_size(0);
        let mut out = Vec::new();
        enc.encode_header(&mut out, "x-custom", "value");
        assert_eq!(
            out[0], 0x20,
            "a size update of 0 (0b001 prefix) must lead the block"
        );

        let mut dec = Decoder::new(4096, 1 << 16);
        let mut got = Vec::new();
        dec.decode(&out, |n, v| got.push((n.to_string(), v.to_string())))
            .unwrap();
        assert_eq!(got, vec![("x-custom".to_string(), "value".to_string())]);

        // The change is signaled exactly once — a later block carries no size update.
        let mut out2 = Vec::new();
        enc.encode_header(&mut out2, "x-custom", "value");
        assert_ne!(
            out2[0], 0x20,
            "size update must not repeat on subsequent blocks"
        );
    }

    #[test]
    fn peer_table_size_at_or_above_default_emits_no_update() {
        // At/above our 4096 preferred max we keep using 4096 — no size update needed.
        for peer in [4096usize, 8192] {
            let mut enc = Encoder::new();
            enc.set_peer_max_size(peer);
            let mut out = Vec::new();
            enc.encode_header(&mut out, ":status", "200");
            assert_ne!(
                out[0], 0x20,
                "no size update when staying at the default (peer={peer})"
            );
        }
    }

    #[test]
    fn shrinking_peer_table_evicts_indexed_entries() {
        let mut enc = Encoder::new();
        let mut b1 = Vec::new();
        enc.encode_header(&mut b1, "x-a", "1");
        let mut b2 = Vec::new();
        enc.encode_header(&mut b2, "x-a", "1");
        assert_eq!(b2.len(), 1, "a repeated header collapses to one index byte");

        // Peer shrinks to 0: the next block leads with update(0) and the entry is evicted,
        // so the header is re-sent as a literal rather than the (now-invalid) index.
        enc.set_peer_max_size(0);
        let mut b3 = Vec::new();
        enc.encode_header(&mut b3, "x-a", "1");
        assert_eq!(b3[0], 0x20, "size update leads the block after a shrink");
        assert!(b3.len() > 2, "the evicted entry is re-encoded as a literal");
    }

    #[test]
    fn transient_table_size_change_before_block_is_coalesced() {
        // Raising then restoring with no lower value in between nets to no change.
        let mut enc = Encoder::new();
        let mut b1 = Vec::new();
        enc.encode_header(&mut b1, "x-a", "1");
        enc.set_peer_max_size(8192);
        enc.set_peer_max_size(4096);
        let mut b2 = Vec::new();
        enc.encode_header(&mut b2, "x-a", "1");
        assert_eq!(
            b2.len(),
            1,
            "a no-op change emits nothing and keeps the entry"
        );
    }

    #[test]
    fn lowered_then_restored_table_size_signals_min_then_final() {
        // RFC 7541 §4.2: SETTINGS_HEADER_TABLE_SIZE 0 then 4096 between blocks must emit
        // update(0) then update(4096) — the peer's decoder flushed its table at 0.
        let mut enc = Encoder::new();
        let mut b1 = Vec::new();
        enc.encode_header(&mut b1, "x-a", "1");
        enc.set_peer_max_size(0);
        enc.set_peer_max_size(4096);
        let mut b2 = Vec::new();
        enc.encode_header(&mut b2, "x-a", "1");
        assert_eq!(b2[0], 0x20, "update(0) leads the block");
        assert_eq!(&b2[1..4], &[0x3f, 0xe1, 0x1f], "then update(4096)");
        assert!(b2.len() > 4, "the flushed entry is re-sent as a literal");

        let mut dec = Decoder::new(4096, 1 << 16);
        dec.decode(&b1, |_, _| {}).unwrap();
        let mut d2 = Vec::new();
        dec.decode(&b2, |n, v| d2.push((n.to_string(), v.to_string())))
            .unwrap();
        assert_eq!(d2, vec![("x-a".to_string(), "1".to_string())]);
    }

    #[test]
    fn obs_text_literals_decode_as_octets_and_keep_the_table_in_sync() {
        // A Latin-1 0xE9 (not UTF-8) in an incrementally indexed value, a Huffman
        // without-indexing value and a raw never-indexed value; then index 62 must
        // resolve the stored entry byte-exactly, with size accounted in octets.
        let mut buf = Vec::new();
        buf.push(0x40);
        super::encode_string(&mut buf, "user-agent");
        super::encode_string_bytes(&mut buf, b"caf\xe9");
        buf.push(0x00);
        super::encode_string(&mut buf, "x-h");
        super::encode_string_bytes(&mut buf, b"aaaaaaaaaaaaaaaa\xe9");
        buf.push(0x10);
        super::encode_string(&mut buf, "x-r");
        super::encode_string_bytes(&mut buf, b"\xff");
        let mut dec = Decoder::new(4096, 1 << 20);
        let mut got: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        dec.decode_octets(&buf, |n, v| got.push((n.to_vec(), v.to_vec())))
            .unwrap();
        assert_eq!(
            got,
            vec![
                (b"user-agent".to_vec(), b"caf\xe9".to_vec()),
                (b"x-h".to_vec(), b"aaaaaaaaaaaaaaaa\xe9".to_vec()),
                (b"x-r".to_vec(), b"\xff".to_vec()),
            ]
        );
        assert_eq!(dec.size, 10 + 4 + ENTRY_OVERHEAD);
        let mut follow = Vec::new();
        integer::encode(&mut follow, 62, 7, 0x80);
        let mut got = Vec::new();
        dec.decode_octets(&follow, |n, v| got.push((n.to_vec(), v.to_vec())))
            .unwrap();
        assert_eq!(got, vec![(b"user-agent".to_vec(), b"caf\xe9".to_vec())]);
    }

    #[test]
    fn str_decode_reports_non_utf8_after_consuming_the_block() {
        let mut buf = Vec::new();
        buf.push(0x40);
        super::encode_string(&mut buf, "x-a");
        super::encode_string_bytes(&mut buf, b"\xe9");
        buf.push(0x40);
        super::encode_string(&mut buf, "x-b");
        super::encode_string(&mut buf, "ok");
        let mut dec = Decoder::new(4096, 1 << 20);
        let mut got = Vec::new();
        assert_eq!(
            dec.decode(&buf, |n, v| got.push((n.to_owned(), v.to_owned()))),
            Err(Error::BadString)
        );
        assert_eq!(got, vec![("x-b".to_string(), "ok".to_string())]);
        let mut follow = Vec::new();
        integer::encode(&mut follow, 63, 7, 0x80);
        let mut raw = Vec::new();
        dec.decode_octets(&follow, |n, v| raw.push((n.to_vec(), v.to_vec())))
            .unwrap();
        assert_eq!(raw, vec![(b"x-a".to_vec(), b"\xe9".to_vec())]);
    }

    #[test]
    fn invalid_huffman_is_still_a_decode_error() {
        // 0xff 0xff 0xff 0xff is the 30-bit EOS symbol, which a literal must not contain.
        let buf = [0x00, 0x01, b'x', 0x84, 0xff, 0xff, 0xff, 0xff];
        let mut dec = Decoder::new(4096, 1 << 20);
        assert_eq!(dec.decode_octets(&buf, |_, _| {}), Err(Error::BadString));
    }

    #[test]
    fn encoder_does_not_wipe_small_dynamic_table_on_oversize_header() {
        // Table fits a small entry ("x-a: 1" = 36 B) but not a 100-byte entry.
        let mut enc = Encoder::new();
        enc.set_peer_max_size(64);
        let mut dec = Decoder::new(4096, 1 << 20);
        let mut blk1 = Vec::new();
        enc.encode_header(&mut blk1, "x-a", b"1");
        enc.encode_header(&mut blk1, "x-big", &[b'b'; 80]);
        assert_eq!(
            enc.dynamic.len(),
            1,
            "oversize header must use literal-without-indexing and preserve existing dynamic entries"
        );
        let mut got = Vec::new();
        dec.decode_octets(&blk1, |n, v| got.push((n.to_vec(), v.to_vec())))
            .unwrap();
        assert_eq!(got.len(), 2);
        assert_eq!(dec.dynamic.len(), 1);

        // Zero-sized table never emits incremental indexing or inserts.
        let mut enc0 = Encoder::new();
        enc0.set_peer_max_size(0);
        let mut blk0 = Vec::new();
        enc0.encode_header(&mut blk0, "x-a", b"1");
        assert!(enc0.dynamic.is_empty());
        assert_eq!(blk0[0], 0x20);
        assert_eq!(
            blk0[1] & 0x40,
            0,
            "max_size=0 must emit literal without indexing"
        );
    }
}

#[cfg(test)]
mod empty_section_tests {
    use super::*;
    #[test]
    fn an_empty_trailing_section_emits_pending_size_updates() {
        let mut encoder = Encoder::new();
        let mut decoder = Decoder::new(4096, 65536);
        let mut first = Vec::new();
        encoder.encode_header(&mut first, "x-before", "value");
        decoder.decode_octets(&first, |_, _| {}).unwrap();
        encoder.set_peer_max_size(0);
        let mut empty = Vec::new();
        encoder.begin_block(&mut empty);
        assert!(!empty.is_empty());
        decoder
            .decode_octets(&empty, |_, _| panic!("size update is not a field"))
            .unwrap();
        let mut next = Vec::new();
        encoder.encode_header(&mut next, "x-after", "correct");
        let mut fields = Vec::new();
        decoder
            .decode_octets(&next, |name, value| {
                fields.push((name.to_vec(), value.to_vec()))
            })
            .unwrap();
        assert_eq!(fields, vec![(b"x-after".to_vec(), b"correct".to_vec())]);
    }
}
