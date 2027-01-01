//! Encoded status-200 HEADERS frames of shared header maps, one table per QUIC core.

use super::*;

/// What follows the HEADERS frame in the same buffer.
#[derive(Clone, Copy)]
pub(super) enum Suffix<'a> {
    None,
    /// The header of a DATA frame of this many bytes.
    DataHeader(usize),
    /// A whole DATA frame.
    Body(&'a Bytes),
}

impl Suffix<'_> {
    /// Room for the type and length of the DATA frame, and for a body copied into it.
    fn room(self) -> usize {
        match self {
            Self::None => 0,
            Self::DataHeader(_) => 9,
            Self::Body(body) => 9 + body.len(),
        }
    }

    fn append(self, out: &mut Vec<u8>) {
        match self {
            Self::None => {}
            Self::DataHeader(len) => encode_h3_data_header(out, len),
            Self::Body(body) => encode_h3_data_frame(out, body),
        }
    }
}

enum CachedSuffix {
    None,
    DataHeader(usize),
    /// The body inside `wire`, held so that its address stays its own.
    Body(Bytes),
}

struct CachedHead {
    /// Keeps the address of the map, which is the key, from being used again.
    headers: std::sync::Weak<http::HeaderMap>,
    field_section_size: u64,
    /// The HEADERS frame and its suffix. Never changed in place: QUIC holds clones of it.
    wire: Bytes,
    head_len: usize,
    suffix: CachedSuffix,
    /// Where the 29-byte `date` value starts, if the map has exactly one.
    date_at: Option<usize>,
    original_date: [u8; 29],
    applied_date: [u8; 29],
}

impl CachedHead {
    fn encode(headers: &Arc<http::HeaderMap>) -> Self {
        let (head, date_at, date) =
            encode_h3_headers_frame_with_date_offset(http::StatusCode::OK, headers, 0);
        Self {
            headers: Arc::downgrade(headers),
            field_section_size: h3_field_section_size(http::StatusCode::OK, headers),
            head_len: head.len(),
            wire: Bytes::from(head),
            suffix: CachedSuffix::None,
            date_at: date_at.map(usize::from),
            original_date: date,
            applied_date: date,
        }
    }

    fn has(&self, suffix: Suffix<'_>) -> bool {
        match (suffix, &self.suffix) {
            // The head alone is a part of every buffer.
            (Suffix::None, _) => true,
            (Suffix::DataHeader(len), CachedSuffix::DataHeader(cached)) => len == *cached,
            (Suffix::Body(body), CachedSuffix::Body(cached)) => {
                body.as_ptr() == cached.as_ptr() && body.len() == cached.len()
            }
            _ => false,
        }
    }

    /// The HEADERS frame and `suffix`, with `date` or else the map's own date. `None` if a
    /// date is given and the map has none that can be replaced.
    fn frames(&mut self, suffix: Suffix<'_>, date: Option<&[u8; 29]>) -> Option<Bytes> {
        if date.is_some() && self.date_at.is_none() {
            return None;
        }
        let date = *date.unwrap_or(&self.original_date);
        let has_suffix = self.has(suffix);
        if !has_suffix || date != self.applied_date {
            let (kept, room) = if has_suffix {
                (self.wire.as_ref(), 0)
            } else {
                (self.wire.get(..self.head_len)?, suffix.room())
            };
            let mut next = Vec::with_capacity(kept.len() + room);
            next.extend_from_slice(kept);
            if let Some(at) = self.date_at {
                next.get_mut(at..at + date.len())?.copy_from_slice(&date);
            }
            if !has_suffix {
                suffix.append(&mut next);
                self.suffix = match suffix {
                    Suffix::None => CachedSuffix::None,
                    Suffix::DataHeader(len) => CachedSuffix::DataHeader(len),
                    Suffix::Body(body) => CachedSuffix::Body(body.clone()),
                };
            }
            self.applied_date = date;
            self.wire = Bytes::from(next);
        }
        Some(match suffix {
            Suffix::None => self.wire.slice(..self.head_len),
            _ => self.wire.clone(),
        })
    }
}

const SLOTS: usize = 64;

thread_local! {
    static HEADS: std::cell::RefCell<[Option<CachedHead>; SLOTS]> =
        const { std::cell::RefCell::new([const { None }; SLOTS]) };
}

/// Run `f` on the entry of `headers`, which is encoded first if the table does not hold it.
fn with_head<R>(headers: &Arc<http::HeaderMap>, f: impl FnOnce(&mut CachedHead) -> R) -> R {
    let map = Arc::as_ptr(headers);
    HEADS.with_borrow_mut(|table| {
        // The low four bits are the same for every allocation.
        let Some(slot) = table.get_mut((map.addr() >> 4) % SLOTS) else {
            return f(&mut CachedHead::encode(headers));
        };
        if slot
            .as_ref()
            .is_some_and(|cached| cached.headers.as_ptr() != map)
        {
            *slot = None;
        }
        f(slot.get_or_insert_with(|| CachedHead::encode(headers)))
    })
}

/// The RFC 9114 §4.2.2 size of the field section, to compare with the peer's limit.
pub(super) fn shared_field_section_size(headers: &Arc<http::HeaderMap>) -> u64 {
    with_head(headers, |cached| cached.field_section_size)
}

/// The length of the HEADERS frame that [`shared_frames`] returns.
pub(super) fn shared_head_len(headers: &Arc<http::HeaderMap>) -> usize {
    with_head(headers, |cached| cached.head_len)
}

/// The HEADERS frame of a status-200 response and `suffix`, with `date` in place of the
/// map's own one if given. A new second costs one copy of the cached bytes.
pub(super) fn shared_frames(
    headers: &Arc<http::HeaderMap>,
    suffix: Suffix<'_>,
    date: Option<&[u8; 29]>,
) -> Bytes {
    with_head(headers, |cached| cached.frames(suffix, date)).unwrap_or_else(|| {
        // No date to replace. Encode this response on its own, so that it neither loses its
        // date nor changes the next response with the original map.
        let mut dated = (**headers).clone();
        if let Some(value) = date.and_then(|date| http::HeaderValue::from_bytes(date).ok()) {
            dated.insert(http::header::DATE, value);
        }
        let mut frames =
            encode_h3_headers_frame_with_extra(http::StatusCode::OK, &dated, suffix.room());
        suffix.append(&mut frames);
        Bytes::from(frames)
    })
}

/// The HEADERS frame in a recycled buffer with room for `extra` more bytes.
pub(super) fn shared_head_with_room(headers: &Arc<http::HeaderMap>, extra: usize) -> Vec<u8> {
    let head = shared_frames(headers, Suffix::None, None);
    let need = head.len() + extra;
    let mut out = hj_core::recycle::BODY_BUFS.take_buf(need, need);
    out.extend_from_slice(&head);
    out
}
