//! A short list of charged slices for public streamed cache candidates.
//! The client queue and its original frame ownership stay independent.
use bytes::Bytes;
use hj_core::budget::BodyBufferLease;
use hj_lsapi::slabs::{Backing, StreamSlabs};
use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

// Only a copy strategy hint. The single-flight identity tag is keyed per
// process. Its low bits select a slot and the remaining bits are matched
// in full. No request strings, response bytes or exact lengths survive.
// Contention and stale predictions cannot change admission or the lease.
const BANDS: u8 = 4;
const SLOTS: usize = 8192;
const MASK: u64 = 7;
static HISTORY: [AtomicU64; SLOTS] = [const { AtomicU64::new(0) }; SLOTS];

fn slot(tag: u64) -> Option<&'static AtomicU64> {
    HISTORY.get(tag as usize & (SLOTS - 1))
}

pub(super) fn in_range(seen: u8, base: u8) -> bool {
    seen.checked_sub(base).is_some_and(|gap| gap < BANDS)
}

/// Keep the first eligible capture. Delay later copies only if the most
/// recent complete response exceeded the *current* size threshold.
pub(super) fn defer(seen: u8, base: u8, tag: Option<u64>) -> bool {
    seen == base
        || (in_range(seen, base)
            && tag.is_some_and(|key| {
                let Some(entry) = slot(key) else { return false };
                let word = entry.load(Relaxed);
                word & !MASK == key & !MASK && (word & MASK) as u8 > seen - base
            }))
}

pub(super) struct Length {
    tag: u64,
    bytes: u64,
}

impl Length {
    pub(super) fn new(tag: u64) -> Self {
        Self { tag, bytes: 0 }
    }

    pub(super) fn add(&mut self, len: usize) {
        self.bytes = self.bytes.saturating_add(len as u64);
    }

    pub(super) fn completed(self) {
        let bands = u64::from(super::admission_threshold(0, self.bytes).min(BANDS));
        if let Some(entry) = slot(self.tag) {
            entry.store((self.tag & !MASK) | bands, Relaxed);
        }
    }
}

const LIMIT: usize = 64;
const RECORD_BYTES: u64 =
    (LIMIT * std::mem::size_of::<Part>() + std::mem::size_of::<Chunks>()) as u64;
const MAX_PIN_RATIO: usize = 8;
struct Part {
    data: Bytes,
    backing: Option<Backing>,
}

#[derive(Default)]
pub(super) struct Chunks {
    source: Option<StreamSlabs>,
    parts: Vec<Part>,
    len: usize,
    charged: u64,
    copied: usize,
    retained: usize,
}

pub(super) static COPIED: AtomicU64 = AtomicU64::new(0);
pub(super) static RETAINED: AtomicU64 = AtomicU64::new(0);
pub(super) static SAVED: AtomicU64 = AtomicU64::new(0);
pub(super) static STORED: AtomicU64 = AtomicU64::new(0);
pub(super) static UNJOINED: AtomicU64 = AtomicU64::new(0);
pub(super) static EARLY: AtomicU64 = AtomicU64::new(0);

pub(super) fn render(out: &mut String) {
    let _ = writeln!(
        out,
        "# TYPE httpjet_pagecache_stream_fill_precluded_total counter\nhttpjet_pagecache_stream_fill_precluded_total {}",
        EARLY.load(Relaxed)
    );
    for (name, value) in [
        ("copied", COPIED.load(Relaxed)),
        ("retained", RETAINED.load(Relaxed)),
        ("avoided", SAVED.load(Relaxed)),
        ("stored", STORED.load(Relaxed)),
        ("unjoined", UNJOINED.load(Relaxed)),
    ] {
        let _ = writeln!(
            out,
            "# TYPE httpjet_pagecache_stream_fill_{name}_bytes_total counter\nhttpjet_pagecache_stream_fill_{name}_bytes_total {value}"
        );
    }
}

impl Chunks {
    pub(super) fn new(source: Option<StreamSlabs>) -> Self {
        Self {
            source,
            parts: Vec::with_capacity(LIMIT),
            charged: RECORD_BYTES,
            ..Default::default()
        }
    }
    pub(super) fn len(&self) -> usize {
        self.len
    }
    pub(super) fn slices(&self) -> impl Iterator<Item = &[u8]> {
        self.parts.iter().map(|part| part.data.as_ref())
    }

    pub(super) fn held(&self) -> u64 {
        self.charged
    }
    pub(super) fn copied(&self) -> usize {
        self.copied
    }
    pub(super) fn retained(&self) -> usize {
        self.retained
    }
    pub(super) fn full(&self) -> bool {
        self.parts.len() >= LIMIT
    }

    fn reserve(&self, lease: &mut BodyBufferLease, other: u64, more: usize) -> bool {
        let wanted = self
            .charged
            .saturating_add(other)
            .saturating_add(more as u64);
        wanted <= lease.held() || lease.reserve_spare(wanted - lease.held())
    }

    pub(super) fn push(
        &mut self,
        data: &mut Bytes,
        other: u64,
        lease: &mut BodyBufferLease,
    ) -> bool {
        let n = data.len();
        if n == 0 {
            return true;
        }
        if self.full() {
            return false;
        }
        let previous = self
            .parts
            .last()
            .and_then(|p| p.backing)
            .filter(|b| b.contains(data));
        let mut backing = previous.or_else(|| self.source.as_ref().and_then(|b| b.backing(data)));
        let pin = if let Some(proof) = backing {
            if previous.is_some() || self.parts.iter().rev().any(|p| p.backing == Some(proof)) {
                0
            } else {
                proof.capacity
            }
        } else if n >= 4096 && data.is_unique() {
            // A unique view may be a tiny suffix. Recover the parent
            // allocation's capacity before choosing whether to retain it.
            let owned = Vec::<u8>::from(std::mem::take(data));
            let capacity = owned.capacity();
            *data = Bytes::from(owned);
            capacity
        } else {
            usize::MAX
        };
        let (slice, charge) = if (pin <= n.saturating_mul(MAX_PIN_RATIO)
            || backing.is_some_and(|b| b.dense(n)))
            && self.reserve(lease, other, pin)
        {
            self.retained += n;
            (data.clone(), pin)
        } else if self.reserve(lease, other, n) {
            backing = None;
            self.copied += n;
            (Bytes::copy_from_slice(data), n)
        } else {
            return false;
        };
        self.parts.push(Part {
            data: slice,
            backing,
        });
        self.charged += charge as u64;
        self.len += n;
        true
    }

    /// After admission, reserve simultaneous ownership of inputs and the
    /// exact output. One chunk can transfer without any additional copy.
    pub(super) fn finish(
        mut self,
        tail: Vec<u8>,
        other: u64,
        lease: &mut BodyBufferLease,
    ) -> Option<(Bytes, usize)> {
        let len = self.len + tail.len();
        if tail.is_empty() && self.parts.len() == 1 {
            return Some((self.parts.pop()?.data, self.copied));
        }
        if !self.reserve(lease, other + tail.capacity() as u64, len) {
            return None;
        }
        let pooled = len > hj_core::BODY_BUF_CAP;
        let mut joined = if pooled {
            let occupied = self
                .held()
                .saturating_add(other)
                .saturating_add(tail.capacity() as u64);
            super::take_idle_large(&super::FILL_BIG_BUFS, len, len, occupied, lease)
                .unwrap_or_else(|| Vec::with_capacity(len))
        } else {
            Vec::with_capacity(len)
        };
        for part in self.parts.drain(..) {
            joined.extend_from_slice(&part.data);
        }
        joined.extend_from_slice(&tail);
        let bytes = if pooled {
            super::freeze_fill_buf(joined)
        } else {
            Bytes::from(joined)
        };
        Some((bytes, self.copied + tail.len() + len))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hj_core::budget::BodyBufferBudget;
    use std::sync::Arc;

    #[test]
    fn tracking_windows_follow_the_actual_threshold_and_forget_collisions() {
        let key = 0x4912_8048_702c_1234;
        let alias = key + SLOTS as u64;
        for len in [
            0, 1, 262143, 262144, 524287, 524288, 786431, 786432, 1048576, 512,
        ] {
            let mut size = Length::new(key);
            size.add(len / 2);
            size.add(len - len / 2);
            size.completed();
            for base in [1u8, 2, 5, 252, 255] {
                for seen in 0..=255u8 {
                    let window = seen >= base && u16::from(seen) < u16::from(base) + 4;
                    assert_eq!(in_range(seen, base), window);
                    assert_eq!(defer(seen, base, None), seen == base);
                    assert_eq!(defer(seen, base, Some(alias)), seen == base);
                    assert_eq!(
                        defer(seen, base, Some(key)),
                        seen == base
                            || window && len as u64 >= super::super::admissible_len(seen, base)
                    );
                }
            }
        }
        let mut size = Length::new(alias);
        size.add(usize::MAX);
        size.add(1);
        size.completed();
        assert!(defer(5, 2, Some(alias)));
        assert!(!defer(5, 2, Some(key)));
        assert!(!defer(6, 2, Some(alias)));
    }

    #[test]
    fn charges_exact_slices_and_bounds_extra_memory_even_after_admission() {
        let mut c = Chunks::new(None);
        let budget = Arc::new(BodyBufferBudget::new(65536));
        let mut lease = BodyBufferLease::new(budget.clone());
        let mut small = Bytes::from(vec![3; 1024 * 1024]).slice(1024 * 1024 - 4096..);
        let first = small.as_ptr();
        assert!(c.push(&mut small, 0, &mut lease));
        assert_ne!(first, c.parts[0].data.as_ptr());
        assert_eq!(lease.held(), RECORD_BYTES + 4096);
        let mut large = Bytes::from(vec![12; 8192]);
        let last = large.as_ptr();
        assert!(c.push(&mut large, 0, &mut lease));
        assert_eq!(last, c.parts[1].data.as_ptr());
        assert_eq!(c.copied(), 4096);
        assert_eq!(c.retained(), 8192);
        let (bytes, copied) = c.finish(Vec::new(), 0, &mut lease).unwrap();
        assert_eq!(copied, 16384);
        assert_eq!(bytes.len(), 12288);
        assert!(bytes.starts_with(&small) && bytes.ends_with(&large));
        assert_eq!(lease.held(), RECORD_BYTES + 2 * 12288);
        drop(lease);
        assert_eq!(budget.in_flight(), 0);
    }
    #[test]
    fn list_is_bounded_and_out_of_budget_never_flattens() {
        let mut c = Chunks::new(None);
        let budget = Arc::new(BodyBufferBudget::new(RECORD_BYTES + LIMIT as u64));
        let mut lease = BodyBufferLease::new(budget.clone());
        let mut b = Bytes::from_static(b"x");
        for _ in 0..LIMIT {
            assert!(c.push(&mut b, 0, &mut lease));
        }
        assert!(c.full());
        assert!(!c.push(&mut b, 0, &mut lease));
        assert!(c.finish(Vec::new(), 0, &mut lease).is_none());
        drop(lease);
        assert_eq!(budget.in_flight(), 0);
    }
}
