//! Reuse intermediate and finished buffers for large buffered uploads.
//! Power-of-two classes from 64 KiB through 2 MiB, process-wide.
//! Even with three spares, the 2 MiB class stays single-slot, keeping
//! the maximum retained capacity below 8 MiB.
//! No declared length can allocate a slot. Only bytes already received
//! drive growth, and no borrower waits for a competing worker.
use crate::budget::{BodyBufferBudget, BodyBufferLease};
use bytes::Bytes;
use std::sync::{Arc, LazyLock, Mutex, Weak};

const FIRST: usize = 64 * 1024;
const CLASSES: usize = 6;
const LAST: usize = FIRST << (CLASSES - 1);

type Slot = Mutex<Option<Vec<u8>>>;
struct Pool {
    slots: [[Slot; 3]; CLASSES],
    width: usize,
}

static POOL: LazyLock<Pool> = LazyLock::new(|| {
    Pool::new(match std::env::var("HJ_UPLOAD_REUSE").as_deref() {
        Ok("0") => 0,
        Ok("1") => 1,
        _ => 3,
    })
});

pub fn enabled() -> bool {
    POOL.width != 0
}

impl Pool {
    const fn new(width: usize) -> Self {
        Self {
            slots: [const { [const { Mutex::new(None) }; 3] }; CLASSES],
            width,
        }
    }

    fn available(&self, capacity: usize) -> &[Slot] {
        if !(FIRST..=LAST).contains(&capacity) || !capacity.is_power_of_two() {
            return &[];
        }
        let width = if capacity == LAST {
            self.width.min(1)
        } else {
            self.width
        };
        self.slots
            .get((capacity.ilog2() - FIRST.ilog2()) as usize)
            .and_then(|class| class.get(..width))
            .unwrap_or_default()
    }

    #[cfg(test)]
    fn slot(&self, capacity: usize) -> Option<&Slot> {
        self.available(capacity).first()
    }

    fn give(&self, mut data: Vec<u8>) {
        // Reject oversized spare allocations from other receive paths.
        if data.len() <= data.capacity() / 2 {
            return;
        }
        for slot in self.available(data.capacity()) {
            let Ok(mut slot) = slot.try_lock() else {
                continue;
            };
            if slot.is_some() {
                continue;
            }
            // Clear both the initialized payload and any tail left behind
            // by extraction of a pipelined successor. Only then publish it.
            data.fill(0);
            data.resize(data.capacity(), 0);
            data.clear();
            *slot = Some(data);
            break;
        }
    }

    fn grow(&self, data: &mut Vec<u8>, needed: usize) {
        // The caller checked the range. Each new capacity is strictly
        // smaller than twice the bytes already here or being appended.
        let size = needed.next_power_of_two();
        let mut replacement = self
            .available(size)
            .iter()
            .find_map(|v| v.try_lock().ok()?.take())
            .unwrap_or_else(|| Vec::with_capacity(size));
        replacement.extend_from_slice(data);
        self.give(std::mem::replace(data, replacement));
    }
}

/// Append one received fragment within the transport's existing request
/// and connection limits. Small fragments with space stay on Vec's fast path.
#[inline]
pub fn append(data: &mut Vec<u8>, input: &[u8]) {
    if input.len() > data.capacity() - data.len() {
        let needed = data.len().saturating_add(input.len());
        if needed > FIRST / 2 && needed <= LAST && enabled() {
            POOL.grow(data, needed);
        }
    }
    data.extend_from_slice(input);
}

struct Upload {
    data: Vec<u8>,
    slot: &'static Pool,
    lease: BodyBufferLease,
}

impl AsRef<[u8]> for Upload {
    fn as_ref(&self) -> &[u8] {
        &self.data
    }
}

impl Drop for Upload {
    fn drop(&mut self) {
        self.slot.give(std::mem::take(&mut self.data));
    }
}

/// Proof that a complete input frame already owns a transport reservation.
/// A request extension must neither pin a replaced body nor match a later
/// allocation reusing its address.
#[derive(Clone)]
pub struct BufferedUpload(Weak<Upload>);

impl BufferedUpload {
    pub fn finish(lease: BodyBufferLease, data: Vec<u8>) -> (Bytes, Self) {
        struct Shared(Arc<Upload>);
        impl AsRef<[u8]> for Shared {
            fn as_ref(&self) -> &[u8] {
                self.0.data.as_slice()
            }
        }
        let owner = Arc::new(Upload {
            data,
            slot: &POOL,
            lease,
        });
        let proof = Self(Arc::downgrade(&owner));
        (Bytes::from_owner(Shared(owner)), proof)
    }

    /// A length hint cannot establish ownership. Check the live allocation,
    /// its full extent and the budget that will cover the backend write.
    pub fn covers(&self, frame: &Bytes, budget: &Arc<BodyBufferBudget>) -> bool {
        self.0.upgrade().is_some_and(|owner| {
            !frame.is_empty()
                && std::ptr::eq(owner.data.as_slice(), frame.as_ref())
                && Arc::ptr_eq(owner.lease.budget(), budget)
                && owner.lease.held() >= frame.len() as u64
        })
    }
}

/// Preserve the transport reservation and allocation until the last
/// Bytes slice goes away, including after an asynchronous handoff.
pub fn finish(lease: BodyBufferLease, data: Vec<u8>) -> Bytes {
    if data.len() <= FIRST / 2 || data.capacity() > LAST || !enabled() {
        return lease.into_bytes(data);
    }
    debug_assert!(lease.held() >= data.len() as u64);
    Bytes::from_owner(Upload {
        data,
        slot: &POOL,
        lease,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::budget::BodyBufferBudget;
    use std::sync::Arc;

    #[test]
    fn pending_slices_hold_the_bytes_and_charge_across_threads() {
        static OWN: Pool = Pool::new(1);
        let budget = Arc::new(BodyBufferBudget::new(FIRST as u64));
        let mut lease = BodyBufferLease::new(budget.clone());
        assert!(lease.reserve(FIRST as u64));
        let data = vec![13; FIRST];
        let ptr = data.as_ptr();
        let bytes = Bytes::from_owner(Upload {
            data,
            slot: &OWN,
            lease,
        });
        let last = bytes.slice(5..11);
        drop(bytes);
        assert!(!budget.try_acquire(1));
        assert!(OWN.slot(FIRST).unwrap().try_lock().unwrap().is_none());
        std::thread::spawn(move || assert_eq!(last.as_ref(), &[13; 6]))
            .join()
            .unwrap();
        assert_eq!(budget.in_flight(), 0);
        let mut buf = Vec::new();
        OWN.grow(&mut buf, FIRST);
        assert_eq!(buf.as_ptr(), ptr);
        assert!(buf.is_empty());
        assert_eq!(buf.capacity(), FIRST);
        buf.extend_from_slice(b"next");
        assert_eq!(&buf, b"next");
    }

    #[test]
    fn growth_reuses_only_bounded_exact_classes_and_understands_partial_bodies() {
        let local = Pool::new(1);
        assert!(local.slot(FIRST - 1).is_none());
        assert!(local.slot(FIRST + 1).is_none());
        assert!(local.slot(LAST * 2).is_none());
        let mut buf = vec![7; FIRST - 5];
        for n in 0..CLASSES {
            let want = FIRST << n;
            let first = buf.len();
            local.grow(&mut buf, want);
            assert_eq!(buf.len(), first);
            assert_eq!(buf.capacity(), want);
            assert!(buf.iter().all(|&b| b == 7));
            buf.resize(want, 7);
        }
        local.give(buf);
        local.give(vec![8; LAST]);
        let retained: usize = local
            .slots
            .iter()
            .flatten()
            .filter_map(|v| v.lock().unwrap().as_ref().map(Vec::capacity))
            .sum();
        assert_eq!(retained, 2 * LAST - FIRST);
        let _held = local.slot(FIRST).unwrap().lock().unwrap();
        local.give(vec![9; FIRST]);
        let mut fallback = vec![0; FIRST / 2];
        local.grow(&mut fallback, FIRST);
        assert_eq!(fallback.capacity(), FIRST);
        assert_eq!(fallback.len(), FIRST / 2);
    }

    #[test]
    fn concurrent_spares_remain_bounded_and_ignore_busy_slots() {
        let local = Pool::new(3);
        let busy = local.slot(FIRST).unwrap().lock().unwrap();
        let upload = vec![5; FIRST];
        let want = upload.as_ptr();
        local.give(upload);
        let mut restored = Vec::new();
        local.grow(&mut restored, FIRST);
        assert_eq!(restored.as_ptr(), want);
        assert!(restored.is_empty());
        drop(busy);
        for power in 0..CLASSES {
            for _ in 0..4 {
                local.give(vec![13; FIRST << power]);
            }
        }
        let bytes: usize = local
            .slots
            .iter()
            .flatten()
            .filter_map(|s| s.lock().unwrap().as_ref().map(Vec::capacity))
            .sum();
        assert_eq!(bytes, 3 * (LAST - FIRST) + LAST);
        assert!(bytes < 8 * 1024 * 1024);
        assert_eq!(local.available(LAST).len(), 1);
        assert!(Pool::new(0).available(FIRST).is_empty());
    }
}
