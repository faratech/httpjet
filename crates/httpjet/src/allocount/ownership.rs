//! Optional process-wide samples for the allocount lab build. First reset starts
//! a cohort after warmup. Use a fresh process for every measurement because
//! subsequent count resets do not truncate the lifetimes of outstanding objects.
//!
//! Allocator paths must not allocate, lock or panic. Build the table outside
//! those paths. Retain only integer identities while storage is checked out.
//! The diagnostic output contains aggregate counts and never any addresses.

use std::cell::Cell;
use std::sync::OnceLock;
use std::sync::atomic::{
    AtomicU64, AtomicUsize,
    Ordering::{Acquire, Relaxed, Release},
};
use std::time::Instant;

static ACTIVE: OnceLock<Profile> = OnceLock::new();
const BUCKETS: usize = 8192;
const EVERY: u64 = 32;
const END_US: [u64; 4] = [10, 100, 1_000, 10_000];

#[derive(Default)]
struct Entry {
    ptr: AtomicUsize,
    owner: AtomicU64,
    birth_us: AtomicU64,
    bytes: AtomicU64,
}

struct Profile {
    epoch: Instant,
    table: Box<[[Entry; 2]]>,
    calls: AtomicU64,
    bytes: AtomicU64,
    sampled: AtomicU64,
    dropped: AtomicU64,
    same_bytes: AtomicU64,
    other_bytes: AtomicU64,
    same: [AtomicU64; 5],
    other: [AtomicU64; 5],
}

pub(crate) fn start() {
    ACTIVE.get_or_init(Profile::new);
}

fn thread_id() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    thread_local! { static ID: Cell<u64> = const { Cell::new(0) }; }
    ID.try_with(|id| {
        if id.get() == 0 {
            id.set(NEXT.fetch_add(1, Relaxed));
        }
        id.get()
    })
    .unwrap_or(0)
}

// Mix the call ordinal to avoid synchronizing with repeating request patterns.
// Use the same mixer on addresses so aligned slabs spread across the table.
fn mix(mut n: u64) -> u64 {
    n = (n ^ (n >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    n = (n ^ (n >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    n ^ (n >> 31)
}

impl Profile {
    fn new() -> Self {
        Self {
            epoch: Instant::now(),
            table: (0..BUCKETS).map(|_| Default::default()).collect(),
            calls: AtomicU64::new(0),
            bytes: AtomicU64::new(0),
            sampled: AtomicU64::new(0),
            dropped: AtomicU64::new(0),
            same_bytes: AtomicU64::new(0),
            other_bytes: AtomicU64::new(0),
            same: Default::default(),
            other: Default::default(),
        }
    }

    fn bucket(&self, ptr: usize) -> Option<&[Entry; 2]> {
        self.table.get(mix(ptr as u64) as usize % BUCKETS)
    }

    fn begin(&self, ptr: usize, owner: u64, us: u64, size: u64) {
        let Some(bucket) = self.bucket(ptr) else {
            return;
        };
        for entry in bucket {
            // No consumer can release this particular address until the
            // allocator returns it to the caller. Collisions never evict it.
            if entry.ptr.compare_exchange(0, ptr, Acquire, Relaxed).is_ok() {
                entry.birth_us.store(us, Relaxed);
                entry.owner.store(owner, Relaxed);
                entry.bytes.store(size, Relaxed);
                self.sampled.fetch_add(1, Release);
                return;
            }
        }
        self.dropped.fetch_add(1, Release);
    }

    fn end(&self, ptr: usize, info: impl FnOnce() -> (u64, u64)) {
        let Some(bucket) = self.bucket(ptr) else {
            return;
        };
        for entry in bucket {
            if entry.ptr.load(Relaxed) != ptr {
                continue;
            }
            let (owner, us) = info();
            let (histogram, bytes) = if entry.owner.load(Relaxed) == owner {
                (&self.same, &self.same_bytes)
            } else {
                (&self.other, &self.other_bytes)
            };
            let age = us.saturating_sub(entry.birth_us.load(Relaxed));
            if let Some(bin) = histogram.get(END_US.partition_point(|&limit| limit <= age)) {
                bin.fetch_add(1, Release);
                bytes.fetch_add(entry.bytes.load(Relaxed), Release);
            }
            entry.ptr.store(0, Release);
            return;
        }
    }
}

pub(super) fn allocated(ptr: *mut u8, size: usize) {
    if let Some(p) = ACTIVE.get().filter(|_| !ptr.is_null()) {
        let ordinal = p.calls.fetch_add(1, Relaxed);
        p.bytes.fetch_add(size as u64, Relaxed);
        if mix(ordinal).is_multiple_of(EVERY) {
            p.begin(
                ptr.addr(),
                thread_id(),
                p.epoch.elapsed().as_micros() as u64,
                size as u64,
            );
        }
    }
}

pub(super) fn released(ptr: *mut u8) {
    if let Some(p) = ACTIVE.get().filter(|_| !ptr.is_null()) {
        p.end(ptr.addr(), || {
            (thread_id(), p.epoch.elapsed().as_micros() as u64)
        });
    }
}

pub(crate) fn snapshot() -> Option<serde_json::Value> {
    let p = ACTIVE.get()?;
    let read = |n: &AtomicU64| n.load(Acquire);
    // Take all readings before serialization can count the report itself.
    // Read completed lifetimes first, then accepted samples and total calls.
    // Each completion publishes its allocation through a release increment.
    // Acquire those publications before counting accepted samples on ARM too.
    let same_bytes = read(&p.same_bytes);
    let other_bytes = read(&p.other_bytes);
    let same = p.same.each_ref().map(read);
    let other = p.other.each_ref().map(read);
    let sampled = read(&p.sampled);
    let collisions = read(&p.dropped);
    let calls = read(&p.calls);
    let bytes = read(&p.bytes);
    let summary = serde_json::json!({
        "calls": calls,
        "bytes": bytes,
        "sample_every": EVERY,
        "sampled": sampled,
        "collisions": collisions,
        "exclusive_us": END_US,
        "same_thread_sampled_bytes": same_bytes,
        "other_thread_sampled_bytes": other_bytes,
        "same_thread": same,
        "other_thread": other,
    });
    Some(summary)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_identity_and_time_boundaries_survive_collisions_and_reuse() {
        let p = Profile::new();
        let group = |addr: usize| mix(addr as u64) as usize % BUCKETS;
        let mut same = (2..).filter(|&n| group(n) == group(1));
        let b = same.next().unwrap();
        let c = same.next().unwrap();
        p.begin(1, 5, 200, 100);
        p.begin(b, 6, 200, 200);
        p.begin(c, 7, 200, 300);
        assert_eq!(p.dropped.load(Relaxed), 1);
        p.end(c, || (7, 201)); // Ignored because the collision was dropped.
        p.end(b, || (6, 209));
        p.end(b, || (6, 210)); // A second release cannot count the same sample.
        p.end(1, || (6, 210));
        p.begin(1, 8, 400, 400);
        p.end(1, || (8, 10_400));
        assert_eq!(p.sampled.load(Relaxed), 3);
        assert_eq!(p.same_bytes.load(Relaxed), 600);
        assert_eq!(p.other_bytes.load(Relaxed), 100);
        assert_eq!(p.same.each_ref().map(|n| n.load(Relaxed)), [1, 0, 0, 0, 1]);
        assert_eq!(p.other.each_ref().map(|n| n.load(Relaxed)), [0, 1, 0, 0, 0]);
    }

    #[test]
    fn observes_ownership_transferred_between_threads() {
        let p = Profile::new();
        p.begin(42, thread_id(), 100, 32);
        std::thread::scope(|s| {
            s.spawn(|| p.end(42, || (thread_id(), 1_099)));
        });
        assert_eq!(p.other[2].load(Relaxed), 1);
        assert_eq!(p.other_bytes.load(Relaxed), 32);
    }
}
