//! Shared cache primitives for httpjet.
//!
//! The former two-tier (in-mem + mmap) static `FileCache` had no runtime
//! consumers — the binary's static serving goes through `hj-pagecache`, and the
//! page index builds on this crate's [`sharded::ShardedCache`] — so it was
//! removed (#298). What remains is:
//!
//! * [`sharded`] — the shared, strongly-consistent sharded byte-weighted LRU
//!   primitive that `hj-pagecache`'s page store indexes with.
//! * [`StaticCaps`] — the capacity of the static-file store, from `<tuning>`.

use hj_config::model::Tuning;

/// The shared, strongly-consistent sharded byte-weighted LRU primitive. Lives here (not a
/// separate crate) so it is the one in-process cache `hj-pagecache`'s page store
/// builds on (`hj_cache::sharded::ShardedCache`).
pub mod sharded;

// LiteSpeed sizes two tiers, files held in memory and mapped files. A 0 in `<tuning>` takes
// the default here. Its totals (4 GiB in memory by default) are too large for a small host,
// so each has an upper limit.
const DEFAULT_IN_MEM_TOTAL: u64 = 256 * 1024 * 1024;
const DEFAULT_IN_MEM_FILE: u64 = 1024 * 1024;
const DEFAULT_MMAP_TOTAL: u64 = 512 * 1024 * 1024;
const DEFAULT_MMAP_FILE: u64 = 16 * 1024 * 1024;
const MAX_IN_MEM_TOTAL: u64 = 1024 * 1024 * 1024;
const MAX_MMAP_TOTAL: u64 = 2 * 1024 * 1024 * 1024;

/// Capacity of the static-file store, which takes the place of both LiteSpeed tiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StaticCaps {
    /// Largest file it holds, in bytes.
    pub max_object: u64,
    /// Total budget in bytes.
    pub total: u64,
}

impl StaticCaps {
    pub fn from_tuning(t: &Tuning) -> Self {
        let or_default = |value, default| if value == 0 { default } else { value };
        let in_mem_file = or_default(t.max_cached_file_size, DEFAULT_IN_MEM_FILE);
        let mmap_file = or_default(t.max_mmap_file_size, DEFAULT_MMAP_FILE);
        let in_mem = or_default(t.total_in_mem_cache_size, DEFAULT_IN_MEM_TOTAL);
        let mmap = or_default(t.total_mmap_cache_size, DEFAULT_MMAP_TOTAL).min(MAX_MMAP_TOTAL);
        StaticCaps {
            // What either tier takes, but never more than the mapped tier holds.
            max_object: mmap_file.max(in_mem_file).min(mmap),
            total: in_mem.min(MAX_IN_MEM_TOTAL) + mmap,
        }
    }
}

/// Sharded per-thread counter (64 × 128 B cache lines) so hot per-request
/// counters never bounce cache lines across cores.
pub struct ShardedCounter(Box<[CounterShard; 64]>);

#[repr(align(128))]
#[derive(Default)]
struct CounterShard(std::sync::atomic::AtomicU64);

#[inline]
fn counter_shard_index() -> usize {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    thread_local! {
        static IDX: usize = (NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed) as usize) & 63;
    }
    IDX.with(|&i| i)
}

impl Default for ShardedCounter {
    fn default() -> Self {
        Self::new(0)
    }
}

impl ShardedCounter {
    /// Create a new sharded counter initialized to `val`.
    pub fn new(val: u64) -> Self {
        let shards: Box<[CounterShard; 64]> =
            Box::new(std::array::from_fn(|_| CounterShard::default()));
        if val != 0 {
            shards[0].0.store(val, std::sync::atomic::Ordering::Relaxed);
        }
        Self(shards)
    }

    /// Add `val` to the calling thread's shard, returning its previous value.
    #[inline]
    pub fn fetch_add(&self, val: u64, order: std::sync::atomic::Ordering) -> u64 {
        self.0[counter_shard_index()].0.fetch_add(val, order)
    }

    /// Sum all shards using `order`.
    #[inline]
    pub fn load(&self, order: std::sync::atomic::Ordering) -> u64 {
        self.0
            .iter()
            .fold(0u64, |acc, s| acc.wrapping_add(s.0.load(order)))
    }
}

#[cfg(test)]
mod caps_tests {
    use super::*;

    #[test]
    fn static_caps_follow_the_tuning_and_its_limits() {
        const MIB: u64 = 1024 * 1024;
        let caps = |in_mem_file, in_mem, mmap_file, mmap| {
            let caps = StaticCaps::from_tuning(&Tuning {
                max_cached_file_size: in_mem_file,
                total_in_mem_cache_size: in_mem,
                max_mmap_file_size: mmap_file,
                total_mmap_cache_size: mmap,
                ..Tuning::default()
            });
            (caps.max_object, caps.total)
        };
        let default = StaticCaps::from_tuning(&Tuning::default());
        assert_eq!((default.max_object, default.total), (4 * MIB, 3072 * MIB));
        assert_eq!(caps(0, 0, 0, 0), (16 * MIB, 768 * MIB));
        // The production configuration.
        assert_eq!(
            caps(4 * MIB, 4096 * MIB, MIB / 4, 2048 * MIB),
            (4 * MIB, 3072 * MIB)
        );
        // Below the limits, and a file size above the mapped total.
        assert_eq!(
            caps(MIB, 100 * MIB, 2 * MIB, 50 * MIB),
            (2 * MIB, 150 * MIB)
        );
        assert_eq!(caps(MIB, 1, 64 * MIB, 8 * MIB), (8 * MIB, 8 * MIB + 1));
    }
}
