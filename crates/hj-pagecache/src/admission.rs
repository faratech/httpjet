//! W-TinyLFU **store-admission** filter for the origin page cache.
//!
//! The store runs a byte-weighted LRU for EVICTION (which entry to drop when a shard is full);
//! what it does NOT decide is whether a response is worth storing in the first place.
//! Behind Cloudflare the origin cache is an L2 — it mostly sees CF misses plus a long tail of
//! unique URLs, so storing (and precompressing) every cacheable response churns the
//! genuinely-recurring pages out and wastes RAM + CPU on one-hit-wonders.
//!
//! This is the missing admission half: a FIXED-memory count-min sketch of per-key
//! request frequency, aged periodically so a once-hot key fades, consulted before `store()`
//! so only keys that show reuse are admitted. It estimates frequency only — the caller picks
//! the (size-weighted) admission threshold.
//!
//! The caller compares the estimate with an ABSOLUTE threshold (there is no victim to
//! compare against), so collision noise must stay below one count: a never-requested key
//! has to read 0, or its first request is taken for its second and "admit on the second
//! sighting" turns into "admit everything". The table is therefore sized from the number
//! of records between two agings, not from the cache's byte budget (see [`AdmissionFilter::new`]).

use std::cell::Cell;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};

/// Counters probed per key. 4 is the classic TinyLFU choice.
const DEPTH: usize = 4;

/// Counters per block. A key's [`DEPTH`] counters share one block, and a block is one
/// cache line, so a record or an estimate costs one cache miss however large the table is.
const BLOCK: usize = 64;
/// Counters in each of the [`DEPTH`] quarters of a block.
const LANE: usize = BLOCK / DEPTH;

/// Counters per record of one aging period. At 16 the share of never-recorded keys that
/// already read 1 or more stays under 1% in steady state (distinct keys recorded once
/// each, the worst case); at 8 it is about 5%, at 4 about 30%.
const COUNTERS_PER_PERIOD_RECORD: u64 = 16;

/// Table size bounds, in counters (= bytes): 64 KiB to 64 MiB.
const MIN_COUNTERS: u64 = 1 << 16;
const MAX_COUNTERS: u64 = 1 << 26;

/// Smallest slice of blocks halved per [`AdmissionFilter::age_step`] claim (4096 counters).
/// Bounds the aging work any single request can be charged to a few µs instead of one
/// unlucky request sweeping the whole sketch inline.
const MIN_AGE_CHUNK_BLOCKS: u64 = 64;
const BACKGROUND_CHUNK_BLOCKS: u64 = 256;

/// The low half of the aging state counts unclaimed blocks and the high half
/// counts claimed blocks that still need to finish.
const AGE_REMAINING_MASK: u64 = u32::MAX as u64;
const AGE_CLAIMED_SHIFT: u32 = 32;
const AGE_ARMING: u64 = u64::MAX;

/// Per-thread record() calls accumulated before one flush to the shared `ops` counter.
/// record() runs on EVERY cacheable lookup on every worker; without batching, the `ops`
/// RMW would make that line one of the hottest cross-core cache lines in the process.
/// Batching shifts aging-cadence accuracy by at most one batch per thread,
/// which the sketch's documented approximation tolerance covers.
const OPS_FLUSH_EVERY: u32 = 128;

/// Blocks read by [`AdmissionFilter::occupancy`].
const OCCUPANCY_SAMPLE_BLOCKS: usize = 1024;

thread_local! {
    /// Per-thread count of record() calls not yet flushed to the shared op counter.
    /// Cell — never leaves the thread, zero synchronization on the common path.
    static OPS_BATCH: Cell<u32> = const { Cell::new(0) };
}

/// One cache line, so hot atomics never share a line with a neighbor.
#[repr(align(64))]
struct Padded(AtomicU64);

/// One cache line of independent byte counters.
#[repr(align(64))]
struct Block([AtomicU8; BLOCK]);

impl Block {
    fn new() -> Self {
        Block([const { AtomicU8::new(0) }; BLOCK])
    }

    #[inline]
    fn get_byte(&self, slot: usize) -> u8 {
        self.0[slot].load(Ordering::Relaxed)
    }

    #[inline]
    fn inc_byte(&self, slot: usize) {
        let counter = &self.0[slot];
        let count = counter.load(Ordering::Relaxed);
        // A concurrent update can affect this counter's estimate only. Each
        // store targets a single byte, so unrelated slots retain their counts.
        if count < u8::MAX {
            counter.store(count + 1, Ordering::Relaxed);
        }
    }

    #[inline]
    fn age_all(&self) {
        for counter in &self.0 {
            counter.store(counter.load(Ordering::Relaxed) >> 1, Ordering::Relaxed);
        }
    }
}

/// A frequency sketch over 64-bit page-cache key hashes.
pub struct AdmissionFilter {
    blocks: Box<[Block]>,
    /// `64 - log2(blocks.len())`: the block index is the top bits of the mixed key.
    block_shift: u32,
    sample: u64, // age (halve every counter) after this many record() ops
    /// Blocks halved per aging step while a pass is draining; sized so a
    /// pass finishes within a quarter of the period.
    age_chunk: u64,
    ops: Padded,
    /// Unclaimed and in-flight blocks of the current pass. Both counts must
    /// reach zero before another pass may begin.
    age_state: Padded,
    /// The serving process can schedule the scan on its blocking pool.
    aging_wakeup: OnceLock<Box<dyn Fn() + Send + Sync>>,
    aging_worker_scheduled: AtomicBool,
    /// Aging passes started since this filter was created.
    agings: AtomicU64,
}

impl AdmissionFilter {
    /// Size a filter for a cache of `max_mem_bytes`.
    ///
    /// The aging period is ~10 accesses per estimated entry (assuming a ~16 KiB average
    /// entry): every counter is halved after that many records, so stale frequencies
    /// decay. The table holds [`COUNTERS_PER_PERIOD_RECORD`] counters per record of one
    /// period, rounded up to a power of two within 64 KiB..64 MiB (128 MiB of cache:
    /// 2 MiB; 3 GiB: 32 MiB). A cache too large for the cap gets a shorter period instead
    /// of a noisier table.
    pub fn new(max_mem_bytes: u64) -> Self {
        let est_entries = (max_mem_bytes / 16_384).max(1024);
        let period = est_entries.saturating_mul(10).max(10_000);
        let counters = period
            .saturating_mul(COUNTERS_PER_PERIOD_RECORD)
            .clamp(MIN_COUNTERS, MAX_COUNTERS)
            .next_power_of_two();
        let sample = period.min(counters / COUNTERS_PER_PERIOD_RECORD);
        let blocks = (counters as usize / BLOCK).max(1);
        let age_chunk = (blocks as u64)
            .saturating_mul(u64::from(OPS_FLUSH_EVERY) * 4)
            .div_ceil(sample)
            .max(MIN_AGE_CHUNK_BLOCKS);
        AdmissionFilter {
            blocks: (0..blocks).map(|_| Block::new()).collect(),
            block_shift: u64::BITS - blocks.trailing_zeros(),
            sample,
            age_chunk,
            ops: Padded(AtomicU64::new(0)),
            age_state: Padded(AtomicU64::new(0)),
            aging_wakeup: OnceLock::new(),
            aging_worker_scheduled: AtomicBool::new(false),
            agings: AtomicU64::new(0),
        }
    }

    /// The block of `key` and its [`DEPTH`] distinct counters in it.
    #[inline]
    fn slots(&self, key: u64) -> (&Block, [usize; DEPTH]) {
        // Do not rely on the high bits of the key being well mixed. Fold them down and
        // multiply: the block index is the top bits of the product, ready first so the
        // one cache line can be fetched while the slots are derived from a second fold.
        let h = (key ^ (key >> 32)).wrapping_mul(0x9E37_79B9_7F4A_7C15);
        let block = &self.blocks[(h >> self.block_shift) as usize];
        let low = h ^ (h >> 29);
        // One counter in each quarter of the block. They are distinct by position, and
        // a block has 16^4 slot sets: a key that was never recorded rarely finds all
        // four of its counters raised by one other key. (A start and a step gave 1,024
        // sets and close to twice the false positives.)
        (
            block,
            std::array::from_fn(|i| i * LANE + ((low >> (20 + 4 * i)) as usize & (LANE - 1))),
        )
    }

    /// Count one access and run its independent cache lookup. ARM can fetch the
    /// counter line while the lookup visits its shard. Speculative probes that
    /// only count successful hits must still use `record` after accepting a hit.
    #[inline]
    pub fn record_lookup<T>(&self, key: u64, lookup: impl FnOnce() -> T) -> T {
        #[cfg(target_arch = "aarch64")]
        {
            let (block, _) = self.slots(key);
            // SAFETY: PRFM is a non-mutating prefetch hint. Its address is an
            // in-bounds counter block borrowed for the duration of the operation.
            unsafe {
                std::arch::asm!("prfm pstl1keep, [{p}]", p = in(reg) std::ptr::from_ref(block),
                    options(readonly, nostack, preserves_flags));
            }
            let result = lookup();
            self.record(key);
            result
        }
        #[cfg(not(target_arch = "aarch64"))]
        {
            self.record(key);
            lookup()
        }
    }

    /// Record one access of `key` (call on every cacheable lookup). Saturating per counter;
    /// halves the whole sketch every `sample` ops so once-hot-now-cold keys decay.
    #[inline]
    pub fn record(&self, key: u64) {
        let (block, slots) = self.slots(key);
        for slot in slots {
            block.inc_byte(slot);
        }
        // Account for records once per batch. The flush that reaches `sample`
        // can arm a pass. Standalone users advance it in bounded slices.
        OPS_BATCH.with(|b| {
            let n = b.get() + 1;
            b.set(n % OPS_FLUSH_EVERY);
            if n == OPS_FLUSH_EVERY {
                self.flush_ops();
            }
        });
    }

    /// Account OPS_FLUSH_EVERY batched records against the shared op counter and run the
    /// aging trigger/claim step once for the whole batch.
    #[inline(never)]
    fn flush_ops(&self) {
        let n = self
            .ops
            .0
            .fetch_add(OPS_FLUSH_EVERY as u64, Ordering::Relaxed)
            + OPS_FLUSH_EVERY as u64;
        let armed = n >= self.sample && self.try_arm_aging();
        let Some(wakeup) = self.aging_wakeup.get() else {
            self.age_step(self.age_chunk);
            return;
        };
        if armed {
            if !self.aging_worker_scheduled.swap(true, Ordering::AcqRel) {
                wakeup();
            }
            return;
        }
        // The blocking worker normally finishes before assistance is needed.
        // Advance one bounded slice if we fall behind a half-period deadline.
        let state = self.age_state.0.load(Ordering::Relaxed);
        let remaining = state & AGE_REMAINING_MASK;
        if state != AGE_ARMING && remaining != 0 {
            let blocks = self.blocks.len() as u64;
            let progress_target = blocks * n.min(self.sample).saturating_mul(2) / self.sample;
            let completed = blocks - remaining - (state >> AGE_CLAIMED_SHIFT);
            if completed < progress_target {
                self.age_step(self.age_chunk);
            }
        }
    }

    fn try_arm_aging(&self) -> bool {
        if self.age_state.0.load(Ordering::Relaxed) != 0
            || self
                .age_state
                .0
                .compare_exchange(0, AGE_ARMING, Ordering::AcqRel, Ordering::Relaxed)
                .is_err()
        {
            return false;
        }
        // Another thread may have armed and completed the pass corresponding
        // to the triggering count. Recheck after claiming the arming state.
        if self.ops.0.load(Ordering::Relaxed) < self.sample {
            self.age_state.0.store(0, Ordering::Release);
            return false;
        }
        self.ops.0.fetch_sub(self.sample, Ordering::Relaxed);
        self.agings.fetch_add(1, Ordering::Relaxed);
        self.age_state
            .0
            .store(self.blocks.len() as u64, Ordering::Release);
        true
    }

    /// Install a callback that schedules [`Self::drain_aging`] off the request
    /// path. When a new pass arms, the callback runs only if a worker is
    /// neither scheduled nor already draining. It should return promptly.
    /// Returns false if a callback is already installed.
    pub fn set_aging_wakeup(&self, wakeup: impl Fn() + Send + Sync + 'static) -> bool {
        self.aging_wakeup.set(Box::new(wakeup)).is_ok()
    }

    /// Drain aging work on a blocking worker.
    pub fn drain_aging(&self) {
        loop {
            while self.age_step(BACKGROUND_CHUNK_BLOCKS) {}
            // A pass that armed while we were draining saw the scheduled
            // flag and skipped its wakeup. Acquire that arm before checking
            // for remaining work. If a new worker wins the flag, let it drain.
            self.aging_worker_scheduled.swap(false, Ordering::AcqRel);
            let state = self.age_state.0.load(Ordering::Acquire);
            if state == AGE_ARMING || state & AGE_REMAINING_MASK == 0 {
                return;
            }
            if self
                .aging_worker_scheduled
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Relaxed)
                .is_err()
            {
                return;
            }
        }
    }

    /// Claim and halve one slice. The claim keeps the slice marked in flight
    /// until its updates finish, even if another worker has claimed the last slice.
    #[inline(never)]
    fn age_step(&self, limit: u64) -> bool {
        let mut state = self.age_state.0.load(Ordering::Acquire);
        loop {
            let remaining = state & AGE_REMAINING_MASK;
            if state == AGE_ARMING || remaining == 0 {
                return false;
            }
            let claim = remaining.min(limit);
            let claimed = claim << AGE_CLAIMED_SHIFT;
            match self.age_state.0.compare_exchange_weak(
                state,
                state - claim + claimed,
                Ordering::Acquire,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    let start = self.blocks.len() - remaining as usize;
                    for block in &self.blocks[start..start + claim as usize] {
                        block.age_all();
                    }
                    self.age_state.0.fetch_sub(claimed, Ordering::Release);
                    return true;
                }
                Err(current) => state = current,
            }
        }
    }

    /// Estimated access frequency of `key` — the min over its DEPTH counters (count-min).
    pub fn estimate(&self, key: u64) -> u8 {
        let (block, slots) = self.slots(key);
        let mut m = u8::MAX;
        for slot in slots {
            m = m.min(block.get_byte(slot));
            if m == 0 {
                break;
            }
        }
        m
    }

    /// Counters in the table (one byte each).
    pub fn counters(&self) -> u64 {
        (self.blocks.len() * BLOCK) as u64
    }

    /// Records between two agings.
    pub fn period_records(&self) -> u64 {
        self.sample
    }

    /// Aging passes started since this filter was created.
    pub fn aging_passes(&self) -> u64 {
        self.agings.load(Ordering::Relaxed)
    }

    /// Share of counters that are non-zero, from an evenly spaced sample of blocks.
    /// The chance that a never-recorded key already reads 1 or more is about this
    /// share to the power of [`DEPTH`]; it should stay well under one half.
    pub fn occupancy(&self) -> f64 {
        let stride = (self.blocks.len() / OCCUPANCY_SAMPLE_BLOCKS).max(1);
        let (mut seen, mut nonzero) = (0u64, 0u64);
        for block in self.blocks.iter().step_by(stride) {
            for slot in 0..BLOCK {
                seen += 1;
                nonzero += u64::from(block.get_byte(slot) != 0);
            }
        }
        nonzero as f64 / seen as f64
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unseen_is_zero_then_increments() {
        let f = AdmissionFilter::new(128 * 1024 * 1024);
        assert_eq!(f.estimate(0xABCD_1234), 0, "unseen key estimates 0");
        f.record(0xABCD_1234);
        assert_eq!(f.estimate(0xABCD_1234), 1);
        f.record(0xABCD_1234);
        assert_eq!(
            f.estimate(0xABCD_1234),
            2,
            "a 2nd sighting is what crosses the default admit bar"
        );
    }

    #[test]
    fn distinct_keys_are_independent() {
        let f = AdmissionFilter::new(128 * 1024 * 1024);
        for _ in 0..5 {
            f.record(111);
        }
        assert!(f.estimate(111) >= 5);
        // A never-recorded key reads ~0 in a wide sketch (collisions improbable at this width).
        assert_eq!(f.estimate(987_654_321), 0);
    }

    #[test]
    fn saturates_at_u8_max() {
        let f = AdmissionFilter::new(128 * 1024 * 1024);
        for _ in 0..300 {
            f.record(42);
        }
        // Saturating increment caps a counter at u8::MAX; aging may pull it below, but it must
        // never wrap to a small value.
        assert!(f.estimate(42) >= 100, "hot key stays hot, no wrap");
    }

    #[test]
    fn concurrent_updates_to_distinct_slots_are_preserved() {
        let block = Block::new();
        let start = std::sync::Barrier::new(8);
        std::thread::scope(|scope| {
            for slot in 0..8 {
                let (block, start) = (&block, &start);
                scope.spawn(move || {
                    start.wait();
                    for _ in 0..(100 + slot) {
                        block.inc_byte(slot);
                    }
                });
            }
        });
        for slot in 0..8 {
            assert_eq!(block.get_byte(slot), 100 + slot as u8);
        }

        for _ in 0..u8::MAX {
            block.inc_byte(0);
        }
        assert_eq!(block.get_byte(0), u8::MAX);
        assert_eq!(block.get_byte(1), 101);
    }

    #[test]
    fn aging_halves_counts() {
        let mut f = AdmissionFilter::new(128 * 1024 * 1024);
        f.sample = 8; // force an early aging pass
        for _ in 0..4 {
            f.record(7);
        }
        assert_eq!(f.estimate(7), 4);
        // Drive one ops FLUSH (records land thread-locally until the batch fills): the flush
        // crosses `sample` and arms the incremental halving pass. Extra records only pad the
        // batch — the trigger is >=, and key 7's counters stay untouched.
        for _ in 0..(2 * OPS_FLUSH_EVERY) {
            f.record(101);
        }
        f.drain_aging();
        assert_eq!(f.estimate(7), 2, "aged: 4 >> 1 == 2");
        assert!(f.aging_passes() >= 1);
    }

    #[test]
    fn aging_is_incremental_per_flush() {
        let mut f = AdmissionFilter::new(128 * 1024 * 1024);
        f.sample = 1; // any flush arms/advances an aging pass
        for _ in 0..OPS_FLUSH_EVERY {
            f.record(7); // exactly one flush fires (batch full)
        }
        let blocks = f.blocks.len() as u64;
        let rem = f.age_state.0.load(Ordering::Relaxed);
        // The arming flush also claimed the first chunk — but no more: the rest
        // of the pass is paid by later flushes, never one inline full sweep.
        assert_eq!(
            rem,
            blocks - f.age_chunk.min(blocks),
            "exactly one chunk claimed"
        );
    }

    #[test]
    fn late_aging_slice_keeps_the_next_pass_pending() {
        let mut filter = AdmissionFilter::new(128 << 20);
        filter.sample = u64::from(OPS_FLUSH_EVERY);
        filter.flush_ops();
        assert_eq!(filter.aging_passes(), 1);

        // Simulate a worker that claimed the last slice and has yet to finish.
        let claimed = 1 << AGE_CLAIMED_SHIFT;
        filter.age_state.0.store(claimed, Ordering::Relaxed);
        filter.flush_ops();
        assert_eq!(filter.aging_passes(), 1);
        assert_eq!(filter.ops.0.load(Ordering::Relaxed), filter.sample);

        filter.age_state.0.fetch_sub(claimed, Ordering::Release);
        filter.flush_ops();
        assert_eq!(filter.aging_passes(), 2);
        assert_eq!(filter.ops.0.load(Ordering::Relaxed), filter.sample);
        filter.drain_aging();
        assert_eq!(filter.age_state.0.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn foreground_completion_coalesces_pending_worker_wakeups() {
        let mut filter = AdmissionFilter::new(128 << 20);
        filter.sample = u64::from(OPS_FLUSH_EVERY);
        let wakes = std::sync::Arc::new(AtomicU64::new(0));
        let wake_counter = wakes.clone();
        assert!(filter.set_aging_wakeup(move || {
            wake_counter.fetch_add(1, Ordering::Relaxed);
        }));

        for _ in 0..3 {
            filter.flush_ops();
            while filter.age_step(filter.age_chunk) {}
        }
        assert_eq!(filter.aging_passes(), 3);
        assert_eq!(wakes.load(Ordering::Relaxed), 1);

        filter.drain_aging();
        filter.flush_ops();
        assert_eq!(wakes.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn concurrent_records_advance_aging_without_a_wakeup() {
        let filter = AdmissionFilter::new(128 << 20);
        std::thread::scope(|scope| {
            for worker in 0..4u64 {
                let filter = &filter;
                scope.spawn(move || {
                    let mut seed = worker;
                    for _ in 0..(1 << 16) {
                        filter.record(splitmix(&mut seed));
                    }
                });
            }
        });
        assert_eq!(filter.aging_passes(), 3);
        filter.drain_aging();
        assert_eq!(filter.age_state.0.load(Ordering::Relaxed), 0);
        assert_eq!(filter.counters(), 2 << 20);
    }

    #[test]
    fn a_key_uses_distinct_counters_of_one_block() {
        let f = AdmissionFilter::new(128 * 1024 * 1024);
        let mut state = 0x1234_5678_9abc_def0u64;
        for _ in 0..10_000 {
            let (_, mut slots) = f.slots(splitmix(&mut state));
            slots.sort_unstable();
            assert!(slots.windows(2).all(|pair| pair[0] != pair[1]));
            assert!(slots.iter().all(|slot| *slot < BLOCK));
        }
    }

    #[test]
    fn an_aging_pass_ends_well_inside_its_period() {
        for mem in [16u64 << 20, 128 << 20, 1 << 30, 3 << 30, 64 << 30] {
            let f = AdmissionFilter::new(mem);
            let steps = (f.blocks.len() as u64).div_ceil(f.age_chunk);
            assert!(
                steps * u64::from(OPS_FLUSH_EVERY) <= f.sample / 2,
                "cache of {mem} bytes: a pass takes {steps} steps, period is {} records",
                f.sample
            );
            assert!(f.counters() >= f.sample * COUNTERS_PER_PERIOD_RECORD);
            assert!(f.counters() <= MAX_COUNTERS);
        }
    }

    fn splitmix(state: &mut u64) -> u64 {
        *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = *state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// The share of never-recorded keys that read 0 after `periods` aging periods in
    /// which every record is a different key (nothing recurs: the worst case for noise).
    fn unseen_share_reading_zero(max_mem_bytes: u64, periods: u64) -> f64 {
        let f = AdmissionFilter::new(max_mem_bytes);
        let mut state = max_mem_bytes ^ 0x00C0_FFEE;
        // Stop three quarters into the period after the last aging, with that pass
        // drained: the records since are the noise a new key meets.
        for _ in 0..(f.period_records() * periods + f.period_records() * 3 / 4) {
            f.record(splitmix(&mut state));
        }
        let probes = 20_000u32;
        let zero = (0..probes)
            .filter(|_| f.estimate(splitmix(&mut state)) == 0)
            .count();
        zero as f64 / f64::from(probes)
    }

    /// (#1231) With the absolute admit bar, a key that was never requested must read 0,
    /// or its first request passes for its second. The old table (at most 1 Mi counters,
    /// sized from the byte budget) left no unseen key reading 0 at any of these sizes.
    #[test]
    fn a_never_requested_key_reads_zero_at_production_sizes() {
        for (budget, max_mem_bytes) in [
            ("128 MiB (the default)", 128u64 << 20),
            ("1 GiB", 1 << 30),
            ("3 GiB", 3 << 30),
        ] {
            let share = unseen_share_reading_zero(max_mem_bytes, 2);
            // One slot per quarter of the block reads 99.8% or better here; a start and
            // a step inside the block read 99.5% at the largest size.
            assert!(
                share >= 0.997,
                "cache budget {budget}: only {:.1}% of never-requested keys read 0",
                share * 100.0
            );
        }
    }

    /// URLs that differ only in a trailing number are the worst case of a weak key hash,
    /// here FNV-1a over the key fields; they must spread as well as random keys.
    #[test]
    fn sequential_urls_hashed_like_cache_keys_stay_below_the_noise_floor() {
        let fnv = |url: &str| {
            let mut h: u64 = 0xcbf2_9ce4_8422_2325;
            for part in [
                &b"\x2a\0\0\0"[..],
                b"\x01",
                b"forum.example",
                url.as_bytes(),
                b"",
                b"",
            ] {
                for byte in part {
                    h = (h ^ u64::from(*byte)).wrapping_mul(0x0000_0100_0000_01B3);
                }
                h = (h ^ 0xFF).wrapping_mul(0x0000_0100_0000_01B3);
            }
            h
        };
        let f = AdmissionFilter::new(1 << 30);
        let recorded = f.period_records() * 3 / 4;
        for n in 0..recorded {
            f.record(fnv(&format!("/threads/topic.{n}/")));
        }
        let probes = 20_000u64;
        let zero = (0..probes)
            .filter(|n| f.estimate(fnv(&format!("/threads/topic.{}/", recorded + n))) == 0)
            .count();
        assert!(
            zero as f64 / probes as f64 >= 0.97,
            "only {zero} of {probes} unseen URLs read 0"
        );
        assert!((0..2000).all(|n| f.estimate(fnv(&format!("/threads/topic.{n}/"))) >= 1));
    }

    #[test]
    fn a_repeated_key_is_still_counted_among_many_others() {
        let f = AdmissionFilter::new(1 << 30);
        let mut state = 7u64;
        let repeated: Vec<u64> = (0..1000).map(|_| splitmix(&mut state)).collect();
        for key in &repeated {
            f.record(*key);
        }
        for _ in 0..f.period_records() / 2 {
            f.record(splitmix(&mut state));
        }
        for key in &repeated {
            f.record(*key);
        }
        assert!(repeated.iter().all(|key| f.estimate(*key) >= 2));
    }

    #[test]
    fn occupancy_tracks_the_recorded_share() {
        let f = AdmissionFilter::new(128 << 20);
        assert_eq!(f.occupancy(), 0.0);
        let mut state = 99u64;
        for _ in 0..f.period_records() / 2 {
            f.record(splitmix(&mut state));
        }
        let occupancy = f.occupancy();
        assert!(occupancy > 0.0 && occupancy < 0.25, "occupancy {occupancy}");
    }
}
