//! Tables of brotli encoders, passed on from one encoder to the next.
//!
//! An encoder takes about 3 MiB at the quality of a response and 35 MiB at that of a stored
//! variant. New for every body, that was 750 and more page faults each.

use std::any::{Any, TypeId};
use std::io::Write;
use std::sync::Mutex;

use brotli::enc::combined_alloc::BrotliAlloc;
use brotli::enc::writer::CompressorWriterCustomAlloc;
use brotli::memory::{Allocator, SliceWrapper, SliceWrapperMut};

pub(crate) type BrotliWriter<W> = CompressorWriterCustomAlloc<W, RingBuf, Tables>;

const BROTLI_RING_BYTES: usize = 4096;
const BROTLI_RING_POOL_CAP: usize = 16;

thread_local! {
    static BROTLI_RING_POOL: std::cell::RefCell<Vec<Vec<u8>>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

/// Pooled 4 KiB output ring buffer for [`BrotliWriter`], avoiding an unpooled
/// 4 KiB zeroed allocation + `madvise(MADV_DONTNEED)` page fault per brotli encode.
pub(crate) struct RingBuf(Vec<u8>);

impl RingBuf {
    fn take() -> Self {
        let buf = BROTLI_RING_POOL
            .with(|cell| cell.borrow_mut().pop())
            .unwrap_or_else(|| vec![0u8; BROTLI_RING_BYTES]);
        Self(buf)
    }
}

impl Default for RingBuf {
    fn default() -> Self {
        Self(Vec::new())
    }
}

impl SliceWrapper<u8> for RingBuf {
    fn slice(&self) -> &[u8] {
        &self.0
    }
}

impl SliceWrapperMut<u8> for RingBuf {
    fn slice_mut(&mut self) -> &mut [u8] {
        &mut self.0
    }
}

impl Drop for RingBuf {
    fn drop(&mut self) {
        let buf = std::mem::take(&mut self.0);
        if buf.len() == BROTLI_RING_BYTES && buf.capacity() == BROTLI_RING_BYTES {
            let _ = BROTLI_RING_POOL.try_with(|cell| {
                if let Ok(mut pool) = cell.try_borrow_mut()
                    && pool.len() < BROTLI_RING_POOL_CAP
                {
                    pool.push(buf);
                }
            });
        }
    }
}

pub(crate) fn brotli_writer<W: Write>(out: W, quality: u32, lgwin: u32) -> BrotliWriter<W> {
    CompressorWriterCustomAlloc::new(
        out,
        RingBuf::take(),
        Tables::take((quality, lgwin)),
        quality,
        lgwin,
    )
}

/// Most bytes kept for encoders to come.
const KEPT_BYTES: usize = 64 * 1024 * 1024;
/// Smaller ones are left to the process allocator.
const SMALLEST_KEPT: usize = 4096;
/// Encoders a table is kept for without being used. Table sizes follow the body's: were a
/// table let go by the first small page, every larger page after one would pay for it again.
const IDLE_ENCODERS: u8 = 16;

static KEPT: Mutex<Vec<Kept>> = Mutex::new(Vec::new());

struct Kept {
    params: (u32, u32),
    bytes: usize,
    tables: Vec<Free>,
}

/// A `Vec<T>` nobody uses.
struct Free {
    of: TypeId,
    bytes: usize,
    /// Encoders in a row that had it and didn't use it.
    idle: u8,
    vec: Box<dyn Any + Send + Sync>,
}

pub(crate) struct Table<T>(Vec<T>);

impl<T> Default for Table<T> {
    fn default() -> Self {
        Self(Vec::new())
    }
}

impl<T> SliceWrapper<T> for Table<T> {
    fn slice(&self) -> &[T] {
        &self.0
    }
}

impl<T> SliceWrapperMut<T> for Table<T> {
    fn slice_mut(&mut self) -> &mut [T] {
        &mut self.0
    }
}

/// The allocator of one encoder.
pub(crate) struct Tables {
    params: (u32, u32),
    /// From the encoders before.
    inherited: Vec<Free>,
    returned: Vec<Free>,
}

impl Tables {
    fn take(params: (u32, u32)) -> Self {
        let inherited = KEPT.lock().ok().and_then(|mut kept| {
            let at = kept.iter().rposition(|set| set.params == params)?;
            Some(kept.remove(at).tables)
        });
        Self {
            params,
            inherited: inherited.unwrap_or_default(),
            returned: Vec::new(),
        }
    }
}

/// Room for `len` entries and up to a quarter more, so that bodies of about the same size
/// have use for each other's tables.
fn with_slack(len: usize) -> usize {
    let step = (len.next_power_of_two() / 8).max(1);
    len.next_multiple_of(step)
}

fn smallest_fitting<T: 'static>(free: &mut Vec<Free>, bytes: usize) -> Option<Vec<T>> {
    let (at, _) = free
        .iter()
        .enumerate()
        .filter(|(_, table)| table.of == TypeId::of::<T>() && table.bytes >= bytes)
        .min_by_key(|(_, table)| table.bytes)?;
    free.swap_remove(at).vec.downcast().ok().map(|vec| *vec)
}

impl<T: Clone + Default + Send + Sync + 'static> Allocator<T> for Tables {
    type AllocatedMemory = Table<T>;

    fn alloc_cell(&mut self, len: usize) -> Table<T> {
        let bytes = len * size_of::<T>();
        if bytes < SMALLEST_KEPT {
            return Table(vec![T::default(); len]);
        }
        let used = smallest_fitting(&mut self.returned, bytes)
            .or_else(|| smallest_fitting(&mut self.inherited, bytes));
        Table(match used {
            Some(mut vec) => {
                vec.clear();
                vec.resize(len, T::default());
                vec
            }
            None => {
                let mut vec = vec![T::default(); with_slack(len)];
                vec.truncate(len);
                vec
            }
        })
    }

    fn free_cell(&mut self, table: Table<T>) {
        let bytes = table.0.capacity() * size_of::<T>();
        if bytes >= SMALLEST_KEPT {
            self.returned.push(Free {
                of: TypeId::of::<T>(),
                bytes,
                idle: 0,
                vec: Box::new(table.0),
            });
        }
    }
}

impl BrotliAlloc for Tables {}

impl Drop for Tables {
    fn drop(&mut self) {
        let mut bytes = self.returned.iter().map(|table| table.bytes).sum::<usize>();
        if bytes == 0 || bytes > KEPT_BYTES {
            return;
        }
        for mut table in self.inherited.drain(..) {
            table.idle += 1;
            if table.idle < IDLE_ENCODERS && bytes + table.bytes <= KEPT_BYTES {
                bytes += table.bytes;
                self.returned.push(table);
            }
        }
        let Ok(mut kept) = KEPT.lock() else { return };
        let mut room = KEPT_BYTES - kept.iter().map(|set| set.bytes).sum::<usize>();
        // Encoders take from the back, so the front is what was idle for longest.
        let mut cold = 0;
        for set in kept.iter() {
            if room >= bytes {
                break;
            }
            room += set.bytes;
            cold += 1;
        }
        let evicted: Vec<_> = kept.drain(..cold).collect();
        kept.push(Kept {
            params: self.params,
            bytes,
            tables: std::mem::take(&mut self.returned),
        });
        drop(kept);
        drop(evicted);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    static ALONE: Mutex<()> = Mutex::new(());

    fn alone() -> std::sync::MutexGuard<'static, ()> {
        let alone = ALONE
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        KEPT.lock().unwrap().clear();
        alone
    }

    fn noise(len: usize, seed: u64) -> Vec<u8> {
        let mut state = seed | 1;
        (0..len)
            .map(|at| {
                state = state
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(at as u64);
                b"<div class=\"post\">the quick brown fox</div>\n0123456789"
                    [(state >> 58) as usize % 54]
            })
            .collect()
    }

    #[test]
    fn used_tables_do_not_change_the_output() {
        let _alone = alone();
        for quality in [0, 1, 4, 5, 9, 11] {
            for lgwin in [16, 19] {
                for (len, seed) in [(300_000, 1), (40, 2), (75_000, 3), (0, 4), (120_000, 5)] {
                    let body = noise(len, seed);
                    let mut ours = brotli_writer(Vec::new(), quality, lgwin);
                    let mut fresh = brotli::CompressorWriter::new(Vec::new(), 4096, quality, lgwin);
                    for part in body.chunks(33_000) {
                        ours.write_all(part).unwrap();
                        fresh.write_all(part).unwrap();
                        if seed == 5 {
                            ours.flush().unwrap();
                            fresh.flush().unwrap();
                        }
                    }
                    assert!(
                        ours.into_inner() == fresh.into_inner(),
                        "quality {quality}, window {lgwin}, {len} bytes"
                    );
                }
            }
        }
    }

    #[test]
    fn the_next_encoder_gets_the_tables_cleared() {
        let _alone = alone();
        let params = (5, 23);
        let mut first = Tables::take(params);
        let mut table: Table<u32> = first.alloc_cell(100_000);
        table.slice_mut().fill(7);
        let at = table.slice().as_ptr();
        first.free_cell(table);
        let small: Table<u32> = first.alloc_cell(10);
        first.free_cell(small);
        drop(first);

        assert!(Tables::take((6, 23)).inherited.is_empty());
        let mut second = Tables::take(params);
        let other: Table<u64> = second.alloc_cell(1_000);
        assert!(second.returned.is_empty() && second.inherited.len() == 1);
        second.free_cell(other);
        let again: Table<u32> = second.alloc_cell(60_000);
        assert_eq!(again.slice().as_ptr(), at);
        assert_eq!(again.slice().len(), 60_000);
        assert!(again.slice().iter().all(|&entry| entry == 0));
        drop(again);
        drop(second);

        let third = Tables::take(params);
        assert_eq!(
            third.inherited.len(),
            1,
            "only what the second one gave back"
        );
        assert_eq!(third.inherited[0].bytes, with_slack(1_000) * 8);
    }

    #[test]
    fn a_small_body_leaves_the_tables_of_a_large_one() {
        let _alone = alone();
        let params = (5, 25);
        let encode = |entries: usize| {
            let mut set = Tables::take(params);
            let table: Table<u32> = set.alloc_cell(entries);
            let at = table.slice().as_ptr() as usize;
            set.free_cell(table);
            at
        };
        let large = encode(100_000);
        let small = encode(100_001 - 1_000);
        assert_eq!(small, large, "a smaller one fits in it");
        let encode_other = || {
            let mut set = Tables::take(params);
            let table: Table<u64> = set.alloc_cell(2_000);
            set.free_cell(table);
        };
        (1..IDLE_ENCODERS).for_each(|_| encode_other());
        assert_eq!(encode(100_000), large);
        (0..IDLE_ENCODERS).for_each(|_| encode_other());
        let kept = Tables::take(params);
        assert_eq!(
            kept.inherited.len(),
            1,
            "what nobody uses any more is let go"
        );
    }

    #[test]
    fn slack_is_at_most_a_quarter() {
        for len in [1, 2, 3, 7, 8, 9, 1_000, 4_096, 4_097, 65_537, 1 << 23] {
            let room = with_slack(len);
            assert!(
                room >= len && room <= len + len.div_ceil(4),
                "{len}: {room}"
            );
        }
        assert_eq!(with_slack(1 << 23), 1 << 23);
    }

    #[test]
    fn the_coldest_make_room_within_the_limit() {
        let _alone = alone();
        let give = |params, bytes| {
            let mut set = Tables::take(params);
            let table: Table<u8> = set.alloc_cell(bytes);
            set.free_cell(table);
            set
        };
        let has = |params| KEPT.lock().unwrap().iter().any(|set| set.params == params);
        drop(give((4, 20), KEPT_BYTES / 2));
        drop(give((4, 21), KEPT_BYTES / 4));
        drop(give((4, 22), KEPT_BYTES + 1));
        assert!(has((4, 20)) && has((4, 21)) && !has((4, 22)));
        drop(give((4, 23), KEPT_BYTES / 2));
        assert!(!has((4, 20)) && has((4, 21)) && has((4, 23)));
        let sets: Vec<_> = (0..70).map(|_| give((4, 24), 1 << 20)).collect();
        drop(sets);
        let kept = KEPT
            .lock()
            .unwrap()
            .iter()
            .map(|set| set.bytes)
            .sum::<usize>();
        assert!(kept <= KEPT_BYTES);
        KEPT.lock().unwrap().clear();
    }
}
