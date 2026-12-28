//! Recycled heap memory for large, short-lived per-request values.
//!
//! Production mimalloc runs with `purge_delay=0`: a page whose last block is
//! freed is decommitted at once, and the next allocation faults it back in.
//! A per-request future or buffer of several KiB lands in a size class with
//! only a handful of blocks per page, so every burst of requests re-faulted
//! those pages. These pools keep freed memory for the next request instead:
//! [`Recycled`] for values that need a stable address (pinned futures), and
//! [`TieredPool`] for owned buffers.
//!
//! Both are per-thread free lists backed by a shared overflow list. A request
//! is often allocated on one thread and finished on another (a migrated task,
//! a tail task, a spawn from a single receiver loop); with per-thread lists
//! alone one thread's list overflows and frees while another's runs dry and
//! allocates. Moves between the tiers are batched, so the shared lock is taken
//! once per several values, not per request. Every tier is capped, so the pools
//! only grow to the peak concurrency they serve.

use bytes::Bytes;
use std::alloc::Layout;
use std::cell::RefCell;
use std::future::Future;
use std::pin::Pin;
use std::ptr::NonNull;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::{Mutex, PoisonError};
use std::task::{Context, Poll};
use std::thread::LocalKey;

/// Distinct layouts pooled; further layouts fall through to the allocator.
const MAX_LAYOUTS: usize = 16;
/// Bytes of free slots one thread keeps per layout (at least one slot).
pub const LOCAL_POOL_BYTES: usize = 512 * 1024;
/// Free slots one thread keeps per layout, however small. A value that is made on one
/// thread and dropped on another only comes back once the second thread's list is full.
const LOCAL_POOL_SLOTS: usize = 256;
/// Bytes of free slots the shared overflow keeps per layout (at least one slot).
pub const SHARED_POOL_BYTES: usize = 1024 * 1024;

fn slots(bytes: usize, layout: Layout) -> usize {
    (bytes / layout.size()).max(1)
}

fn local_slots(layout: Layout) -> usize {
    slots(LOCAL_POOL_BYTES, layout).min(LOCAL_POOL_SLOTS)
}

/// A free slot: plain memory of its bucket's layout.
struct Slot(NonNull<u8>);

// SAFETY: a free slot holds no value; it is memory owned by whichever list holds it.
unsafe impl Send for Slot {}

struct Bucket {
    layout: Layout,
    free: Vec<Slot>,
}

struct Pool {
    buckets: Vec<Bucket>,
}

impl Pool {
    const fn new() -> Self {
        Self {
            buckets: Vec::new(),
        }
    }

    fn bucket(&mut self, layout: Layout) -> Option<&mut Bucket> {
        let idx = match self.buckets.iter().position(|b| b.layout == layout) {
            Some(idx) => idx,
            None if self.buckets.len() < MAX_LAYOUTS => {
                self.buckets.push(Bucket {
                    layout,
                    free: Vec::new(),
                });
                self.buckets.len() - 1
            }
            None => return None,
        };
        self.buckets.get_mut(idx)
    }
}

impl Drop for Pool {
    fn drop(&mut self) {
        for bucket in &mut self.buckets {
            for slot in bucket.free.drain(..) {
                // SAFETY: every pooled slot came from `std::alloc::alloc(bucket.layout)`
                // (see `alloc_slot`) and is owned by the pool alone.
                unsafe { std::alloc::dealloc(slot.0.as_ptr(), bucket.layout) };
            }
        }
    }
}

thread_local! {
    static LOCAL: RefCell<Pool> = const { RefCell::new(Pool::new()) };
}

static SHARED: Mutex<Pool> = Mutex::new(Pool::new());

fn take_slot(layout: Layout) -> Option<Slot> {
    LOCAL
        .try_with(|local| {
            let mut local = local.try_borrow_mut().ok()?;
            let bucket = local.bucket(layout)?;
            if let Some(slot) = bucket.free.pop() {
                return Some(slot);
            }
            let mut shared = SHARED.lock().unwrap_or_else(PoisonError::into_inner);
            let from = shared.bucket(layout)?;
            let n = (local_slots(layout) / 2).max(1).min(from.free.len());
            let at = from.free.len() - n;
            bucket.free.extend(from.free.drain(at..));
            bucket.free.pop()
        })
        .ok()
        .flatten()
}

/// Pool `slot`; hands it back when every tier is full.
fn give_slot(slot: Slot, layout: Layout) -> Option<Slot> {
    let local_cap = local_slots(layout);
    let fallback = Slot(slot.0);
    LOCAL
        .try_with(|local| {
            let Ok(mut local) = local.try_borrow_mut() else {
                return Some(slot);
            };
            let Some(bucket) = local.bucket(layout) else {
                return Some(slot);
            };
            if bucket.free.len() >= local_cap {
                let mut shared = SHARED.lock().unwrap_or_else(PoisonError::into_inner);
                let Some(to) = shared.bucket(layout) else {
                    return Some(slot);
                };
                let room = slots(SHARED_POOL_BYTES, layout).saturating_sub(to.free.len());
                let n = (local_cap / 2).max(1).min(room);
                let at = bucket.free.len() - n;
                to.free.extend(bucket.free.drain(at..));
                if n == 0 {
                    return Some(slot);
                }
            }
            bucket.free.push(slot);
            None
        })
        .unwrap_or(Some(fallback))
}

fn alloc_slot(layout: Layout) -> NonNull<u8> {
    if let Some(slot) = take_slot(layout) {
        return slot.0;
    }
    // SAFETY: callers pass a non-zero-sized layout.
    let raw = unsafe { std::alloc::alloc(layout) };
    NonNull::new(raw).unwrap_or_else(|| std::alloc::handle_alloc_error(layout))
}

fn release_slot(ptr: NonNull<u8>, layout: Layout) {
    if let Some(slot) = give_slot(Slot(ptr), layout) {
        // SAFETY: `ptr` came from `alloc_slot(layout)`; the pools declined it, so this
        // is its only owner.
        unsafe { std::alloc::dealloc(slot.0.as_ptr(), layout) };
    }
}

/// A per-thread free list of owned values backed by a shared overflow list (see
/// the module docs). Declare the thread-local tier with `thread_local!` and pass
/// it in: `static POOL: TieredPool<BytesMut> = TieredPool::new(&LOCAL, 8, 32);`.
pub struct TieredPool<T: 'static> {
    local: &'static LocalKey<RefCell<Vec<T>>>,
    shared: Mutex<Shared<T>>,
    local_cap: usize,
    shared_cap: usize,
    // Regular pools count slots. The response pool counts the capacities
    // of its idle buffers so large and small bodies share a single limit.
    charge: Option<fn(&T) -> usize>,
}

struct Shared<T> {
    free: Vec<T>,
    used: usize,
}

impl<T: Send + 'static> TieredPool<T> {
    pub const fn new(
        local: &'static LocalKey<RefCell<Vec<T>>>,
        local_cap: usize,
        shared_cap: usize,
    ) -> Self {
        Self {
            local,
            shared: Mutex::new(Shared {
                free: Vec::new(),
                used: 0,
            }),
            local_cap,
            shared_cap,
            charge: None,
        }
    }

    fn refill(&self, local: &mut Vec<T>) {
        let mut shared = self.shared.lock().unwrap_or_else(PoisonError::into_inner);
        let n = (self.local_cap / 2).max(1).min(shared.free.len());
        let at = shared.free.len() - n;
        if let Some(charge) = self.charge {
            shared.used -= shared.free.iter().rev().take(n).map(charge).sum::<usize>();
        }
        local.extend(shared.free.drain(at..));
    }

    pub fn take(&self) -> Option<T> {
        self.local
            .try_with(|local| {
                let mut local = local.try_borrow_mut().ok()?;
                if let Some(value) = local.pop() {
                    return Some(value);
                }
                self.refill(&mut local);
                local.pop()
            })
            .ok()
            .flatten()
    }

    /// Keep `value` for reuse; it is dropped (outside any lock) when every tier is full.
    pub fn give(&self, value: T) {
        let mut value = Some(value);
        let _ = self.local.try_with(|local| {
            let Ok(mut local) = local.try_borrow_mut() else {
                return;
            };
            if local.len() >= self.local_cap {
                let mut shared = self.shared.lock().unwrap_or_else(PoisonError::into_inner);
                let batch = (self.local_cap / 2).max(1);
                let n = if let Some(charge) = self.charge {
                    let mut n = 0;
                    for entry in local.iter().rev().take(batch) {
                        let cost = charge(entry);
                        if cost > self.shared_cap.saturating_sub(shared.used) {
                            break;
                        }
                        shared.used += cost;
                        n += 1;
                    }
                    n
                } else {
                    batch.min(self.shared_cap.saturating_sub(shared.free.len()))
                };
                let at = local.len() - n;
                shared.free.extend(local.drain(at..));
                if n == 0 {
                    if self.charge.is_some() {
                        BODY_POOL_DISCARDS.fetch_add(1, Relaxed);
                    }
                    return;
                }
            }
            if let Some(value) = value.take() {
                local.push(value);
            }
        });
        drop(value);
    }
}

impl TieredPool<Vec<u8>> {
    const fn for_bodies(local: &'static LocalKey<RefCell<Vec<Vec<u8>>>>, budget: usize) -> Self {
        let mut pool = Self::new(local, 2, budget);
        // Round the charge up for small slices too. Even a pool filled
        // with tiny file buffers cannot retain unlimited Vec metadata.
        pool.charge = Some(|buf| buf.capacity().max(PAGE_CAP));
        pool
    }

    /// A cleared buffer with at least `min` bytes of capacity: the most recently pooled
    /// one that is large enough, else a fresh `max(min, fresh_cap)` allocation. Growing
    /// a too-small pooled buffer instead would `realloc`, which copies its whole (dead)
    /// capacity and leaves a buffer too big to pool again; and one pool can hold
    /// several sizes (a compressor's sinks and its input batches), so the newest
    /// buffer alone is not the only candidate.
    pub fn take_buf(&self, min: usize, fresh_cap: usize) -> Vec<u8> {
        let fit = |local: &mut Vec<Vec<u8>>| {
            let at = local.iter().rposition(|buf| buf.capacity() >= min)?;
            Some(local.swap_remove(at))
        };
        self.local
            .try_with(|local| {
                let mut local = local.try_borrow_mut().ok()?;
                if let Some(charge) = self.charge {
                    if let Some(buf) = fit(&mut local) {
                        return Some(buf);
                    }
                    if min > BODY_BUF_CAP {
                        return None;
                    }
                    // A small buffer in the local list must not hide a
                    // sufficiently large one returned on a different thread.
                    let mut shared = self.shared.lock().unwrap_or_else(PoisonError::into_inner);
                    if let Some(buf) = fit(&mut shared.free) {
                        shared.used -= charge(&buf);
                        return Some(buf);
                    }
                    // If the workload shifts to large pages, let their
                    // buffers back in. Drop displaced storage after unlocking.
                    if self.shared_cap.saturating_sub(shared.used) < min.max(fresh_cap)
                        && let Some(small) = shared.free.pop()
                    {
                        shared.used -= charge(&small);
                        drop(shared);
                        drop(small);
                    }
                    return None;
                }
                if local.is_empty() {
                    self.refill(&mut local);
                }
                fit(&mut local)
            })
            .ok()
            .flatten()
            .unwrap_or_else(|| {
                if self.charge.is_some() && min.max(fresh_cap) <= BODY_BUF_CAP {
                    BODY_POOL_MISSES.fetch_add(1, Relaxed);
                }
                Vec::with_capacity(min.max(fresh_cap))
            })
    }

    /// Return an unused buffer: cleared, and kept only if it has capacity and at
    /// most `keep_cap` of it.
    pub fn give_buf(&self, mut buf: Vec<u8>, keep_cap: usize) {
        if buf.capacity() != 0 && buf.capacity() <= keep_cap {
            buf.clear();
            self.give(buf);
        }
    }

    /// Freeze `buf` into `Bytes` whose allocation returns to this pool once the last
    /// clone or slice drops, as long as its capacity is at most `keep_cap`. Only
    /// for transient bodies: anything retaining these bytes long-term pins the
    /// whole buffer, so long-lived holders must copy them out.
    pub fn freeze(&'static self, buf: Vec<u8>, keep_cap: usize) -> Bytes {
        Bytes::from_owner(PooledBytes {
            buf,
            pool: self,
            keep_cap,
        })
    }
}

/// Response extension naming the `Body::Full` bytes a handler assembled in a pooled
/// buffer ([`TieredPool::freeze`]). They are the response's own fresh allocation, but an
/// owner-backed `Bytes` never reports `is_unique`, which is how the transport bridge tells
/// a fresh body (charged to the response budget) from cache-shared bytes (accounted where
/// they live). The mark names the exact bytes, so a later body swap leaves it inert.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FreshBody {
    ptr: usize,
    len: usize,
}

impl FreshBody {
    pub fn of(body: &Bytes) -> Self {
        FreshBody {
            ptr: body.as_ptr() as usize,
            len: body.len(),
        }
    }

    pub fn names(&self, body: &Bytes) -> bool {
        *self == Self::of(body)
    }
}

struct PooledBytes {
    buf: Vec<u8>,
    pool: &'static TieredPool<Vec<u8>>,
    keep_cap: usize,
}

impl AsRef<[u8]> for PooledBytes {
    fn as_ref(&self) -> &[u8] {
        &self.buf
    }
}

impl Drop for PooledBytes {
    fn drop(&mut self) {
        self.pool
            .give_buf(std::mem::take(&mut self.buf), self.keep_cap);
    }
}

thread_local! {
    static BODY_LOCAL: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) };
}

/// Capacity of the shared response-body assembly buffers ([`BODY_BUFS`]); a body
/// that grew its buffer past this frees it instead of pooling it.
pub const BODY_BUF_CAP: usize = 512 * 1024;

/// Assembly buffers for transient response bodies (a PHP body joined from
/// several frames, a streamed body collected for the page cache or the bridge).
/// Freeze them with [`TieredPool::freeze`] and [`BODY_BUF_CAP`].
pub static BODY_BUFS: TieredPool<Vec<u8>> = TieredPool::for_bodies(&BODY_LOCAL, 64 * BODY_BUF_CAP);

const PAGE_CAP: usize = 128 * 1024;
static BODY_POOL_MISSES: AtomicU64 = AtomicU64::new(0);
static BODY_POOL_DISCARDS: AtomicU64 = AtomicU64::new(0);

/// Shared idle capacity charged to the pool, allocations following a miss,
/// and buffers returned when the pool was full. Successful reuse is local
/// and does not require a process-wide counter update.
pub fn body_pool_stats() -> (u64, u64, u64) {
    let shared = BODY_BUFS
        .shared
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    (
        shared.used as u64,
        BODY_POOL_MISSES.load(Relaxed),
        BODY_POOL_DISCARDS.load(Relaxed),
    )
}

/// Buffered bodies with a known upper bound can start with a smaller allocation.
/// Unknown-length accumulators still request the full capacity on a miss.
/// Both share one free list of at most 32 MiB and at most 256 buffers.
pub fn take_sized_body(bound: usize) -> Vec<u8> {
    let capacity = if bound <= PAGE_CAP {
        PAGE_CAP
    } else {
        BODY_BUF_CAP
    };
    BODY_BUFS.take_buf(bound, capacity)
}

/// A buffer for a body of unknown length that already holds or expects `have` bytes. It never
/// starts in one of the smaller pooled buffers: outgrowing that copies the body and leaves an
/// allocation of an odd size behind.
pub fn take_open_body(have: usize) -> Vec<u8> {
    BODY_BUFS.take_buf(have.max(BODY_BUF_CAP), BODY_BUF_CAP)
}

/// An owned value in a recycled heap slot: `Box`-like (stable address, so a pinned
/// future stays sound), but its memory is reused by the next `Recycled` of the
/// same layout on whichever thread drops it.
pub struct Recycled<T> {
    ptr: NonNull<T>,
}

// SAFETY: `Recycled<T>` uniquely owns its `T`, exactly like `Box<T>`.
unsafe impl<T: Send> Send for Recycled<T> {}
// SAFETY: shared access only ever yields `&T`.
unsafe impl<T: Sync> Sync for Recycled<T> {}
// The value never moves after `new`; moving the handle does not move it.
impl<T> Unpin for Recycled<T> {}

impl<T> Recycled<T> {
    pub fn new(value: T) -> Self {
        let layout = Layout::new::<T>();
        if layout.size() == 0 {
            let ptr = NonNull::<T>::dangling();
            // SAFETY: a zero-sized write through a dangling, aligned pointer is valid.
            unsafe { ptr.as_ptr().write(value) };
            return Self { ptr };
        }
        let ptr = alloc_slot(layout).cast::<T>();
        // SAFETY: the slot is a fresh or recycled allocation of `T`'s layout that
        // nothing else references.
        unsafe { ptr.as_ptr().write(value) };
        Self { ptr }
    }
}

impl<T: Unpin> Recycled<T> {
    /// Move the value out; its memory goes back to the pool.
    pub fn into_inner(self) -> T {
        let this = std::mem::ManuallyDrop::new(self);
        // SAFETY: `ptr` holds an initialized `T`. `this` never runs its destructor, so
        // the value is moved out exactly once and the slot is released exactly once.
        // `T: Unpin` keeps a future that was polled in place from being moved.
        let value = unsafe { this.ptr.as_ptr().read() };
        let layout = Layout::new::<T>();
        if layout.size() != 0 {
            release_slot(this.ptr.cast(), layout);
        }
        value
    }
}

impl<T: Clone> Clone for Recycled<T> {
    fn clone(&self) -> Self {
        Self::new((**self).clone())
    }
}

impl<T> std::ops::Deref for Recycled<T> {
    type Target = T;
    fn deref(&self) -> &T {
        // SAFETY: `ptr` holds an initialized `T` until `drop`.
        unsafe { self.ptr.as_ref() }
    }
}

impl<T: Unpin> std::ops::DerefMut for Recycled<T> {
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: as in `deref`, and `&mut self` makes the access unique.
        // Requiring `T: Unpin` prevents safe code from moving a pinned `!Unpin`
        // future out of `Recycled<F>` after `Future::poll`.
        unsafe { self.ptr.as_mut() }
    }
}

impl<F: Future> Future for Recycled<F> {
    type Output = F::Output;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<F::Output> {
        // SAFETY: the future lives at a fixed heap address until `drop` runs its
        // destructor in place, so pinning it is sound even though the handle is Unpin.
        unsafe { Pin::new_unchecked(&mut *self.get_mut().ptr.as_ptr()) }.poll(cx)
    }
}

impl<T> Drop for Recycled<T> {
    fn drop(&mut self) {
        struct Release(NonNull<u8>, Layout);
        impl Drop for Release {
            fn drop(&mut self) {
                release_slot(self.0, self.1);
            }
        }
        let layout = Layout::new::<T>();
        // Returned after the value's destructor, even if it unwinds.
        let _release = (layout.size() != 0).then(|| Release(self.ptr.cast(), layout));
        // SAFETY: `ptr` holds an initialized `T` that is dropped exactly once, here.
        unsafe { std::ptr::drop_in_place(self.ptr.as_ptr()) };
    }
}

impl<T: std::fmt::Debug> std::fmt::Debug for Recycled<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        (**self).fmt(f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::rc::Rc;

    #[test]
    fn a_value_moved_out_is_dropped_once_and_leaves_its_slot() {
        let marker = Rc::new(());
        let held = Recycled::new((Rc::clone(&marker), [3u8; 2222]));
        let addr = std::ptr::from_ref(&*held);
        let (inner, bytes) = held.into_inner();
        assert_eq!(Rc::strong_count(&marker), 2);
        assert!(bytes.iter().all(|&b| b == 3));
        drop(inner);
        assert_eq!(Rc::strong_count(&marker), 1);
        let next = Recycled::new((Rc::clone(&marker), [4u8; 2222]));
        assert_eq!(std::ptr::from_ref(&*next), addr);
        let copy = next.clone();
        assert_ne!(std::ptr::from_ref(&*copy), addr);
        assert_eq!(Rc::strong_count(&marker), 3);
    }

    #[test]
    fn a_dropped_slot_is_reused_by_the_next_value_of_its_layout() {
        let first = Recycled::new([7u8; 3000]);
        let addr = &*first as *const [u8; 3000];
        drop(first);
        let second = Recycled::new([9u8; 3000]);
        assert_eq!(&*second as *const [u8; 3000], addr);
        assert!(second.iter().all(|&b| b == 9));
    }

    #[test]
    fn drop_runs_the_value_destructor_once() {
        let marker = Rc::new(());
        let held = Recycled::new((Rc::clone(&marker), [0u64; 64]));
        assert_eq!(Rc::strong_count(&marker), 2);
        drop(held);
        assert_eq!(Rc::strong_count(&marker), 1);
    }

    #[test]
    fn nested_values_recycle_without_reentrancy_panics() {
        let inner = Recycled::new([1u32; 900]);
        let outer = Recycled::new((inner, [2u32; 700]));
        drop(outer);
        let again = Recycled::new((Recycled::new([3u32; 900]), [4u32; 700]));
        assert_eq!(again.0[0], 3);
    }

    fn pooled(layout: Layout) -> (usize, usize) {
        let local = LOCAL.with(|p| {
            p.borrow()
                .buckets
                .iter()
                .find(|b| b.layout == layout)
                .map_or(0, |b| b.free.len())
        });
        let shared = SHARED
            .lock()
            .unwrap()
            .buckets
            .iter()
            .find(|b| b.layout == layout)
            .map_or(0, |b| b.free.len());
        (local, shared)
    }

    #[test]
    fn overflow_spills_to_the_shared_tier_up_to_its_cap() {
        type Big = [u8; 128 * 1024];
        let layout = Layout::new::<Big>();
        let held: Vec<_> = (0..16).map(|_| Recycled::new([0u8; 128 * 1024])).collect();
        drop(held);
        let (local, shared) = pooled(layout);
        assert!(local <= slots(LOCAL_POOL_BYTES, layout));
        assert!(shared <= slots(SHARED_POOL_BYTES, layout));
        assert_eq!(
            local + shared,
            slots(LOCAL_POOL_BYTES, layout) + slots(SHARED_POOL_BYTES, layout)
        );
    }

    // A slot freed on another thread comes back through the shared tier instead of
    // the allocator.
    #[test]
    fn slots_freed_on_another_thread_are_reused_here() {
        type Mid = [u8; 96 * 1024];
        let held: Vec<_> = (0..12).map(|_| Recycled::new([1u8; 96 * 1024])).collect();
        let addrs: Vec<_> = held.iter().map(|r| &**r as *const Mid as usize).collect();
        std::thread::spawn(move || drop(held)).join().unwrap();
        let again: Vec<_> = (0..4).map(|_| Recycled::new([2u8; 96 * 1024])).collect();
        for r in &again {
            assert!(addrs.contains(&(&**r as *const Mid as usize)));
        }
    }

    #[test]
    fn a_tiered_pool_moves_values_between_threads() {
        thread_local! {
            static BUFS: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) };
        }
        static POOL: TieredPool<Vec<u8>> = TieredPool::new(&BUFS, 2, 4);
        let bufs: Vec<_> = (0..8).map(|i| vec![i as u8; 16]).collect();
        let ptrs: Vec<_> = bufs.iter().map(|b| b.as_ptr() as usize).collect();
        std::thread::spawn(move || bufs.into_iter().for_each(|b| POOL.give(b)))
            .join()
            .unwrap();
        // The giving thread kept 2 locally (now freed with it) and spilled 4.
        let mut got = Vec::new();
        while let Some(b) = POOL.take() {
            got.push(b.as_ptr() as usize);
        }
        assert_eq!(got.len(), 4);
        assert!(got.iter().all(|p| ptrs.contains(p)));
    }

    #[test]
    fn body_overflow_shares_the_same_budget_across_sizes_and_threads() {
        thread_local! {
            static LOCAL: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) };
        }
        static POOL: TieredPool<Vec<u8>> = TieredPool::for_bodies(&LOCAL, 2 * BODY_BUF_CAP);
        let give = |size, count| {
            std::thread::spawn(move || {
                for _ in 0..count {
                    POOL.give_buf(Vec::with_capacity(size), BODY_BUF_CAP);
                }
            })
            .join()
            .unwrap();
        };
        let usage = || {
            let shared = POOL.shared.lock().unwrap();
            (shared.free.len(), shared.used)
        };
        // The giving thread keeps two local buffers until it exits.
        give(BODY_BUF_CAP, 3);
        give(PAGE_CAP, 8);
        assert_eq!(usage(), (5, 2 * BODY_BUF_CAP));
        // The only full-size buffer is behind all the smaller ones.
        let large = POOL.take_buf(BODY_BUF_CAP, BODY_BUF_CAP);
        assert_eq!(large.capacity(), BODY_BUF_CAP);
        assert_eq!(usage(), (4, BODY_BUF_CAP));
        give(1024, 10);
        assert_eq!(usage(), (8, 2 * BODY_BUF_CAP));
        // Slots taken through the generic API return the same credit.
        for _ in 0..8 {
            assert!(POOL.take().is_some());
        }
        assert_eq!(usage(), (0, 0));
        give(BODY_BUF_CAP, 6);
        assert_eq!(usage(), (2, 2 * BODY_BUF_CAP));
    }

    #[test]
    fn a_change_in_body_sizes_does_not_strand_large_returns() {
        thread_local! {
            static LOCAL: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) };
        }
        static POOL: TieredPool<Vec<u8>> = TieredPool::for_bodies(&LOCAL, BODY_BUF_CAP);
        for _ in 0..6 {
            POOL.give_buf(Vec::with_capacity(PAGE_CAP), BODY_BUF_CAP);
        }
        assert_eq!(POOL.shared.lock().unwrap().used, BODY_BUF_CAP);
        let large: Vec<_> = (0..4)
            .map(|_| POOL.take_buf(BODY_BUF_CAP, BODY_BUF_CAP))
            .collect();
        assert_eq!(POOL.shared.lock().unwrap().used, 0);
        let addr = std::thread::spawn(move || {
            let first = large[0].as_ptr() as usize;
            let second = large[1].as_ptr() as usize;
            for item in large {
                POOL.give_buf(item, BODY_BUF_CAP);
            }
            [first, second]
        })
        .join()
        .unwrap();
        assert_eq!(POOL.shared.lock().unwrap().used, BODY_BUF_CAP);
        let back = POOL.take_buf(BODY_BUF_CAP, BODY_BUF_CAP);
        assert!(addr.contains(&(back.as_ptr() as usize)));
        assert_eq!(POOL.shared.lock().unwrap().used, 0);
    }

    #[test]
    fn frozen_bytes_return_their_buffer_after_the_last_slice_drops() {
        thread_local! {
            static BUFS: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) };
        }
        static POOL: TieredPool<Vec<u8>> = TieredPool::new(&BUFS, 4, 4);
        let mut buf = POOL.take_buf(4096, 4096);
        buf.extend_from_slice(b"header|body-one|body-two");
        let addr = buf.as_ptr() as usize;
        let whole = POOL.freeze(buf, 8192);
        let one = whole.slice(7..15);
        let two = whole.slice(16..);
        drop(whole);
        assert_eq!(&one[..], b"body-one");
        drop(one);
        assert!(
            BUFS.with(|b| b.borrow().is_empty()),
            "returned while a slice lived"
        );
        assert_eq!(&two[..], b"body-two");
        drop(two);
        let back = POOL.take_buf(16, 4096);
        assert_eq!(back.as_ptr() as usize, addr);
        assert!(back.is_empty());
    }

    #[test]
    fn a_pooled_buffer_too_small_for_the_request_stays_pooled() {
        thread_local! {
            static BUFS: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) };
        }
        static POOL: TieredPool<Vec<u8>> = TieredPool::new(&BUFS, 4, 4);
        let small = POOL.take_buf(0, 4096);
        let addr = small.as_ptr() as usize;
        POOL.give_buf(small, 4096);
        let big = POOL.take_buf(8192, 4096);
        assert!(big.capacity() >= 8192);
        assert_ne!(big.as_ptr() as usize, addr);
        let back = POOL.take_buf(16, 4096);
        assert_eq!(
            back.as_ptr() as usize,
            addr,
            "the small buffer was consumed"
        );
        assert_eq!(back.capacity(), 4096);
    }

    #[test]
    fn a_large_enough_buffer_below_a_small_one_is_reused() {
        thread_local! {
            static BUFS: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) };
        }
        static POOL: TieredPool<Vec<u8>> = TieredPool::new(&BUFS, 4, 4);
        let big = POOL.take_buf(32 * 1024, 32 * 1024);
        let big_addr = big.as_ptr() as usize;
        let small = POOL.take_buf(0, 4096);
        POOL.give_buf(big, 64 * 1024);
        POOL.give_buf(small, 64 * 1024);
        let again = POOL.take_buf(32 * 1024, 32 * 1024);
        assert_eq!(
            again.as_ptr() as usize,
            big_addr,
            "the pooled 32 KiB buffer"
        );
        assert_eq!(
            POOL.take_buf(16, 4096).capacity(),
            4096,
            "the small one stayed"
        );
    }

    #[test]
    fn a_frozen_buffer_grown_past_its_keep_cap_is_freed() {
        thread_local! {
            static BUFS: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) };
        }
        static POOL: TieredPool<Vec<u8>> = TieredPool::new(&BUFS, 4, 4);
        let mut buf = POOL.take_buf(0, 1024);
        buf.extend_from_slice(&[7u8; 8192]);
        drop(POOL.freeze(buf, 4096));
        assert!(BUFS.with(|b| b.borrow().is_empty()));
    }

    #[test]
    fn zero_sized_values_need_no_slot() {
        let unit = Recycled::new(());
        assert_eq!(*unit, ());
    }

    #[test]
    fn a_recycled_future_polls_in_place() {
        let fut = Recycled::new(async {
            let pad = [5u8; 2048];
            std::future::ready(()).await;
            pad[2047]
        });
        let out = block_on(fut);
        assert_eq!(out, 5);
    }

    fn block_on<F: Future>(fut: F) -> F::Output {
        let waker = std::task::Waker::noop();
        let mut cx = Context::from_waker(waker);
        let mut fut = std::pin::pin!(fut);
        loop {
            if let Poll::Ready(out) = fut.as_mut().poll(&mut cx) {
                return out;
            }
        }
    }
}
