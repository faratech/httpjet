//! Periodic mimalloc OS-trim.
//!
//! mimalloc v3 retains freed arena memory for fast reuse; under sustained memory
//! pressure on a shared box that cold, committed memory gets swapped out instead
//! of returned to the OS (prod observed ~15 GiB of `[anon:mimalloc]` in swap while
//! the live working set was ~2 GiB). `mi_collect(true)` forces mimalloc to run a
//! full reclaim and hand retained pages back to the OS. We run it on a low
//! frequency, optionally gated on an RSS+swap threshold so a small, healthy
//! process never pays the collect cost. The systemd env drop-in
//! (MIMALLOC_ARENA_EAGER_COMMIT=0 / MIMALLOC_ALLOW_THP=0) is the steady-state
//! lever; this task is the safety net that drains retention after a burst.

use std::cell::Cell;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use tokio_util::sync::CancellationToken;

static THREAD_COLLECT_EPOCH: AtomicU64 = AtomicU64::new(0);
static THREAD_COLLECT_REQUESTED_MS: AtomicU64 = AtomicU64::new(0);
static NEXT_THREAD_SLOT: AtomicU64 = AtomicU64::new(0);
static CLOSE_COLLECT_THRESHOLD_BYTES: AtomicU64 = AtomicU64::new(u64::MAX);
static LAST_CLOSE_COLLECT_MS: AtomicU64 = AtomicU64::new(0);
/// Packed `(rss_kib << 32) | swap_kib` (0 = uninitialized) for tear-free reads.
static CACHED_SNAPSHOT_PACKED: AtomicU64 = AtomicU64::new(0);

const CLOSE_COLLECT_MIN_INTERVAL_MS: u64 = 30_000;
const STAGGER_SLOT_MS: u64 = 200;

thread_local! {
    static LAST_THREAD_COLLECT_EPOCH: Cell<u64> = const { Cell::new(0) };
    static THREAD_STAGGER_SLOT: Cell<u64> = const { Cell::new(u64::MAX) };
}

fn update_cached_snapshot(snap: Option<MemSnapshot>) {
    if let Some(m) = snap {
        let rss_kib = (m.rss / 1024).min(u32::MAX as u64);
        let swap_kib = (m.swap / 1024).min(u32::MAX as u64);
        CACHED_SNAPSHOT_PACKED.store((rss_kib << 32) | swap_kib, Ordering::Release);
    }
}

#[allow(dead_code)]
fn cached_snapshot() -> Option<MemSnapshot> {
    let packed = CACHED_SNAPSHOT_PACKED.load(Ordering::Acquire);
    if packed == 0 {
        return None;
    }
    Some(MemSnapshot {
        rss: (packed >> 32) * 1024,
        swap: (packed & 0xffff_ffff) * 1024,
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemSnapshot {
    pub rss: u64,
    pub swap: u64,
}

/// Background task: every `interval`, if process RSS+swap is at least
/// `threshold_bytes` (0 = always), force mimalloc to release retained memory to
/// the OS. Runs until `shutdown` is cancelled (then exits without a final collect
/// — the process is going away anyway).
pub async fn run_trim(interval: Duration, threshold_bytes: u64, shutdown: CancellationToken) {
    tracing::info!(
        secs = interval.as_secs(),
        threshold_mib = threshold_bytes / (1024 * 1024),
        "mimalloc periodic OS-trim enabled"
    );
    update_cached_snapshot(read_snapshot());
    loop {
        let stopping = tokio::select! {
            _ = tokio::time::sleep(interval) => false,
            _ = shutdown.cancelled() => true,
        };
        if stopping {
            break;
        }
        let before = read_snapshot();
        update_cached_snapshot(before);
        if should_collect(before, threshold_bytes) {
            // The full reclaim does madvise/decommit syscalls (single-ms to tens-of-ms);
            // run it on the blocking pool so it never stalls an async worker mid-request
            // (mirrors the page-cache maintenance tick). A JoinError (task panic) is the
            // only failure and is intentionally ignored — the next tick retries.
            let epoch = request_thread_collect();
            let _ = tokio::task::spawn_blocking(move || {
                force_collect();
                mark_current_thread_collected(epoch);
            })
            .await;
            let after = read_snapshot();
            update_cached_snapshot(after);
            tracing::debug!(
                epoch,
                rss_mib = before.map_or(0, |m| m.rss / (1024 * 1024)),
                swap_mib = before.map_or(0, |m| m.swap / (1024 * 1024)),
                rss_after_mib = after.map_or(0, |m| m.rss / (1024 * 1024)),
                swap_after_mib = after.map_or(0, |m| m.swap / (1024 * 1024)),
                "mimalloc collect(force) ran"
            );
        }
    }
}

/// Ask every long-lived runtime thread to collect its own mimalloc heap at its next safe hook.
pub fn request_thread_collect() -> u64 {
    THREAD_COLLECT_REQUESTED_MS.store(unix_ms(), Ordering::Release);
    THREAD_COLLECT_EPOCH.fetch_add(1, Ordering::AcqRel) + 1
}

/// Cheap runtime-thread hook: one relaxed load unless a collect epoch is pending.
/// Staggers per-thread `mi_collect` across `STAGGER_SLOT_MS` (200 ms) slots so
/// all workers do not stall simultaneously in `madvise`.
pub fn collect_if_requested_on_thread() {
    let epoch = THREAD_COLLECT_EPOCH.load(Ordering::Acquire);
    if epoch == 0 {
        return;
    }
    LAST_THREAD_COLLECT_EPOCH.with(|last| {
        if last.get() != epoch {
            let slot = THREAD_STAGGER_SLOT.with(|s| {
                let mut v = s.get();
                if v == u64::MAX {
                    v = NEXT_THREAD_SLOT.fetch_add(1, Ordering::Relaxed) % 16;
                    s.set(v);
                }
                v
            });
            let requested = THREAD_COLLECT_REQUESTED_MS.load(Ordering::Acquire);
            if slot == 0
                || unix_ms() >= requested.saturating_add(slot.saturating_mul(STAGGER_SLOT_MS))
            {
                crate::uring::clear_pooled_h1_response_buffers();
                force_collect();
                last.set(epoch);
            }
        }
    });
}

/// Arm the collect that follows a connection close with the same RSS+swap gate as the
/// periodic trim. It used to be capped at 384 MiB, sized for a ~360 MiB process; with the
/// page cache a healthy process holds 1-2 GiB, so the capped gate forced every runtime
/// thread to collect (and re-fault what it released) every 30 s.
pub fn configure_connection_close_trim(threshold_bytes: u64) {
    CLOSE_COLLECT_THRESHOLD_BYTES.store(threshold_bytes, Ordering::Release);
}

pub fn disable_connection_close_trim() {
    CLOSE_COLLECT_THRESHOLD_BYTES.store(u64::MAX, Ordering::Release);
}

pub fn collect_after_connection_close() {
    let threshold = CLOSE_COLLECT_THRESHOLD_BYTES.load(Ordering::Acquire);
    if threshold == u64::MAX {
        return;
    }
    let now = unix_ms();
    if !claim_close_collect_window(now) {
        return;
    }

    // `claim_close_collect_window` rate-limits this to at most 1 `/proc/self/status`
    // read per 30 s globally, so always read live RSS+swap rather than a stale 120 s
    // cached snapshot that would miss post-burst memory spikes.
    let before = read_snapshot();
    update_cached_snapshot(before);
    if !should_collect(before, threshold) {
        return;
    }
    let epoch = request_thread_collect();
    tracing::debug!(
        epoch,
        rss_mib = before.map_or(0, |m| m.rss / (1024 * 1024)),
        swap_mib = before.map_or(0, |m| m.swap / (1024 * 1024)),
        "mimalloc collect(force) requested after connection close"
    );
}

/// Hold one block of every allocator size class in `min..=max` on the calling
/// thread for as long as the returned value lives. Prod purges a page as soon as
/// its last block is freed (`MIMALLOC_PURGE_DELAY=0`), so a size class used only
/// briefly per request re-faulted its page every time: rustls allocates each
/// outbound TLS record afresh, sized by that record, so the last record of every
/// response lands in a different class. A held block keeps each class's page in
/// use, and the blocks freed back to it stay resident.
pub fn pin_size_classes(min: usize, max: usize) -> Vec<Vec<u8>> {
    let mut pins = Vec::new();
    let mut size = min.max(1);
    while size <= max {
        pins.push(Vec::<u8>::with_capacity(size));
        let block = mimalloc::good_size(size);
        size = block.max(size) + 1;
    }
    pins
}

/// Pin `pages_per_class` distinct mimalloc pages per size class in `min..=max`
/// on the calling thread. Under `MIMALLOC_PURGE_DELAY=0`, high-concurrency H1/H2/H3
/// bursts span multiple `mi_page`s of small/medium classes (`64..=32768 B`); holding
/// one sentinel block per distinct page keeps secondary burst pages resident
/// across drain troughs with minimal retained memory.
///
/// In mimalloc v3 (`libmimalloc-sys 3.7.3`), small classes (`<= 10 KiB`) use
/// `64 KiB` pages while medium classes (`16 KiB..=32 KiB`, including rustls's
/// 20 KiB deframer bin) use `512 KiB` pages (8 × 64 KiB slices, aligned only to
/// 64 KiB). Stepping medium classes by `(512 KiB / block)` blocks per sentinel
/// ensures each pinned sentinel occupies a distinct `mi_page_t`.
pub fn pin_burst_pages(min: usize, max: usize, pages_per_class: usize) -> Vec<Vec<u8>> {
    const MI_SMALL_MAX_OBJ: usize = 10 * 1024;
    const MI_SMALL_PAGE_BYTES: usize = 64 * 1024;
    const MI_MEDIUM_PAGE_BYTES: usize = 512 * 1024;
    let mut pins = Vec::new();
    if pages_per_class == 0 {
        return pins;
    }
    let mut size = min.max(1);
    while size <= max {
        let block = mimalloc::good_size(size).max(size);
        let is_medium = block > MI_SMALL_MAX_OBJ && block != MI_SMALL_PAGE_BYTES;
        if is_medium {
            let per_page = (MI_MEDIUM_PAGE_BYTES / block.max(1)).max(1);
            let mut temp: Vec<Vec<u8>> =
                Vec::with_capacity(per_page.saturating_sub(1).saturating_mul(pages_per_class));
            for page_idx in 0..pages_per_class {
                pins.push(Vec::<u8>::with_capacity(size));
                if page_idx + 1 < pages_per_class {
                    for _ in 1..per_page {
                        temp.push(Vec::<u8>::with_capacity(size));
                    }
                }
            }
            drop(temp);
        } else {
            let max_probes = (MI_SMALL_PAGE_BYTES / block.max(1))
                .saturating_add(1)
                .saturating_mul(pages_per_class)
                .min(8192);
            let mut seen_pages: Vec<usize> = Vec::with_capacity(pages_per_class);
            let mut temp: Vec<Vec<u8>> = Vec::new();
            for _ in 0..max_probes {
                let buf = Vec::<u8>::with_capacity(size);
                let page_id = (buf.as_ptr() as usize) / MI_SMALL_PAGE_BYTES;
                if !seen_pages.contains(&page_id) {
                    seen_pages.push(page_id);
                    pins.push(buf);
                    if seen_pages.len() >= pages_per_class {
                        break;
                    }
                } else {
                    temp.push(buf);
                }
            }
            drop(temp);
        }
        size = block + 1;
    }
    pins
}

/// Restore the previous burst page counts and full TCP and UDP receive prefault.
pub(crate) fn full_transport_reserve() -> bool {
    static FULL: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *FULL.get_or_init(|| {
        std::env::var_os("HJ_TRANSPORT_RESERVE").as_deref() == Some(std::ffi::OsStr::new("full"))
    })
}

/// Normal TLS carries the largest mix of short-lived buffers. Preserve its
/// original pins. The plain HTTP and QUIC workers keep two pages per class
/// unless the server is configured for the original full reserve.
pub(crate) enum Transport {
    Plain,
    Tls,
    Quic,
}

pub(crate) fn worker_burst_pins(transport: Transport) -> Vec<Vec<u8>> {
    let full = full_transport_reserve();
    let (small, large) = match transport {
        Transport::Tls if full => (4, 4),
        Transport::Tls => (4, 2),
        Transport::Plain if full => (4, 4),
        Transport::Quic if full => (8, 4),
        Transport::Plain | Transport::Quic => (2, 1),
    };
    let mut pins = pin_burst_pages(64, 10 * 1024, small);
    pins.extend(pin_burst_pages(10 * 1024 + 1, 32768, large));
    pins
}

/// Lower the calling background helper thread to `SCHED_IDLE` (fallback `nice(19)`)
/// on Linux so startup/reload maintenance never preempts active serving workers.
#[cfg(target_os = "linux")]
pub fn lower_background_thread_priority() {
    // SAFETY: zeroed `sched_param` (`sched_priority = 0`) is required by `SCHED_IDLE`,
    // and `pid = 0` applies exclusively to the calling thread.
    unsafe {
        let param: libc::sched_param = std::mem::zeroed();
        if libc::sched_setscheduler(0, libc::SCHED_IDLE, &param) != 0 {
            let _ = libc::setpriority(libc::PRIO_PROCESS, 0, 19);
        }
    }
}

#[cfg(not(target_os = "linux"))]
pub fn lower_background_thread_priority() {}

/// Force a full mimalloc reclaim on the current thread.
pub fn force_collect() {
    mimalloc::collect(true);
}

/// Force a reclaim and log before/after RSS. Intended for one-shot off-path burst cleanup.
pub fn force_collect_logged(reason: &'static str) {
    let epoch = request_thread_collect();
    let before = read_snapshot();
    force_collect();
    mark_current_thread_collected(epoch);
    let after = read_snapshot();
    tracing::info!(
        reason,
        epoch,
        rss_mib = before.map_or(0, |m| m.rss / (1024 * 1024)),
        swap_mib = before.map_or(0, |m| m.swap / (1024 * 1024)),
        rss_after_mib = after.map_or(0, |m| m.rss / (1024 * 1024)),
        swap_after_mib = after.map_or(0, |m| m.swap / (1024 * 1024)),
        "mimalloc collect(force) ran"
    );
}

fn mark_current_thread_collected(epoch: u64) {
    LAST_THREAD_COLLECT_EPOCH.with(|last| last.set(epoch));
}

/// Parse VmRSS + VmSwap (bytes) from `/proc/self/status`. `None` off Linux or on
/// any parse failure (caller then treats the gate as "always trim").
fn read_snapshot() -> Option<MemSnapshot> {
    let s = std::fs::read_to_string("/proc/self/status").ok()?;
    parse_status_snapshot(&s)
}

fn parse_status_snapshot(s: &str) -> Option<MemSnapshot> {
    let mut rss = None;
    let mut swap = None;
    for line in s.lines() {
        if let Some(v) = line.strip_prefix("VmRSS:") {
            rss = parse_kib(v);
        } else if let Some(v) = line.strip_prefix("VmSwap:") {
            swap = parse_kib(v);
        }
    }
    Some(MemSnapshot {
        rss: rss?,
        swap: swap?,
    })
}

fn should_collect(snapshot: Option<MemSnapshot>, threshold_bytes: u64) -> bool {
    threshold_bytes == 0
        || snapshot
            .map(|m| m.rss.saturating_add(m.swap) >= threshold_bytes)
            .unwrap_or(true)
}

fn unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn claim_close_collect_window(now_ms: u64) -> bool {
    loop {
        let prev = LAST_CLOSE_COLLECT_MS.load(Ordering::Acquire);
        if prev != 0 && now_ms.saturating_sub(prev) < CLOSE_COLLECT_MIN_INTERVAL_MS {
            return false;
        }
        if LAST_CLOSE_COLLECT_MS
            .compare_exchange(prev, now_ms, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            return true;
        }
    }
}

/// `"  2156 kB"` → bytes.
fn parse_kib(field: &str) -> Option<u64> {
    field
        .split_whitespace()
        .next()?
        .parse::<u64>()
        .ok()
        .map(|k| k * 1024)
}

#[cfg(test)]
mod tests {
    use super::{
        MemSnapshot, collect_if_requested_on_thread, parse_kib, parse_status_snapshot,
        request_thread_collect, should_collect,
    };

    #[test]
    fn parse_kib_handles_status_field() {
        assert_eq!(parse_kib("  2156 kB"), Some(2156 * 1024));
        assert_eq!(parse_kib("\t0 kB"), Some(0));
        assert_eq!(parse_kib("12345 kB\n"), Some(12345 * 1024));
        assert_eq!(parse_kib("   "), None);
        assert_eq!(parse_kib("notanumber kB"), None);
    }

    #[test]
    fn parse_status_snapshot_extracts_rss_and_swap() {
        let s = "Name:\thttpjet\nVmRSS:\t  2048 kB\nVmSwap:\t  512 kB\n";
        assert_eq!(
            parse_status_snapshot(s),
            Some(MemSnapshot {
                rss: 2048 * 1024,
                swap: 512 * 1024,
            })
        );
    }

    #[test]
    fn threshold_gate_treats_unknown_as_collect() {
        assert!(should_collect(None, 768 * 1024 * 1024));
        assert!(should_collect(Some(MemSnapshot { rss: 10, swap: 0 }), 0));
        assert!(!should_collect(
            Some(MemSnapshot {
                rss: 100 * 1024 * 1024,
                swap: 0,
            }),
            768 * 1024 * 1024,
        ));
        assert!(should_collect(
            Some(MemSnapshot {
                rss: 700 * 1024 * 1024,
                swap: 100 * 1024 * 1024,
            }),
            768 * 1024 * 1024,
        ));
    }

    #[test]
    fn requested_collect_epoch_increases() {
        let a = request_thread_collect();
        let b = request_thread_collect();
        assert!(b > a);
        collect_if_requested_on_thread();
    }

    #[test]
    fn pin_burst_pages_spans_distinct_medium_pages() {
        let pins = super::pin_burst_pages(20 * 1024, 20 * 1024, 2);
        assert_eq!(pins.len(), 2);
        let a = pins[0].as_ptr() as usize;
        let b = pins[1].as_ptr() as usize;
        assert!(
            a.abs_diff(b) >= 256 * 1024,
            "medium-class burst pins must span distinct 512 KiB pages (delta={} bytes)",
            a.abs_diff(b)
        );
    }

    #[test]
    fn worker_burst_pins_cover_10_to_14_kib_size_classes() {
        let pins = super::worker_burst_pins(super::Transport::Plain);
        for target in [64, 10 * 1024, 12 * 1024, 14 * 1024] {
            let class_cap = mimalloc::good_size(target).max(target);
            assert!(
                pins.iter().any(
                    |buf| mimalloc::good_size(buf.capacity()).max(buf.capacity()) == class_cap
                ),
                "worker_burst_pins must pin mimalloc size class {class_cap} (for {target} B)"
            );
        }
        let small_pins = super::pin_size_classes(8, 64);
        for target in [8, 16, 24, 32, 48, 56, 64] {
            let class_cap = mimalloc::good_size(target).max(target);
            assert!(
                small_pins
                    .iter()
                    .any(
                        |buf| mimalloc::good_size(buf.capacity()).max(buf.capacity()) == class_cap
                    ),
                "pin_size_classes(8, 64) must pin mimalloc size class {class_cap} (for {target} B)"
            );
        }
    }
}
