//! Which large PHP pages a serving core compresses itself, and which it leaves to the pipeline.
//!
//! Handing a page over costs two thread changes and puts it behind the PHP workers, which want
//! the same CPUs. Compressing it here makes everything else on this core wait. So a core with
//! several pages open keeps them only while it answers nothing but pages, and only while all
//! cores together have few of them: where some cores keep theirs and others do not, the pages
//! handed over wait the longest.

pub(crate) mod h3;
pub(super) mod overlap;
use hj_core::Proto;
use std::cell::Cell;
use std::sync::LazyLock;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering::Relaxed};
use std::time::{Duration, Instant};

/// Open PHP requests per core, over all cores, up to which pages stay where they are.
const OPEN_PER_CORE: u32 = 3;
/// HTTP/2 used to gain room for a fourth page only after unrelated
/// QUIC workers had run PHP. Give single-stream page traffic its own
/// allowance and retain the per-worker streak and local safety limits.
const H2_OPEN_PER_CORE: u32 = 4;
/// The same for one core, where connections are not spread evenly.
const OPEN_HERE: u32 = 8;
/// Pages in a row, with no other reply between them, that show a core answers only pages.
const PAGES_IN_A_ROW: u32 = 8;
/// How long the pages are handed over once there were too many. The number of open requests
/// changes with every reply, and a decision that follows it mixes both ways.
const HOLD: Duration = Duration::from_millis(20);

const MAX_CORES: usize = 256;
const VACANT: u32 = u32::MAX;

/// `HJ_KEEP_PAGES=0`: a core keeps a page only while it has no other PHP request.
static ENABLED: LazyLock<bool> =
    LazyLock::new(|| std::env::var("HJ_KEEP_PAGES").map_or(true, |v| v != "0"));

#[repr(align(128))]
struct Slot(AtomicU32);

// TCP and QUIC have separate serving threads and separate finishing
// queues. Counting both here lets a single H3 request permanently
// raise the threshold for H2, even after the H3 connection is gone.
struct Workers {
    open: [Slot; MAX_CORES],
    high_water: AtomicUsize,
}

impl Workers {
    const fn new() -> Self {
        Self {
            open: [const { Slot(AtomicU32::new(VACANT)) }; MAX_CORES],
            high_water: AtomicUsize::new(0),
        }
    }

    // Claim once on the first PHP request. A slot containing zero still
    // belongs to a live worker. Only that worker writes it until release.
    fn claim(&self) -> usize {
        let Some(index) = self.open.iter().position(|slot| {
            slot.0.load(Relaxed) == VACANT
                && slot.0.compare_exchange(VACANT, 0, Relaxed, Relaxed).is_ok()
        }) else {
            return MAX_CORES;
        };
        self.high_water.fetch_max(index + 1, Relaxed);
        index
    }

    fn release(&self, index: usize) {
        if let Some(slot) = self.open.get(index) {
            slot.0.store(VACANT, Relaxed);
        }
    }

    fn load(&self) -> (u32, usize) {
        let mut open = 0u32;
        let mut workers = 0;
        for slot in self.open.iter().take(self.high_water.load(Relaxed)) {
            let n = slot.0.load(Relaxed);
            if n != VACANT {
                open = open.saturating_add(n);
                workers += 1;
            }
        }
        (open, workers)
    }
}

static TCP: Workers = Workers::new();
static QUIC: Workers = Workers::new();

thread_local! {
    static CORE: Core = Core::default();
}

#[derive(Default)]
struct Core {
    quic: Cell<bool>,
    /// Taken with the first PHP request, so that only threads that run PHP count as cores.
    slot: Cell<Option<usize>>,
    open: Cell<u32>,
    taken: Cell<u32>,
    pages: Cell<u32>,
    others: Cell<u32>,
    in_a_row: Cell<u32>,
    hold_until: Cell<Option<Instant>>,
}

impl Core {
    fn parallel_pages(&self) -> bool {
        self.quic.get() && self.open.get() > 1 && self.in_a_row.get() >= PAGES_IN_A_ROW
    }

    fn workers(&self) -> &'static Workers {
        if self.quic.get() { &QUIC } else { &TCP }
    }

    /// Counts a large page that is ready while `running` PHP requests, its own among them,
    /// have not left this core. Whether the last ones came with no other reply between them.
    fn page_ready(&self, running: u32) -> bool {
        let others = self
            .taken
            .get()
            .wrapping_sub(self.pages.get())
            .wrapping_sub(running);
        self.pages.set(self.pages.get().wrapping_add(1));
        self.in_a_row.set(if self.others.replace(others) == others {
            self.in_a_row.get().saturating_add(1)
        } else {
            0
        });
        self.in_a_row.get() >= PAGES_IN_A_ROW
    }

    fn few_open(&self, open: u32, cores: usize, proto: Proto, now: Instant) -> bool {
        let limit = if proto == Proto::Http2 {
            H2_OPEN_PER_CORE
        } else {
            OPEN_PER_CORE
        };
        if open > limit.saturating_mul(u32::try_from(cores).unwrap_or(u32::MAX)) {
            self.hold_until.set(Some(now + HOLD));
            return false;
        }
        self.hold_until.get().is_none_or(|until| now >= until)
    }

    fn set_open(&self, open: u32) {
        self.open.set(open);
        let workers = self.workers();
        let slot = self.slot.get().unwrap_or_else(|| {
            let slot = workers.claim();
            self.slot.set(Some(slot));
            slot
        });
        if let Some(slot) = workers.open.get(slot) {
            slot.0.store(open.min(VACANT - 1), Relaxed);
        }
    }
}

impl Drop for Core {
    fn drop(&mut self) {
        if let Some(index) = self.slot.get() {
            self.workers().release(index);
        }
    }
}

/// This core took a request, or answered `count` from its memo.
#[inline]
pub(super) fn note_requests(count: u32) {
    CORE.with(|core| core.taken.set(core.taken.get().wrapping_add(count)));
}

/// The faster match search is useful on a busy QUIC worker. On spaced
/// requests, the extra wire bytes can consume more CPU than it saves.
pub(super) fn parallel_h3_pages() -> bool {
    CORE.with(Core::parallel_pages)
}

/// Whether this core compresses the large page it has just received from PHP. `running` PHP
/// requests, this one among them, have not left the core.
pub(super) fn keeps_page(
    running: u32,
    proto: Proto,
    live_streams: usize,
    worker: Option<h3::Worker>,
) -> bool {
    CORE.with(|core| {
        let consecutive = core.page_ready(running);
        // A competing stream must not wait for compression. Do this
        // before scanning other workers on every multiplexed response.
        if live_streams > 1 {
            core.in_a_row.set(0);
            return false;
        }
        if consecutive
            && *ENABLED
            && core.slot.get().is_some_and(|slot| slot < MAX_CORES)
            && core.open.get() <= OPEN_HERE
        {
            let (open, cores) = core.workers().load();
            let now = Instant::now();
            if core.few_open(open, cores, proto, now) {
                return true;
            }
            if worker.is_some_and(|w| w.retain(open, cores)) {
                return true;
            }
        }
        running <= 1 && !crate::uring::bridge::pages_wait(core.quic.get())
    })
}

/// A PHP request this core took and has not answered, also while the pipeline finishes it.
/// It must be dropped on the thread that made it.
pub(crate) struct OpenPhp(std::marker::PhantomData<*const ()>);

impl OpenPhp {
    pub(crate) fn enter() -> Self {
        CORE.with(|core| core.set_open(core.open.get().saturating_add(1)));
        Self(std::marker::PhantomData)
    }
}

impl Drop for OpenPhp {
    fn drop(&mut self) {
        // A runtime that ends drops its last requests after this thread's own data.
        let _ = CORE.try_with(|core| core.set_open(core.open.get().saturating_sub(1)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `running` pages are open; one is ready, and the client asks for the next.
    fn page(core: &Core, running: u32) -> bool {
        let row = core.page_ready(running);
        core.taken.set(core.taken.get() + 1);
        row
    }

    #[test]
    fn only_a_core_that_answers_nothing_else_has_a_row_of_pages() {
        let core = Core::default();
        core.taken.set(3);
        for _ in 0..PAGES_IN_A_ROW {
            page(&core, 3);
        }
        assert!(page(&core, 3));
        // The number of open pages changes: still only pages.
        core.taken.set(core.taken.get() - 1);
        assert!(page(&core, 2));

        // One small reply, and the row starts again.
        core.taken.set(core.taken.get() + 1);
        assert!(!page(&core, 2));
        for _ in 0..PAGES_IN_A_ROW - 1 {
            assert!(!page(&core, 2));
        }
        assert!(page(&core, 2));

        // Another PHP request in flight is no reply yet; it counts once it has ended.
        core.taken.set(core.taken.get() + 1);
        assert!(page(&core, 3));
        assert!(!page(&core, 2));
    }

    #[test]
    fn too_many_open_requests_hold_the_decision() {
        let core = Core::default();
        let start = Instant::now();
        assert!(core.few_open(12, 4, Proto::Http1, start));
        assert!(!core.few_open(13, 4, Proto::Http1, start));
        assert!(!core.few_open(2, 4, Proto::Http1, start + HOLD / 2));
        assert!(core.few_open(2, 4, Proto::Http1, start + HOLD));
    }

    #[test]
    fn fast_quic_compression_requires_repeated_overlapping_pages() {
        let core = Core::default();
        core.in_a_row.set(PAGES_IN_A_ROW);
        core.open.set(2);
        assert!(!core.parallel_pages(), "a TCP worker must never select it");
        core.quic.set(true);
        assert!(core.parallel_pages());
        core.open.set(1);
        assert!(
            !core.parallel_pages(),
            "a lone request keeps its normal coding"
        );
        core.open.set(4);
        core.in_a_row.set(0);
        assert!(
            !core.parallel_pages(),
            "a mixed sequence has no page streak"
        );
    }

    #[test]
    fn eight_h2_pages_on_two_workers_do_not_need_a_quic_worker() {
        let now = Instant::now();
        let tcp = Core::default();
        let quic = Core::default();
        assert!(tcp.few_open(8, 2, Proto::Http2, now));
        assert!(!quic.few_open(8, 2, Proto::Http3, now));
        assert!(tcp.few_open(8, 2, Proto::Http2, now));
        assert!(!tcp.few_open(9, 2, Proto::Http2, now));
        assert!(!tcp.few_open(8, 2, Proto::Http2, now + HOLD / 2));
        assert!(tcp.few_open(8, 2, Proto::Http2, now + HOLD));
    }

    #[test]
    fn a_second_active_h2_stream_prevents_local_page_compression() {
        std::thread::spawn(|| {
            let _open = [OpenPhp::enter(), OpenPhp::enter()];
            note_requests(2);
            for _ in 0..=PAGES_IN_A_ROW {
                let _ = keeps_page(2, Proto::Http2, 1, None);
                note_requests(1);
            }
            assert!(!keeps_page(1, Proto::Http2, 2, None));
            assert_eq!(CORE.with(|c| c.in_a_row.get()), 0);
        })
        .join()
        .unwrap();
    }

    #[test]
    fn a_core_keeps_its_pages_until_it_answers_something_else() {
        std::thread::spawn(|| {
            let _open = [OpenPhp::enter(), OpenPhp::enter()];
            note_requests(2);
            let page = || {
                let kept = keeps_page(2, Proto::Http1, 1, None);
                note_requests(1);
                kept
            };
            assert!(!page(), "nothing is known about this core yet");
            for _ in 0..PAGES_IN_A_ROW {
                page();
            }
            assert!(page(), "only pages so far");
            note_requests(1);
            assert!(!page(), "a small reply would have waited for this page");
        })
        .join()
        .unwrap();
    }

    #[test]
    fn quic_workers_never_contribute_to_the_tcp_open_count() {
        let check = |is_h3| {
            std::thread::spawn(move || {
                if is_h3 {
                    h3::register(0);
                }
                let open = OpenPhp::enter();
                CORE.with(|core| {
                    let group = core.workers();
                    assert!(std::ptr::eq(group, if is_h3 { &QUIC } else { &TCP }));
                    let slot = &group.open[core.slot.get().unwrap()].0;
                    assert_eq!(slot.load(Relaxed), 1);
                    drop(open);
                    assert_eq!(slot.load(Relaxed), 0);
                });
            })
        };
        let h2 = check(false);
        let h3 = check(true);
        h2.join().unwrap();
        h3.join().unwrap();
        assert!(!std::ptr::eq(&TCP.high_water, &QUIC.high_water));
    }

    #[test]
    fn worker_replacement_cannot_inflate_page_capacity() {
        let workers = Workers::new();
        let first = workers.claim();
        let second = workers.claim();
        workers.open[second].0.store(4, Relaxed);
        assert_eq!(workers.load(), (4, 2));
        workers.release(first);
        assert_eq!(workers.load(), (4, 1));
        for _ in 0..2 * MAX_CORES {
            let replacement = workers.claim();
            assert_eq!(replacement, first);
            assert_eq!(workers.load(), (4, 2));
            workers.release(replacement);
        }
        workers.release(second);
        assert_eq!(workers.load(), (0, 0));
    }

    #[test]
    fn a_request_stays_open_until_its_last_guard_is_dropped() {
        std::thread::spawn(|| {
            let open = || CORE.with(|core| core.open.get());
            let first = OpenPhp::enter();
            let second = OpenPhp::enter();
            assert_eq!(open(), 2);
            drop(first);
            drop(second);
            assert_eq!(open(), 0);
        })
        .join()
        .unwrap();
    }
}
