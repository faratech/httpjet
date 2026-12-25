//! Which large PHP pages a serving core compresses itself, and which it leaves to the pipeline.
//!
//! Handing a page over costs two thread changes and puts it behind the PHP workers, which want
//! the same CPUs. Compressing it here makes everything else on this core wait. So a core with
//! several pages open keeps them only while it answers nothing but pages, and only while all
//! cores together have few of them: where some cores keep theirs and others do not, the pages
//! handed over wait the longest.

use std::cell::Cell;
use std::sync::LazyLock;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering::Relaxed};
use std::time::{Duration, Instant};

/// Open PHP requests per core, over all cores, up to which pages stay where they are.
const OPEN_PER_CORE: u32 = 3;
/// The same for one core, where connections are not spread evenly.
const OPEN_HERE: u32 = 8;
/// Pages in a row, with no other reply between them, that show a core answers only pages.
const PAGES_IN_A_ROW: u32 = 8;
/// How long the pages are handed over once there were too many. The number of open requests
/// changes with every reply, and a decision that follows it mixes both ways.
const HOLD: Duration = Duration::from_millis(20);

const MAX_CORES: usize = 256;

/// `HJ_KEEP_PAGES=0`: a core keeps a page only while it has no other PHP request.
static ENABLED: LazyLock<bool> =
    LazyLock::new(|| std::env::var("HJ_KEEP_PAGES").map_or(true, |v| v != "0"));

#[repr(align(128))]
struct Slot(AtomicU32);

static OPEN: [Slot; MAX_CORES] = [const { Slot(AtomicU32::new(0)) }; MAX_CORES];
static CORES: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    static CORE: Core = Core::default();
}

#[derive(Default)]
struct Core {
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

    fn few_open(&self, open: u32, cores: usize, now: Instant) -> bool {
        if open > OPEN_PER_CORE.saturating_mul(u32::try_from(cores).unwrap_or(u32::MAX)) {
            self.hold_until.set(Some(now + HOLD));
            return false;
        }
        self.hold_until.get().is_none_or(|until| now >= until)
    }

    fn set_open(&self, open: u32) {
        self.open.set(open);
        let slot = self.slot.get().unwrap_or_else(|| {
            let slot = CORES.fetch_add(1, Relaxed);
            self.slot.set(Some(slot));
            slot
        });
        if let Some(slot) = OPEN.get(slot) {
            slot.0.store(open, Relaxed);
        }
    }
}

/// This core took a request, or answered `count` from its memo.
#[inline]
pub(super) fn note_requests(count: u32) {
    CORE.with(|core| core.taken.set(core.taken.get().wrapping_add(count)));
}

/// Whether this core compresses the large page it has just received from PHP. `running` PHP
/// requests, this one among them, have not left the core.
pub(super) fn keeps_page(running: u32) -> bool {
    CORE.with(|core| {
        if core.page_ready(running)
            && *ENABLED
            && core.slot.get().is_some_and(|slot| slot < MAX_CORES)
            && core.open.get() <= OPEN_HERE
        {
            let cores = CORES.load(Relaxed).min(MAX_CORES);
            let open = OPEN.iter().take(cores).map(|s| s.0.load(Relaxed)).sum();
            if core.few_open(open, cores, Instant::now()) {
                return true;
            }
        }
        running <= 1 && !crate::uring::bridge::pages_wait()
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
        assert!(core.few_open(12, 4, start));
        assert!(!core.few_open(13, 4, start));
        assert!(!core.few_open(2, 4, start + HOLD / 2));
        assert!(core.few_open(2, 4, start + HOLD));
    }

    #[test]
    fn a_core_keeps_its_pages_until_it_answers_something_else() {
        std::thread::spawn(|| {
            let _open = [OpenPhp::enter(), OpenPhp::enter()];
            note_requests(2);
            let page = || {
                let kept = keeps_page(2);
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
