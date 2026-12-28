//! Optional measurements of HTTP/3 PHP page placement. A worker number is
//! local to its UDP listener, so equal slots across listeners are aggregated.
use std::cell::Cell;
use std::fmt::Write;
use std::sync::LazyLock;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::Instant;

#[derive(Clone, Copy, Eq, PartialEq)]
enum Mode {
    Off,
    Observe,
    Adaptive,
}

static MODE: LazyLock<Mode> =
    LazyLock::new(|| match std::env::var("HJ_H3_PAGE_POLICY").as_deref() {
        Ok("observe") => Mode::Observe,
        Ok("adaptive") => Mode::Adaptive,
        _ => Mode::Off,
    });

#[repr(align(128))]
#[derive(Default)]
struct Stats {
    accepted: AtomicU64,
    php: AtomicU64,
    acquire_ns: AtomicU64,
    dispatch_ns: AtomicU64,
    local: AtomicU64,
    parallel: AtomicU64,
    handed: AtomicU64,
    queued: AtomicU64,
    wait_ns: AtomicU64,
    local_ns: AtomicU64,
    remote_ns: AtomicU64,
    remote_count: AtomicU64,
    retained: AtomicU64,
}

static STATS: LazyLock<[Stats; super::MAX_CORES]> =
    LazyLock::new(|| std::array::from_fn(|_| Stats::default()));
thread_local! {
    static CURRENT: Cell<Option<Worker>> = const { Cell::new(None) };
}

#[derive(Clone, Copy)]
pub(crate) struct Worker(&'static Stats);

pub(crate) fn register(index: usize) {
    // Every QUIC serving thread registers before accepting a connection.
    // Isolation applies even when optional telemetry is disabled.
    super::CORE.with(|core| core.quic.set(true));
    if *MODE != Mode::Off {
        CURRENT.set(STATS.get(index).map(Worker));
    }
}

pub(crate) fn current() -> Option<Worker> {
    CURRENT.get()
}

pub(crate) fn adaptive() -> bool {
    *MODE == Mode::Adaptive
}

pub(crate) fn accepted() {
    if let Some(worker) = current() {
        worker.0.accepted.fetch_add(1, Relaxed);
    }
}

fn nanos(start: Instant) -> u64 {
    u64::try_from(start.elapsed().as_nanos()).unwrap_or(u64::MAX)
}

// The caller has already observed a run of large pages, checked the
// local open limit and excluded competing streams. A multicore server
// can use the same ceiling per active PHP worker across the process.
fn can_keep_extra(open: u32, cores: u32) -> bool {
    cores > 1 && open <= super::OPEN_HERE.saturating_mul(cores)
}

impl Worker {
    pub(in crate::pipeline) fn php(
        self,
        acquire: std::time::Duration,
        elapsed: std::time::Duration,
    ) {
        self.0.php.fetch_add(1, Relaxed);
        self.0
            .acquire_ns
            .fetch_add(acquire.as_nanos() as u64, Relaxed);
        self.0
            .dispatch_ns
            .fetch_add(elapsed.as_nanos() as u64, Relaxed);
    }

    pub(super) fn retain(self, open: u32, cores: usize) -> bool {
        if !adaptive() || !can_keep_extra(open, cores as u32) {
            return false;
        }
        self.0.retained.fetch_add(1, Relaxed);
        true
    }

    pub(in crate::pipeline) fn hand_back(self, response: &mut hj_core::Response) {
        self.0.handed.fetch_add(1, Relaxed);
        response.extensions_mut().insert(self);
    }

    pub(in crate::pipeline) fn local(self, start: Instant, parallel: bool) {
        let ns = nanos(start);
        if parallel {
            self.0.parallel.fetch_add(1, Relaxed);
        }
        self.0.local.fetch_add(1, Relaxed);
        self.0.local_ns.fetch_add(ns, Relaxed);
    }

    pub(crate) fn remote(self, start: Instant) {
        let ns = nanos(start);
        self.0.remote_count.fetch_add(1, Relaxed);
        self.0.remote_ns.fetch_add(ns, Relaxed);
    }
}

#[derive(Clone)]
struct Enqueued(Worker, Instant);

pub(crate) fn enqueue_with_resume(
    req: &mut hj_core::Request,
    resume: Option<&hj_lsapi::LsapiResume>,
) {
    if let Some(worker) = current()
        && (resume.is_some_and(hj_lsapi::LsapiResume::is_whole)
            || (!req.extensions().is_empty()
                && req
                    .extensions()
                    .get::<hj_lsapi::LsapiResume>()
                    .is_some_and(hj_lsapi::LsapiResume::is_whole)))
    {
        req.extensions_mut()
            .insert(Enqueued(worker, Instant::now()));
    }
}

pub(crate) fn dequeue(req: &mut hj_core::Request) {
    if *MODE != Mode::Off
        && !req.extensions().is_empty()
        && let Some(Enqueued(worker, stamp)) = req.extensions_mut().remove::<Enqueued>()
    {
        let ns = nanos(stamp);
        worker.0.queued.fetch_add(1, Relaxed);
        worker.0.wait_ns.fetch_add(ns, Relaxed);
    }
}

pub(crate) fn render(out: &mut String) {
    if *MODE == Mode::Off {
        return;
    }
    for (index, s) in STATS.iter().enumerate() {
        if s.accepted.load(Relaxed) == 0
            && s.local.load(Relaxed) == 0
            && s.handed.load(Relaxed) == 0
        {
            continue;
        }
        for (key, counter) in [
            ("accepted", &s.accepted),
            ("php_responses", &s.php),
            ("php_acquire_nanoseconds", &s.acquire_ns),
            ("php_dispatch_nanoseconds", &s.dispatch_ns),
            ("local_pages", &s.local),
            ("parallel_pages", &s.parallel),
            ("handed_pages", &s.handed),
            ("whole_resumes", &s.queued),
            ("queue_nanoseconds", &s.wait_ns),
            ("local_transform_nanoseconds", &s.local_ns),
            ("remote_transform_nanoseconds", &s.remote_ns),
            ("remote_transforms", &s.remote_count),
            ("retained_pages", &s.retained),
        ] {
            let _ = writeln!(
                out,
                "httpjet_h3_worker_{key}_total{{worker=\"{index}\"}} {}",
                counter.load(Relaxed)
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extra_work_is_bounded_by_the_active_worker_count() {
        assert!(!can_keep_extra(1, 1));
        assert!(can_keep_extra(16, 4));
        assert!(can_keep_extra(32, 4));
        assert!(!can_keep_extra(33, 4));
        assert!(!can_keep_extra(17, 2));
    }
}
