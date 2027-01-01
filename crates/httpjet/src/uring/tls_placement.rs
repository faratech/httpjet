//! Temporary relief for a busy TLS worker waiting for its pinned CPU.
//! Observe the onset of active batches and the existing reclamation tick.
//! No request checks a placement clock or reads procfs.
use rustix::thread::{CpuSet, sched_getaffinity, sched_setaffinity};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

static RELAXED: AtomicU64 = AtomicU64::new(0);
static TRANSITIONS: AtomicU64 = AtomicU64::new(0);

pub(crate) fn counts() -> (u64, u64) {
    (RELAXED.load(Relaxed), TRANSITIONS.load(Relaxed))
}

#[derive(Clone, Copy, Debug, PartialEq)]
struct Time {
    running: u64,
    waiting: u64,
}

impl Time {
    fn contended(self, min_run: u64, min_wait: u64) -> bool {
        self.running >= min_run && self.waiting >= min_wait && self.waiting >= self.running / 3
    }

    fn parse(text: &str) -> Option<Self> {
        let mut fields = text.split_whitespace();
        Some(Self {
            running: fields.next()?.parse().ok()?,
            waiting: fields.next()?.parse().ok()?,
        })
    }

    fn since(self, prev: Self) -> Option<Self> {
        Some(Self {
            running: self.running.checked_sub(prev.running)?,
            waiting: self.waiting.checked_sub(prev.waiting)?,
        })
    }
}

/// The scheduler counters of the thread that opened it. The file stays open because
/// every burst of work reads it three times.
struct Clock(std::fs::File);

impl Clock {
    fn for_this_thread() -> Option<Self> {
        std::fs::File::open("/proc/thread-self/schedstat")
            .ok()
            .map(Self)
    }

    fn read(&self) -> Option<Time> {
        use std::os::unix::fs::FileExt;
        // Three decimal u64 fields fit in one bounded stack buffer.
        let mut bytes = [0u8; 96];
        // procfs renders the file anew for a read at its start.
        let len = self.0.read_at(&mut bytes, 0).ok()?;
        let text = std::str::from_utf8(bytes.get(..len)?).ok()?;
        Time::parse(text.strip_suffix('\n')?)
    }
}

#[derive(Default)]
struct Policy {
    relaxed: bool,
    quiet: u8,
}

impl Policy {
    fn wanted(&mut self, delta: Time) -> bool {
        // On a busy interval require at least 30 ms waiting to run and
        // a wait at least one third of CPU time. Sleeping on I/O counts
        // toward neither, so an idle keep-alive cannot trigger a move.
        if !self.relaxed {
            return delta.contended(10_000_000, 30_000_000);
        }
        if delta.running < 2_000_000 {
            self.quiet = 0;
            return false;
        }
        if delta.waiting <= delta.running / 16 {
            self.quiet = self.quiet.saturating_add(1);
        } else {
            self.quiet = 0;
        }
        self.quiet < 8
    }
}

/// Intersect a kernel CPU list with the startup mask before using it.
fn local_group(text: &str, cpu: usize, allowed: &CpuSet) -> Option<CpuSet> {
    let mut local = CpuSet::new();
    for field in text.trim().split(',') {
        let (first, last) = field.split_once('-').unwrap_or((field, field));
        let first = first.parse::<usize>().ok()?;
        let last = last.parse::<usize>().ok()?;
        if first > last || last >= CpuSet::MAX_CPU {
            return None;
        }
        for i in first..=last {
            if allowed.is_set(i) {
                local.set(i);
            }
        }
    }
    (cpu < CpuSet::MAX_CPU && local.is_set(cpu) && (2..=4).contains(&local.count()))
        .then_some(local)
}

fn nearby(cpu: usize, allowed: &CpuSet) -> Option<CpuSet> {
    // Prefer hardware threads of one core. On single-threaded CPUs a
    // small cluster can keep work local while a neighbor is available.
    for name in ["core_cpus_list", "cluster_cpus_list"] {
        let path = format!("/sys/devices/system/cpu/cpu{cpu}/topology/{name}");
        if let Ok(text) = std::fs::read_to_string(path)
            && let Some(group) = local_group(&text, cpu, allowed)
        {
            return Some(group);
        }
    }
    None
}

pub(super) struct Placement {
    home: CpuSet,
    allowed: CpuSet,
    local: CpuSet,
    clock: Clock,
    last: Time,
    policy: Policy,
}

impl Placement {
    pub(super) fn for_tls(core: usize) -> Option<Self> {
        if !super::CORE_PINNING.load(Relaxed)
            || std::env::var_os("HJ_TLS_ADAPTIVE_AFFINITY").as_deref()
                == Some(std::ffi::OsStr::new("0"))
        {
            return None;
        }
        let cpus = super::allowed_cpus();
        if cpus.len() < 2 || cpus.iter().any(|&cpu| cpu >= CpuSet::MAX_CPU) {
            return None;
        }
        let cpu = *cpus.get(core)?;
        let mut home = CpuSet::new();
        home.set(cpu);
        if sched_getaffinity(None).ok()? != home {
            return None;
        }
        let mut allowed = CpuSet::new();
        for &cpu in cpus {
            allowed.set(cpu);
        }
        let local = nearby(cpu, &allowed)?;
        let clock = Clock::for_this_thread()?;
        Some(Self {
            home,
            allowed,
            local,
            last: clock.read()?,
            clock,
            policy: Policy::default(),
        })
    }

    pub(super) fn relaxed(&self) -> bool {
        self.policy.relaxed
    }

    fn change(&mut self, relaxed: bool) -> bool {
        if self.policy.relaxed == relaxed {
            return true;
        }
        // Stop managing this worker after an external mask change. Never
        // write another thread's policy or a CPU outside the original mask.
        let current = if relaxed { &self.home } else { &self.local };
        let next = if relaxed { &self.local } else { &self.home };
        if sched_getaffinity(None).as_ref().ok() != Some(current)
            || sched_getaffinity(Some(rustix::process::getpid())).ok() != Some(self.allowed)
            || sched_setaffinity(None, next).is_err()
        {
            return false;
        }
        if relaxed {
            RELAXED.fetch_add(1, Relaxed);
            TRANSITIONS.fetch_add(1, Relaxed);
        } else {
            RELAXED.fetch_sub(1, Relaxed);
        }
        self.policy.relaxed = relaxed;
        self.policy.quiet = 0;
        true
    }

    pub(super) fn tick(&mut self) -> bool {
        let Some((now, delta)) = self
            .clock
            .read()
            .and_then(|now| Some((now, now.since(self.last)?)))
        else {
            self.change(false);
            return false;
        };
        self.last = now;
        let relaxed = self.policy.wanted(delta);
        self.change(relaxed)
    }

    /// Check once early in an active 250 ms batch. One bounded window
    /// avoids including an arbitrarily long quiet interval in the decision.
    /// The normal tick still sees the complete interval for recovery.
    async fn check_burst(&mut self) -> bool {
        if self.policy.relaxed {
            return true;
        }
        let Some(start) = self.clock.read() else {
            return false;
        };
        monoio::time::sleep(std::time::Duration::from_millis(60)).await;
        let Some(delta) = self.clock.read().and_then(|now| now.since(start)) else {
            return false;
        };
        !delta.contended(3_000_000, 8_000_000) || self.change(true)
    }
}

pub(super) async fn wait_for_flush(placement: &mut Option<Placement>) {
    // Start the original deadline before checking for contention. The
    // early check must never add another interval to the logging deadline.
    let flush = monoio::time::sleep(std::time::Duration::from_millis(250));
    if let Some(control) = placement
        && !control.check_burst().await
    {
        *placement = None;
    }
    flush.await;
}

impl Drop for Placement {
    fn drop(&mut self) {
        if self.policy.relaxed {
            RELAXED.fetch_sub(1, Relaxed);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn group_respects_an_irregular_process_mask_and_the_worker_home() {
        let mut allowed = CpuSet::new();
        for n in [0, 2, 4, 6, 7] {
            allowed.set(n);
        }
        let siblings = local_group("0,4\n", 4, &allowed).unwrap();
        assert!(siblings.is_set(0) && siblings.is_set(4));
        assert_eq!(siblings.count(), 2);
        let group = local_group("0-3,6", 2, &allowed).unwrap();
        assert_eq!(group.count(), 3);
        assert!(group.is_set(0) && group.is_set(2) && group.is_set(6));
        for invalid in ["", "0", "0-1", "2,4", "0-7", "3-1", "0,4,x", "0-999999"] {
            assert!(local_group(invalid, 0, &allowed).is_none());
        }
        assert!(local_group("0-3", 1, &allowed).is_none());
        assert!(local_group("0,2", CpuSet::MAX_CPU, &allowed).is_none());
    }

    #[test]
    fn wait_uses_deltas_and_rejects_a_reset_or_missing_counter() {
        let before = Time::parse("400 330 99\n").unwrap();
        let next = Time::parse("442 391 101\n").unwrap();
        assert_eq!(
            next.since(before),
            Some(Time {
                running: 42,
                waiting: 61
            })
        );
        assert_eq!(before.since(next), None);
        assert_eq!(Time::parse("1"), None);
        assert_eq!(Time::parse("1 ? 3"), None);
    }

    #[test]
    fn an_open_clock_follows_its_own_thread() {
        let spin = |ms| {
            let end = std::time::Instant::now() + std::time::Duration::from_millis(ms);
            while std::time::Instant::now() < end {
                std::hint::spin_loop();
            }
        };
        let clock = Clock::for_this_thread().unwrap();
        let before = clock.read().unwrap();
        let ran = std::thread::scope(|scope| {
            let worker = scope.spawn(|| {
                let clock = Clock::for_this_thread().unwrap();
                spin(60);
                clock.read().unwrap().running
            });
            worker.join().unwrap()
        });
        assert!(ran > 5_000_000, "{ran}");
        let idle = clock.read().unwrap().since(before).unwrap().running;
        assert!(idle < ran, "the other thread's time was counted: {idle}");
        spin(60);
        let busy = clock.read().unwrap().since(before).unwrap().running;
        assert!(busy > idle + 5_000_000, "{idle} {busy}");
    }

    /// No request arrives here, so only the worker's own timer can bring it home.
    #[test]
    fn a_relaxed_worker_goes_home_without_traffic() {
        use std::time::{Duration, Instant};

        let allowed = sched_getaffinity(Some(rustix::process::getpid())).unwrap();
        let mut cpus = (0..CpuSet::MAX_CPU).filter(|&cpu| allowed.is_set(cpu));
        let (Some(first), Some(second)) = (cpus.next(), cpus.next()) else {
            return;
        };
        let (mut home, mut local) = (CpuSet::new(), CpuSet::new());
        home.set(first);
        local.set(first);
        local.set(second);
        let worker = std::thread::spawn(move || {
            sched_setaffinity(None, &local).unwrap();
            let mut runtime = super::super::build_core_runtime().unwrap();
            runtime.block_on(async move {
                let clock = Clock::for_this_thread().unwrap();
                RELAXED.fetch_add(1, Relaxed);
                let placement = Placement {
                    home,
                    allowed,
                    local,
                    last: clock.read().unwrap(),
                    clock,
                    policy: Policy {
                        relaxed: true,
                        quiet: 0,
                    },
                };
                let shutdown = super::super::CancellationToken::new();
                let ticker = monoio::spawn(super::super::access_chunk_flush_ticker(
                    shutdown.clone(),
                    Some(placement),
                ));
                let started = Instant::now();
                while sched_getaffinity(None).unwrap() != home {
                    assert!(started.elapsed() < Duration::from_secs(20), "still away");
                    // This thread must look idle: under 2 ms of CPU time between two ticks.
                    monoio::time::sleep(Duration::from_millis(500)).await;
                }
                shutdown.cancel();
                ticker.await;
            });
        });
        worker.join().unwrap();
    }

    #[test]
    fn early_sample_requires_both_cpu_work_and_substantial_scheduler_wait() {
        let pressure = |running, waiting| Time { running, waiting }.contended(3_000_000, 8_000_000);
        assert!(!pressure(2_999_999, 24_000_000));
        assert!(!pressure(6_000_000, 7_999_999));
        assert!(!pressure(52_000_000, 8_000_000));
        assert!(pressure(12_000_000, 8_000_000));
    }

    #[test]
    fn idle_workers_stay_pinned_and_pressure_recovery_has_hysteresis() {
        let ms = |run: u64, wait: u64| Time {
            running: run * 1_000_000u64,
            waiting: wait * 1_000_000u64,
        };
        let mut p = Policy::default();
        assert!(!p.wanted(ms(1, 90)));
        assert!(!p.wanted(ms(180, 27)));
        assert!(!p.wanted(ms(180, 45)));
        assert!(!p.wanted(ms(60, 29)));
        assert!(p.wanted(ms(90, 30)));
        assert!(!p.wanted(ms(80, 18)));
        assert!(p.wanted(ms(100, 50)));
        p.relaxed = true;
        for _ in 0..7 {
            assert!(p.wanted(ms(100, 1)));
        }
        assert!(p.wanted(ms(70, 10)));
        for _ in 0..7 {
            assert!(p.wanted(ms(100, 1)));
        }
        assert!(!p.wanted(ms(100, 1)));
        assert!(!p.wanted(ms(0, 0)));
    }
}
