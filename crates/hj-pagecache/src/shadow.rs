//! Bounded second-sighting simulation. Only the caller's approved, public,
//! low-frequency writes can be held back, and only in the explicit trial.
//! Slots store a mixed cache ID, never a URL, cookie or response body.
use parking_lot::Mutex;
use std::fmt::Write as _;
use std::sync::{
    Arc,
    atomic::{
        AtomicU64,
        Ordering::{Acquire, Relaxed, Release},
    },
};
use std::time::{Duration, Instant};

const LIMIT: usize = 32768;
const NONE: u64 = u64::MAX;
const MIN_EVICTIONS: u64 = 4;

#[derive(Default)]
struct Pressure {
    second: u64,
    events: u64,
    previous_busy: bool,
}
impl Pressure {
    // Require two consecutive one-second bins with multiple capacity
    // evictions in each. An isolated burst or explicit purge never arms it.
    fn event(&mut self, now: u64) -> bool {
        if now != self.second {
            self.previous_busy = self.second + 1 == now && self.events >= MIN_EVICTIONS;
            self.events = 0;
            self.second = now;
        }
        self.events = self.events.saturating_add(1);
        self.previous_busy && self.events >= MIN_EVICTIONS
    }
}

struct Observation {
    id: u64,
    stored_at: Instant,
    until: Instant,
    bytes: u64,
    skip: bool,
    reused: bool,
    evicted: bool,
}
struct Slot {
    // The frequent case after the first reuse requires one relaxed load.
    watching: AtomicU64,
    value: Mutex<Option<Observation>>,
}

#[derive(Clone, Copy, Default)]
pub struct Decision {
    pub refuse: bool,
    pub opportunity: bool,
    pub encoding_ns: u64,
}

#[derive(Default)]
struct Counts {
    offers: AtomicU64,
    pressure: AtomicU64,
    protected: AtomicU64,
    skipped: AtomicU64,
    writes: AtomicU64,
    write_bytes: AtomicU64,
    would_skip: AtomicU64,
    would_skip_bytes: AtomicU64,
    encoding: AtomicU64,
    reused: AtomicU64,
    extra_fetches: AtomicU64,
    cold_evicted: AtomicU64,
    cold_expired: AtomicU64,
    saved_writes: AtomicU64,
    saved_bytes: AtomicU64,
    ghost_fetches: AtomicU64,
    displaced: AtomicU64,
    superseded: AtomicU64,
}
pub struct Shadow {
    trial: bool,
    start: Instant,
    until: AtomicU64,
    pressure: Mutex<Pressure>,
    slots: Box<[Slot]>,
    counts: Counts,
}
impl Shadow {
    pub(crate) fn configured(disk: bool, capacity: u64) -> Option<Arc<Self>> {
        if !disk {
            return None;
        }
        // Large x86 file tiers can afford a short observation history.
        // Never make the alternative policy active by default.
        let trial = match std::env::var("HJ_ADMISSION_SHADOW") {
            Err(std::env::VarError::NotPresent)
                if cfg!(target_arch = "x86_64") && capacity >= (1 << 30) =>
            {
                false
            }
            Ok(mode) if mode == "1" => false,
            Ok(mode) if mode == "trial" => true,
            _ => return None,
        };
        Some(Arc::new(Self::new(trial)))
    }
    fn new(trial: bool) -> Self {
        Self {
            trial,
            start: Instant::now(),
            until: AtomicU64::new(0),
            pressure: Mutex::default(),
            slots: (0..LIMIT)
                .map(|_| Slot {
                    watching: AtomicU64::new(NONE),
                    value: Mutex::new(None),
                })
                .collect(),
            counts: Counts::default(),
        }
    }
    #[inline]
    fn slot(&self, id: u64) -> Option<&Slot> {
        self.slots.get(id as usize % LIMIT)
    }
    fn pressure_at(&self, second: u64) {
        if self.pressure.lock().event(second) {
            self.until.fetch_max(second + 2, Release);
        }
    }
    pub(crate) fn decide(&self, id: u64, low: bool, has_waiters: bool) -> Decision {
        let c = &self.counts;
        c.offers.fetch_add(1, Relaxed);
        let now = Instant::now();
        if now.saturating_duration_since(self.start).as_secs() >= self.until.load(Acquire) {
            return Decision::default();
        }
        c.pressure.fetch_add(1, Relaxed);
        // A re-fetch of an evicted or observed hot entry has demonstrated
        // demand even if a frequency-table aging pass raced this request.
        let Some(cell) = self.slot(id) else {
            return Decision::default();
        };
        let protected = !low
            || has_waiters
            || cell
                .value
                .lock()
                .as_ref()
                .is_some_and(|r| r.id == id && now < r.until);
        if protected {
            c.protected.fetch_add(1, Relaxed);
            return Decision::default();
        }
        if self.trial {
            c.skipped.fetch_add(1, Relaxed);
        }
        Decision {
            opportunity: true,
            refuse: self.trial,
            encoding_ns: 0,
        }
    }
    pub(crate) fn installed(
        &self,
        id: u64,
        stored_at: Instant,
        ttl: Duration,
        bytes: u64,
        d: Decision,
    ) {
        let Some(until) = stored_at.checked_add(ttl) else {
            return;
        };
        let c = &self.counts;
        c.writes.fetch_add(1, Relaxed);
        c.write_bytes.fetch_add(bytes, Relaxed);
        if d.opportunity {
            c.would_skip.fetch_add(1, Relaxed);
            c.would_skip_bytes.fetch_add(bytes, Relaxed);
            c.encoding.fetch_add(d.encoding_ns, Relaxed);
        }
        let Some(cell) = self.slot(id) else {
            return;
        };
        let mut slot = cell.value.lock();
        if slot.as_ref().is_some_and(|r| !r.evicted && !r.reused) {
            // A displaced or unfinished window is censored. Do not claim it
            // as an avoided write before observing its eviction or expiry.
            c.displaced.fetch_add(1, Relaxed);
        }
        *slot = Some(Observation {
            id,
            stored_at,
            until,
            bytes,
            skip: d.opportunity,
            reused: false,
            evicted: false,
        });
        cell.watching.store(id, Release);
    }

    #[inline]
    pub(crate) fn hit(&self, id: u64) {
        let Some(cell) = self.slot(id) else {
            return;
        };
        if cell.watching.load(Acquire) != id {
            return;
        }
        if let Some(r) = cell.value.lock().as_mut()
            && r.id == id
            && !r.reused
            && !r.evicted
        {
            cell.watching.store(NONE, Release);
            r.reused = true;
            self.counts.reused.fetch_add(1, Relaxed);
            // The first hit on a withheld entry would itself produce the
            // second sighting. Further hits are not additional backend calls.
            if r.skip {
                self.counts.extra_fetches.fetch_add(1, Relaxed);
            }
        }
    }
    pub(crate) fn additional_encoding(&self, id: u64, at: Instant, cpu_ns: u64) {
        if let Some(cell) = self.slot(id)
            && let Some(r) = cell.value.lock().as_ref()
            && r.id == id
            && r.stored_at == at
            && r.skip
        {
            self.counts.encoding.fetch_add(cpu_ns, Relaxed);
        }
    }

    pub(crate) fn removed(&self, id: u64, at: Instant, capacity: bool, expired: bool) {
        if capacity {
            self.pressure_at(self.start.elapsed().as_secs());
        }
        let Some(cell) = self.slot(id) else {
            return;
        };
        let mut slot = cell.value.lock();
        let Some(r) = slot.as_mut() else {
            return;
        };
        if r.id != id || r.stored_at != at || r.evicted {
            return;
        }
        cell.watching.store(NONE, Release);
        let c = &self.counts;
        if !r.reused {
            if capacity || expired {
                if capacity {
                    c.cold_evicted.fetch_add(1, Relaxed);
                } else {
                    c.cold_expired.fetch_add(1, Relaxed);
                }
                if r.skip {
                    c.saved_writes.fetch_add(1, Relaxed);
                    c.saved_bytes.fetch_add(r.bytes, Relaxed);
                }
            } else {
                c.superseded.fetch_add(1, Relaxed);
            }
        }
        if capacity {
            r.evicted = true;
        } else {
            *slot = None;
        }
    }
    pub(crate) fn ghost(&self, id: u64, now: Instant) {
        if let Some(cell) = self.slot(id)
            && cell
                .value
                .lock()
                .as_ref()
                .is_some_and(|r| r.id == id && r.evicted && now < r.until)
        {
            self.counts.ghost_fetches.fetch_add(1, Relaxed);
        }
    }
    pub fn render(&self, output: &mut String) {
        let c = &self.counts;
        for (key, v) in [
            ("eligible", &c.offers),
            ("pressured", &c.pressure),
            ("protected", &c.protected),
            ("trial_withheld", &c.skipped),
            ("installed", &c.writes),
            ("installed_bytes", &c.write_bytes),
            ("proposed", &c.would_skip),
            ("proposed_bytes", &c.would_skip_bytes),
            ("proposed_encoding_cpu_ns", &c.encoding),
            ("first_reuse", &c.reused),
            ("predicted_extra_fetches", &c.extra_fetches),
            ("evicted_unused", &c.cold_evicted),
            ("expired_unused", &c.cold_expired),
            ("confirmed_unused", &c.saved_writes),
            ("confirmed_unused_bytes", &c.saved_bytes),
            ("post_eviction_misses", &c.ghost_fetches),
            ("displaced", &c.displaced),
            ("superseded_unused", &c.superseded),
        ] {
            let _ = writeln!(
                output,
                "# TYPE httpjet_shadow_{key}_total counter\nhttpjet_shadow_{key}_total {}",
                v.load(Relaxed)
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn admission_pressure_needs_two_busy_bins_and_decays() {
        let mut p = Pressure::default();
        for _ in 0..100 {
            assert!(!p.event(1));
        }
        for _ in 0..MIN_EVICTIONS - 1 {
            assert!(!p.event(2));
        }
        assert!(p.event(2));
        for _ in 0..100 {
            assert!(!p.event(4));
        }
    }
    #[test]
    fn shadow_never_rejects_and_replay_counts_at_most_one_extra_fetch() {
        for trial in [false, true] {
            let s = Shadow::new(trial);
            assert!(!s.decide(17, true, false).opportunity);
            s.until.store(99, Release);
            assert!(!s.decide(17, true, true).opportunity);
            assert!(!s.decide(17, false, false).opportunity);
            let at = Instant::now();
            let low = s.decide(17, true, false);
            assert!(low.opportunity);
            assert_eq!(low.refuse, trial);
            if trial {
                continue;
            }
            let ttl = Duration::from_secs(60);
            s.installed(17, at, ttl, 400, low);
            s.hit(17);
            s.hit(17);
            s.removed(17, at, true, false);
            s.ghost(17, at);
            assert!(!s.decide(17, true, false).opportunity);
            s.installed(18, at, ttl, 401, low);
            s.removed(18, at, true, false);
            s.installed(19, at, ttl, 402, low);
            s.installed(19 + LIMIT as u64, at, ttl, 403, low);
            s.hit(19);
            assert_eq!(s.counts.extra_fetches.load(Relaxed), 1);
            assert_eq!(s.counts.ghost_fetches.load(Relaxed), 1);
            assert_eq!(s.counts.saved_bytes.load(Relaxed), 401);
            assert_eq!(s.counts.displaced.load(Relaxed), 1);
        }
    }
}
