//! How long a persistent pipeline worker goes on taking requests before it lets Tokio run
//! something else. A turn never holds a request or a permit across a voluntary yield.
use super::WorkerShard;
use std::sync::atomic::{
    AtomicU64,
    Ordering::{AcqRel, Acquire, Relaxed, Release},
};
use std::time::{Duration, Instant};
use tokio::runtime::RuntimeMetrics;

pub(super) const BRIDGE_TURN: u8 = 4;
const MAX_JOBS: u8 = 8;
const BYTES: u64 = 64 * 1024;
const TIME: Duration = Duration::from_micros(250);
const WAIT: Duration = Duration::from_micros(128);
const TURN: Duration = Duration::from_millis(1);

const COUNT: usize = 64;
pub(super) const NO_SLOT: u8 = u8::MAX;
pub(super) struct Ages {
    epoch: Instant,
    active: AtomicU64,
    starts: [AtomicU64; COUNT],
}

impl Ages {
    pub(super) fn new() -> Self {
        Self {
            epoch: Instant::now(),
            active: AtomicU64::new(0),
            starts: [const { AtomicU64::new(0) }; COUNT],
        }
    }
    pub(super) fn offer(&self, now: Instant) -> u8 {
        // The FIFO is capped at 64. A racing direct handoff can temporarily
        // exhaust the stamps. Never block a producer for an advisory sample.
        let Ok(prev) = self.active.try_update(AcqRel, Acquire, |bits| {
            if bits == u64::MAX {
                None
            } else {
                Some(bits | (bits + 1))
            }
        }) else {
            return NO_SLOT;
        };
        let bit = prev.trailing_ones() as usize;
        let stamp = now
            .saturating_duration_since(self.epoch)
            .as_nanos()
            .min(u128::from(u64::MAX - 1)) as u64;
        let Some(slot) = self.starts.get(bit) else {
            if let Some(mask) = 1u64.checked_shl(bit as u32) {
                self.active.fetch_and(!mask, Release);
            }
            return NO_SLOT;
        };
        slot.store(stamp + 1, Release);
        bit as u8
    }
    pub(super) fn take(&self, slot: u8) {
        if let Some(s) = self.starts.get(usize::from(slot)) {
            s.store(0, Release);
            self.active.fetch_and(!(1u64 << slot), Release);
        }
    }
    fn oldest(&self, now: Instant) -> Option<Duration> {
        let mut bits = self.active.load(Acquire);
        let mut oldest: Option<Duration> = None;
        while bits != 0 {
            let slot = bits.trailing_zeros() as usize;
            bits &= bits - 1;
            let stamp = self.starts.get(slot)?.load(Acquire);
            if stamp != 0 {
                let wait = now
                    .saturating_duration_since(self.epoch)
                    .saturating_sub(Duration::from_nanos(stamp - 1));
                oldest = Some(oldest.unwrap_or_default().max(wait));
            }
        }
        oldest
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Rule {
    None,
    Fixed(u8),
    Bounded,
    /// Yield when Tokio's shared queue holds a task, or after [`TURN`]. While the workers'
    /// queues never run dry, a request that became a task of its own runs only if they yield.
    Waiting,
}
#[derive(Clone, Copy)]
pub(super) struct BridgeTurn {
    pub(super) taken: u8,
    rule: Rule,
    start: Option<Instant>,
    bytes: u64,
    preferred: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum End {
    Age,
    Elapsed,
    Bytes,
    Work,
}
static BOUNDARIES: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];

pub(crate) fn render(out: &mut String) {
    use std::fmt::Write as _;
    out.push_str("# TYPE httpjet_bridge_turns_total counter\n");
    for (counter, why) in BOUNDARIES
        .iter()
        .zip(["oldest", "elapsed", "bytes", "count"])
    {
        let _ = writeln!(
            out,
            "httpjet_bridge_turns_total{{reason=\"{why}\"}} {}",
            counter.load(Relaxed)
        );
    }
}

impl BridgeTurn {
    pub(super) fn new(rt: &tokio::runtime::Handle) -> Self {
        let count = rt.metrics().num_workers();
        let default = if cfg!(target_arch = "aarch64") {
            "4"
        } else {
            "waiting"
        };
        Self::configured(
            count,
            std::env::var("HJ_BRIDGE_TURN")
                .as_deref()
                .unwrap_or(default),
        )
    }
    pub(super) fn configured(count: usize, setting: &str) -> Self {
        let rule = match setting {
            "0" => Rule::None,
            "waiting" => Rule::Waiting,
            _ if count < 2 => Rule::Waiting,
            "8" => Rule::Fixed(8),
            "bounded" => Rule::Bounded,
            _ => Rule::Fixed(BRIDGE_TURN),
        };
        Self {
            taken: 0,
            rule,
            start: None,
            bytes: 0,
            preferred: false,
        }
    }
    pub(super) fn bounded(self) -> bool {
        self.rule == Rule::Bounded
    }
    #[inline]
    pub(super) async fn begin_bridge_job(&mut self, runtime: &RuntimeMetrics) {
        match self.rule {
            Rule::Fixed(interval) => {
                if self.taken == interval {
                    self.taken = 0;
                    tokio::task::yield_now().await;
                }
                self.taken += 1;
            }
            Rule::Waiting => {
                let now = Instant::now();
                let start = *self.start.get_or_insert(now);
                if runtime.global_queue_depth() != 0 || now - start >= TURN {
                    self.start = None;
                    tokio::task::yield_now().await;
                }
            }
            Rule::None | Rule::Bounded => {}
        }
    }
    pub(super) fn idle(&mut self) {
        if matches!(self.rule, Rule::Bounded | Rule::Waiting) {
            self.taken = 0;
            self.start = None;
            self.bytes = 0;
            self.preferred = false;
        }
    }
    #[inline]
    pub(super) fn claimed(&mut self) {
        if self.bounded() {
            self.start.get_or_insert_with(Instant::now);
            self.taken = self.taken.saturating_add(1);
        }
    }
    #[inline]
    pub(super) fn response(&mut self, response: &hj_core::Response) {
        if self.bounded() {
            self.bytes = self
                .bytes
                .saturating_add(response.body().content_length().unwrap_or(BYTES));
        }
    }
    fn end(&self, now: Instant, oldest: Duration) -> Option<End> {
        if oldest >= WAIT {
            Some(End::Age)
        } else if self
            .start
            .is_some_and(|t| now.saturating_duration_since(t) >= TIME)
        {
            Some(End::Elapsed)
        } else if self.bytes >= BYTES {
            Some(End::Bytes)
        } else if self.taken >= MAX_JOBS {
            Some(End::Work)
        } else {
            None
        }
    }
    pub(super) async fn advance(
        &mut self,
        shards: &[WorkerShard],
        next: &mut usize,
        runtime: &RuntimeMetrics,
    ) {
        if !self.bounded() {
            self.begin_bridge_job(runtime).await;
            return;
        }
        if self.taken == 0 {
            return;
        }
        let now = Instant::now();
        let oldest = shards
            .iter()
            .enumerate()
            .filter(|(_, s)| s.queued.load(Acquire) > 0)
            .filter_map(|(i, s)| Some((i, s.ages.as_ref()?.oldest(now)?)))
            .max_by_key(|(_, age)| *age);
        let Some((index, age)) = oldest else {
            self.idle();
            return;
        };
        // An overdue waiter ends the current queue's turn. Give it the
        // next dispatch immediately. Yielding to Tokio on every overdue
        // request feeds queue delay back into the scheduler under load.
        // Keep the hard work counters across these handoffs.
        self.preferred = self.end(now, age) == Some(End::Age) && !self.preferred;
        if self.preferred {
            *next = index;
            if let Some(count) = BOUNDARIES.get(End::Age as usize) {
                count.fetch_add(1, Relaxed);
            }
        }
        if let Some(why) = self.end(now, Duration::ZERO) {
            if let Some(count) = BOUNDARIES.get(why as usize) {
                count.fetch_add(1, Relaxed);
            }
            self.start = None;
            self.bytes = 0;
            self.taken = 0;
            tokio::task::yield_now().await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn age_slots_are_bounded_and_reusable_out_of_order() {
        let ages = Ages::new();
        let start = ages.epoch;
        let slots = (0..64)
            .map(|n| ages.offer(start + Duration::from_micros(n)))
            .collect::<Vec<_>>();
        assert_eq!(ages.offer(start), NO_SLOT);
        ages.take(NO_SLOT);
        ages.take(slots[1]);
        assert_eq!(ages.oldest(start + WAIT), Some(WAIT));
        ages.take(slots[0]);
        assert_eq!(
            ages.oldest(start + WAIT),
            Some(WAIT - Duration::from_micros(2))
        );
        for i in slots.into_iter().skip(2) {
            ages.take(i);
        }
        assert!(ages.oldest(start).is_none());
        assert_eq!(ages.offer(start), 0);
    }
    #[test]
    fn bounded_turn_stops_at_the_first_work_byte_age_or_time_boundary() {
        let mut turn = BridgeTurn::configured(2, "bounded");
        turn.claimed();
        let now = turn.start.unwrap();
        assert_eq!(turn.end(now, Duration::ZERO), None);
        assert_eq!(turn.end(now + TIME, Duration::ZERO), Some(End::Elapsed));
        assert_eq!(turn.end(now, WAIT), Some(End::Age));
        turn.response(&http::Response::new(hj_core::Body::Full(
            bytes::Bytes::from(vec![0; BYTES as usize]),
        )));
        assert_eq!(turn.end(now, Duration::ZERO), Some(End::Bytes));
        turn.idle();
        assert_eq!(turn.taken, 0);
        for _ in 0..MAX_JOBS {
            turn.claimed();
        }
        assert_eq!(turn.end(now, Duration::ZERO), Some(End::Work));
        assert!(!BridgeTurn::configured(1, "bounded").bounded());
        assert_eq!(BridgeTurn::configured(2, "0").rule, Rule::None);
        assert_eq!(BridgeTurn::configured(2, "8").rule, Rule::Fixed(8));
    }
    #[tokio::test]
    async fn oldest_waiter_gets_preference_without_owning_successive_turns() {
        let make = || {
            let (_, rx) = flume::bounded(8);
            WorkerShard {
                ages: Some(Box::new(Ages::new())),
                rx,
                queued: 1.into(),
                idle: 0.into(),
                steal_wake: tokio::sync::Notify::new(),
                mask_bit: 0,
                masks: None,
            }
        };
        let mut shards = [make(), make()];
        for (index, shard) in shards.iter_mut().enumerate() {
            let ages = shard.ages.as_mut().unwrap();
            ages.epoch -= Duration::from_millis(10 + 10 * index as u64);
            ages.offer(ages.epoch);
        }
        let mut turn = BridgeTurn::configured(2, "bounded");
        let runtime = tokio::runtime::Handle::current().metrics();
        let mut cursor = 0;
        turn.claimed();
        // Keep the real-time cutoff out of this age-only test even on a
        // descheduled test worker. The simultaneous time boundary is tested
        // separately with explicit instants.
        turn.start = Some(Instant::now() + Duration::from_secs(60));
        turn.advance(&shards, &mut cursor, &runtime).await;
        assert_eq!(cursor, 1);
        assert_eq!(turn.taken, 1, "urgency must not reset the fairness budget");
        cursor = 0;
        turn.claimed();
        turn.advance(&shards, &mut cursor, &runtime).await;
        assert_eq!(cursor, 0);
        turn.claimed();
        turn.advance(&shards, &mut cursor, &runtime).await;
        assert_eq!(cursor, 1);
    }

    #[tokio::test]
    async fn no_delay_on_an_empty_queue() {
        let mut turn = BridgeTurn::configured(2, "bounded");
        turn.claimed();
        turn.bytes = BYTES;
        let runtime = tokio::runtime::Handle::current().metrics();
        let mut cursor = 0;
        turn.advance(&[], &mut cursor, &runtime).await;
        assert_eq!(turn.taken, 0);
        assert!(turn.start.is_none());
    }
}
