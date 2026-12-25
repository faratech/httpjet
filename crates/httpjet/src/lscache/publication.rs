//! Bounded publication for completed, approved anonymous fills. Never put a
//! renderer or a client stream on this queue. Occupancy includes running work.
use super::{
    CacheCtx, FinalizeTarget, InflightLeader, PendingEntry, ServerState, pipeline_handle,
    spawn_store_finalize,
};
use crate::telemetry::AtomicHistogram;
use bytes::Bytes;
use hj_core::budget::{BodyBufferBudget, BodyBufferLease};
use hj_pagecache::store::{Publication, RenderEpochGuard, StoreTiming};
use hj_pagecache::{CachedResponse, PageBody, PageScope, PageStore};
use http::{HeaderMap, HeaderName, HeaderValue, header};
use std::{
    collections::VecDeque,
    fmt::Write as _,
    sync::{
        Arc, Mutex,
        atomic::{
            AtomicU64, AtomicUsize,
            Ordering::{AcqRel, Acquire, Relaxed, Release},
        },
    },
    time::{Duration, Instant},
};

// At most four simultaneous blocking writers regardless of handler count.
// Bound retained memory a second time by the shared response-buffer budget.
const LANES: usize = 4;
const LIMIT: usize = 8;
const MAX_BYTES: u64 = 8 * 1024 * 1024;
const CLOSED: usize = 1 << (usize::BITS - 1);
const PHASES: [&str; 8] = [
    "eligibility",
    "validator",
    "encoding",
    "prepare",
    "lock_wait",
    "publish",
    "backlog",
    "settled",
];
#[derive(Clone, Copy)]
pub(super) enum Phase {
    Eligibility,
    Validator,
    Encoding,
    Prepare,
    LockWait,
    Publish,
    Backlog,
    Settled,
}

#[derive(Default)]
struct Lane {
    active: AtomicUsize,
    queue: Mutex<Queue>,
}
#[derive(Default)]
struct Queue {
    running: bool,
    jobs: VecDeque<Job>,
}

pub(crate) struct Publisher {
    enabled: bool,
    governor: Option<Governor>,
    lanes: [Lane; LANES],
    active: AtomicUsize,
    bytes: AtomicU64,
    peak: AtomicU64,
    submitted: AtomicU64,
    stored: AtomicU64,
    refused: AtomicU64,
    fallback: AtomicU64,
    after_reply: AtomicU64,
    drained: tokio::sync::Notify,
    times: [AtomicHistogram; PHASES.len()],
}

impl Default for Publisher {
    fn default() -> Self {
        match std::env::var("HJ_BUFFERED_PUBLICATION").as_deref() {
            Ok("auto") => Self {
                governor: Some(Governor::new()),
                ..Self::new(true)
            },
            Ok("1") => Self::new(true),
            _ => Self::new(false),
        }
    }
}

// Keep work off the critical path when the writer is keeping up.
// Gate on bursts, outstanding writes and time until readers can use
// the result. More CPU is acceptable when it shortens response time.
struct Governor {
    start: Instant,
    pause_until: AtomicU64,
    arrival: AtomicU64,
    paused: AtomicU64,
}
impl Governor {
    fn new() -> Self {
        Self {
            start: Instant::now(),
            pause_until: AtomicU64::new(0),
            arrival: AtomicU64::new(0),
            paused: AtomicU64::new(0),
        }
    }
    fn now(&self) -> u64 {
        self.start.elapsed().as_micros() as u64
    }
    fn allows(&self, now: u64, running: usize) -> bool {
        // A burst can outrun the first completed measurement. A half-ms
        // interarrival floor leaves the caller in control during that burst
        // and avoids another wakeup while recent work is still unwinding.
        let before = self.arrival.fetch_max(now, AcqRel);
        if before > 0 && now.saturating_sub(before) < 500 {
            self.pause_until
                .fetch_max(now.saturating_add(8000), Release);
            return false;
        }
        running < 2 && now >= self.pause_until.load(Acquire)
    }
    fn settled(&self, now: u64, elapsed: Duration) {
        if elapsed >= Duration::from_millis(1) {
            self.pause_until
                .fetch_max(now.saturating_add(32000), Release);
        }
    }
}

impl Publisher {
    pub(super) fn new(enabled: bool) -> Self {
        Self {
            enabled,
            governor: None,
            lanes: Default::default(),
            active: AtomicUsize::new(0),
            bytes: AtomicU64::new(0),
            peak: AtomicU64::new(0),
            submitted: AtomicU64::new(0),
            stored: AtomicU64::new(0),
            refused: AtomicU64::new(0),
            fallback: AtomicU64::new(0),
            after_reply: AtomicU64::new(0),
            drained: tokio::sync::Notify::new(),
            times: Default::default(),
        }
    }

    #[inline]
    pub(crate) fn enabled(&self) -> bool {
        self.enabled
    }

    #[inline]
    pub(super) fn supports(&self, size: usize) -> bool {
        self.enabled && (self.governor.is_none() || size >= 128 * 1024)
    }

    #[inline]
    pub(super) fn start(&self) -> Option<Instant> {
        self.times
            .get(Phase::Eligibility as usize)?
            .sample()
            .then(Instant::now)
    }
    pub(super) fn observe(&self, phase: Phase, started: Option<Instant>) {
        if let Some(start) = started
            && let Some(hist) = self.times.get(phase as usize)
        {
            hist.record(start.elapsed());
        }
    }
    pub(super) fn disk(&self, measurement: StoreTiming) {
        for (phase, duration) in [
            (Phase::Prepare, measurement.prepare),
            (Phase::LockWait, measurement.lock_wait),
            (Phase::Publish, measurement.publish),
        ] {
            if let Some(elapsed) = duration
                && let Some(hist) = self.times.get(phase as usize)
            {
                hist.record(elapsed);
            }
        }
    }

    #[inline]
    fn lane(&self, index: usize) -> &Lane {
        let [first, second, third, fourth] = &self.lanes;
        match index % LANES {
            0 => first,
            1 => second,
            2 => third,
            _ => fourth,
        }
    }

    fn reserve(
        self: &Arc<Self>,
        hash: u64,
        bytes: u64,
        budget: &Arc<BodyBufferBudget>,
    ) -> Option<Charge> {
        if !self.enabled || bytes == 0 || bytes > MAX_BYTES {
            return None;
        }
        let lane = (hash as usize) % LANES;
        self.active
            .try_update(AcqRel, Acquire, |n| (n < CLOSED).then_some(n + 1))
            .ok()?;
        let mut charge = Charge {
            owner: self.clone(),
            lane,
            lease: BodyBufferLease::new(budget.clone()),
            bytes: 0,
            slot: false,
        };
        self.lane(lane)
            .active
            .try_update(AcqRel, Acquire, |n| (n < LIMIT).then_some(n + 1))
            .ok()?;
        charge.slot = true;
        let before = self
            .bytes
            .try_update(AcqRel, Acquire, |n| {
                n.checked_add(bytes).filter(|sum| *sum <= MAX_BYTES)
            })
            .ok()?;
        charge.bytes = bytes;
        if !charge.lease.reserve_spare(bytes) {
            return None;
        }
        self.peak.fetch_max(before + bytes, Relaxed);
        Some(charge)
    }

    /// Count a store that outlives its reply, so a shutdown waits for it. `None` once closed.
    pub(super) fn hold(self: &Arc<Self>) -> Option<Hold> {
        self.active
            .try_update(AcqRel, Acquire, |n| (n < CLOSED).then_some(n + 1))
            .ok()?;
        self.after_reply.fetch_add(1, Relaxed);
        Some(Hold(self.clone()))
    }

    fn release(&self) {
        if self.active.fetch_sub(1, AcqRel) == CLOSED + 1 {
            self.drained.notify_waiters();
        }
    }

    pub(crate) async fn close_and_drain(&self, timeout: Duration) -> bool {
        self.active.fetch_or(CLOSED, AcqRel);
        tokio::time::timeout(timeout, async {
            loop {
                let done = self.drained.notified();
                tokio::pin!(done);
                done.as_mut().enable();
                if self.active.load(Acquire) == CLOSED {
                    break;
                }
                done.await;
            }
        })
        .await
        .is_ok()
    }

    fn submit(self: &Arc<Self>, job: Job, rt: tokio::runtime::Handle) {
        let lane = job.charge.lane;
        self.submitted.fetch_add(1, Relaxed);
        let mut queue = self
            .lane(lane)
            .queue
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        queue.jobs.push_back(job);
        if queue.running {
            return;
        }
        queue.running = true;
        drop(queue);
        let worker = Worker {
            owner: self.clone(),
            lane,
            armed: true,
        };
        rt.spawn_blocking(move || worker.run());
    }

    pub(crate) fn render(&self, out: &mut String) {
        let paused = self.governor.as_ref().map_or(0, |g| g.paused.load(Relaxed));
        let _ = writeln!(
            out,
            "# TYPE httpjet_publication_paused_total counter\nhttpjet_publication_paused_total {paused}"
        );
        for (name, kind, v) in [
            (
                "active",
                "gauge",
                (self.active.load(Acquire) & !CLOSED) as u64,
            ),
            ("bytes", "gauge", self.bytes.load(Acquire)),
            ("peak_bytes", "gauge", self.peak.load(Relaxed)),
            ("enabled", "gauge", u64::from(self.enabled)),
            ("submitted_total", "counter", self.submitted.load(Relaxed)),
            ("stored_total", "counter", self.stored.load(Relaxed)),
            ("refused_total", "counter", self.refused.load(Relaxed)),
            ("fallback_total", "counter", self.fallback.load(Relaxed)),
            (
                "after_reply_total",
                "counter",
                self.after_reply.load(Relaxed),
            ),
        ] {
            let _ = writeln!(
                out,
                "# TYPE httpjet_publication_{name} {kind}\nhttpjet_publication_{name} {v}"
            );
        }
        for (h, name) in self.times.iter().zip(PHASES) {
            h.render(
                &format!("httpjet_store_{name}_seconds"),
                "Sampled cache store stage duration.",
                out,
            );
        }
    }
}

pub(super) struct Hold(Arc<Publisher>);
impl Drop for Hold {
    fn drop(&mut self) {
        self.0.release();
    }
}

struct Charge {
    owner: Arc<Publisher>,
    lane: usize,
    lease: BodyBufferLease,
    bytes: u64,
    slot: bool,
}
impl Drop for Charge {
    fn drop(&mut self) {
        self.lease.release(self.lease.held());
        if self.bytes != 0 {
            self.owner.bytes.fetch_sub(self.bytes, AcqRel);
        }
        if self.slot {
            self.owner.lane(self.lane).active.fetch_sub(1, Release);
        }
        self.owner.release();
    }
}

struct Worker {
    owner: Arc<Publisher>,
    lane: usize,
    armed: bool,
}
impl Worker {
    fn run(mut self) {
        loop {
            let next = {
                let mut queue = self
                    .owner
                    .lane(self.lane)
                    .queue
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                let Some(job) = queue.jobs.pop_front() else {
                    queue.running = false;
                    self.armed = false;
                    return;
                };
                job
            };
            next.commit();
        }
    }
}
impl Drop for Worker {
    fn drop(&mut self) {
        // A runtime can cancel a blocking task before its first turn.
        if !self.armed {
            return;
        }
        let mut queue = self
            .owner
            .lane(self.lane)
            .queue
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        queue.running = false;
        let abandoned = std::mem::take(&mut queue.jobs);
        drop(queue);
        self.owner
            .refused
            .fetch_add(abandoned.len() as u64, Relaxed);
        drop(abandoned);
    }
}

struct Job {
    decision: Option<hj_pagecache::shadow::Decision>,
    state: Arc<ServerState>,
    store: Arc<PageStore>,
    ticket: Publication,
    target: FinalizeTarget,
    response: CachedResponse,
    epoch: u64,
    finalize: Option<(String, String)>,
    sample: Option<Instant>,
    enqueued: Option<Instant>,
    // Drop guards last. A drain sees neither a sleeping follower nor held bytes.
    _render: RenderEpochGuard,
    _leader: InflightLeader,
    charge: Charge,
}
impl Job {
    fn commit(self) {
        let owner = &self.charge.owner;
        owner.observe(Phase::Backlog, self.enqueued);
        let body = if self.finalize.is_some() {
            self.response.body.in_mem()
        } else {
            None
        };
        let mut timing = self.sample.map(|_| StoreTiming::default());
        let stored = self.store.store_with_options(
            self.target.key_hash,
            self.target.key.clone(),
            self.response,
            self.epoch,
            hj_pagecache::store::StoreOptions {
                ticket: Some(&self.ticket),
                fallback_generation: None,
                timing: timing.as_mut(),
                decision: self.decision,
            },
        );
        if let Some(control) = &owner.governor {
            control.settled(control.now(), self.target.stored_at.elapsed());
        }
        if let Some(t) = timing {
            owner.disk(t);
        }
        if stored {
            owner.stored.fetch_add(1, Relaxed);
            if let (Some(bytes), Some((vhost, ctype))) = (body, self.finalize) {
                spawn_store_finalize(&self.state, &vhost, vec![self.target], &bytes, &ctype);
            }
        } else {
            owner.refused.fetch_add(1, Relaxed);
        }
        owner.observe(Phase::Settled, self.sample);
    }
}

pub(super) struct Offer<'a> {
    pub leader: &'a mut Option<InflightLeader>,
    pub submitted: &'a mut bool,
    pub vhost: &'a str,
    pub content_type: &'a str,
    pub exact_body: bool,
}
pub(super) fn anonymous(cc: &CacheCtx<'_>, headers: &HeaderMap) -> bool {
    cc.enabled
        && !cc.has_range
        && !cc.host_foreign
        && cc.cookie.is_none()
        && cc.origin.is_none()
        && cc.vary_value.is_none_or(str::is_empty)
        && cc.header_vary.is_none()
        && cc.ua_class.is_none()
        && !cc.env_vary
        && !headers.contains_key(header::SET_COOKIE)
        && !headers.contains_key(header::CONTENT_RANGE)
        && !headers.contains_key(header::WWW_AUTHENTICATE)
        && headers
            .get_all(header::VARY)
            .iter()
            .all(|v| v.as_bytes().eq_ignore_ascii_case(b"accept-encoding"))
        && headers.get_all(header::CACHE_CONTROL).iter().all(|v| {
            v.to_str().is_ok_and(|s| {
                s.split(',').all(|part| {
                    let name = part.split('=').next().unwrap_or_default().trim();
                    !name.eq_ignore_ascii_case("private") && !name.eq_ignore_ascii_case("no-store")
                })
            })
        })
}

// Measure owned heap before transferring anything. A charged exact allocation
// replaces any header slice or body whose backing slab length is unknown.
fn retained(entry: &PendingEntry, response: &CachedResponse, offer: &Offer<'_>) -> Option<u64> {
    let key = &entry.key;
    let meta = std::mem::size_of::<Job>()
        + key.host.capacity()
        + key.path.capacity()
        + key.normalized_query.capacity()
        + key.vary_value.capacity()
        + entry.identity.capacity()
        + response.identity.capacity()
        + offer.vhost.len()
        + offer.content_type.len()
        + response.tags.capacity() * std::mem::size_of::<Arc<str>>()
        + response.tags.iter().map(|t| t.len() + 32).sum::<usize>()
        + response.headers.capacity() * std::mem::size_of::<(HeaderName, HeaderValue)>()
        + response
            .headers
            .iter()
            .map(|(k, v)| k.as_str().len() + v.as_bytes().len() + 64)
            .sum::<usize>();
    meta.checked_add(response.body.in_mem()?.len())
        .map(|v| v as u64)
}

impl Offer<'_> {
    pub(super) fn eligible(&self, entry: &PendingEntry) -> bool {
        matches!(entry.scope, PageScope::Public)
            && entry.status == 200
            && entry.url_vary.is_none()
            && !entry.ttl.is_zero()
            && entry.key.private_owner == 0
            && self
                .leader
                .as_ref()
                .is_some_and(|l| l.owns_publication(entry.key_hash))
    }
    pub(super) fn demand(
        &self,
        state: &ServerState,
        entry: &PendingEntry,
    ) -> Option<hj_pagecache::shadow::Decision> {
        let store = state.page_cache.as_ref()?;
        store.shadow()?;
        let leader = self.leader.as_ref()?;
        if entry.url_vary.is_some()
            || !matches!(entry.scope, PageScope::Public)
            || entry.status != 200
            || !leader.owns_publication(entry.key_hash)
        {
            return None;
        }
        let low = state.page_cache_admission.estimate(entry.key_hash) < 2;
        store.shadow_offer(entry.key_hash, low, leader.waiter_count() > 0)
    }

    pub(super) fn submit(
        self,
        state: &Arc<ServerState>,
        entry: &PendingEntry,
        mut response: CachedResponse,
        background: bool,
        sample: Option<Instant>,
        decision: Option<hj_pagecache::shadow::Decision>,
    ) -> Option<CachedResponse> {
        let Some(store) = state.page_cache.as_ref() else {
            return Some(response);
        };
        if !store.has_disk() || !self.eligible(entry) {
            return Some(response);
        }
        let owner = &state.publications;
        if let Some(g) = &owner.governor
            && !g.allows(g.now(), owner.active.load(Acquire))
        {
            g.paused.fetch_add(1, Relaxed);
            return Some(response);
        }
        let reserve = || {
            let rt = pipeline_handle()?;
            let charge = owner.reserve(
                entry.key_hash,
                retained(entry, &response, &self)?,
                &state.body_budget,
            )?;
            let ticket = store.reserve_publication(entry.key_hash, state.generation)?;
            Some((rt, charge, ticket))
        };
        let Some((rt, charge, ticket)) = reserve() else {
            owner.fallback.fetch_add(1, Relaxed);
            return Some(response);
        };
        let Some(leader) = self.leader.take() else {
            return Some(response);
        };
        if (!self.exact_body || response.dict_gen != 0)
            && let PageBody::InMem(b) = &mut response.body
        {
            *b = Bytes::copy_from_slice(b);
        }
        for (n, v) in &mut response.headers {
            if let Ok(name) = HeaderName::from_bytes(n.as_str().as_bytes()) {
                *n = name;
            }
            if let Ok(mut value) = HeaderValue::from_bytes(v.as_bytes()) {
                value.set_sensitive(v.is_sensitive());
                *v = value;
            }
        }
        let target = FinalizeTarget {
            key_hash: entry.key_hash,
            key: entry.key.clone(),
            identity: entry.identity.clone(),
            stored_at: response.stored_at,
        };
        let finalize = background.then(|| (self.vhost.to_owned(), self.content_type.to_owned()));
        let job = Job {
            decision,
            state: state.clone(),
            store: store.clone(),
            ticket,
            target,
            response,
            epoch: entry.render_epoch,
            finalize,
            sample,
            enqueued: sample.map(|_| Instant::now()),
            _render: store.begin_render(entry.render_epoch),
            _leader: leader,
            charge,
        };
        owner.submit(job, rt);
        *self.submitted = true;
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn automatic_mode_excludes_tiny_fills_and_requires_sustained_headroom() {
        let p = Publisher {
            governor: Some(Governor::new()),
            ..Publisher::new(true)
        };
        assert!(!p.supports(65536));
        assert!(p.supports(131072));
        let g = p.governor.as_ref().unwrap();
        assert!(!g.allows(1, 2));
        g.settled(10000, Duration::from_micros(999));
        assert!(g.allows(16000, 0));
        g.settled(18000, Duration::from_millis(1));
        assert!(!g.allows(20000, 0));
        assert!(g.allows(60000, 0));
        assert!(!g.allows(60010, 0));
        assert!(!g.allows(61000, 0));
        assert!(g.allows(71000, 0));
    }
    #[tokio::test]
    async fn bounded_charges_survive_contention_and_close_joins_outstanding_work() {
        let pubq = Arc::new(Publisher::new(true));
        let budget = Arc::new(BodyBufferBudget::new(MAX_BYTES * 2));
        let holds = (0..LIMIT)
            .map(|i| pubq.reserve((i * LANES) as u64, 512, &budget).unwrap())
            .collect::<Vec<_>>();
        assert!(pubq.reserve(0, 1, &budget).is_none());
        assert!(pubq.reserve(1, MAX_BYTES, &budget).is_none());
        assert!(pubq.reserve(1, 1, &budget).is_some());
        let tiny = Arc::new(BodyBufferBudget::new(32));
        assert!(pubq.reserve(2, 33, &tiny).is_none());
        assert_eq!(tiny.in_flight(), 0);
        assert_eq!(pubq.active.load(Acquire), LIMIT);
        assert_eq!(budget.in_flight(), LIMIT as u64 * 512);
        assert!(!pubq.close_and_drain(Duration::from_millis(1)).await);
        assert!(pubq.reserve(2, 512, &budget).is_none());
        drop(holds);
        assert!(pubq.close_and_drain(Duration::from_millis(50)).await);
        assert_eq!(budget.in_flight(), 0);
        assert_eq!(pubq.bytes.load(Acquire), 0);
        assert_eq!(pubq.active.load(Acquire), CLOSED);
        assert!(pubq.lanes.iter().all(|q| q.active.load(Acquire) == 0));
    }
}
