//! The access ticker owns the outstanding counts. A connection or a QUIC
//! shortcut can outlive a reload, so a pending record retains its original
//! counter and log destinations, never a generation or response payload.

use super::*;
use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::time::Instant;

const MAX_DIRTY: usize = 256;
const BATCH: u8 = 64;

// A worker can fill hundreds of per-path batches in the same order.
// Giving them different upper bounds spreads the work over many turns,
// even after the periodic drain. A batch never exceeds the old count.
fn span(index: u8) -> u8 {
    BATCH - (index.wrapping_mul(13) & 31)
}

// Many active request keys can otherwise accumulate thousands of lines
// before the next drain. Choose once for the lifetime of a replay hint.
// There is no worker-list borrow on its steady-state hit path.
fn bounded_span(index: u8, active: usize) -> u8 {
    span(index)
        >> match active {
            0..16 => 0,
            16..32 => 1,
            32..64 => 2,
            _ => 3,
        }
}

fn batch_limit(proto: Proto, logging: bool) -> u8 {
    static MODE: std::sync::OnceLock<u8> = std::sync::OnceLock::new();
    if !logging || !matches!(proto, Proto::Http1) {
        return BATCH;
    }
    let mode = *MODE.get_or_init(|| match std::env::var("HJ_H1_LOG_SPREAD").as_deref() {
        Ok("0") => 0,
        Ok("1") => 1,
        _ => 2,
    });
    if mode == 0 {
        return BATCH;
    }
    thread_local! {
        static TURN: Cell<u8> = const { Cell::new(0) };
    }
    TURN.with(|next| {
        let i = next.get();
        next.set(i.wrapping_add(1));
        if mode == 1 {
            span(i)
        } else {
            DIRTY.with(|q| bounded_span(i, q.borrow().len()))
        }
    })
}

struct PageCounters {
    store: Arc<hj_pagecache::PageStore>,
    admission: Arc<hj_pagecache::AdmissionFilter>,
    hash: u64,
    codec: Option<u8>,
    loopback: bool,
}

pub(super) type SharedLogPrefix = Rc<RefCell<Box<[u8]>>>;

pub(super) struct ReplayBatch {
    proto: Proto,
    limit: u8,
    vhost: usize,
    metrics: Arc<crate::state::Metrics>,
    telemetry: Arc<crate::telemetry::Telemetry>,
    page: Option<PageCounters>,
    line: Option<(Arc<hj_log::AccessLogger>, usize, SharedLogPrefix)>,
    count: Cell<u64>,
    registered: Cell<bool>,
    started: Cell<Instant>,
    last: Cell<Instant>,
}

thread_local! {
    static DIRTY: RefCell<Vec<Rc<ReplayBatch>>> = const { RefCell::new(Vec::new()) };
}

pub(super) fn pending() -> bool {
    DIRTY.with(|pending| !pending.borrow().is_empty())
}

pub(super) fn drain() {
    DIRTY.with(|pending| {
        for batch in pending.borrow_mut().drain(..) {
            batch.registered.set(false);
            batch.flush();
        }
    });
}

impl ReplayBatch {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn new(
        state: &ServerState,
        proto: Proto,
        vhost: usize,
        loopback: bool,
        hit: Option<&fast_memo::PageMemoServe>,
        logger: Option<&Arc<hj_log::AccessLogger>>,
        slot: usize,
        prefix: Option<&SharedLogPrefix>,
        now: Instant,
    ) -> Rc<Self> {
        let page = state
            .page_cache
            .as_ref()
            .zip(hit)
            .map(|(store, hit)| PageCounters {
                store: store.clone(),
                admission: state.page_cache_admission.clone(),
                hash: hit.key_hash,
                codec: hit.variant_codec,
                loopback,
            });
        Rc::new(Self {
            proto,
            limit: batch_limit(proto, logger.is_some() && prefix.is_some()),
            vhost,
            metrics: state.metrics.clone(),
            telemetry: state.telemetry.clone(),
            page,
            line: logger
                .zip(prefix)
                .map(|(log, line)| (log.clone(), slot, line.clone())),
            count: Cell::new(0),
            registered: Cell::new(false),
            started: Cell::new(now),
            last: Cell::new(now),
        })
    }

    #[inline]
    pub(super) fn hit(self: &Rc<Self>, now: Instant) {
        let n = self.count.get() + 1;
        self.count.set(n);
        self.last.set(now);
        if n == 1 {
            self.started.set(now);
            if !self.registered.get() {
                self.register();
            }
        } else if n >= u64::from(self.limit)
            || now.saturating_duration_since(self.started.get()) >= ACCESS_CHUNK_MAX_AGE
        {
            self.flush();
        }
    }

    fn register(self: &Rc<Self>) {
        DIRTY.with(|pending| {
            let mut q = pending.borrow_mut();
            if q.len() == MAX_DIRTY {
                // Keep both memory and synchronous work bounded under churn.
                self.flush();
                return;
            }
            self.registered.set(true);
            q.push(self.clone());
            if q.len() == 1 {
                access_chunk_started();
            }
        });
    }

    pub(super) fn flush(&self) {
        let count = self.count.take();
        if count == 0 {
            return;
        }
        self.metrics
            .fast_memo_hits
            .fetch_add(count, std::sync::atomic::Ordering::Relaxed);
        self.telemetry
            .record_requests_batch_200(self.proto, self.vhost, count);
        if let Some(page) = &self.page {
            self.telemetry
                .record_cache_hits_batch_idx(page.loopback, self.vhost, count);
            crate::lscache::record_response_memo_counters(
                &page.store,
                &page.admission,
                &self.metrics,
                page.hash,
                page.codec,
                count,
            );
        }
        if let Some((log, slot, prefix)) = &self.line {
            let prefix = prefix.borrow();
            record_prefixed_access_lines_batch(log, *slot, self.last.get(), &prefix, count);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bounded_access_chunks_keep_their_count_limit_under_churn() {
        let mut pending = 0;
        for n in 0..MAX_DIRTY {
            let k = bounded_span(n as u8, n);
            assert!((4..=BATCH).contains(&k));
            if n >= 64 {
                assert!(k <= 8);
            }
            pending += usize::from(k);
        }
        assert!(pending < MAX_DIRTY * 16);
        assert_eq!(batch_limit(Proto::Http3, true), BATCH);
        assert_eq!(batch_limit(Proto::Http1, false), BATCH);
    }

    #[tokio::test]
    async fn staggered_access_chunks_count_every_replay_across_drains() {
        let state = e2e::build_state(std::env::temp_dir());
        let v = state.telemetry.vhost_idx("canon.test");
        let now = Instant::now();
        let before = state.telemetry.requests_total();
        let mut spans = [0; BATCH as usize + 1];
        let mut group = Vec::new();
        for i in 0..=u8::MAX {
            let mut b = ReplayBatch::new(&state, Proto::Http1, v, true, None, None, 0, None, now);
            Rc::get_mut(&mut b).unwrap().limit = bounded_span(i, group.len());
            spans[usize::from(span(i))] += 1;
            group.push(b);
        }
        assert!(spans[..33].iter().all(|n| *n == 0));
        assert!(spans[33..].iter().all(|n| *n == 8));
        let mut total = 0;
        for n in [32, 65, 127] {
            for _ in 0..n {
                for b in &group {
                    b.hit(now);
                    assert!(b.count.get() < u64::from(b.limit));
                    total += 1;
                }
            }
            flush_access_chunks();
            assert_eq!(state.telemetry.requests_total(), before + total);
        }
        drop(group);
        flush_access_chunks();
        assert_eq!(state.telemetry.requests_total(), before + total);
    }

    #[tokio::test]
    async fn pending_hits_survive_replacement_and_reload_once() {
        let old = e2e::build_state(std::env::temp_dir());
        let now = Instant::now();
        let v = old.telemetry.vhost_idx("canon.test");
        for proto in [Proto::Http1, Proto::Http3] {
            for n in [1, 2, 47, 63, 64, 65, 257] {
                let before = old.telemetry.requests_total();
                let batch = ReplayBatch::new(&old, proto, v, true, None, None, 0, None, now);
                for _ in 0..n {
                    batch.hit(now);
                }
                drop(batch);
                assert!(pending());
                tokio::time::timeout(Duration::from_millis(250), access_chunk_pending())
                    .await
                    .unwrap();
                flush_access_chunks();
                flush_access_chunks();
                assert_eq!(old.telemetry.requests_total(), before + n);
            }
        }
        let before = old.telemetry.requests_total();
        let batch = ReplayBatch::new(&old, Proto::Http3, v, true, None, None, 0, None, now);
        for _ in 0..47 {
            batch.hit(now);
        }
        drop(batch);
        let new = ServerState::reload(&old, old.server.clone()).unwrap();
        let weak = Arc::downgrade(&old);
        drop(old);
        assert!(weak.upgrade().is_none());
        flush_access_chunks();
        assert_eq!(new.telemetry.requests_total(), before + 47);
        for _ in 0..MAX_DIRTY + 5 {
            ReplayBatch::new(&new, Proto::Http1, v, true, None, None, 0, None, now).hit(now);
        }
        assert_eq!(DIRTY.with(|q| q.borrow().len()), MAX_DIRTY);
        flush_access_chunks();
        assert_eq!(
            new.telemetry.requests_total(),
            before + 47 + MAX_DIRTY as u64 + 5
        );
        assert!(!pending());
    }
}
