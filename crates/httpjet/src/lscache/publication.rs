//! Accounting for page stores: a shutdown waits for those that outlive their reply, and the
//! stages of a sample of all stores are timed.
use super::CacheCtx;
use crate::telemetry::AtomicHistogram;
use hj_pagecache::store::StoreTiming;
use http::{HeaderMap, header};
use std::{
    fmt::Write as _,
    sync::{
        Arc,
        atomic::{
            AtomicU64, AtomicUsize,
            Ordering::{AcqRel, Acquire, Relaxed},
        },
    },
    time::{Duration, Instant},
};

const CLOSED: usize = 1 << (usize::BITS - 1);
const PHASES: [&str; 7] = [
    "eligibility",
    "validator",
    "encoding",
    "prepare",
    "lock_wait",
    "publish",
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
    Settled,
}

#[derive(Default)]
pub(crate) struct Publisher {
    /// Stores that outlive their reply, plus [`CLOSED`] once a shutdown waits for them.
    active: AtomicUsize,
    after_reply: AtomicU64,
    drained: tokio::sync::Notify,
    times: [AtomicHistogram; PHASES.len()],
}

impl Publisher {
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

    pub(crate) fn render(&self, out: &mut String) {
        for (name, kind, v) in [
            (
                "active",
                "gauge",
                (self.active.load(Acquire) & !CLOSED) as u64,
            ),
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

/// Whether a reply is the same for every visitor: an unconditional public page with no
/// cookie, no variation and no private marker.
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
