//! Per-core deadlines for H1 response writes without a timer per write.
//!
//! Every H1 write runs under a send-progress deadline (#1125), and almost every write
//! completes long before it. A monoio timer per write paid a timer-wheel insert and
//! removal each time, which cost the hot H1 paths several percent CPU, so small complete
//! responses were once written with no deadline at all, and a client that left earlier
//! responses unread (or shrank its receive window) could hold such a write open
//! indefinitely. Instead a pending write records its deadline and waker in this core's
//! table, and one sweeper task per core, running only while a write is registered, wakes
//! the writes past their deadline. Like the other per-thread waker registries, this
//! assumes one monoio runtime per thread for the thread's life, as the serving cores run.

use std::cell::RefCell;
use std::task::Waker;
use std::time::{Duration, Instant};

/// How often the sweeper checks the registered deadlines: the most a deadline can be
/// overrun by. Send-progress windows are seconds long.
const SWEEP_EVERY: Duration = Duration::from_millis(100);

const UNARMED: u32 = u32::MAX;

struct Entry {
    deadline: Instant,
    waker: Waker,
    expired: bool,
    active: bool,
    /// Dense position in `Table::armed`, or `UNARMED` when inactive.
    armed_pos: u32,
}

#[derive(Default)]
struct Table {
    entries: Vec<Option<Entry>>,
    free: Vec<usize>,
    /// Dense slot indices of currently active entries so `sweep()` scans
    /// `O(active)` entries rather than the historical peak `entries.len()`.
    armed: Vec<u32>,
    live: usize,
    sweeping: bool,
    min_deadline: Option<Instant>,
}

impl Table {
    #[inline]
    fn note_deadline(&mut self, deadline: Instant) {
        self.min_deadline = Some(match self.min_deadline {
            Some(cur) => cur.min(deadline),
            None => deadline,
        });
    }

    #[inline]
    fn push_armed(&mut self, slot: usize) {
        let Ok(slot_u32) = u32::try_from(slot) else {
            return;
        };
        let Ok(pos_u32) = u32::try_from(self.armed.len()) else {
            return;
        };
        if let Some(entry) = self.entries.get_mut(slot).and_then(Option::as_mut)
            && entry.armed_pos == UNARMED
        {
            entry.armed_pos = pos_u32;
            self.armed.push(slot_u32);
        }
    }

    #[inline]
    fn remove_armed_pos(&mut self, pos: u32) {
        if pos == UNARMED {
            return;
        }
        let idx = pos as usize;
        if idx >= self.armed.len() {
            return;
        }
        self.armed.swap_remove(idx);
        if let Some(&moved_slot) = self.armed.get(idx)
            && let Some(moved) = self
                .entries
                .get_mut(moved_slot as usize)
                .and_then(Option::as_mut)
        {
            moved.armed_pos = pos;
        }
    }
}

thread_local! {
    static COARSE_NOW: std::cell::Cell<Option<Instant>> = const { std::cell::Cell::new(None) };
    static TABLE: RefCell<Table> = RefCell::new(Table::default());
}

/// Coarse monotonic timestamp refreshed every `SWEEP_EVERY` (100 ms) while the
/// core's sweeper is active; falls back to `Instant::now()` when idle. Stored in
/// a `Cell` so per-request reads incur zero `RefCell` borrow-flag traffic.
#[inline]
pub(crate) fn coarse_now() -> Instant {
    COARSE_NOW.with(|c| c.get().unwrap_or_else(Instant::now))
}

/// Reusable per-connection deadline slot: allocated once on first pending poll
/// and updated in-place across keep-alive reads/writes without `TABLE` free-list
/// churn or `Waker::clone`/`drop` when the same connection task re-arms it.
#[derive(Default)]
pub(crate) struct Slot {
    index: Option<usize>,
    active: bool,
    armed_deadline: Option<Instant>,
    /// The connection's TCP socket while it is served (see [`Self::bytes_acked`]).
    pub(crate) tcp_fd: Option<std::os::fd::RawFd>,
}

impl Slot {
    /// Bytes the peer has acknowledged so far, where the kernel can say.
    pub(crate) fn bytes_acked(&self) -> Option<u64> {
        self.tcp_fd.and_then(hj_h2::server::bytes_acked)
    }

    #[inline]
    pub(crate) fn expired(&self) -> bool {
        if !self.active {
            return false;
        }
        self.index.is_some_and(|slot| {
            TABLE.with(|t| {
                t.borrow()
                    .entries
                    .get(slot)
                    .and_then(Option::as_ref)
                    .is_some_and(|e| e.active && e.expired)
            })
        })
    }

    #[inline]
    pub(crate) fn arm(&mut self, deadline: Instant, waker: &Waker) {
        self.active = true;
        self.armed_deadline = Some(deadline);
        TABLE.with(|t| {
            let mut t = t.borrow_mut();
            if let Some(slot) = self.index
                && let Some(entry) = t.entries.get_mut(slot).and_then(Option::as_mut)
            {
                entry.deadline = deadline;
                entry.expired = false;
                if !entry.waker.will_wake(waker) {
                    entry.waker = waker.clone();
                }
                let activated = !entry.active;
                entry.active = true;
                if activated {
                    t.live += 1;
                    t.push_armed(slot);
                }
                t.note_deadline(deadline);
                if !t.sweeping {
                    t.sweeping = true;
                    COARSE_NOW.with(|c| c.set(Some(Instant::now())));
                    monoio::spawn(sweep());
                }
                return;
            }
            let entry = Some(Entry {
                deadline,
                waker: waker.clone(),
                expired: false,
                active: true,
                armed_pos: UNARMED,
            });
            let free = t.free.pop();
            let slot = match free.and_then(|slot| Some((slot, t.entries.get_mut(slot)?))) {
                Some((slot, free)) => {
                    *free = entry;
                    slot
                }
                None => {
                    t.entries.push(entry);
                    t.entries.len() - 1
                }
            };
            self.index = Some(slot);
            t.live += 1;
            t.push_armed(slot);
            t.note_deadline(deadline);
            if !t.sweeping {
                t.sweeping = true;
                COARSE_NOW.with(|c| c.set(Some(Instant::now())));
                monoio::spawn(sweep());
            }
        });
    }

    /// Lazy keep-alive idle deadline check: keeps `self` registered in `TABLE`
    /// across consecutive keep-alive requests on the same connection task with
    /// zero `TABLE` `RefCell` borrows while `coarse_now() < armed_deadline`.
    /// Returns `true` only when `idle_started + window` has genuinely elapsed.
    #[inline]
    pub(crate) fn poll_idle_timeout(
        &mut self,
        idle_started: Instant,
        window: Duration,
        waker: &Waker,
    ) -> bool {
        let desired = idle_started + window;
        // A shorter window (a reload, or the trusted-proxy idle fallback) must
        // not keep a deadline armed under the longer one.
        if self.active
            && let Some(armed_dl) = self.armed_deadline
            && coarse_now() < armed_dl
            && armed_dl <= desired
        {
            return false;
        }
        if !self.active {
            self.arm(desired, waker);
            return false;
        }
        if coarse_now() < desired {
            self.arm(desired, waker);
            return false;
        }
        let now = Instant::now();
        if now.saturating_duration_since(idle_started) >= window {
            self.disarm();
            true
        } else {
            self.arm(desired, waker);
            false
        }
    }

    /// Lazy send-progress deadline check: keeps `self` registered in `TABLE`
    /// across consecutive responses on the same connection task with zero
    /// `TABLE` `RefCell` borrows while `coarse_now() < armed_deadline` and
    /// `armed_deadline <= desired_deadline` (so a tighter per-write budget is
    /// still respected). Returns `true` only when `started + budget` has
    /// genuinely elapsed.
    #[inline]
    pub(crate) fn poll_send_timeout(
        &mut self,
        started: Instant,
        budget: Duration,
        waker: &Waker,
    ) -> bool {
        let desired = started + budget;
        if self.active
            && let Some(armed_dl) = self.armed_deadline
        {
            let now = coarse_now();
            if now < armed_dl && armed_dl <= desired {
                return false;
            }
            if now >= desired && Instant::now().saturating_duration_since(started) >= budget {
                self.disarm();
                return true;
            }
        }
        self.arm(desired, waker);
        false
    }

    #[inline]
    pub(crate) fn disarm(&mut self) {
        if !self.active {
            return;
        }
        self.active = false;
        self.armed_deadline = None;
        let Some(slot) = self.index else {
            return;
        };
        let _ = TABLE.try_with(|t| {
            let mut t = t.borrow_mut();
            let mut old_pos = UNARMED;
            if let Some(entry) = t.entries.get_mut(slot).and_then(Option::as_mut)
                && entry.active
            {
                entry.active = false;
                entry.expired = false;
                old_pos = std::mem::replace(&mut entry.armed_pos, UNARMED);
                t.live -= 1;
            }
            t.remove_armed_pos(old_pos);
        });
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        let Some(slot) = self.index else {
            return;
        };
        let _ = TABLE.try_with(|t| {
            let mut t = t.borrow_mut();
            if let Some(entry) = t.entries.get_mut(slot)
                && let Some(old) = entry.take()
            {
                if old.active {
                    t.live -= 1;
                }
                t.remove_armed_pos(old.armed_pos);
                t.free.push(slot);
            }
        });
    }
}

/// One write's deadline. Registered on the write's first pending poll and removed on
/// drop.
pub(crate) struct Deadline {
    at: Instant,
    slot: Option<usize>,
}

impl Deadline {
    pub(crate) fn new(at: Instant) -> Self {
        Deadline { at, slot: None }
    }

    /// Whether the sweeper found the deadline passed.
    pub(crate) fn expired(&self) -> bool {
        self.slot.is_some_and(|slot| {
            TABLE.with(|t| {
                t.borrow()
                    .entries
                    .get(slot)
                    .and_then(Option::as_ref)
                    .is_some_and(|e| e.expired)
            })
        })
    }

    /// The write is pending: wake `waker` once the deadline passes.
    pub(crate) fn arm(&mut self, waker: &Waker) {
        TABLE.with(|t| {
            let mut t = t.borrow_mut();
            if let Some(entry) = self
                .slot
                .and_then(|slot| t.entries.get_mut(slot))
                .and_then(Option::as_mut)
            {
                if !entry.waker.will_wake(waker) {
                    entry.waker = waker.clone();
                }
                return;
            }
            let entry = Some(Entry {
                deadline: self.at,
                waker: waker.clone(),
                expired: false,
                active: true,
                armed_pos: UNARMED,
            });
            let free = t.free.pop();
            let slot = match free.and_then(|slot| Some((slot, t.entries.get_mut(slot)?))) {
                Some((slot, free)) => {
                    *free = entry;
                    slot
                }
                None => {
                    t.entries.push(entry);
                    t.entries.len() - 1
                }
            };
            self.slot = Some(slot);
            t.live += 1;
            t.push_armed(slot);
            t.note_deadline(self.at);
            if !t.sweeping {
                t.sweeping = true;
                COARSE_NOW.with(|c| c.set(Some(Instant::now())));
                monoio::spawn(sweep());
            }
        });
    }
}

impl Drop for Deadline {
    fn drop(&mut self) {
        let Some(slot) = self.slot else {
            return;
        };
        // The table outlives every Deadline on this thread except during thread teardown.
        let _ = TABLE.try_with(|t| {
            let mut t = t.borrow_mut();
            if let Some(entry) = t.entries.get_mut(slot)
                && let Some(old) = entry.take()
            {
                t.remove_armed_pos(old.armed_pos);
                t.free.push(slot);
                t.live -= 1;
            }
        });
    }
}

async fn sweep() {
    loop {
        monoio::time::sleep(SWEEP_EVERY).await;
        let now = Instant::now();
        let mut due = Vec::new();
        COARSE_NOW.with(|c| c.set(Some(now)));
        let more = TABLE.with(|t| {
            let mut t = t.borrow_mut();
            let should_scan = t.min_deadline.is_some_and(|min_dl| min_dl <= now);
            if should_scan {
                let mut next_min: Option<Instant> = None;
                let Table { entries, armed, .. } = &mut *t;
                for &slot in armed.iter() {
                    if let Some(entry) = entries.get_mut(slot as usize).and_then(Option::as_mut)
                        && entry.active
                        && !entry.expired
                    {
                        if entry.deadline <= now {
                            entry.expired = true;
                            due.push(entry.waker.clone());
                        } else {
                            next_min = Some(match next_min {
                                Some(cur) => cur.min(entry.deadline),
                                None => entry.deadline,
                            });
                        }
                    }
                }
                t.min_deadline = next_min;
            }
            if t.live == 0 {
                t.sweeping = false;
                t.min_deadline = None;
                COARSE_NOW.with(|c| c.set(None));
            }
            t.live > 0
        });
        // Woken outside the borrow, which the woken writes take again when polled.
        for waker in due {
            waker.wake();
        }
        if !more {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::Future;
    use std::pin::pin;
    use std::task::Poll;

    async fn under(deadline: Duration, work: impl Future<Output = ()>) -> bool {
        let mut work = pin!(work);
        let mut watch = Deadline::new(Instant::now() + deadline);
        std::future::poll_fn(|cx| {
            if watch.expired() {
                return Poll::Ready(false);
            }
            match work.as_mut().poll(cx) {
                Poll::Ready(()) => Poll::Ready(true),
                Poll::Pending => {
                    watch.arm(cx.waker());
                    Poll::Pending
                }
            }
        })
        .await
    }

    #[test]
    fn a_stuck_write_is_woken_past_its_deadline_and_the_sweeper_stops() {
        let mut runtime = super::super::build_core_runtime().unwrap();
        runtime.block_on(async {
            let started = Instant::now();
            assert!(!under(Duration::from_millis(50), std::future::pending()).await);
            let took = started.elapsed();
            assert!(took >= Duration::from_millis(50), "{took:?}");
            assert!(
                took < Duration::from_millis(50) + 4 * SWEEP_EVERY,
                "{took:?}"
            );

            assert!(
                under(
                    Duration::from_secs(5),
                    monoio::time::sleep(Duration::from_millis(20))
                )
                .await
            );
            TABLE.with(|t| assert_eq!(t.borrow().live, 0, "every deadline was released"));
            monoio::time::sleep(3 * SWEEP_EVERY).await;
            TABLE.with(|t| assert!(!t.borrow().sweeping, "an idle core keeps no sweeper"));
        });
    }

    #[test]
    fn slots_are_reused_and_many_writes_share_one_sweeper() {
        let mut runtime = super::super::build_core_runtime().unwrap();
        runtime.block_on(async {
            let mut done = Vec::new();
            for i in 0..32u64 {
                done.push(monoio::spawn(under(
                    Duration::from_secs(5),
                    monoio::time::sleep(Duration::from_millis(5 + i % 7)),
                )));
            }
            for handle in done {
                assert!(handle.await);
            }
            TABLE.with(|t| {
                let t = t.borrow();
                assert_eq!(t.live, 0);
                assert!(t.entries.len() <= 32);
                assert_eq!(t.free.len(), t.entries.len());
            });
        });
    }

    #[test]
    fn lazy_idle_slot_honours_a_shorter_window() {
        let mut runtime = super::super::build_core_runtime().unwrap();
        runtime.block_on(async {
            let mut slot = Slot::default();
            let t0 = Instant::now();
            std::future::poll_fn(|cx| {
                assert!(!slot.poll_idle_timeout(t0, Duration::from_secs(10), cx.waker()));
                Poll::Ready(())
            })
            .await;
            let short = Duration::from_millis(150);
            let expired = std::future::poll_fn(|cx| {
                if slot.poll_idle_timeout(t0, short, cx.waker()) {
                    Poll::Ready(true)
                } else if t0.elapsed() >= Duration::from_secs(2) {
                    Poll::Ready(false)
                } else {
                    Poll::Pending
                }
            })
            .await;
            assert!(expired, "a shortened window kept the old 10 s deadline");
            assert!(t0.elapsed() < Duration::from_millis(150) + 4 * SWEEP_EVERY);
            drop(slot);
        });
    }

    #[test]
    fn lazy_idle_slot_extends_on_activity_and_expires_when_idle() {
        let mut runtime = super::super::build_core_runtime().unwrap();
        runtime.block_on(async {
            let mut slot = Slot::default();
            let window = Duration::from_millis(180);
            let t0 = coarse_now();
            // Arm on first pending poll.
            std::future::poll_fn(|cx| {
                assert!(!slot.poll_idle_timeout(t0, window, cx.waker()));
                Poll::Ready(())
            })
            .await;
            // Activity 120ms later refreshes `idle_started`: when the initial 180ms
            // horizon wakes, `poll_idle_timeout` must extend rather than expire.
            monoio::time::sleep(Duration::from_millis(120)).await;
            let active_at = Instant::now();
            let expired_early = std::future::poll_fn(|cx| {
                if slot.poll_idle_timeout(active_at, window, cx.waker()) {
                    Poll::Ready(true)
                } else if active_at.elapsed() >= Duration::from_millis(40) {
                    // Woken at the original 180ms mark (~60ms after `active_at`) and extended!
                    Poll::Ready(false)
                } else {
                    Poll::Pending
                }
            })
            .await;
            assert!(
                !expired_early,
                "activity must extend the idle horizon past the original deadline"
            );
            let idle_at = Instant::now();
            std::future::poll_fn(|cx| {
                if slot.poll_idle_timeout(idle_at, window, cx.waker()) {
                    Poll::Ready(())
                } else {
                    Poll::Pending
                }
            })
            .await;
            assert!(idle_at.elapsed() >= window);
            drop(slot);
            TABLE.with(|t| assert_eq!(t.borrow().live, 0));
            monoio::time::sleep(3 * SWEEP_EVERY).await;
            TABLE.with(|t| assert!(!t.borrow().sweeping));
        });
    }

    #[test]
    fn sweep_skips_slab_scan_when_min_deadline_is_none() {
        let mut runtime = super::super::build_core_runtime().unwrap();
        runtime.block_on(async {
            let mut slot = Slot::default();
            let deadline = Instant::now() + Duration::from_millis(50);
            std::future::poll_fn(|cx| {
                slot.arm(deadline, cx.waker());
                Poll::Ready(())
            })
            .await;
            // Wait past the deadline so sweep marks it expired and clears min_deadline.
            monoio::time::sleep(3 * SWEEP_EVERY).await;
            assert!(slot.expired());
            TABLE.with(|t| {
                let t = t.borrow();
                assert_eq!(t.live, 1);
                assert!(t.min_deadline.is_none());
            });
            // Re-arming sets min_deadline again so the next deadline fires.
            let next_deadline = Instant::now() + Duration::from_millis(50);
            std::future::poll_fn(|cx| {
                slot.arm(next_deadline, cx.waker());
                Poll::Ready(())
            })
            .await;
            TABLE.with(|t| assert!(t.borrow().min_deadline.is_some()));
            monoio::time::sleep(3 * SWEEP_EVERY).await;
            assert!(slot.expired());
            drop(slot);
            monoio::time::sleep(2 * SWEEP_EVERY).await;
        });
    }
}
