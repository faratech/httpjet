//! Runtime resilience monitor: the single restart authority for an lsphp master.
//!
//! A [`Monitor`] owns the supervisor + the connection pool and runs a ~1s ticker
//! that:
//!
//! 1. **Liveness** — [`LsphpSupervisor::poll_liveness`]; if the worker is
//!    `NotStarted`/`Bad` it clears the pool, debounce-restarts the master, and on
//!    success advances the pool generation so stale sockets are discarded.
//! 2. **Idle pruning** — drops idle pooled sockets past the keep-alive TTL.
//!
//! The monitor is also nudged by the handler via [`Monitor::request_restart`]
//! (a [`tokio::sync::Notify`]): concurrent nudges coalesce because the actual
//! restart goes through [`LsphpSupervisor::restart_debounced`], which is itself
//! debounced. Handlers can briefly await recovery by subscribing to the
//! [`watch::Receiver<WorkerState>`] returned by [`Monitor::subscribe`].
//!
//! ## Hung requests
//! lsphp has NO ABORT_REQUEST consumer, so a hung worker cannot be told to stop a
//! single request. The handler puts a TOTAL processing-time deadline
//! ([`Monitor::max_process_time`]) on the response read; on expiry it poisons the
//! connection, closes our side, and returns 504. lsphp notices on its next socket
//! write. The monitor never kills the master for it: that would abort every other
//! request on the pool.

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{Notify, watch};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use crate::pool::LsapiPool;
use crate::supervisor::{LsphpSupervisor, WorkerState};

/// How often the monitor ticks (liveness + prune).
const TICK_INTERVAL: Duration = Duration::from_secs(1);

/// Construction parameters for a [`Monitor`].
pub struct MonitorConfig {
    pub supervisor: Arc<LsphpSupervisor>,
    pub pool: Arc<LsapiPool>,
    /// Idle TTL for pruning pooled sockets (PhpConfig `pc_keep_alive_timeout`).
    pub idle_ttl: Duration,
    /// The handler's total processing deadline (PhpConfig `max_process_time`);
    /// `None` disables it.
    pub max_process_time: Option<Duration>,
    /// Shutdown token shared with the supervisor so one cancel stops BOTH the
    /// ticker and the supervisor's kill-loop wait (#29). `None` ⇒ the monitor
    /// mints its own (the ticker is then the only thing it stops).
    pub cancel: Option<CancellationToken>,
}

impl MonitorConfig {
    /// Defaults: 30s idle TTL, no processing-time cap.
    /// Callers normally override `idle_ttl` from `PhpConfig.pc_keep_alive_timeout`
    /// and `max_process_time` from `PhpConfig.max_process_time`.
    pub fn new(supervisor: Arc<LsphpSupervisor>, pool: Arc<LsapiPool>) -> Self {
        MonitorConfig {
            supervisor,
            pool,
            idle_ttl: Duration::from_secs(30),
            max_process_time: None,
            cancel: None,
        }
    }
}

/// The resilience monitor. Construct via [`Monitor::spawn`], which returns the
/// shared handle plus the ticker's [`JoinHandle`]. Shut down by cancelling the
/// returned token (see [`Monitor::cancel_token`]).
pub struct Monitor {
    supervisor: Arc<LsphpSupervisor>,
    pool: Arc<LsapiPool>,
    idle_ttl: Duration,
    max_process_time: Option<Duration>,
    /// Nudged by handlers to request a restart; coalesced by the debounce.
    restart_req: Notify,
    /// Latest worker state, observable by handlers awaiting recovery.
    state_tx: watch::Sender<WorkerState>,
    /// Cancels the ticker (drive from the server's shutdown path).
    cancel: CancellationToken,
}

impl Monitor {
    /// Build the monitor and spawn its ticker task. Returns the shared handle and
    /// the ticker `JoinHandle`. The ticker runs until [`Monitor::cancel_token`]
    /// is cancelled (or the handle is dropped and the token with it).
    pub fn spawn(cfg: MonitorConfig) -> (Arc<Monitor>, JoinHandle<()>) {
        let initial = cfg.supervisor.state();
        let (state_tx, _state_rx) = watch::channel(initial);
        let monitor = Arc::new(Monitor {
            supervisor: cfg.supervisor,
            pool: cfg.pool,
            idle_ttl: cfg.idle_ttl,
            max_process_time: cfg.max_process_time,
            restart_req: Notify::new(),
            state_tx,
            cancel: cfg.cancel.unwrap_or_else(CancellationToken::new),
        });
        let handle = tokio::spawn(monitor.clone().run());
        (monitor, handle)
    }

    /// The cancellation token; cancel it (BEFORE draining the supervisor) to stop
    /// the ticker so it does not fight an intentional shutdown.
    pub fn cancel_token(&self) -> CancellationToken {
        self.cancel.clone()
    }

    /// Subscribe to worker-state changes (handlers await this to briefly wait for
    /// recovery after nudging a restart).
    pub fn subscribe(&self) -> watch::Receiver<WorkerState> {
        self.state_tx.subscribe()
    }

    /// Nudge the monitor to (debounce-)restart the worker. Safe to call from many
    /// handlers concurrently: the wakeups coalesce and the restart itself is
    /// debounced, so the monitor remains the single restart authority.
    pub fn request_restart(&self) {
        self.restart_req.notify_one();
    }

    /// Max processing time configured (the deadline used by the handler).
    pub fn max_process_time(&self) -> Option<Duration> {
        self.max_process_time
    }

    /// The supervisor handle (for the handler's fast 503-on-Bad check).
    pub fn supervisor(&self) -> &Arc<LsphpSupervisor> {
        &self.supervisor
    }

    /// One restart cycle: clear the pool, debounce-restart, and on success bump
    /// the pool generation to the supervisor's new generation so stale sockets
    /// are discarded. The monitor is the ONLY caller of this, keeping it the
    /// single restart authority.
    async fn do_restart(&self) {
        // Drop stale idle sockets up front; they belong to the worker we are
        // about to replace (or are unusable after the connection trouble that
        // prompted the nudge). Healthy sockets simply re-dial.
        self.pool.clear();
        match self.supervisor.restart_debounced().await {
            Ok(()) => {
                // restart_debounced may be a debounce no-op (no real restart), in
                // which case the supervisor generation is unchanged and
                // bump_generation is a no-op (it only moves forward). When the
                // worker actually came back Good with a higher generation, the
                // bump advances the pool epoch so any in-flight re-pool that spans
                // the restart is refused.
                self.pool.bump_generation(self.supervisor.generation());
            }
            Err(e) => {
                tracing::error!(error = %e, "lsphp restart failed");
            }
        }
        self.publish_state();
    }

    /// Publish the current supervisor state to the watch channel (only sends on a
    /// change, since `watch::Sender::send_if_modified` dedupes).
    fn publish_state(&self) {
        let s = self.supervisor.state();
        self.state_tx.send_if_modified(|cur| {
            if *cur != s {
                *cur = s;
                true
            } else {
                false
            }
        });
    }

    /// The ticker loop. Consumes an `Arc<Self>` so it can be `tokio::spawn`ed.
    async fn run(self: Arc<Self>) {
        let mut tick = tokio::time::interval(TICK_INTERVAL);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                biased;
                _ = self.cancel.cancelled() => {
                    tracing::debug!("lsphp monitor cancelled; stopping ticker");
                    break;
                }
                // Handler-driven restart nudge.
                _ = self.restart_req.notified() => {
                    self.do_restart().await;
                }
                _ = tick.tick() => {
                    self.on_tick().await;
                }
            }
        }
    }

    /// One periodic tick: liveness and prune.
    async fn on_tick(&self) {
        // (1) Liveness: a dead or bad worker triggers a clear + debounced restart.
        let state = self.supervisor.poll_liveness();
        self.publish_state();
        if matches!(state, WorkerState::NotStarted | WorkerState::Bad) {
            self.do_restart().await;
            // After a restart attempt, skip the rest of this tick: a fresh worker
            // has no idle sockets to prune.
            return;
        }

        // (2) Idle pruning of stale keep-alive sockets.
        self.pool.prune_idle(self.idle_ttl);
    }
}
