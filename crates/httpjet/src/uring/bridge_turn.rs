//! How long a persistent pipeline worker goes on taking requests before it lets Tokio run
//! something else. A turn never holds a request or a permit across a voluntary yield.
use std::time::{Duration, Instant};
use tokio::runtime::RuntimeMetrics;

pub(super) const BRIDGE_TURN: u8 = 4;
const TURN: Duration = Duration::from_millis(1);

#[derive(Clone, Copy)]
pub(super) enum BridgeTurn {
    /// Yield after [`BRIDGE_TURN`] requests. Parallel ARM runtimes.
    Counted { taken: u8 },
    /// Yield when Tokio's shared queue holds a task, or after [`TURN`]. While the workers'
    /// queues never run dry, a request that became a task of its own runs only if they yield.
    Waiting { start: Option<Instant> },
}

impl BridgeTurn {
    pub(super) fn new(rt: &tokio::runtime::Handle) -> Self {
        if cfg!(target_arch = "aarch64") && rt.metrics().num_workers() >= 2 {
            Self::Counted { taken: 0 }
        } else {
            Self::Waiting { start: None }
        }
    }

    #[inline]
    pub(super) async fn begin_bridge_job(&mut self, runtime: &RuntimeMetrics) {
        match self {
            Self::Counted { taken } => {
                if *taken == BRIDGE_TURN {
                    *taken = 0;
                    tokio::task::yield_now().await;
                }
                *taken += 1;
            }
            Self::Waiting { start } => {
                let now = Instant::now();
                let since = *start.get_or_insert(now);
                if runtime.global_queue_depth() != 0 || now - since >= TURN {
                    *start = None;
                    tokio::task::yield_now().await;
                }
            }
        }
    }

    pub(super) fn idle(&mut self) {
        if let Self::Waiting { start } = self {
            *start = None;
        }
    }
}
