//! Connection/request views over compatible application generations.
use crate::state::ServerState;
use arc_swap::{ArcSwap, Guard};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

/// A resource generation's view is pinned again when accepting a connection.
/// Compatible application reloads remain visible. An incompatible trust epoch
/// cannot replace the connection's original application/trust combination.
#[derive(Clone)]
pub(crate) struct ServingView {
    live: Arc<ArcSwap<ServerState>>,
    pinned: Arc<ServerState>,
    epoch: Option<Arc<AtomicU64>>,
}

/// Per-connection cache over a [`ServingView`]. When the view carries a
/// publication epoch (all live `serve` listeners), steady-state requests check
/// one `Acquire` integer load instead of touching `ArcSwap` hazard-pointer debt
/// atomics or cloning `Arc<ServerState>`.
pub(crate) struct LocalServingCache {
    cached_epoch: u64,
    cached_state: Arc<ServerState>,
}

impl LocalServingCache {
    #[inline]
    pub(crate) fn get(&mut self, view: &ServingView) -> &Arc<ServerState> {
        if let Some(ep) = &view.epoch {
            let cur = ep.load(Ordering::Acquire);
            if cur == self.cached_epoch {
                return &self.cached_state;
            }
            self.cached_state = view.load_full();
            self.cached_epoch = cur;
            &self.cached_state
        } else {
            self.cached_state = view.load_full();
            &self.cached_state
        }
    }
}

impl ServingView {
    pub(crate) fn new(live: Arc<ArcSwap<ServerState>>) -> Self {
        Self {
            pinned: live.load_full(),
            live,
            epoch: None,
        }
    }

    pub(crate) fn new_tracked(live: Arc<ArcSwap<ServerState>>, epoch: Arc<AtomicU64>) -> Self {
        Self {
            pinned: live.load_full(),
            live,
            epoch: Some(epoch),
        }
    }

    /// Prepare against a candidate without publishing it. A fresh trust epoch
    /// keeps this view on the candidate until the live holder publishes it.
    #[cfg(test)]
    pub(crate) fn candidate(live: Arc<ArcSwap<ServerState>>, pinned: Arc<ServerState>) -> Self {
        Self {
            live,
            pinned,
            epoch: None,
        }
    }

    pub(crate) fn candidate_tracked(
        live: Arc<ArcSwap<ServerState>>,
        pinned: Arc<ServerState>,
        epoch: Arc<AtomicU64>,
    ) -> Self {
        Self {
            live,
            pinned,
            epoch: Some(epoch),
        }
    }

    pub(crate) fn trust_epoch(&self) -> Arc<()> {
        self.pinned.trust_epoch.clone()
    }

    /// An acceptor must stop admitting work as soon as its listener
    /// generation is replaced, even if its shutdown task has not yet run.
    #[inline]
    pub(crate) fn load_for_accept(&self) -> Option<Guard<Arc<ServerState>>> {
        let current = self.live.load();
        Arc::ptr_eq(&current.trust_epoch, &self.pinned.trust_epoch).then_some(current)
    }

    pub(crate) fn is_current_trust_epoch(&self) -> bool {
        self.load_for_accept().is_some()
    }

    pub(crate) fn load(&self) -> Guard<Arc<ServerState>> {
        // An established connection still belongs to its original listener.
        self.load_for_accept()
            .unwrap_or_else(|| Guard::from_inner(self.pinned.clone()))
    }

    pub(crate) fn load_full(&self) -> Arc<ServerState> {
        Guard::into_inner(self.load())
    }

    #[inline]
    pub(crate) fn local_cache(&self) -> LocalServingCache {
        let cached_epoch = self
            .epoch
            .as_ref()
            .map_or(0, |ep| ep.load(Ordering::Acquire));
        let cached_state = self.load_full();
        LocalServingCache {
            cached_epoch,
            cached_state,
        }
    }

    pub(crate) fn pin_connection(&self) -> Self {
        Self {
            live: self.live.clone(),
            pinned: self.load_full(),
            epoch: self.epoch.clone(),
        }
    }
}

impl From<Arc<ArcSwap<ServerState>>> for ServingView {
    fn from(live: Arc<ArcSwap<ServerState>>) -> Self {
        Self::new(live)
    }
}

/// Selected once before dispatch and carried through a fast-path miss beside
/// the request in the transport bridge context. Remote request data cannot
/// manufacture or replace this snapshot.
#[derive(Clone)]
pub(crate) struct RequestGeneration(pub(crate) Arc<ServerState>);
