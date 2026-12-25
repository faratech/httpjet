//! Work a bridged request leaves until its reply has been handed to the transport, on the
//! same thread. Only the bridge provides the slot; anywhere else the work runs in place.
use std::{cell::Cell, future::Future, pin::Pin, sync::LazyLock};
use tokio::task::futures::TaskLocalFuture;

type Work = Box<dyn FnOnce() + Send>;

#[derive(Default)]
pub(crate) struct Slot(Cell<Option<Work>>);

tokio::task_local! {
    static SLOT: Slot;
}

static ENABLED: LazyLock<bool> =
    LazyLock::new(|| std::env::var("HJ_STORE_AFTER_REPLY").as_deref() != Ok("0"));

/// Give `request` a slot. [`take`] what it left before dropping the future.
pub(crate) fn scope<F: Future>(request: F) -> TaskLocalFuture<Slot, F> {
    SLOT.scope(Slot::default(), request)
}

/// Run a request for a page that is still being assembled. It finds the slot taken and stores
/// in place: that page may include it again, and would wait for an entry it holds back itself.
pub(crate) fn nested<F: Future>(request: F) -> TaskLocalFuture<Slot, F> {
    SLOT.scope(Slot(Cell::new(Some(Box::new(|| {})))), request)
}

/// The work a finished or cancelled request left behind.
pub(crate) fn take<F: Future>(request: Pin<&mut TaskLocalFuture<Slot, F>>) -> AfterReply {
    AfterReply(request.take_value().and_then(|slot| slot.0.take()))
}

/// Whether this request can still leave work: a nested store that finds the slot taken
/// commits in place.
pub(super) fn available() -> bool {
    *ENABLED
        && SLOT
            .try_with(|slot| {
                let held = slot.0.take();
                let free = held.is_none();
                slot.0.set(held);
                free
            })
            .unwrap_or(false)
}

/// Leave `work` for after the reply, or run it now when the slot is gone or taken.
pub(super) fn defer(work: impl FnOnce() + Send + 'static) {
    let mut work: Option<Work> = Some(Box::new(work));
    let _ = SLOT.try_with(|slot| {
        let held = slot.0.take();
        slot.0.set(held.or_else(|| work.take()));
    });
    if let Some(work) = work {
        work();
    }
}

/// Dropping it unrun abandons the work: the page is not stored and its flight is released.
#[derive(Default)]
#[must_use]
pub(crate) struct AfterReply(Option<Work>);

impl AfterReply {
    /// Runs at most once. Call before any wait on the client, so a slow reader cannot hold
    /// the page back from the requests waiting for it.
    pub(crate) fn run(&mut self) {
        if let Some(work) = self.0.take() {
            work();
        }
    }

    #[cfg(test)]
    pub(crate) fn of(work: impl FnOnce() + Send + 'static) -> Self {
        AfterReply(Some(Box::new(work)))
    }
}
