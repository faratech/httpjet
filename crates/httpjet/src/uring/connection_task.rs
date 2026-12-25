//! Keep the connection future in one place. An async block that captures
//! a large handler and then awaits it can reserve space for both copies.
use super::ConnectionPermit;
use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::rc::Rc;
use std::task::{Context, Poll, Waker, ready};

/// The unfinished tasks of one serving core.
///
/// A monoio runtime that ends does not free its suspended tasks: whatever would wake one
/// (a kernel operation, a timer, another thread's channel) is owned by the task itself.
/// Its socket, connection permit and PHP slot stayed taken until the process ended, and
/// its client waited on a connection that nobody served.
#[derive(Default)]
struct CoreTasks {
    next_id: Cell<u64>,
    wakers: RefCell<BTreeMap<u64, Option<Waker>>>,
    abandoned: Cell<bool>,
}

thread_local! {
    static CORE_TASKS: Rc<CoreTasks> = Rc::default();
}

struct Registration {
    id: u64,
    tasks: Rc<CoreTasks>,
}

impl Drop for Registration {
    fn drop(&mut self) {
        self.tasks.wakers.borrow_mut().remove(&self.id);
    }
}

pin_project_lite::pin_project! {
    struct CoreTask<F> {
        #[pin]
        work: Option<F>,
        polled: bool,
        registration: Registration,
    }
}

impl<F: Future<Output = ()>> Future for CoreTask<F> {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let mut this = self.project();
        let Registration { id, tasks } = this.registration;
        if !tasks.abandoned.get()
            && let Some(work) = this.work.as_mut().as_pin_mut()
        {
            if !*this.polled {
                *this.polled = true;
                let waker = cx.waker().clone();
                tasks.wakers.borrow_mut().insert(*id, Some(waker));
            }
            ready!(work.poll(cx));
        }
        this.work.set(None);
        Poll::Ready(())
    }
}

/// Spawn work that must not outlive this core (see [`abandon_tasks`]).
pub(crate) fn spawn(work: impl Future<Output = ()> + 'static) {
    let tasks = CORE_TASKS.with(Rc::clone);
    let id = tasks.next_id.get();
    tasks.next_id.set(id + 1);
    tasks.wakers.borrow_mut().insert(id, None);
    // Closed connections leave their memory to new ones.
    monoio::spawn(CoreTask {
        work: Some(hj_core::Recycled::new(work)),
        polled: false,
        registration: Registration { id, tasks },
    });
}

/// End every task of this core that is still running: the last thing a core does before
/// its runtime goes away.
pub(super) async fn abandon_tasks() {
    let tasks = CORE_TASKS.with(Rc::clone);
    let wakers: Vec<Waker> = {
        let mut wakers = tasks.wakers.borrow_mut();
        if wakers.is_empty() {
            return;
        }
        wakers.values_mut().filter_map(Option::take).collect()
    };
    tasks.abandoned.set(true);
    wakers.into_iter().for_each(Waker::wake);
    // A dropped task only asks the kernel to cancel its operations. They own the socket
    // and the buffers until the kernel answers, which takes a turn of this runtime.
    monoio::time::sleep(std::time::Duration::from_millis(50)).await;
    tasks.abandoned.set(false);
}

struct Slot {
    count: Rc<Cell<usize>>,
    _permit: ConnectionPermit,
    _held: Option<super::spread::Held>,
    _served: super::idle_poll::Served,
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.count.set(self.count.get().saturating_sub(1));
    }
}

pin_project_lite::pin_project! {
    struct Tracked<F> {
        // Drop the socket and its operations before releasing either limit,
        // including when the runtime discards a task before its first poll.
        #[pin]
        work: Option<F>,
        slot: Option<Slot>,
    }
}

pub(super) fn track<F: Future<Output = ()>>(
    work: F,
    count: &Rc<Cell<usize>>,
    permit: ConnectionPermit,
    held: Option<super::spread::Held>,
) -> impl Future<Output = ()> + use<F> {
    count.set(count.get() + 1);
    Tracked {
        work: Some(work),
        slot: Some(Slot {
            count: count.clone(),
            _permit: permit,
            _held: held,
            _served: super::idle_poll::Served::here(),
        }),
    }
}

impl<F: Future<Output = ()>> Future for Tracked<F> {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let mut this = self.project();
        if let Some(work) = this.work.as_mut().as_pin_mut() {
            ready!(work.poll(cx));
            this.work.set(None);
            crate::memtrim::collect_after_connection_close();
            drop(this.slot.take());
        }
        Poll::Ready(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    };
    use std::task::Waker;

    struct Handler {
        ready: bool,
        local: Rc<Cell<usize>>,
        global: Arc<AtomicU64>,
        dropped: Rc<Cell<bool>>,
        _pinned: std::marker::PhantomPinned,
        _space: [u8; 4096],
    }

    impl Future for Handler {
        type Output = ();
        fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<()> {
            if self.ready {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        }
    }

    impl Drop for Handler {
        fn drop(&mut self) {
            assert_eq!(self.local.get(), 1);
            assert_eq!(self.global.load(Ordering::Relaxed), 1);
            assert!(!self.dropped.replace(true));
        }
    }

    #[test]
    fn single_handler_storage_and_slot_release_on_ready_pending_and_unpolled_drop() {
        for ready in [None, Some(false), Some(true)] {
            let count = Rc::new(Cell::new(0));
            let global = Arc::new(AtomicU64::new(0));
            let dropped = Rc::new(Cell::new(false));
            let handler = Handler {
                ready: ready.unwrap_or_default(),
                local: count.clone(),
                global: global.clone(),
                dropped: dropped.clone(),
                _pinned: std::marker::PhantomPinned,
                _space: [0; 4096],
            };
            let permit = ConnectionPermit::try_acquire(global.clone(), 1).unwrap();
            let tracked = track(handler, &count, permit, None);
            assert!(std::mem::size_of_val(&tracked) < std::mem::size_of::<Handler>() + 256);
            let mut task = Box::pin(tracked);
            assert_eq!(count.get(), 1);
            assert!(ConnectionPermit::try_acquire(global.clone(), 1).is_none());
            if let Some(complete) = ready {
                let mut cx = Context::from_waker(Waker::noop());
                assert_eq!(task.as_mut().poll(&mut cx).is_ready(), complete);
                assert_eq!(dropped.get(), complete);
                assert_eq!(count.get(), usize::from(!complete));
                assert_eq!(global.load(Ordering::Relaxed), u64::from(!complete));
            }
            drop(task);
            assert!(dropped.get());
            assert_eq!(count.get(), 0);
            assert_eq!(global.load(Ordering::Relaxed), 0);
        }
    }
}
