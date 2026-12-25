//! Monoio Uring Driver.

use std::{
    cell::UnsafeCell,
    io,
    mem::ManuallyDrop,
    os::unix::prelude::{AsRawFd, RawFd},
    rc::Rc,
    task::{Context, Poll},
    time::Duration,
};

use io_uring::{cqueue, opcode, types::Timespec, IoUring};
use lifecycle::MaybeFdLifecycle;

use super::{
    op::{CompletionMeta, Op, OpAble},
    // ready::Ready,
    // scheduled_io::ScheduledIo,
    util::timespec,
    Driver,
    Inner,
    CURRENT,
};
use crate::utils::slab::Slab;

pub mod buf_ring;
mod lifecycle;
pub use lifecycle::dropped_multishot_accepts;
#[cfg(feature = "sync")]
mod waker;
#[cfg(feature = "sync")]
pub(crate) use waker::UnparkHandle;

#[allow(unused)]
pub(crate) const CANCEL_USERDATA: u64 = u64::MAX;
pub(crate) const TIMEOUT_USERDATA: u64 = u64::MAX - 1;
#[allow(unused)]
pub(crate) const EVENTFD_USERDATA: u64 = u64::MAX - 2;
#[cfg(feature = "poll-io")]
pub(crate) const POLLER_USERDATA: u64 = u64::MAX - 3;

pub(crate) const MIN_REVERSED_USERDATA: u64 = u64::MAX - 3;

/// Driver with uring.
pub struct IoUringDriver {
    inner: Rc<UnsafeCell<UringInner>>,

    // Used for drop
    #[cfg(feature = "sync")]
    thread_id: usize,
}

pub(crate) struct UringInner {
    /// In-flight operations
    ops: Ops,

    // Used as timeout buffer
    timespec: Timespec,

    // Used as read eventfd buffer
    #[cfg(feature = "sync")]
    eventfd_read_dst: [u8; 8],

    #[cfg(feature = "poll-io")]
    poll: super::poll::Poll,
    #[cfg(feature = "poll-io")]
    poller_installed: bool,

    /// IoUring bindings
    uring: ManuallyDrop<IoUring>,

    /// Shared waker
    #[cfg(feature = "sync")]
    shared_waker: std::sync::Arc<waker::EventWaker>,

    // Mark if eventfd is in the ring
    #[cfg(feature = "sync")]
    eventfd_installed: bool,

    // Waker receiver
    #[cfg(feature = "sync")]
    waker_receiver: flume::Receiver<std::task::Waker>,

    // Uring support ext_arg
    ext_arg: bool,
    // Opt-in only; the ring's kernel feature bit controls compatibility.
    no_iowait: bool,

    /// httpjet patch: registered fixed-file slots and the ones waiting to be cleared.
    pub(crate) fixed: Rc<buf_ring::FixedTable>,
}

// When dropping the driver, all in-flight operations must have completed. This
// type wraps the slab and ensures that, on drop, the slab is empty.
struct Ops {
    slab: Slab<MaybeFdLifecycle>,
}

fn no_iowait_enabled(params: &io_uring::Parameters) -> bool {
    no_iowait_allowed(
        params.is_feature_no_iowait(),
        std::env::var("HTTPJET_URING_NO_IOWAIT").as_deref() == Ok("1"),
    )
}

fn no_iowait_allowed(supported: bool, configured: bool) -> bool {
    supported && configured
}

/// httpjet patch: poll for a short while before sleeping. A sleep and the wake that ends it
/// cost more than a small request does. At most `HJ_PARK_SPIN_US` microseconds (15; 0 turns it
/// off), not while the owner holds it, and only while it pays: see [`Luck`].
mod park_spin {
    use std::cell::Cell;
    use std::sync::LazyLock;
    use std::time::{Duration, Instant};

    static LIMIT: LazyLock<Duration> = LazyLock::new(|| {
        let micros = std::env::var("HJ_PARK_SPIN_US")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(15u64);
        Duration::from_micros(micros.min(100))
    });

    /// Whether polling pays on this thread, judged by what the last polls found and by how often
    /// another program took the CPU meanwhile. A client that shares this CPU can answer only once
    /// the thread sleeps, so there every poll is wasted: such a thread may try one poll in
    /// [`Luck::REST`] waits. One that shares the machine's CPUs finds them taken by the polling.
    #[derive(Clone, Copy)]
    pub(super) struct Luck {
        score: u8,
        /// Waits left before the next poll, and how many the next miss costs.
        rest: u16,
        next_rest: u16,
    }

    impl Luck {
        const BEST: u8 = 12;
        /// A miss weighs three finds: it wastes the whole limit, a find saves one sleep.
        const MISS: u8 = 3;
        const FIRST_REST: u16 = 8;
        const REST: u16 = 1024;

        pub(super) const fn new() -> Self {
            Self {
                score: 0,
                rest: 0,
                next_rest: Self::FIRST_REST,
            }
        }

        pub(super) fn may_poll(&mut self) -> bool {
            let ready = self.rest == 0;
            self.rest = self.rest.saturating_sub(1);
            ready
        }

        pub(super) fn polled(&mut self, found: bool) {
            if found {
                self.score = (self.score + 1).min(Self::BEST);
                if self.score >= Self::MISS {
                    self.next_rest = Self::FIRST_REST;
                }
            } else if self.score >= Self::MISS {
                self.score -= Self::MISS;
            } else {
                self.score = 0;
                self.rest = self.next_rest;
                self.next_rest = (self.next_rest * 2).min(Self::REST);
            }
        }

        /// Other programs took the CPU `lost` times in the last [`Luck::LOOK`] polls.
        pub(super) fn looked(&mut self, lost: i64) {
            if lost >= Self::CROWDED {
                self.rest = Self::CROWDED_REST;
            }
        }

        pub(super) const LOOK: u16 = 256;
        const CROWDED: i64 = 4;
        const CROWDED_REST: u16 = 8192;
    }

    /// How often this thread was taken off its CPU while it wanted to go on.
    fn preemptions() -> i64 {
        let mut usage = std::mem::MaybeUninit::<libc::rusage>::zeroed();
        // SAFETY: getrusage writes one rusage into the buffer; zeroed is a valid value of it.
        unsafe {
            libc::getrusage(libc::RUSAGE_THREAD, usage.as_mut_ptr());
            usage.assume_init().ru_nivcsw as i64
        }
    }

    thread_local! {
        /// Polls since the last look at [`preemptions`], and what it said.
        static LOOKED: Cell<(u16, i64)> = const { Cell::new((0, i64::MAX)) };
        static HELD: Cell<bool> = const { Cell::new(false) };
        static LUCK: Cell<Luck> = const { Cell::new(Luck::new()) };
    }

    /// While held, this thread sleeps at once: something it waits for needs the CPU.
    pub fn hold_park_spin(held: bool) {
        HELD.with(|h| h.set(held));
    }

    pub(super) fn deadline(timeout: Option<Duration>) -> Option<Instant> {
        let limit = *LIMIT;
        if limit.is_zero() || HELD.with(Cell::get) || timeout.is_some_and(|t| t <= limit) {
            return None;
        }
        let mut luck = LUCK.with(Cell::get);
        let may = luck.may_poll();
        LUCK.with(|l| l.set(luck));
        may.then(|| Instant::now() + limit)
    }

    pub(super) fn polled(found: bool) {
        LUCK.with(|l| {
            let mut luck = l.get();
            luck.polled(found);
            let (polls, before) = LOOKED.with(Cell::get);
            if polls + 1 < Luck::LOOK {
                LOOKED.with(|k| k.set((polls + 1, before)));
            } else {
                let now = preemptions();
                luck.looked(now - before);
                LOOKED.with(|k| k.set((0, now)));
            }
            l.set(luck);
        });
    }
}
pub use park_spin::hold_park_spin;

/// Whether an event arrived before `deadline`. Leaves it in its queue.
fn poll_before_sleep(inner: &mut UringInner, deadline: std::time::Instant) -> bool {
    // Requests already answered are waiting in the submission queue.
    if !inner.uring.submission().is_empty() && inner.uring.submit().is_err() {
        return false;
    }
    let mut waited = false;
    loop {
        #[cfg(feature = "sync")]
        let woken = !inner.waker_receiver.is_empty();
        #[cfg(not(feature = "sync"))]
        let woken = false;
        if woken || !inner.uring.completion().is_empty() {
            // What was there at once says nothing about polling.
            if waited {
                park_spin::polled(true);
            }
            return true;
        }
        if inner.uring.submission().taskrun() {
            if inner.uring.submit().is_err() {
                return false;
            }
            if !inner.uring.completion().is_empty() {
                continue;
            }
        }
        if std::time::Instant::now() >= deadline {
            park_spin::polled(false);
            return false;
        }
        waited = true;
        std::hint::spin_loop();
    }
}

fn submit_event_wait(
    inner: &mut UringInner,
    args: Option<&io_uring::types::SubmitArgs<'_, '_>>,
) -> io::Result<usize> {
    if !inner.no_iowait {
        return match args {
            Some(args) => inner.uring.submitter().submit_with_args(1, args),
            None => inner.uring.submit_and_wait(1),
        };
    }
    submit_no_iowait(&mut inner.uring, args)
}

fn submit_no_iowait(
    uring: &mut IoUring,
    args: Option<&io_uring::types::SubmitArgs<'_, '_>>,
) -> io::Result<usize> {
    // This path always waits for one completion. GETEVENTS therefore also
    // preserves deferred task work and CQ-overflow flushing. Queue handles
    // are dropped before enter, publishing the tail with the crate's normal
    // Release synchronization. need_wakeup includes its SQPOLL SeqCst fence.
    let sqpoll = uring.params().is_setup_sqpoll();
    let (len, wakeup) = {
        let sq = uring.submission();
        (sq.len(), sqpoll && sq.need_wakeup())
    };
    let mut flags = io_uring::EnterFlags::GETEVENTS | io_uring::EnterFlags::NO_IOWAIT;
    if wakeup {
        flags.insert(io_uring::EnterFlags::SQ_WAKEUP);
    }
    // SAFETY: exactly the same SubmitArgs/sigset_t layout and lifetime used
    // by io-uring 0.7.15's submit methods. The timeout lives through enter;
    // queued operations retain Monoio's existing ownership until completion.
    match args {
        Some(args) => {
            flags.insert(io_uring::EnterFlags::EXT_ARG);
            unsafe { uring.submitter().enter(len as u32, 1, flags.bits(), Some(args)) }
        }
        None => unsafe {
            uring.submitter().enter::<libc::sigset_t>(len as u32, 1, flags.bits(), None)
        },
    }
}

#[cfg(test)]
mod park_spin_tests {
    use super::park_spin::Luck;

    /// Polls taken in 100,000 waits when the polls `missed` names find nothing.
    fn polls(missed: impl Fn(usize) -> bool) -> usize {
        let (mut luck, mut polls) = (Luck::new(), 0);
        for _ in 0..100_000 {
            if luck.may_poll() {
                luck.polled(!missed(polls));
                polls += 1;
            }
        }
        polls
    }

    #[test]
    fn a_thread_polls_while_it_pays() {
        assert_eq!(polls(|_| false), 100_000);
        assert_eq!(polls(|n| n % 10 == 9), 100_000);
        assert!(polls(|_| true) < 120, "a poll in a thousand waits remains");
        assert!(polls(|n| n % 2 == 0) < 400);
    }

    #[test]
    fn a_thread_whose_cpu_is_wanted_sleeps_instead() {
        let mut luck = Luck::new();
        let mut polls = 0;
        for _ in 0..100_000 {
            if luck.may_poll() {
                luck.polled(true);
                polls += 1;
                if polls % usize::from(Luck::LOOK) == 0 {
                    luck.looked(4);
                }
            }
        }
        assert!(polls < 4_000, "{polls}");
        luck.looked(0);
        assert!((0..8193).any(|_| luck.may_poll()));
    }

    #[test]
    fn a_thread_that_stopped_polling_starts_again() {
        let mut luck = Luck::new();
        for _ in 0..50_000 {
            if luck.may_poll() {
                luck.polled(false);
            }
        }
        let waits = (0..).find(|_| luck.may_poll()).unwrap();
        assert!(waits < 1024);
        for _ in 0..100 {
            luck.polled(true);
            assert!(luck.may_poll());
        }
    }
}

#[cfg(test)]
mod no_iowait_tests {
    use super::*;

    #[test]
    fn requires_kernel_feature_and_explicit_configuration() {
        assert!(!no_iowait_allowed(false, false));
        assert!(!no_iowait_allowed(false, true));
        assert!(!no_iowait_allowed(true, false));
        assert!(no_iowait_allowed(true, true));
    }

    #[test]
    fn kernel_wait_preserves_submission_completion_and_timeout() {
        let mut uring = IoUring::new(8).expect("test requires an available kernel ring");
        assert!(uring.params().is_feature_no_iowait(), "host acceptance requires NO_IOWAIT support");
        let entry = opcode::Nop::new().build().user_data(42);
        unsafe { uring.submission().push(&entry).unwrap(); }
        assert_eq!(submit_no_iowait(&mut uring, None).unwrap(), 1);
        let completion = uring.completion().next().expect("submitted NOP completion");
        assert_eq!(completion.user_data(), 42);
        assert_eq!(completion.result(), 0);
        let timeout = Timespec::from(Duration::from_millis(5));
        let args = io_uring::types::SubmitArgs::new().timespec(&timeout);
        assert_eq!(submit_no_iowait(&mut uring, Some(&args)).unwrap_err().raw_os_error(), Some(libc::ETIME));
    }
}

impl IoUringDriver {
    const DEFAULT_ENTRIES: u32 = 1024;

    pub(crate) fn new(b: &io_uring::Builder) -> io::Result<IoUringDriver> {
        Self::new_with_entries(b, Self::DEFAULT_ENTRIES)
    }

    #[cfg(not(feature = "sync"))]
    pub(crate) fn new_with_entries(
        urb: &io_uring::Builder,
        entries: u32,
    ) -> io::Result<IoUringDriver> {
        let uring = ManuallyDrop::new(urb.build(entries)?);

        let inner = Rc::new(UnsafeCell::new(UringInner {
            #[cfg(feature = "poll-io")]
            poll: super::poll::Poll::with_capacity(entries as usize)?,
            #[cfg(feature = "poll-io")]
            poller_installed: false,
            ops: Ops::new(),
            timespec: Timespec::new(),
            ext_arg: uring.params().is_feature_ext_arg(),
            no_iowait: no_iowait_enabled(uring.params()),
            fixed: Rc::default(),
            uring,
        }));

        Ok(IoUringDriver { inner })
    }

    #[cfg(feature = "sync")]
    pub(crate) fn new_with_entries(
        urb: &io_uring::Builder,
        entries: u32,
    ) -> io::Result<IoUringDriver> {
        let uring = ManuallyDrop::new(urb.build(entries)?);

        // Create eventfd and register it to the ring.
        let waker = {
            let fd = crate::syscall!(eventfd@RAW(0, libc::EFD_CLOEXEC))?;
            unsafe {
                use std::os::unix::io::FromRawFd;
                std::fs::File::from_raw_fd(fd)
            }
        };

        let (waker_sender, waker_receiver) = flume::unbounded::<std::task::Waker>();

        let inner = Rc::new(UnsafeCell::new(UringInner {
            #[cfg(feature = "poll-io")]
            poller_installed: false,
            #[cfg(feature = "poll-io")]
            poll: super::poll::Poll::with_capacity(entries as usize)?,
            ops: Ops::new(),
            timespec: Timespec::new(),
            ext_arg: uring.params().is_feature_ext_arg(),
            no_iowait: no_iowait_enabled(uring.params()),
            fixed: Rc::default(),
            uring,
            shared_waker: std::sync::Arc::new(waker::EventWaker::new(waker)),
            eventfd_installed: false,
            eventfd_read_dst: [0_u8; 8],
            waker_receiver,
        }));

        let thread_id = crate::builder::BUILD_THREAD_ID.with(|id| *id);
        let driver = IoUringDriver { inner, thread_id };

        // Register unpark handle
        super::thread::register_unpark_handle(thread_id, driver.unpark().into());
        super::thread::register_waker_sender(thread_id, waker_sender);
        Ok(driver)
    }

    #[allow(unused)]
    fn num_operations(&self) -> usize {
        let inner = self.inner.get();
        unsafe { (*inner).ops.slab.len() }
    }

    // Flush to make enough space
    fn flush_space(inner: &mut UringInner, need: usize) -> io::Result<()> {
        let sq = inner.uring.submission();
        debug_assert!(sq.capacity() >= need);
        if sq.len() + need > sq.capacity() {
            drop(sq);
            inner.submit()?;
        }
        Ok(())
    }

    #[cfg(feature = "sync")]
    fn install_eventfd(&self, inner: &mut UringInner, fd: RawFd) {
        let entry = opcode::Read::new(
            io_uring::types::Fd(fd),
            inner.eventfd_read_dst.as_mut_ptr(),
            8,
        )
        .build()
        .user_data(EVENTFD_USERDATA);

        let mut sq = inner.uring.submission();
        let _ = unsafe { sq.push(&entry) };
        inner.eventfd_installed = true;
    }

    #[cfg(feature = "poll-io")]
    fn install_poller(&self, inner: &mut UringInner, fd: RawFd) {
        let entry = opcode::PollAdd::new(io_uring::types::Fd(fd), libc::POLLIN as _)
            .build()
            .user_data(POLLER_USERDATA);

        let mut sq = inner.uring.submission();
        let _ = unsafe { sq.push(&entry) };
        inner.poller_installed = true;
    }

    fn install_timeout(&self, inner: &mut UringInner, duration: Duration) {
        inner.timespec = timespec(duration);
        let entry = opcode::Timeout::new(&inner.timespec as *const Timespec)
            .build()
            .user_data(TIMEOUT_USERDATA);

        let mut sq = inner.uring.submission();
        let _ = unsafe { sq.push(&entry) };
    }

    fn inner_park(&self, timeout: Option<Duration>) -> io::Result<()> {
        let inner = unsafe { &mut *self.inner.get() };
        // A socket closed since the last turn is held open by its table entry until
        // the entry is cleared; clear it before sleeping, not after the next wake.
        inner.clear_retired_fixed();

        #[allow(unused_mut)]
        let mut need_wait = !park_spin::deadline(timeout)
            .is_some_and(|deadline| poll_before_sleep(inner, deadline));

        #[cfg(feature = "sync")]
        {
            // Process foreign wakers
            while let Ok(w) = inner.waker_receiver.try_recv() {
                w.wake();
                need_wait = false;
            }

            // Set status as not awake if we are going to sleep
            if need_wait {
                inner
                    .shared_waker
                    .awake
                    .store(false, std::sync::atomic::Ordering::Release);
            }

            // Process foreign wakers left
            while let Ok(w) = inner.waker_receiver.try_recv() {
                w.wake();
                need_wait = false;
            }
        }

        if need_wait {
            // Install timeout and eventfd for unpark if sync is enabled

            // 1. alloc spaces
            let mut space = 0;
            #[cfg(feature = "sync")]
            if !inner.eventfd_installed {
                space += 1;
            }
            #[cfg(feature = "poll-io")]
            if !inner.poller_installed {
                space += 1;
            }
            if timeout.is_some() {
                space += 1;
            }
            if space != 0 {
                Self::flush_space(inner, space)?;
            }

            // 2.1 install poller
            #[cfg(feature = "poll-io")]
            if !inner.poller_installed {
                self.install_poller(inner, inner.poll.as_raw_fd());
            }

            // 2.2 install eventfd and timeout
            #[cfg(feature = "sync")]
            if !inner.eventfd_installed {
                self.install_eventfd(inner, inner.shared_waker.as_raw_fd());
            }

            // 2.3 install timeout and submit_and_wait with timeout
            if let Some(duration) = timeout {
                match inner.ext_arg {
                    // Submit and Wait with timeout in an TimeoutOp way.
                    // Better compatibility(5.4+).
                    false => {
                        self.install_timeout(inner, duration);
                        submit_event_wait(inner, None)?;
                    }
                    // Submit and Wait with enter args.
                    // Better performance(5.11+).
                    true => {
                        let timespec = timespec(duration);
                        let args = io_uring::types::SubmitArgs::new().timespec(&timespec);
                        if let Err(e) = submit_event_wait(inner, Some(&args)) {
                            if e.raw_os_error() != Some(libc::ETIME) {
                                return Err(e);
                            }
                        }
                    }
                }
            } else {
                // Submit and Wait without timeout
                submit_event_wait(inner, None)?;
            }
        } else if !inner.uring.submission().is_empty() {
            // Submit only when there are actually staged SQEs.
            inner.uring.submit()?;
        }

        // Set status as awake
        #[cfg(feature = "sync")]
        inner
            .shared_waker
            .awake
            .store(true, std::sync::atomic::Ordering::Release);

        // Process CQ
        inner.tick()?;

        // A foreign waker that arrived while this thread was blocked or busy is queued,
        // with the eventfd completion that woke us. Draining it now runs its task in this
        // pass; left for the next park it costs an `io_uring_enter` before the task can run.
        // `HJ_MONOIO_WAKE_DRAIN=0` restores the old behaviour.
        #[cfg(feature = "sync")]
        if wake_drain_enabled() {
            while let Ok(w) = inner.waker_receiver.try_recv() {
                w.wake();
            }
        }

        Ok(())
    }

    #[cfg(feature = "poll-io")]
    #[inline]
    pub(crate) fn register_poll_io(
        this: &Rc<UnsafeCell<UringInner>>,
        source: &mut impl mio::event::Source,
        interest: mio::Interest,
    ) -> io::Result<usize> {
        let inner = unsafe { &mut *this.get() };
        inner.poll.register(source, interest)
    }

    #[cfg(feature = "poll-io")]
    #[inline]
    pub(crate) fn deregister_poll_io(
        this: &Rc<UnsafeCell<UringInner>>,
        source: &mut impl mio::event::Source,
        token: usize,
    ) -> io::Result<()> {
        let inner = unsafe { &mut *this.get() };
        inner.poll.deregister(source, token)
    }
}

impl Driver for IoUringDriver {
    /// Enter the driver context. This enables using uring types.
    fn with<R>(&self, f: impl FnOnce() -> R) -> R {
        // TODO(ihciah): remove clone
        let inner = Inner::Uring(self.inner.clone());
        CURRENT.set(&inner, f)
    }

    fn submit(&self) -> io::Result<()> {
        let inner = unsafe { &mut *self.inner.get() };
        if !inner.uring.submission().is_empty() {
            inner.submit()?;
        }
        inner.tick()?;
        #[cfg(feature = "sync")]
        if wake_drain_enabled() {
            while let Ok(w) = inner.waker_receiver.try_recv() {
                w.wake();
            }
        }
        Ok(())
    }

    fn park(&self) -> io::Result<()> {
        self.inner_park(None)
    }

    fn park_timeout(&self, duration: Duration) -> io::Result<()> {
        self.inner_park(Some(duration))
    }

    #[cfg(feature = "sync")]
    type Unpark = waker::UnparkHandle;

    #[cfg(feature = "sync")]
    fn unpark(&self) -> Self::Unpark {
        UringInner::unpark(&self.inner)
    }
}

impl UringInner {
    fn tick(&mut self) -> io::Result<()> {
        let cq = self.uring.completion();

        for cqe in cq {
            let index = cqe.user_data();
            match index {
                #[cfg(feature = "sync")]
                EVENTFD_USERDATA => self.eventfd_installed = false,
                #[cfg(feature = "poll-io")]
                POLLER_USERDATA => {
                    self.poller_installed = false;
                    self.poll.tick(Some(Duration::ZERO))?;
                }
                _ if index >= MIN_REVERSED_USERDATA => (),
                // # Safety
                // Here we can make sure the result is valid.
                _ => unsafe { self.ops.complete(index as _, resultify(&cqe), cqe.flags()) },
            }
        }
        self.clear_retired_fixed();
        Ok(())
    }

    /// httpjet patch: unregister fixed-file slots whose last holder is gone. A slot is
    /// retired only once no operation naming it can still reach the kernel (a dropped
    /// operation keeps its handle in the slab until its completion), so clearing it here
    /// can never redirect a queued entry, and the pool may hand the slot out again.
    fn clear_retired_fixed(&mut self) {
        let mut batch: [(u32, Option<fn(u32)>); 16] = [(0, None); 16];
        const UNSET: [RawFd; 16] = [-1; 16];
        loop {
            let mut n = 0usize;
            while n < batch.len() {
                let Some(item) = self.fixed.next_retired() else {
                    break;
                };
                batch[n] = item;
                n += 1;
            }
            if n == 0 {
                break;
            }
            if n > 1 {
                batch[..n].sort_unstable_by_key(|(slot, _)| *slot);
            }
            let mut i = 0usize;
            while i < n {
                let start = batch[i].0;
                let mut run = 1usize;
                while i + run < n && batch[i + run].0 == start + run as u32 {
                    run += 1;
                }
                loop {
                    match self
                        .uring
                        .submitter()
                        .register_files_update(start, &UNSET[..run])
                    {
                        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                        _ => break,
                    }
                }
                for j in i..i + run {
                    let slot = batch[j].0;
                    self.fixed.unregistered(slot);
                    if let Some(release) = batch[j].1.take() {
                        release(slot);
                    }
                }
                i += run;
            }
            if n < batch.len() {
                break;
            }
        }
    }

    fn submit(&mut self) -> io::Result<()> {
        loop {
            match self.uring.submit() {
                #[cfg(feature = "unstable")]
                Err(ref e)
                    if matches!(e.kind(), io::ErrorKind::Other | io::ErrorKind::ResourceBusy) =>
                {
                    self.tick()?;
                }
                #[cfg(not(feature = "unstable"))]
                Err(ref e)
                    if matches!(e.raw_os_error(), Some(libc::EAGAIN) | Some(libc::EBUSY)) =>
                {
                    // This error is constructed with io::Error::last_os_error():
                    // https://github.com/tokio-rs/io-uring/blob/01c83bbce965d4aaf93ebfaa08c3aa8b7b0f5335/src/sys/mod.rs#L32
                    // So we can use https://doc.rust-lang.org/nightly/std/io/struct.Error.html#method.raw_os_error
                    // to get the raw error code.
                    self.tick()?;
                }
                e => return e.map(|_| ()),
            }
        }
    }

    fn new_op<T: OpAble>(data: T, inner: &mut UringInner, driver: Inner) -> Op<T> {
        Op {
            driver,
            index: inner.ops.insert(T::RET_IS_FD),
            data: Some(data),
        }
    }

    pub(crate) fn submit_with_data<T>(
        this: &Rc<UnsafeCell<UringInner>>,
        data: T,
    ) -> io::Result<Op<T>>
    where
        T: OpAble,
    {
        let inner = unsafe { &mut *this.get() };
        // If the submission queue is full, flush it to the kernel
        if inner.uring.submission().is_full() {
            inner.submit()?;
        }

        // Create the operation
        let mut op = Self::new_op(data, inner, Inner::Uring(this.clone()));

        // Configure the SQE
        let data_mut = unsafe { op.data.as_mut().unwrap_unchecked() };
        let sqe = OpAble::uring_op(data_mut).user_data(op.index as _);

        {
            let mut sq = inner.uring.submission();

            // Push the new operation
            if unsafe { sq.push(&sqe).is_err() } {
                unimplemented!("when is this hit?");
            }
        }

        // Submit the new operation. At this point, the operation has been
        // pushed onto the queue and the tail pointer has been updated, so
        // the submission entry is visible to the kernel. If there is an
        // error here (probably EAGAIN), we still return the operation. A
        // future `io_uring_enter` will fully submit the event.

        // CHIHAI: We are not going to do syscall now. If we are waiting
        // for IO, we will submit on `park`.
        // let _ = inner.submit();
        Ok(op)
    }

    /// httpjet patch (#334): arm a MULTISHOT operation — one SQE that yields a
    /// stream of CQEs. The slab slot is created in the `MultiShot` lifecycle
    /// so every completion (flagged `IORING_CQE_F_MORE` until the terminal
    /// one) queues into it instead of consuming the slot.
    pub(crate) fn submit_multi_with_data<T>(
        this: &Rc<UnsafeCell<UringInner>>,
        data: T,
        owns_fds: bool,
    ) -> io::Result<crate::driver::op::MultiOp<T>>
    where
        T: OpAble,
    {
        let inner = unsafe { &mut *this.get() };
        if inner.uring.submission().is_full() {
            inner.submit()?;
        }
        let index = inner.ops.slab.insert(MaybeFdLifecycle::new_multi(owns_fds));
        let mut op = crate::driver::op::MultiOp::new(Inner::Uring(this.clone()), index, data);
        let sqe = OpAble::uring_op(op.data_mut()).user_data(index as _);
        {
            let mut sq = inner.uring.submission();
            if unsafe { sq.push(&sqe).is_err() } {
                unimplemented!("when is this hit?");
            }
        }
        Ok(op)
    }

    /// httpjet patch (#334): poll the next completion of a multishot op.
    pub(crate) fn poll_multi_op(
        this: &Rc<UnsafeCell<UringInner>>,
        index: usize,
        cx: &mut Context<'_>,
    ) -> Poll<Option<CompletionMeta>> {
        let inner = unsafe { &mut *this.get() };
        let lifecycle = unsafe { inner.ops.slab.get(index).unwrap_unchecked() };
        lifecycle.poll_multi(cx)
    }

    pub(crate) fn set_multi_buf_ring(
        this: &Rc<UnsafeCell<UringInner>>,
        index: usize,
        ring: Rc<buf_ring::ProvidedBufRing>,
    ) {
        let inner = unsafe { &mut *this.get() };
        if let Some(lifecycle) = inner.ops.slab.get(index) {
            lifecycle.set_multi_buf_ring(ring);
        }
    }

    /// httpjet patch (#334): consumer of a multishot op is going away —
    /// discard queued results (closing owned fds) and cancel the armed SQE if
    /// it has not terminated yet (its terminal CQE then frees the slot).
    pub(crate) fn drop_multi_op<T: 'static>(
        this: &Rc<UnsafeCell<UringInner>>,
        index: usize,
        data: &mut Option<T>,
    ) {
        let inner = unsafe { &mut *this.get() };
        if let Some(lifecycle) = inner.ops.slab.get(index) {
            let terminal = lifecycle.detach_multi(data);
            if !terminal {
                unsafe {
                    let cancel = opcode::AsyncCancel::new(index as u64)
                        .build()
                        .user_data(u64::MAX);
                    if inner.uring.submission().push(&cancel).is_err() {
                        let _ = inner.submit();
                        let _ = inner.uring.submission().push(&cancel);
                    }
                }
            }
        }
    }

    pub(crate) fn poll_op(
        this: &Rc<UnsafeCell<UringInner>>,
        index: usize,
        cx: &mut Context<'_>,
    ) -> Poll<CompletionMeta> {
        let inner = unsafe { &mut *this.get() };
        let lifecycle = unsafe { inner.ops.slab.get(index).unwrap_unchecked() };
        lifecycle.poll_op(cx)
    }

    #[cfg(feature = "poll-io")]
    pub(crate) fn poll_legacy_op<T: OpAble>(
        this: &Rc<UnsafeCell<Self>>,
        data: &mut T,
        cx: &mut Context<'_>,
    ) -> Poll<CompletionMeta> {
        let inner = unsafe { &mut *this.get() };
        let (direction, index) = match data.legacy_interest() {
            Some(x) => x,
            None => {
                // if there is no index provided, it means the action does not rely on fd
                // readiness. do syscall right now.
                return Poll::Ready(CompletionMeta {
                    result: OpAble::legacy_call(data),
                    flags: 0,
                });
            }
        };

        // wait io ready and do syscall
        inner
            .poll
            .poll_syscall(cx, index, direction, || OpAble::legacy_call(data))
    }

    pub(crate) fn drop_op<T: 'static>(
        this: &Rc<UnsafeCell<UringInner>>,
        index: usize,
        data: &mut Option<T>,
        _skip_cancel: bool,
    ) {
        let inner = unsafe { &mut *this.get() };
        if index == usize::MAX {
            // already finished
            return;
        }
        if let Some(lifecycle) = inner.ops.slab.get(index) {
            let _must_finished = lifecycle.drop_op(data);
            #[cfg(feature = "async-cancel")]
            if !_must_finished && !_skip_cancel {
                unsafe {
                    let cancel = opcode::AsyncCancel::new(index as u64)
                        .build()
                        .user_data(u64::MAX);

                    // Try push cancel, if failed, will submit and re-push.
                    if inner.uring.submission().push(&cancel).is_err() {
                        let _ = inner.submit();
                        let _ = inner.uring.submission().push(&cancel);
                    }
                }
            }
        }
    }

    pub(crate) unsafe fn cancel_op(this: &Rc<UnsafeCell<UringInner>>, index: usize) {
        let inner = &mut *this.get();
        let cancel = opcode::AsyncCancel::new(index as u64)
            .build()
            .user_data(u64::MAX);
        if inner.uring.submission().push(&cancel).is_err() {
            let _ = inner.submit();
            let _ = inner.uring.submission().push(&cancel);
        }
    }

    #[cfg(feature = "sync")]
    pub(crate) fn unpark(this: &Rc<UnsafeCell<UringInner>>) -> waker::UnparkHandle {
        let inner = unsafe { &*this.get() };
        let weak = std::sync::Arc::downgrade(&inner.shared_waker);
        waker::UnparkHandle(weak)
    }
}

impl AsRawFd for IoUringDriver {
    fn as_raw_fd(&self) -> RawFd {
        unsafe { (*self.inner.get()).uring.as_raw_fd() }
    }
}

impl Drop for IoUringDriver {
    fn drop(&mut self) {
        trace!("MONOIO DEBUG[IoUringDriver]: drop");

        // Deregister thread id
        #[cfg(feature = "sync")]
        {
            use crate::driver::thread::{unregister_unpark_handle, unregister_waker_sender};
            unregister_unpark_handle(self.thread_id);
            unregister_waker_sender(self.thread_id);
        }
    }
}

impl Drop for UringInner {
    fn drop(&mut self) {
        // no need to wait for completion, as the kernel will clean up the ring asynchronically.
        let _ = self.uring.submitter().submit();
        // httpjet patch: a registered file would otherwise stay open until that
        // asynchronous cleanup, so a listener's socket outlived its stopped worker.
        if self.fixed.any_registered() {
            let _ = self.uring.submitter().unregister_files();
        }
        unsafe {
            ManuallyDrop::drop(&mut self.uring);
        }
    }
}

impl Ops {
    const fn new() -> Self {
        Ops { slab: Slab::new() }
    }

    // Insert a new operation
    #[inline]
    pub(crate) fn insert(&mut self, is_fd: bool) -> usize {
        self.slab.insert(MaybeFdLifecycle::new(is_fd))
    }

    // Complete an operation
    // # Safety
    // Caller must make sure the result is valid.
    #[inline]
    unsafe fn complete(&mut self, index: usize, result: io::Result<u32>, flags: u32) {
        let lifecycle = unsafe { self.slab.get(index).unwrap_unchecked() };
        lifecycle.complete(result, flags);
    }
}

#[inline]
fn resultify(cqe: &cqueue::Entry) -> io::Result<u32> {
    let res = cqe.result();

    if res >= 0 {
        Ok(res as u32)
    } else {
        Err(io::Error::from_raw_os_error(-res))
    }
}

#[cfg(feature = "sync")]
fn wake_drain_enabled() -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("HJ_MONOIO_WAKE_DRAIN").as_deref() != Some(std::ffi::OsStr::new("0")))
}
