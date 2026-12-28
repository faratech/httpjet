//! Sparse request-local timing. Store intervals on one monotonic clock. No
//! headers, addresses, paths or other request identity belong in this type.
use crate::{Body, Response, ResponseCompletion, ResponseEnd};
use http_body_util::BodyExt;
use std::{
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Wait {
    Upstream,
    Credit,
    Socket,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Cache {
    #[default]
    None,
    Hit,
    Accepted,
    Rejected,
}

#[derive(Debug, Default, Clone, Copy)]
pub struct Times {
    pub fast: Option<Duration>,
    pub queue: Option<Duration>,
    pub admission: Option<Duration>,
    pub selected: Option<Duration>,
    pub first_data: Option<Duration>,
    pub first_write: Option<Duration>,
    pub total: Duration,
    pub upstream: Duration,
    /// An instrumented LSAPI or proxy operation was actually polled.
    pub upstream_polled: bool,
    pub credit: Duration,
    pub socket: Duration,
    pub external: Duration,
    pub overlap: Duration,
    pub cache: Cache,
    pub bridge_reason: Option<u8>,
    pub borrowed: bool,
    pub streamed: bool,
    pub len: Option<u64>,
}

struct Intervals {
    last: Instant,
    queue: Option<Instant>,
    active: [u32; 3],
    times: Times,
    done: bool,
}

impl Intervals {
    fn advance(&mut self, now: Instant) {
        let elapsed = now.saturating_duration_since(self.last);
        self.last = self.last.max(now);
        let [u, c, s] = self.active;
        let t = &mut self.times;
        if u > 0 {
            t.upstream += elapsed;
        }
        if c > 0 {
            t.credit += elapsed;
        }
        if s > 0 {
            t.socket += elapsed;
        }
        // A response can be waiting for upstream bytes and peer credit
        // simultaneously. Do not subtract either interval twice.
        let n = u32::from(u > 0) + u32::from(c > 0) + u32::from(s > 0);
        if n > 0 {
            t.external += elapsed;
        }
        if n > 1 {
            t.overlap += elapsed;
        }
    }
    fn change(&mut self, wait: Wait, enter: bool, now: Instant) {
        if self.done {
            return;
        }
        self.advance(now);
        let [u, c, s] = &mut self.active;
        let count = match wait {
            Wait::Upstream => u,
            Wait::Credit => c,
            Wait::Socket => s,
        };
        *count = if enter {
            count.saturating_add(1)
        } else {
            count.saturating_sub(1)
        };
    }
}

struct Inner {
    start: Instant,
    state: Mutex<Intervals>,
    publish: Box<dyn Fn(ResponseEnd, Times) + Send + Sync>,
}
impl Inner {
    fn finish(&self, end: ResponseEnd, write: Option<Instant>) {
        let times = {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            if state.done {
                return;
            }
            let now = Instant::now();
            state.advance(now);
            state.done = true;
            state.times.total = now.saturating_duration_since(self.start);
            state.times.first_write = write.map(|t| t.saturating_duration_since(self.start));
            state.times
        };
        (self.publish)(end, times);
    }
}
impl Drop for Inner {
    fn drop(&mut self) {
        self.finish(ResponseEnd::Cancelled, None);
    }
}

/// The only allocation is made on selection. Drop of a request before a
/// response exists and cancellation during transport both terminate the sample.
#[derive(Clone)]
pub struct Trace(Arc<Inner>);

tokio::task_local! {
    static ACTIVE: Option<Trace>;
}

// Store and pin the wrapped future exactly once. In particular, large
// pipeline and codec futures must not double in size for an optional clock.
pin_project_lite::pin_project! {
    struct Observe<F> {
        #[pin]
        future:F,
        trace:Option<Trace>,
        why:Wait,
        pending:Option<Waiting>,
    }
}
impl<F: Future> Future for Observe<F> {
    type Output = F::Output;
    fn poll(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Self::Output> {
        let this = self.project();
        let Some(trace) = this.trace.as_ref() else {
            return this.future.poll(cx);
        };
        // An immediately ready answer can have zero pending time. Merely
        // constructing a future that gets cancelled does not count as a call.
        if *this.why == Wait::Upstream && this.pending.is_none() {
            trace.event(|s, _| s.times.upstream_polled = true);
        }
        drop(this.pending.take());
        let result = this.future.poll(cx);
        if result.is_pending() {
            *this.pending = Some(trace.waiting(*this.why));
        }
        result
    }
}

impl Trace {
    pub fn new(
        start: Instant,
        publish: impl Fn(ResponseEnd, Times) + Send + Sync + 'static,
    ) -> Self {
        Self(Arc::new(Inner {
            start,
            publish: Box::new(publish),
            state: Mutex::new(Intervals {
                last: start,
                queue: None,
                active: [0; 3],
                times: Times::default(),
                done: false,
            }),
        }))
    }
    pub fn current() -> Option<Self> {
        ACTIVE.try_with(Clone::clone).ok().flatten()
    }
    pub fn with_current(f: impl FnOnce(&Self)) {
        let _ = ACTIVE.try_with(|v| {
            if let Some(trace) = v {
                f(trace)
            }
        });
    }
    pub fn scope<F: Future>(trace: Option<Self>, future: F) -> impl Future<Output = F::Output> {
        ACTIVE.scope(trace, future)
    }
    /// Exclude time spent polling the future itself. A pending interval
    /// includes the delay in scheduling its next poll.
    pub fn pending<F: Future>(
        trace: Option<&Self>,
        why: Wait,
        future: F,
    ) -> impl Future<Output = F::Output> + use<F> {
        Observe {
            trace: trace.cloned(),
            future,
            why,
            pending: None,
        }
    }
    pub fn upstream<F: Future>(future: F) -> impl Future<Output = F::Output> {
        Observe {
            trace: Self::current(),
            future,
            why: Wait::Upstream,
            pending: None,
        }
    }
    fn event(&self, f: impl FnOnce(&mut Intervals, Instant)) {
        let mut state = self.0.state.lock().unwrap_or_else(|e| e.into_inner());
        if !state.done {
            f(&mut state, Instant::now());
        }
    }
    pub fn classify(&self, cache: Cache) {
        self.event(|s, _| s.times.cache = cache);
    }
    /// Transport credit is level-triggered, unlike nested upstream waits.
    pub fn credit(&self, blocked: bool) {
        self.event(|s, now| {
            s.advance(now);
            s.active[1] = u32::from(blocked);
        });
    }
    pub fn bridge_reason(&self, reason: u8) {
        self.event(|s, _| s.times.bridge_reason = Some(reason));
    }
    /// The on-core path has decided: it answers, sends the request to PHP itself, or hands
    /// it over. The first call counts, so the time PHP takes is never part of the probe.
    pub fn probed(&self) {
        self.event(|s, now| {
            s.times
                .fast
                .get_or_insert(now.saturating_duration_since(self.0.start));
        });
    }
    pub fn enqueued(&self) {
        self.event(|s, now| s.queue = Some(now));
    }
    pub fn admitted(&self) {
        self.event(|s, now| s.times.admission = s.queue.map(|t| now.saturating_duration_since(t)));
    }
    pub fn dequeued(&self) {
        self.event(|s, now| s.times.queue = s.queue.map(|t| now.saturating_duration_since(t)));
    }
    pub fn data_ready(&self) {
        self.event(|s, now| {
            s.times
                .first_data
                .get_or_insert(now.saturating_duration_since(self.0.start));
        });
    }
    pub fn ready(&self, len: Option<u64>, streamed: bool, borrowed: bool) {
        self.event(|s, now| {
            let d = now.saturating_duration_since(self.0.start);
            s.times.selected = Some(d);
            s.times.len = len;
            s.times.streamed = streamed;
            s.times.borrowed = borrowed;
            if borrowed {
                s.times.cache = Cache::Hit;
                s.times.fast = Some(d);
            }
            if !streamed && len.is_some_and(|l| l > 0) {
                s.times.first_data = Some(d);
            }
        });
    }
    pub fn start_wait(&self, why: Wait) {
        self.event(|s, at| s.change(why, true, at));
    }
    pub fn stop_wait(&self, why: Wait) {
        self.event(|s, at| s.change(why, false, at));
    }
    pub fn waiting(&self, why: Wait) -> Waiting {
        self.start_wait(why);
        Waiting(self.clone(), why)
    }
    pub fn completion(&self) -> ResponseCompletion {
        ResponseCompletion::traced(self.clone())
    }
    pub fn finish(&self, end: ResponseEnd, write: Option<Instant>) {
        self.0.finish(end, write);
    }
    pub fn attach(&self, r: &mut Response) {
        let streamed = matches!(r.body(), Body::Stream(_))
            || matches!(r.body(),Body::File(f) if f.cached.is_none());
        self.ready(r.body().content_length(), streamed, false);
        if matches!(r.body(), Body::Stream(_))
            && let Body::Stream(inner) = std::mem::replace(r.body_mut(), Body::Empty)
        {
            *r.body_mut() = Body::Stream(
                ObservedBody {
                    inner,
                    trace: self.clone(),
                    wait: None,
                    origin: false,
                    first: true,
                }
                .boxed(),
            );
        }
        self.completion().attach(r.extensions_mut());
    }

    /// Attach only to the actual upstream stream before transforms. Time
    /// pending polls, never time the application's entire consumption period.
    pub fn upstream_stream(&self, r: &mut Response) {
        if matches!(r.body(), Body::Stream(_))
            && let Body::Stream(inner) = std::mem::replace(r.body_mut(), Body::Empty)
        {
            *r.body_mut() = Body::Stream(
                ObservedBody {
                    inner,
                    trace: self.clone(),
                    wait: None,
                    origin: true,
                    first: false,
                }
                .boxed(),
            );
        }
    }
}

pub struct Waiting(Trace, Wait);

/// Correlated path timing only. Read once for the whole process. Keep the
/// ordinary 1/256 rate unless both sides of a live comparison opt into 1/32.
pub fn path_sample_stride() -> u32 {
    static STRIDE: std::sync::LazyLock<u32> = std::sync::LazyLock::new(|| {
        if std::env::var("HJ_DENSE_PATH_TIMING").as_deref() == Ok("1") {
            32
        } else {
            256
        }
    });
    *STRIDE
}

#[inline]
fn next_sample(offset: u32, stride: u32) -> u32 {
    // 157 modulo 32 is 29. Even the denser mode still leaves more
    // than a complete 16-request transport batch between samples.
    let mask = stride - 1;
    let next = (offset + 157) & mask;
    (next << 16) | (mask + next - (offset & mask))
}

/// Select once per logical request, including inline replays. Vary the
/// position within each block so periodic workloads are not sampled in phase.
#[inline]
fn choose(advance: bool) -> bool {
    // High bits are the offset within a block. Low bits count
    // down, so an unsampled probe needs only a load, a test and a decrement.
    // Both modes start at request 128 per thread. Read the process setting
    // only on a committed sample, never on the ordinary unsampled path.
    thread_local! { static NEXT: std::cell::Cell<u32> = const { std::cell::Cell::new((127<<16)|127) }; }
    NEXT.with(|s| {
        let n = s.get();
        let selected = n & 0xffff == 0;
        if advance {
            if selected {
                s.set(next_sample(n >> 16, path_sample_stride()));
            } else {
                s.set(n - 1);
            }
        }
        selected
    })
}

#[inline]
pub fn selected() -> bool {
    choose(true)
}

/// Start only if this synchronous probe will be sampled. Commit the
/// selection on a hit. A declined probe leaves the decision for dispatch.
#[inline]
pub fn probe_start() -> Option<Instant> {
    choose(false).then(Instant::now)
}

pin_project_lite::pin_project! {
    struct ObservedWrites<'a,F>{
        #[pin]
        write:F,
        traces:&'a [Trace],
        waiting:bool,
    }
    impl<'a,F> PinnedDrop for ObservedWrites<'a,F>{
        fn drop(this: Pin<&mut Self>) {
            if this.waiting {
                for trace in this.traces {trace.stop_wait(Wait::Socket);}
            }
        }
    }
}
impl<F: Future> Future for ObservedWrites<'_, F> {
    type Output = F::Output;
    fn poll(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Self::Output> {
        let this = self.project();
        if *this.waiting {
            *this.waiting = false;
            for trace in *this.traces {
                trace.stop_wait(Wait::Socket);
            }
        }
        let result = this.write.poll(cx);
        if result.is_pending() {
            *this.waiting = true;
            for trace in *this.traces {
                trace.start_wait(Wait::Socket);
            }
        }
        result
    }
}
pub fn pending_writes<F: Future>(traces: &[Trace], write: F) -> impl Future<Output = F::Output> {
    ObservedWrites {
        write,
        traces,
        waiting: false,
    }
}
impl Drop for Waiting {
    fn drop(&mut self) {
        self.0.stop_wait(self.1);
    }
}

struct ObservedBody {
    inner: crate::StreamBody,
    trace: Trace,
    wait: Option<Waiting>,
    origin: bool,
    first: bool,
}
impl http_body::Body for ObservedBody {
    type Data = bytes::Bytes;
    type Error = crate::BoxError;
    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<http_body::Frame<bytes::Bytes>, Self::Error>>> {
        self.wait = None;
        let result = std::pin::Pin::new(&mut self.inner).poll_frame(cx);
        if result.is_pending() {
            if self.origin && self.wait.is_none() {
                self.wait = Some(self.trace.waiting(Wait::Upstream));
            }
        } else {
            if self.first
                && matches!(&result, std::task::Poll::Ready(Some(Ok(frame))) if frame.data_ref().is_some_and(|b|!b.is_empty()))
            {
                self.trace.data_ready();
                self.first = false;
            }
        }
        result
    }
    fn size_hint(&self) -> http_body::SizeHint {
        self.inner.size_hint()
    }
    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn identify_even_a_ready_upstream_without_counting_an_unpolled_call() {
        let trace = Trace::new(Instant::now(), |_, _| {});
        Trace::scope(Some(trace.clone()), async {
            drop(Trace::upstream(std::future::ready(())));
            Trace::pending(Some(&trace), Wait::Socket, std::future::ready(())).await;
            assert!(!trace.0.state.lock().unwrap().times.upstream_polled);
            Trace::upstream(std::future::ready(())).await;
            let times = trace.0.state.lock().unwrap().times;
            assert!(times.upstream_polled);
            assert_eq!(times.upstream, Duration::ZERO);
        })
        .await;
    }

    #[test]
    fn the_probe_ends_at_its_first_mark() {
        let trace = Trace::new(Instant::now() - Duration::from_millis(1), |_, _| {});
        let fast = || trace.0.state.lock().unwrap().times.fast;
        assert_eq!(fast(), None);
        trace.probed();
        let first = fast();
        assert!(first >= Some(Duration::from_millis(1)));
        std::thread::sleep(Duration::from_millis(2));
        trace.probed();
        assert_eq!(fast(), first);
    }

    #[test]
    fn observers_do_not_duplicate_large_futures() {
        let payload = [0u8; 32768];
        let work = async move { std::hint::black_box(payload) };
        let original = std::mem::size_of_val(&work);
        let traced = Trace::scope(None, Trace::upstream(work));
        assert!(std::mem::size_of_val(&traced) < original + 256);
    }
    #[test]
    fn one_sample_at_each_possible_offset_per_cycle() {
        for stride in [32, 256] {
            let mut offsets = std::collections::HashSet::new();
            let mut pos = 127;
            let mut offset = pos;
            for _ in 0..stride {
                assert!(offsets.insert(pos % stride));
                let n = next_sample(offset, stride);
                offset = n >> 16;
                let gap = (n & 0xffff) + 1;
                assert!(gap >= 16);
                let next = pos + gap;
                assert_eq!(next / stride, pos / stride + 1);
                assert_eq!(next % stride, offset);
                pos = next;
            }
            assert_eq!(offsets.len(), stride as usize);
        }
    }

    #[tokio::test]
    async fn batched_socket_waits_unwind_on_cancel() {
        let traces = [
            Trace::new(Instant::now(), |_, _| {}),
            Trace::new(Instant::now(), |_, _| {}),
        ];
        {
            let mut pending = std::pin::pin!(pending_writes(&traces, std::future::pending::<()>()));
            std::future::poll_fn(|cx| {
                assert!(pending.as_mut().poll(cx).is_pending());
                assert!(pending.as_mut().poll(cx).is_pending());
                std::task::Poll::Ready(())
            })
            .await;
            for trace in &traces {
                assert_eq!(trace.0.state.lock().unwrap().active, [0, 0, 1]);
            }
        }
        for trace in &traces {
            assert_eq!(trace.0.state.lock().unwrap().active, [0; 3]);
        }
    }
    #[test]
    fn sampling_is_predictable_only_until_dispatch_and_covers_batches() {
        let mut prev = None;
        let mut count = 0;
        for i in 0..256 * 1024 {
            let wanted = probe_start().is_some();
            assert_eq!(wanted, probe_start().is_some());
            assert_eq!(wanted, selected());
            if wanted {
                assert!(prev.is_none_or(|last| i - last >= 16));
                prev = Some(i);
                count += 1;
            }
        }
        let stride = path_sample_stride();
        assert_eq!(count, 256 * 1024 / stride - 127 / stride);
    }
    #[tokio::test]
    async fn nested_socket_intervals_close_on_cancellation() {
        let records = Arc::new(Mutex::new(Vec::new()));
        let out = records.clone();
        let t = Trace::new(Instant::now(), move |_, v| out.lock().unwrap().push(v));
        {
            let mut work = std::pin::pin!(Trace::pending(
                Some(&t),
                Wait::Socket,
                std::future::pending::<()>()
            ));
            std::future::poll_fn(|cx| {
                assert!(work.as_mut().poll(cx).is_pending());
                std::task::Poll::Ready(())
            })
            .await;
            assert_eq!(t.0.state.lock().unwrap().active, [0, 0, 1]);
        }
        assert_eq!(t.0.state.lock().unwrap().active, [0; 3]);
        t.finish(ResponseEnd::Cancelled, None);
        let records = records.lock().unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].socket, records[0].external);
        assert!(records[0].total >= records[0].socket);
    }
    #[test]
    fn overlapping_waits_count_the_union_and_nested_waits_do_not_overcount() {
        let now = Instant::now();
        let mut state = Intervals {
            last: now,
            queue: None,
            active: [0; 3],
            times: Times::default(),
            done: false,
        };
        for (ms, kind, enter) in [
            (1, Wait::Upstream, true),
            (2, Wait::Upstream, true),
            (3, Wait::Credit, true),
            (4, Wait::Socket, true),
            (5, Wait::Upstream, false),
            (6, Wait::Upstream, false),
            (7, Wait::Credit, false),
            (10, Wait::Socket, false),
        ] {
            state.change(kind, enter, now + Duration::from_millis(ms));
        }
        let s = state.times;
        assert_eq!(s.upstream.as_millis(), 5);
        assert_eq!(s.credit.as_millis(), 4);
        assert_eq!(s.socket.as_millis(), 6);
        assert_eq!(s.overlap.as_millis(), 4);
        assert_eq!(s.external.as_millis(), 9);
    }
    #[tokio::test]
    async fn scoped_cancel_and_transport_completion_each_publish_once() {
        let records = Arc::new(Mutex::new(Vec::new()));
        for finish in [true, false] {
            let out = records.clone();
            let t = Trace::new(Instant::now(), move |e, v| out.lock().unwrap().push((e, v)));
            let mut r = http::Response::new(Body::Full(bytes::Bytes::from_static(b"ok")));
            Trace::scope(Some(t.clone()), async {
                tokio::task::yield_now().await;
                Trace::current().unwrap().classify(Cache::Hit);
            })
            .await;
            assert!(Trace::current().is_none());
            t.attach(&mut r);
            ResponseCompletion::new(|_| {}).attach(r.extensions_mut());
            let c = r.extensions_mut().remove::<ResponseCompletion>().unwrap();
            assert!(c.trace().is_some());
            if finish {
                c.mark_written();
                c.finish(ResponseEnd::Complete);
            }
        }
        let got = records.lock().unwrap();
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].0, ResponseEnd::Complete);
        assert_eq!(got[0].1.cache, Cache::Hit);
        assert!(got[0].1.first_write.is_some());
        assert_eq!(got[1].0, ResponseEnd::Cancelled);
    }
}
