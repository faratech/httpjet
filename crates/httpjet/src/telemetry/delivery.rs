//! Correlated timing samples of materialized responses and borrowed replays, and the
//! errors passed through from an upstream. QUIC completion means local transport
//! acceptance.
use super::*;
use hj_core::{Proto, Response, ResponseCompletion, ResponseEnd};
use std::fmt::Write as _;
use std::sync::Arc;
use std::time::Instant;

// Keep every historical boundary. Extra sub-millisecond cutoffs let an
// operator distinguish movement near a 1 ms target without interpolating.
const DELIVERY_US: [u64; 31] = [
    1, 2, 4, 8, 16, 32, 64, 100, 128, 200, 256, 350, 500, 512, 625, 750, 1_000, 1_024, 2_048,
    4_096, 8_192, 16_384, 32_768, 65_536, 131_072, 262_144, 524_288, 1_048_576, 2_097_152,
    4_194_304, 8_388_608,
];
const BINS: usize = DELIVERY_US.len() + 1;

#[derive(Default)]
struct Distribution {
    bins: [AtomicU64; BINS],
    nanos: AtomicU64,
}

impl Distribution {
    fn observe(&self, elapsed: Duration) {
        let ns = elapsed.as_nanos().min(u64::MAX as u128) as u64;
        let us = ns.div_ceil(1000);
        let bin = DELIVERY_US.partition_point(|&ceiling| ceiling < us);
        if let Some(bucket) = self.bins.get(bin) {
            bucket.fetch_add(1, Relaxed);
            self.nanos.fetch_add(ns, Relaxed);
        }
    }

    fn render(&self, out: &mut String, name: &str, proto: &str) {
        let mut total = 0;
        for (index, n) in self.bins.iter().enumerate() {
            total += n.load(Relaxed);
            if let Some(&us) = DELIVERY_US.get(index) {
                let le = us as f64 / 1e6;
                let _ = writeln!(
                    out,
                    "{name}_bucket{{proto=\"{proto}\",le=\"{le}\"}} {total}"
                );
            } else {
                let _ = writeln!(
                    out,
                    "{name}_bucket{{proto=\"{proto}\",le=\"+Inf\"}} {total}"
                );
            }
        }
        let _ = writeln!(
            out,
            "{name}_sum{{proto=\"{proto}\"}} {:.9}\n{name}_count{{proto=\"{proto}\"}} {total}",
            self.nanos.load(Relaxed) as f64 / 1e9
        );
    }
}

#[derive(Default)]
struct ErrorCounts {
    server_errors: AtomicU64,
    unavailable: AtomicU64,
}

#[derive(Default)]
pub(super) struct Delivery {
    paths: Box<[PathStats; 3]>,
    lsapi: ErrorCounts,
    proxy: ErrorCounts,
}

impl Delivery {
    #[cold]
    fn upstream_error(&self, response: &Response) {
        use hj_core::handler::UpstreamServerError;
        let status = response.status();
        let counts = match response.extensions().get::<UpstreamServerError>() {
            Some(UpstreamServerError::Lsapi(s)) if *s == status => &self.lsapi,
            Some(UpstreamServerError::Proxy(s)) if *s == status => &self.proxy,
            _ => return,
        };
        counts.server_errors.fetch_add(1, Relaxed);
        if status == http::StatusCode::SERVICE_UNAVAILABLE {
            counts.unavailable.fetch_add(1, Relaxed);
        }
    }
}

#[derive(Default)]
pub(crate) struct SplitEncodings {
    pub(crate) replay: AtomicU64,
    pub(crate) on_core: AtomicU64,
    pub(crate) dispatch: AtomicU64,
}

#[inline]
fn by_protocol<T>(items: &[T; 3], proto: Proto) -> &T {
    let [h1, h2, h3] = items;
    match proto {
        Proto::Http1 | Proto::Http10 => h1,
        Proto::Http2 => h2,
        Proto::Http3 => h3,
    }
}

impl Telemetry {
    #[inline]
    pub(crate) fn note_upstream_error(&self, response: &Response) {
        if response.status().is_server_error() {
            self.delivery.upstream_error(response);
        }
    }

    pub(crate) fn split_encodings(&self, proto: Proto) -> &SplitEncodings {
        by_protocol(&self.shard().split_encodings, proto)
    }

    pub(super) fn render_delivery(&self, out: &mut String) {
        self.render_paths(out);
        let lsapi = &self.delivery.lsapi;
        let proxy = &self.delivery.proxy;
        for (class, a, b) in [
            ("5xx", &lsapi.server_errors, &proxy.server_errors),
            ("503", &lsapi.unavailable, &proxy.unavailable),
        ] {
            let name = format!("httpjet_upstream_{class}_total");
            let _ = writeln!(
                out,
                "# HELP {name} Selected {class} responses carrying the same upstream status.\n# TYPE {name} counter"
            );
            let _ = writeln!(out, "{name}{{source=\"lsapi\"}} {}", a.load(Relaxed));
            let _ = writeln!(out, "{name}{{source=\"proxy\"}} {}", b.load(Relaxed));
        }
        const PROTO: [(Proto, &str); 3] = [
            (Proto::Http1, "h1"),
            (Proto::Http2, "h2"),
            (Proto::Http3, "h3"),
        ];
        out.push_str("# HELP httpjet_split_accept_encoding_total Requests with multiple valid Accept-Encoding fields by handling path.\n# TYPE httpjet_split_accept_encoding_total counter\n");
        for (proto, label) in PROTO {
            let (mut replay, mut on_core, mut dispatch) = (0, 0, 0);
            for shard in self.shards.iter() {
                let counts = by_protocol(&shard.0.split_encodings, proto);
                replay += counts.replay.load(Relaxed);
                on_core += counts.on_core.load(Relaxed);
                dispatch += counts.dispatch.load(Relaxed);
            }
            for (path, count) in [
                ("replay", replay),
                ("on_core", on_core),
                ("dispatch", dispatch),
            ] {
                let _ = writeln!(
                    out,
                    "httpjet_split_accept_encoding_total{{proto=\"{label}\",path=\"{path}\"}} {count}"
                );
            }
        }
    }
}

use crate::pipeline::fast_bridge::FastBridge;
use hj_core::timing::{Cache, Times, Trace};

const STEPS: [&str; 16] = [
    "fast_probe",
    "admission",
    "queue",
    "handler",
    "ready",
    "first_data",
    "first_write",
    "elapsed",
    "upstream",
    "credit",
    "socket",
    "overlap",
    "external",
    "local",
    "dynamic_elapsed",
    "dynamic_local",
];
const CATEGORIES: [&str; 12] = [
    "direct",
    "borrowed",
    "bridged",
    "cache_hit",
    "fill_accepted",
    "fill_rejected",
    "stream",
    "buffered",
    "unknown_size",
    "small",
    "medium",
    "large",
];

#[derive(Default)]
struct Group {
    total: AtomicU64,
    slow: AtomicU64,
    local_ns: AtomicU64,
}

impl Group {
    fn observe(&self, local: Duration, slow: bool) {
        self.total.fetch_add(1, Relaxed);
        if slow {
            self.slow.fetch_add(1, Relaxed);
        }
        self.local_ns
            .fetch_add(local.as_nanos().min(u64::MAX as u128) as u64, Relaxed);
    }
    fn render(&self, out: &mut String, proto: &str, dim: &str, value: &str) {
        for (name, n) in [
            ("samples_total", &self.total),
            ("over_budget_total", &self.slow),
            ("local_nanoseconds_total", &self.local_ns),
        ] {
            let _ = writeln!(
                out,
                "httpjet_path_{name}{{proto=\"{proto}\",dimension=\"{dim}\",value=\"{value}\"}} {}",
                n.load(Relaxed)
            );
        }
    }
}

// Disjoint bands (lower, next lower] aligned with the elapsed histogram.
// Sums come from the SAME completions. Subtracting p99s of independent
// histograms cannot tell which wait a slow request actually experienced.
pub(crate) const TAIL_LOWER_US: [u64; 4] = [32_768, 65_536, 131_072, 262_144];
pub(crate) const TAIL_STEPS: [&str; 9] = [
    "elapsed",
    "upstream",
    "credit",
    "socket",
    "overlap",
    "external",
    "queue",
    "first_write",
    "after_first_write",
];

#[derive(Default)]
struct TailBand {
    samples: AtomicU64,
    written: AtomicU64,
    nanos: [AtomicU64; TAIL_STEPS.len()],
}

impl TailBand {
    fn observe(&self, t: &Times) {
        // The three pending intervals can overlap. Only external is their
        // union. Missing first-write marks contribute to neither write sum.
        let write = t.first_write.filter(|&w| w <= t.total);
        if write.is_some() {
            self.written.fetch_add(1, Relaxed);
        }
        let spans = [
            t.total,
            t.upstream,
            t.credit,
            t.socket,
            t.overlap,
            t.external,
            t.queue.unwrap_or_default(),
            write.unwrap_or_default(),
            write.map_or(Duration::ZERO, |w| t.total - w),
        ];
        for (sum, span) in self.nanos.iter().zip(spans) {
            if !span.is_zero() {
                sum.fetch_add(span.as_nanos().min(u64::MAX as u128) as u64, Relaxed);
            }
        }
        self.samples.fetch_add(1, Relaxed);
    }

    fn render(&self, out: &mut String, proto: &str, lower_us: u64) {
        for (suffix, n) in [("samples", &self.samples), ("written", &self.written)] {
            let _ = writeln!(
                out,
                "httpjet_path_tail_{suffix}_total{{proto=\"{proto}\",lower_us=\"{lower_us}\"}} {}",
                n.load(Relaxed)
            );
        }
        for (stage, n) in TAIL_STEPS.iter().zip(&self.nanos) {
            let _ = writeln!(
                out,
                "httpjet_path_tail_nanoseconds_total{{proto=\"{proto}\",lower_us=\"{lower_us}\",stage=\"{stage}\"}} {}",
                n.load(Relaxed)
            );
        }
    }
}

struct PathStats {
    stages: [Distribution; STEPS.len()],
    tail: [TailBand; TAIL_LOWER_US.len()],
    groups: [Group; CATEGORIES.len()],
    reasons: [Group; FastBridge::ALL.len()],
    failed: [AtomicU64; 2],
}
impl Default for PathStats {
    fn default() -> Self {
        Self {
            stages: std::array::from_fn(|_| Distribution::default()),
            tail: Default::default(),
            groups: std::array::from_fn(|_| Group::default()),
            reasons: std::array::from_fn(|_| Group::default()),
            failed: Default::default(),
        }
    }
}

impl PathStats {
    fn record(&self, end: ResponseEnd, t: Times) {
        if end != ResponseEnd::Complete {
            let [error, cancelled] = &self.failed;
            (if end == ResponseEnd::Error {
                error
            } else {
                cancelled
            })
            .fetch_add(1, Relaxed);
            return;
        }
        let local = t.total.saturating_sub(t.external);
        if t.total > Duration::from_micros(TAIL_LOWER_US[0]) {
            let index =
                TAIL_LOWER_US.partition_point(|&edge| t.total > Duration::from_micros(edge));
            if let Some(band) = self.tail.get(index - 1) {
                band.observe(&t);
            }
        }
        let handler = t.selected.map(|ready| {
            ready
                .saturating_sub(t.fast.unwrap_or_default())
                .saturating_sub(t.queue.unwrap_or_default())
        });
        let elapsed = [
            t.fast,
            t.admission,
            t.queue,
            handler,
            t.selected,
            t.first_data,
            t.first_write,
            Some(t.total),
            Some(t.upstream),
            Some(t.credit),
            Some(t.socket),
            Some(t.overlap),
            Some(t.external),
            Some(local),
            t.upstream_polled.then_some(t.total),
            t.upstream_polled.then_some(local),
        ];
        for (hist, duration) in self.stages.iter().zip(elapsed) {
            if let Some(v) = duration {
                hist.observe(v);
            }
        }
        let slow = t.total > Duration::from_millis(1);
        let [
            direct,
            borrowed,
            bridged,
            hit,
            admit,
            reject,
            stream,
            buffered,
            unknown,
            small,
            medium,
            large,
        ] = &self.groups;
        let path = if t.borrowed {
            borrowed
        } else if t.queue.is_some() {
            bridged
        } else {
            direct
        };
        let shape = if t.streamed { stream } else { buffered };
        let size = match t.len {
            None => unknown,
            Some(0..=4096) => small,
            Some(4097..=65536) => medium,
            Some(_) => large,
        };
        for group in [path, shape, size] {
            group.observe(local, slow);
        }
        match t.cache {
            Cache::Hit => hit.observe(local, slow),
            Cache::Accepted => admit.observe(local, slow),
            Cache::Rejected => reject.observe(local, slow),
            Cache::None => {}
        }
        if let Some(reason) = t
            .bridge_reason
            .and_then(|r| self.reasons.get(usize::from(r)))
        {
            reason.observe(local, slow);
        }
    }
}

impl Telemetry {
    #[inline]
    pub(crate) fn start_path(self: &Arc<Self>, proto: Proto) -> Option<Trace> {
        if hj_core::timing::selected() {
            Some(self.new_path(proto, Instant::now()))
        } else {
            None
        }
    }
    #[cold]
    fn new_path(self: &Arc<Self>, proto: Proto, start: Instant) -> Trace {
        let metrics = self.clone();
        Trace::new(start, move |end, t| {
            by_protocol(&metrics.delivery.paths, proto).record(end, t)
        })
    }
    pub(crate) fn replay_path(
        self: &Arc<Self>,
        proto: Proto,
        start: Instant,
        len: u64,
    ) -> ResponseCompletion {
        let s = self.new_path(proto, start);
        s.ready(Some(len), false, true);
        s.completion()
    }
    #[inline]
    pub(crate) fn borrowed_path(
        self: &Arc<Self>,
        proto: Proto,
        start: Option<Instant>,
        len: usize,
    ) -> Option<ResponseCompletion> {
        if !hj_core::timing::selected() {
            return None;
        }
        Some(self.replay_path(proto, start.unwrap_or_else(Instant::now), len as u64))
    }
    fn render_paths(&self, out: &mut String) {
        let stride = hj_core::timing::path_sample_stride();
        let _ = writeln!(
            out,
            "# HELP httpjet_path_sample_stride Requests per correlated path sample after startup.\n# TYPE httpjet_path_sample_stride gauge\nhttpjet_path_sample_stride {stride}"
        );
        let protos = [
            ("h1", Proto::Http1),
            ("h2", Proto::Http2),
            ("h3", Proto::Http3),
        ];
        for (index, step) in STEPS.iter().enumerate() {
            let name = format!("httpjet_path_{step}_seconds");
            let _ = writeln!(
                out,
                "# HELP {name} Correlated HTTPJet {step} time on completed requests, sampled 1 in {stride}.\n# TYPE {name} histogram"
            );
            for (label, proto) in protos {
                if let Some(d) = by_protocol(&self.delivery.paths, proto).stages.get(index) {
                    d.render(out, &name, label);
                }
            }
        }
        for (name, help) in [
            ("samples_total", "Completed samples by bounded dimension."),
            ("over_budget_total", "Samples over 1 ms wall time."),
            (
                "local_nanoseconds_total",
                "Elapsed time excluding observed wait intervals.",
            ),
            ("aborted_total", "Sampled requests ended before completion."),
            (
                "tail_samples_total",
                "Completed samples in disjoint (lower_us, next lower_us] elapsed bands, last band open ended.",
            ),
            (
                "tail_written_total",
                "Tail samples with a first write timestamp.",
            ),
            (
                "tail_nanoseconds_total",
                "Observed stage duration in each elapsed band. Waits can overlap. Write stages use written samples only.",
            ),
        ] {
            let _ = writeln!(
                out,
                "# HELP httpjet_path_{name} {help}\n# TYPE httpjet_path_{name} counter"
            );
        }
        for (label, proto) in protos {
            let data = by_protocol(&self.delivery.paths, proto);
            for (lower, band) in TAIL_LOWER_US.into_iter().zip(&data.tail) {
                band.render(out, label, lower);
            }
            for (group, name) in data.groups.iter().zip(CATEGORIES) {
                let dim = match name {
                    "borrowed" | "direct" | "bridged" => "route",
                    "stream" | "buffered" => "body",
                    "cache_hit" | "fill_accepted" | "fill_rejected" => "cache",
                    _ => "size",
                };
                group.render(out, label, dim, name);
            }
            for (group, reason) in data.reasons.iter().zip(FastBridge::ALL) {
                group.render(out, label, "bridge", reason.label());
            }
            for (val, why) in data.failed.iter().zip(["error", "cancelled"]) {
                let _ = writeln!(
                    out,
                    "httpjet_path_aborted_total{{proto=\"{label}\",reason=\"{why}\"}} {}",
                    val.load(Relaxed)
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hj_core::Body;
    #[test]
    fn protocol_counters_and_bucket_edges_stay_distinct() {
        let items = [10, 20, 30];
        assert_eq!(*by_protocol(&items, Proto::Http10), 10);
        assert_eq!(*by_protocol(&items, Proto::Http1), 10);
        assert_eq!(*by_protocol(&items, Proto::Http2), 20);
        assert_eq!(*by_protocol(&items, Proto::Http3), 30);

        let distribution = Distribution::default();
        distribution.observe(Duration::ZERO);
        distribution.observe(Duration::from_micros(1));
        distribution.observe(Duration::from_nanos(1001));
        distribution.observe(Duration::from_secs(3600));
        let mut out = String::new();
        distribution.render(&mut out, "example", "h3");
        for line in [
            "example_bucket{proto=\"h3\",le=\"0.000001\"} 2",
            "example_bucket{proto=\"h3\",le=\"0.000002\"} 3",
            "example_bucket{proto=\"h3\",le=\"+Inf\"} 4",
            "example_count{proto=\"h3\"} 4",
        ] {
            assert!(out.lines().any(|value| value == line), "{line}");
        }
    }

    #[test]
    fn delivery_histogram_preserves_previous_bounds_and_counts_one_ms_exactly() {
        assert!(DELIVERY_US.windows(2).all(|pair| pair[0] < pair[1]));
        for power in 0..24 {
            assert!(DELIVERY_US.contains(&(1 << power)));
        }
        let d = Distribution::default();
        for ns in [
            499_999, 500_000, 500_001, 750_000, 999_999, 1_000_000, 1_000_001,
        ] {
            d.observe(Duration::from_nanos(ns));
        }
        let mut text = String::new();
        d.render(&mut text, "latency", "h2");
        for (bound, count) in [
            ("0.0005", 2),
            ("0.000512", 3),
            ("0.00075", 4),
            ("0.001", 6),
            ("0.001024", 7),
            ("+Inf", 7),
        ] {
            let expected = format!("latency_bucket{{proto=\"h2\",le=\"{bound}\"}} {count}");
            assert!(text.lines().any(|line| line == expected));
        }
    }

    #[test]
    fn unchanged_upstream_errors_are_counted_without_sampling_or_guessing() {
        use hj_core::handler::UpstreamServerError::{Lsapi, Proxy};
        use http::StatusCode;
        let telemetry = Telemetry::default();
        for (status, source) in [
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Some(Lsapi(StatusCode::SERVICE_UNAVAILABLE)),
            ),
            (
                StatusCode::BAD_GATEWAY,
                Some(Proxy(StatusCode::BAD_GATEWAY)),
            ),
            (StatusCode::SERVICE_UNAVAILABLE, None),
            (
                StatusCode::SERVICE_UNAVAILABLE,
                Some(Proxy(StatusCode::BAD_GATEWAY)),
            ),
            (StatusCode::OK, Some(Lsapi(StatusCode::SERVICE_UNAVAILABLE))),
        ] {
            let mut r = Response::new(Body::Empty);
            *r.status_mut() = status;
            if let Some(source) = source {
                source.attach(r.extensions_mut());
            }
            telemetry.note_upstream_error(&r);
        }
        let mut out = String::new();
        telemetry.render_into(&mut out);
        for (kind, origin, n) in [
            ("5xx", "lsapi", 1),
            ("503", "lsapi", 1),
            ("5xx", "proxy", 1),
            ("503", "proxy", 0),
        ] {
            assert!(out.contains(&format!(
                "httpjet_upstream_{kind}_total{{source=\"{origin}\"}} {n}\n"
            )));
        }
    }

    #[test]
    fn tail_bands_follow_elapsed_edges_and_keep_missing_writes_separate() {
        let tel = Telemetry::default();
        let s = by_protocol(&tel.delivery.paths, Proto::Http2);
        let record = |end, total, first_write| {
            s.record(
                end,
                Times {
                    total,
                    first_write,
                    upstream: Duration::from_millis(20),
                    credit: Duration::from_millis(8),
                    socket: Duration::from_millis(3),
                    overlap: Duration::from_millis(5),
                    external: Duration::from_millis(26),
                    queue: Some(Duration::from_micros(10)),
                    ..Times::default()
                },
            );
        };
        for us in TAIL_LOWER_US {
            assert!(DELIVERY_US.contains(&us));
            let edge = Duration::from_micros(us);
            record(ResponseEnd::Complete, edge, None);
            record(
                ResponseEnd::Complete,
                edge + Duration::from_nanos(1),
                Some(Duration::from_millis(25)),
            );
            record(ResponseEnd::Error, edge, None);
            record(ResponseEnd::Cancelled, edge, None);
        }
        for (band, count) in s.tail.iter().zip([2, 2, 2, 1]) {
            assert_eq!(band.samples.load(Relaxed), count);
            assert_eq!(band.written.load(Relaxed), 1);
        }
        let mut text = String::new();
        tel.render_paths(&mut text);
        for (stage, ns) in [
            ("elapsed", 98_304_001),
            ("first_write", 25_000_000),
            ("after_first_write", 7_768_001),
            ("upstream", 40_000_000),
            ("credit", 16_000_000),
            ("socket", 6_000_000),
            ("overlap", 10_000_000),
            ("external", 52_000_000),
            ("queue", 20_000),
        ] {
            assert!(text.contains(&format!(
                "httpjet_path_tail_nanoseconds_total{{proto=\"h2\",lower_us=\"32768\",stage=\"{stage}\"}} {ns}\n"
            )));
        }
        assert!(
            text.contains("httpjet_path_tail_samples_total{proto=\"h2\",lower_us=\"32768\"} 2\n")
        );
        assert!(
            text.contains("httpjet_path_tail_written_total{proto=\"h2\",lower_us=\"32768\"} 1\n")
        );
        assert!(
            text.contains("httpjet_path_tail_samples_total{proto=\"h3\",lower_us=\"32768\"} 0\n")
        );
    }

    #[test]
    fn dynamic_elapsed_and_local_are_from_the_same_completed_calls() {
        let stats = PathStats::default();
        let t = Times {
            upstream_polled: true,
            total: Duration::from_millis(3),
            upstream: Duration::from_millis(2),
            external: Duration::from_millis(2),
            ..Times::default()
        };
        stats.record(ResponseEnd::Complete, t);
        stats.record(ResponseEnd::Complete, Times::default());
        stats.record(ResponseEnd::Cancelled, t);
        for (key, limit, count) in [
            ("elapsed", 1, 2),
            ("local", 2, 2),
            ("dynamic_elapsed", 0, 1),
            ("dynamic_local", 1, 1),
        ] {
            let mut text = String::new();
            let slot = STEPS.iter().position(|&name| name == key).unwrap();
            stats.stages[slot].render(&mut text, key, "h2");
            assert!(text.contains(&format!(
                "{key}_bucket{{proto=\"h2\",le=\"0.001\"}} {limit}\n"
            )));
            assert!(text.contains(&format!("{key}_count{{proto=\"h2\"}} {count}\n")));
        }
    }

    #[test]
    fn correlated_timing_keeps_borrowed_blocked_and_cancelled_samples_distinct() {
        let tel = Arc::new(Telemetry::default());
        let mut response = Response::new(Body::Full(bytes::Bytes::from_static(b"body")));
        let t = tel.new_path(Proto::Http2, Instant::now() - Duration::from_millis(3));
        t.probed();
        t.enqueued();
        t.admitted();
        t.dequeued();
        t.bridge_reason(FastBridge::EarlyCacheAbsent as u8);
        t.classify(Cache::Accepted);
        t.attach(&mut response);
        let done = response
            .extensions_mut()
            .remove::<ResponseCompletion>()
            .unwrap();
        t.credit(true);
        t.credit(true);
        t.credit(false);
        done.mark_written();
        done.finish(ResponseEnd::Complete);
        let replay = tel.replay_path(Proto::Http3, Instant::now(), 9000);
        replay.mark_written();
        replay.finish(ResponseEnd::Complete);
        drop(tel.replay_path(Proto::Http1, Instant::now(), 30));
        let mut out = String::new();
        tel.render_into(&mut out);
        for expected in [
            "ready_seconds_count{proto=\"h2\"} 1",
            "elapsed_seconds_count{proto=\"h1\"} 0",
            "credit_seconds_count{proto=\"h2\"} 1",
            "over_budget_total{proto=\"h2\",dimension=\"bridge\",value=\"early_cache_absent\"} 1",
            "samples_total{proto=\"h2\",dimension=\"cache\",value=\"fill_accepted\"} 1",
            "samples_total{proto=\"h3\",dimension=\"route\",value=\"borrowed\"} 1",
            "aborted_total{proto=\"h1\",reason=\"cancelled\"} 1",
        ] {
            assert!(
                out.contains(&format!("httpjet_path_{expected}\n")),
                "{expected}"
            );
        }
    }
}
