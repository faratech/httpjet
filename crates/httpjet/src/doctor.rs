//! Local, read-only diagnostics. The metrics address and configuration are
//! independent inputs: the latter may be a candidate that is not yet serving.
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, ensure};
use serde::Serialize;

use crate::telemetry::delivery::{TAIL_LOWER_US, TAIL_STEPS};
use crate::{listener_plan, metrics, migration};

#[derive(clap::Args, Debug)]
pub(crate) struct Options {
    /// Numeric loopback address of the running server's Prometheus listener.
    #[arg(long, default_value = "127.0.0.1:9090")]
    metrics_addr: SocketAddr,
    /// Sampling window in seconds. Zero reports totals since startup.
    #[arg(long, default_value_t = 5, value_parser = clap::value_parser!(u64).range(0..=300))]
    seconds: u64,
    /// Skip the offline configuration check.
    #[arg(long, conflicts_with = "packaged_listeners")]
    metrics_only: bool,
    /// Inspect the configuration only, without opening a metrics connection.
    #[arg(long, conflicts_with_all = ["metrics_only", "metrics_addr", "seconds"])]
    offline: bool,
    /// Listener mode of the server this configuration is for. `serve` with
    /// `--http-addr` or `--https-addr` runs in legacy mode.
    #[arg(
        long,
        value_enum,
        default_value = "xml",
        conflicts_with = "metrics_only"
    )]
    listener_mode: listener_plan::ListenerMode,
    /// Check the listener settings installed with the package.
    #[arg(long, conflicts_with = "listener_mode")]
    packaged_listeners: bool,
    #[arg(long, value_enum, default_value = "text")]
    format: migration::CheckFormat,
}

#[derive(Serialize)]
struct Checks {
    listener_mode: &'static str,
    errors: usize,
    warnings: usize,
    codes: BTreeMap<&'static str, usize>,
}

fn check(root: &Path, opts: &Options) -> Result<Checks> {
    let mode = if opts.packaged_listeners {
        listener_plan::packaged_settings(root)?.mode
    } else {
        opts.listener_mode
    };
    let (cfg, skipped) = hj_config::load_report(root)?;
    let (toml, source) = crate::check_source(root);
    let mut findings = if toml {
        vec![]
    } else {
        migration::collect(root, &cfg, false, &[])
    };
    crate::check_diagnostics(root, source, &cfg, &skipped, mode, &mut findings);
    let mut result = Checks {
        listener_mode: mode.as_str(),
        errors: 0,
        warnings: 0,
        codes: BTreeMap::new(),
    };
    for finding in findings {
        *result.codes.entry(finding.code).or_default() += 1;
        match finding.severity {
            "error" => result.errors += 1,
            "warning" => result.warnings += 1,
            _ => {}
        }
    }
    Ok(result)
}

type Sample = BTreeMap<String, f64>;

const PHP_5XX: &str = "upstream_5xx_total{source=\"lsapi\"}";
const PHP_503: &str = "upstream_503_total{source=\"lsapi\"}";
const PROXY_5XX: &str = "upstream_5xx_total{source=\"proxy\"}";
const PROXY_503: &str = "upstream_503_total{source=\"proxy\"}";
const H2_ELAPSED_COUNT: &str = "path_elapsed_seconds_count{proto=\"h2\"}";
const H2_BUCKET: &str = "path_elapsed_seconds_bucket{proto=\"h2\",le=\"";
const H3_ELAPSED_COUNT: &str = "path_elapsed_seconds_count{proto=\"h3\"}";
const H3_BUCKET: &str = "path_elapsed_seconds_bucket{proto=\"h3\",le=\"";
const HANDLER_BUCKET: &str = "handler_observed_seconds_bucket{le=\"";
const PHP_TTFB_PROTO: &str = "lsapi_ttfb_by_protocol_seconds";

fn is_counter(key: &str) -> bool {
    matches!(
        key,
        "requests_total"
            | "proto_h2"
            | "proto_h3"
            | H2_ELAPSED_COUNT
            | H3_ELAPSED_COUNT
            | "lsapi_ttfb_seconds_count"
            | "lsapi_ttfb_seconds_sum"
            | "accept_queue_drops_total"
            | "status_5xx"
            | PHP_5XX
            | PHP_503
            | PROXY_5XX
            | PROXY_503
            | "h2_send_stall_resets_total"
            | "h3_send_stall_resets_total"
            | "process_cpu_seconds_total"
            | "process_minor_faults_total"
            | "process_major_faults_total"
            | "cache_hits"
            | "cache_misses"
            | "cache_hits_loopback"
            | "cache_misses_loopback"
            | "handler_observed_seconds_count"
            | "lsapi_dispatch_seconds_count"
            | "lsapi_dispatch_seconds_sum"
            | "lsapi_acquire_seconds_count"
            | "lsapi_acquire_seconds_sum"
    ) || key.starts_with(HANDLER_BUCKET)
        || key.starts_with(H2_BUCKET)
        || key.starts_with(H3_BUCKET)
        || key.starts_with("path_tail_samples_total{")
        || key.starts_with("path_tail_written_total{")
        || key.starts_with("path_tail_nanoseconds_total{")
        || key.starts_with("lsapi_ttfb_by_protocol_seconds_bucket{proto=\"")
        || key.starts_with("lsapi_ttfb_by_protocol_seconds_count{proto=\"")
        || key.starts_with("lsapi_ttfb_by_protocol_seconds_sum{proto=\"")
}

fn parse(response: &[u8]) -> Result<Sample> {
    let mut headers = [httparse::EMPTY_HEADER; 32];
    let mut head = httparse::Response::new(&mut headers);
    let header_len = match head.parse(response)? {
        httparse::Status::Complete(n) => n,
        httparse::Status::Partial => anyhow::bail!("incomplete metrics headers"),
    };
    ensure!(
        head.code == Some(200),
        "metrics request failed (HTTP {:?})",
        head.code
    );
    let body = std::str::from_utf8(response.get(header_len..).context("missing metrics body")?)?;
    let mut lengths = head
        .headers
        .iter()
        .filter(|h| h.name.eq_ignore_ascii_case("content-length"));
    let length = lengths.next().context("missing metrics length")?;
    ensure!(
        lengths.next().is_none()
            && std::str::from_utf8(length.value)?.parse::<usize>()? == body.len(),
        "invalid metrics length"
    );
    let mut values = Sample::new();
    for line in body.lines().filter_map(|s| s.strip_prefix("httpjet_")) {
        let Some((key, raw)) = line.rsplit_once(' ') else {
            continue;
        };
        if !is_counter(key)
            && !matches!(
                key,
                "active_connections"
                    | "fast_html_zstd_enabled"
                    | "fast_html_zstd_h3_only"
                    | "process_start_ticks"
                    | "process_rss_bytes"
                    | "process_swap_bytes"
            )
        {
            continue;
        }
        let value: f64 = raw.parse().context("invalid metric value")?;
        ensure!(
            value.is_finite() && value >= 0. && value < u64::MAX as f64,
            "invalid metric value"
        );
        if !key.ends_with("_sum")
            && !key.starts_with("lsapi_ttfb_by_protocol_seconds_sum{proto=\"")
            && key != "process_cpu_seconds_total"
        {
            ensure!(value.fract() == 0., "invalid count");
        }
        ensure!(
            values.insert(key.to_owned(), value).is_none(),
            "duplicate metric"
        );
    }
    ensure!(
        values.contains_key("requests_total") && values.contains_key("active_connections"),
        "missing HTTPJet metrics"
    );
    Ok(values)
}

fn scrape(addr: SocketAddr) -> Result<Sample> {
    ensure!(
        metrics::metrics_bind_allowed(&addr),
        "metrics address must be loopback"
    );
    let timeout = Duration::from_secs(4);
    let deadline = Instant::now() + timeout;
    let mut stream = TcpStream::connect_timeout(&addr, timeout)?;
    stream.set_write_timeout(Some(timeout))?;
    write!(
        stream,
        "GET /metrics HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
    )?;
    let mut response = Vec::new();
    let mut buffer = [0; 16384];
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        ensure!(!left.is_zero(), "metrics timeout");
        stream.set_read_timeout(Some(left))?;
        let n = stream.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        ensure!(response.len() + n <= 8 << 20, "oversized metrics response");
        response.extend_from_slice(buffer.get(..n).context("invalid metrics read length")?);
    }
    parse(&response)
}

#[derive(Serialize)]
struct PhpTiming {
    count: u64,
    mean_ms: Option<f64>,
    p50_upper_ms: Option<f64>,
    p99_upper_ms: Option<f64>,
}

#[derive(Serialize, Default)]
struct CompletionTail {
    // Exceedances come from the original cumulative elapsed histogram, even on
    // builds predating the optional disjoint-band timings.
    above_us: BTreeMap<u64, u64>,
    bands: BTreeMap<u64, BandTiming>,
}

#[derive(Serialize)]
struct BandTiming {
    samples: u64,
    written: u64,
    mean_ms: BTreeMap<&'static str, f64>,
}

#[derive(Serialize, Default)]
struct Window {
    seconds: Option<f64>,
    requests: u64,
    active_connections: u64,
    active_connections_delta: Option<i128>,
    h2_requests: Option<u64>,
    h2_completions_sampled: Option<u64>,
    h2_completion_p50_upper_ms: Option<f64>,
    h2_completion_p99_upper_ms: Option<f64>,
    h3_requests: Option<u64>,
    h3_completions_sampled: Option<u64>,
    h3_completion_p50_upper_ms: Option<f64>,
    h3_completion_p99_upper_ms: Option<f64>,
    completion_tail: BTreeMap<&'static str, CompletionTail>,
    above_highest_bucket: Vec<String>,
    http_5xx: Option<u64>,
    php_5xx: Option<u64>,
    php_503: Option<u64>,
    proxy_5xx: Option<u64>,
    proxy_503: Option<u64>,
    fast_html_zstd_enabled: Option<bool>,
    fast_html_zstd_h3_only: Option<bool>,
    h2_send_stall_resets: Option<u64>,
    h3_send_stall_resets: Option<u64>,
    accept_drops: Option<u64>,
    timed_handlers: Option<u64>,
    handler_p50_upper_ms: Option<f64>,
    handler_p99_upper_ms: Option<f64>,
    php_acquire_mean_us: Option<f64>,
    php_dispatch_mean_ms: Option<f64>,
    php_ttfb_count: Option<u64>,
    php_ttfb_mean_ms: Option<f64>,
    php_ttfb_by_protocol: BTreeMap<&'static str, PhpTiming>,
    cache_hits_non_loopback: Option<u64>,
    cache_misses_non_loopback: Option<u64>,
    cache_hit_percent: Option<f64>,
    rss_bytes: Option<u64>,
    swap_bytes: Option<u64>,
    cpu_us_per_request: Option<f64>,
    minor_faults: Option<u64>,
    minor_faults_per_request: Option<f64>,
    major_faults: Option<u64>,
    major_faults_per_request: Option<f64>,
}

fn ratio(num: Option<f64>, den: Option<f64>, scale: f64) -> Option<f64> {
    let value = num? / den? * scale;
    value.is_finite().then_some(value)
}

fn band_timing(counters: &Sample, proto: &str, lower: u64, expected: u64) -> Option<BandTiming> {
    let labels = format!("proto=\"{proto}\",lower_us=\"{lower}\"");
    let samples = *counters.get(&format!("path_tail_samples_total{{{labels}}}"))? as u64;
    let written = *counters.get(&format!("path_tail_written_total{{{labels}}}"))? as u64;
    // A scrape may straddle an observation. Preserve the histogram in this
    // case and omit the unconfirmed breakdown.
    if samples == 0 || samples != expected || written > samples {
        return None;
    }
    let mut mean_ms = BTreeMap::new();
    for stage in TAIL_STEPS {
        let key = format!("path_tail_nanoseconds_total{{{labels},stage=\"{stage}\"}}");
        let ns = *counters.get(&key)?;
        let count = match stage {
            "first_write" | "after_first_write" => written,
            _ => samples,
        };
        if count > 0 {
            mean_ms.insert(stage, ns / count as f64 / 1e6);
        } else if ns != 0. {
            return None;
        }
    }
    Some(BandTiming {
        samples,
        written,
        mean_ms,
    })
}

fn completion_tail(counters: &Sample, proto: &str, prefix: &str) -> Option<CompletionTail> {
    let total = *counters.get(&format!("{prefix}+Inf\"}}"))? as u64;
    let mut out = CompletionTail::default();
    let mut above_next = Some(0);
    // percentiles() already validated the cumulative counts and +Inf.
    for lower in TAIL_LOWER_US.into_iter().rev() {
        let bound = lower as f64 / 1e6;
        let Some(n) = counters.get(&format!("{prefix}{bound}\"}}")) else {
            above_next = None;
            continue;
        };
        let above = total.checked_sub(*n as u64)?;
        out.above_us.insert(lower, above);
        if let Some(next) = above_next
            && let Some(t) = band_timing(counters, proto, lower, above.checked_sub(next)?)
        {
            out.bands.insert(lower, t);
        }
        above_next = Some(above);
    }
    (!out.above_us.is_empty()).then_some(out)
}

/// An infinite ceiling means the percentile is above the highest finite bucket. JSON has no
/// infinity and prints it as null, so `Window::above_highest_bucket` names those fields.
fn percentiles(
    counters: &Sample,
    prefix: &str,
    count: Option<f64>,
) -> Result<(Option<f64>, Option<f64>)> {
    let mut buckets = Vec::new();
    for (key, &n) in counters {
        if let Some(edge) = key.strip_prefix(prefix).and_then(|s| s.strip_suffix("\"}")) {
            let bound: f64 = edge.parse()?;
            ensure!(
                (bound.is_finite() && bound > 0.) || edge == "+Inf",
                "invalid histogram boundary"
            );
            buckets.push((bound, n));
        }
    }
    buckets.sort_by(|a, b| a.0.total_cmp(&b.0));
    ensure!(
        buckets
            .iter()
            .zip(buckets.iter().skip(1))
            .all(|(a, b)| a.0 < b.0 && a.1 <= b.1),
        "inconsistent histogram, retry"
    );
    // The emitter derives both from the same cumulative bin snapshot.
    if let (Some(n), Some(&(bound, total))) = (count, buckets.last())
        && bound.is_infinite()
    {
        ensure!(total == n, "histogram count differs from +Inf, retry");
    }
    let percentile = |fraction: f64| {
        let &(bound, total) = buckets.last()?;
        if total == 0. || !bound.is_infinite() {
            return None;
        }
        let &(upper, _) = buckets.iter().find(|(_, n)| *n >= fraction * total)?;
        Some(upper * 1000.)
    };
    Ok((percentile(0.5), percentile(0.99)))
}

fn analyze(before: Option<&Sample>, now: &Sample, seconds: Option<f64>) -> Result<Window> {
    if let Some(old) = before {
        ensure!(
            old.keys()
                .all(|key| !is_counter(key) || now.contains_key(key)),
            "metrics changed during measurement"
        );
        ensure!(
            old.get("process_start_ticks") == now.get("process_start_ticks"),
            "process changed during measurement"
        );
    }
    let mut counters = Sample::new();
    for (key, &v) in now {
        if !is_counter(key) {
            continue;
        }
        let start = match before {
            Some(old) => *old.get(key).context("metrics changed during measurement")?,
            None => 0.,
        };
        ensure!(v >= start, "counter reset during measurement");
        counters.insert(key.clone(), v - start);
    }
    let counter = |name: &str| counters.get(name).copied();
    let count = |name: &str| counter(name).map(|v| v as u64);
    let (handler_p50_upper_ms, handler_p99_upper_ms) = percentiles(
        &counters,
        HANDLER_BUCKET,
        counter("handler_observed_seconds_count"),
    )?;
    let (h2_completion_p50_upper_ms, h2_completion_p99_upper_ms) =
        percentiles(&counters, H2_BUCKET, counter(H2_ELAPSED_COUNT))?;
    let (h3_completion_p50_upper_ms, h3_completion_p99_upper_ms) =
        percentiles(&counters, H3_BUCKET, counter(H3_ELAPSED_COUNT))?;
    let mut php_ttfb_by_protocol = BTreeMap::new();
    for proto in ["h1", "h2", "h3"] {
        let label = format!("proto=\"{proto}\"");
        let Some(measured) = counter(&format!("{PHP_TTFB_PROTO}_count{{{label}}}")) else {
            continue; // Servers predating protocol-specific timing have no breakdown.
        };
        let sum = counter(&format!("{PHP_TTFB_PROTO}_sum{{{label}}}"));
        let (p50_upper_ms, p99_upper_ms) = percentiles(
            &counters,
            &format!("{PHP_TTFB_PROTO}_bucket{{{label},le=\""),
            Some(measured),
        )?;
        php_ttfb_by_protocol.insert(
            proto,
            PhpTiming {
                count: measured as u64,
                mean_ms: ratio(sum, Some(measured), 1e3),
                p50_upper_ms,
                p99_upper_ms,
            },
        );
    }
    let mut above_highest_bucket: Vec<String> = [
        ("handler_p50_upper_ms", handler_p50_upper_ms),
        ("handler_p99_upper_ms", handler_p99_upper_ms),
        ("h2_completion_p50_upper_ms", h2_completion_p50_upper_ms),
        ("h2_completion_p99_upper_ms", h2_completion_p99_upper_ms),
        ("h3_completion_p50_upper_ms", h3_completion_p50_upper_ms),
        ("h3_completion_p99_upper_ms", h3_completion_p99_upper_ms),
    ]
    .into_iter()
    .filter(|(_, v)| v.is_some_and(f64::is_infinite))
    .map(|(name, _)| name.to_owned())
    .collect();
    for (proto, timing) in &php_ttfb_by_protocol {
        for (q, v) in [("p50", timing.p50_upper_ms), ("p99", timing.p99_upper_ms)] {
            if v.is_some_and(f64::is_infinite) {
                above_highest_bucket.push(format!("{proto}_php_ttfb_{q}_upper_ms"));
            }
        }
    }
    let active_connections = *now
        .get("active_connections")
        .context("missing connections")? as u64;
    let real = |all, local| count(all)?.checked_sub(count(local)?);
    let (hits, misses) = (
        real("cache_hits", "cache_hits_loopback"),
        real("cache_misses", "cache_misses_loopback"),
    );
    let requests = counter("requests_total");
    Ok(Window {
        seconds,
        requests: count("requests_total").context("missing requests")?,
        active_connections,
        active_connections_delta: before
            .and_then(|old| old.get("active_connections"))
            .map(|&start| i128::from(active_connections) - start as i128),
        h2_requests: count("proto_h2"),
        h2_completions_sampled: count(H2_ELAPSED_COUNT),
        h2_completion_p50_upper_ms,
        h2_completion_p99_upper_ms,
        h3_requests: count("proto_h3"),
        h3_completions_sampled: count(H3_ELAPSED_COUNT),
        h3_completion_p50_upper_ms,
        h3_completion_p99_upper_ms,
        completion_tail: [("h2", H2_BUCKET), ("h3", H3_BUCKET)]
            .into_iter()
            .filter_map(|(proto, prefix)| Some((proto, completion_tail(&counters, proto, prefix)?)))
            .collect(),
        above_highest_bucket,
        http_5xx: count("status_5xx"),
        php_5xx: count(PHP_5XX),
        php_503: count(PHP_503),
        proxy_5xx: count(PROXY_5XX),
        proxy_503: count(PROXY_503),
        fast_html_zstd_enabled: now.get("fast_html_zstd_enabled").map(|v| *v == 1.),
        fast_html_zstd_h3_only: now.get("fast_html_zstd_h3_only").map(|v| *v == 1.),
        h2_send_stall_resets: count("h2_send_stall_resets_total"),
        h3_send_stall_resets: count("h3_send_stall_resets_total"),
        accept_drops: count("accept_queue_drops_total"),
        timed_handlers: count("handler_observed_seconds_count"),
        handler_p50_upper_ms,
        handler_p99_upper_ms,
        php_ttfb_count: count("lsapi_ttfb_seconds_count"),
        php_ttfb_mean_ms: ratio(
            counter("lsapi_ttfb_seconds_sum"),
            counter("lsapi_ttfb_seconds_count"),
            1e3,
        ),
        php_ttfb_by_protocol,
        php_acquire_mean_us: ratio(
            counter("lsapi_acquire_seconds_sum"),
            counter("lsapi_acquire_seconds_count"),
            1e6,
        ),
        php_dispatch_mean_ms: ratio(
            counter("lsapi_dispatch_seconds_sum"),
            counter("lsapi_dispatch_seconds_count"),
            1e3,
        ),
        cache_hits_non_loopback: hits,
        cache_misses_non_loopback: misses,
        cache_hit_percent: hits
            .zip(misses)
            .and_then(|(h, m)| ratio(Some(h as f64), Some(h as f64 + m as f64), 100.)),
        rss_bytes: now.get("process_rss_bytes").map(|v| *v as u64),
        swap_bytes: now.get("process_swap_bytes").map(|v| *v as u64),
        cpu_us_per_request: ratio(counter("process_cpu_seconds_total"), requests, 1e6),
        minor_faults: count("process_minor_faults_total"),
        minor_faults_per_request: ratio(counter("process_minor_faults_total"), requests, 1.),
        major_faults: count("process_major_faults_total"),
        major_faults_per_request: ratio(counter("process_major_faults_total"), requests, 1.),
    })
}

fn window(opts: &Options) -> Result<Window> {
    let first = scrape(opts.metrics_addr)?;
    if opts.seconds == 0 {
        return analyze(None, &first, None);
    }
    let start = Instant::now();
    std::thread::sleep(Duration::from_secs(opts.seconds));
    let second = scrape(opts.metrics_addr)?;
    analyze(Some(&first), &second, Some(start.elapsed().as_secs_f64()))
}

impl Window {
    fn advice(&self) -> Vec<&'static str> {
        let mut notes = Vec::new();
        if self.requests == 0 {
            notes.push("No requests observed. Sample a busier interval.");
        }
        if self.timed_handlers.unwrap_or_default() < 100 {
            notes.push("Fewer than 100 timed handlers. Use a longer window before comparing p99.");
        }
        if self.h2_requests.is_some_and(|n| n > 0)
            && self.h2_completions_sampled.is_some_and(|n| n < 100)
        {
            notes.push("Fewer than 100 sampled H2 completions. Treat the H2 p99 as provisional.");
        }
        if self.h3_requests.is_some_and(|n| n > 0)
            && self.h3_completions_sampled.is_some_and(|n| n < 100)
        {
            notes.push("Fewer than 100 sampled H3 completions. Treat the H3 p99 as provisional.");
        }
        if self
            .h2_completions_sampled
            .is_some_and(|n| (100..200).contains(&n))
        {
            notes.push("The second-slowest H2 sample sets p99. Check threshold counts across longer windows.");
        }
        if self
            .h3_completions_sampled
            .is_some_and(|n| (100..200).contains(&n))
        {
            notes.push("The second-slowest H3 sample sets p99. Check threshold counts across longer windows.");
        }
        if self
            .php_ttfb_by_protocol
            .values()
            .any(|v| (1..100).contains(&v.count))
        {
            notes.push("A PHP protocol has fewer than 100 first-byte measurements. Use a longer window for its p99.");
        }
        if self.accept_drops.is_some_and(|n| n > 0) {
            notes.push(
                "The accept queue dropped connections. Check worker load and connection bursts.",
            );
        }
        if self.http_5xx.is_some_and(|n| n > 0) {
            notes.push("Separate loopback traffic in access logs. Upstream counts cover responses with a matching backend status. The 503 count is included in 5xx.");
        }
        if self.h2_send_stall_resets.is_some_and(|v| v > 0)
            || self.h3_send_stall_resets.is_some_and(|v| v > 0)
        {
            notes.push("Check slow readers and flow control. Some streams were reset while waiting for send credit.");
        }
        if let (Some(wait), Some(total)) = (self.php_acquire_mean_us, self.php_dispatch_mean_ms) {
            if wait >= 1000. && wait >= total * 100. {
                notes.push("PHP acquisition averaged at least 1 ms and 10% of dispatch. Check pool saturation and worker capacity.");
            } else if total >= 5. {
                notes.push("PHP dispatch averaged at least 5 ms. Inspect slow renders and upstream dependencies.");
            }
        }
        if let (Some(h), Some(m)) = (self.cache_hits_non_loopback, self.cache_misses_non_loopback)
            && m >= 1000
            && h < m / 100
        {
            notes.push("Few origin cache hits. Compare reuse, admission and evictions by workload before increasing memory.");
        }
        if self.swap_bytes.is_some_and(|v| v > 0) || self.major_faults.is_some_and(|n| n > 0) {
            notes.push("Swap or major faults observed. Check host memory pressure and distinguish startup from steady traffic.");
        }
        notes
    }

    fn display(&self) {
        let n = |v: Option<u64>| v.map(|n| n.to_string()).unwrap_or_else(|| "n/a".into());
        let f = |v: Option<f64>| v.map(|x| format!("{x:.3}")).unwrap_or_else(|| "n/a".into());
        let ceiling = |v: Option<f64>| match v {
            Some(x) if x.is_infinite() => "above the highest bucket".to_owned(),
            _ => format!("{} ms", f(v)),
        };
        let mib = |v: Option<u64>| f(v.map(|x| x as f64 / 1048576.));
        let period = self
            .seconds
            .map(|s| format!("over {s:.2} s"))
            .unwrap_or_else(|| "since startup".into());
        println!(
            "{} requests {period}, {} open connections, {} HTTP 5xx, {} accept drops",
            self.requests,
            self.active_connections,
            n(self.http_5xx),
            n(self.accept_drops)
        );
        println!(
            "Open connection change {}, {} H2 requests, {} sampled H2 completions, p50/p99 bucket ceilings {} / {}",
            self.active_connections_delta
                .map_or_else(|| "n/a".into(), |delta| format!("{delta:+}")),
            n(self.h2_requests),
            n(self.h2_completions_sampled),
            ceiling(self.h2_completion_p50_upper_ms),
            ceiling(self.h2_completion_p99_upper_ms)
        );
        if self.h3_requests.is_some_and(|n| n > 0) {
            println!(
                "{} H3 requests, {} sampled H3 completions, p50/p99 bucket ceilings {} / {}",
                n(self.h3_requests),
                n(self.h3_completions_sampled),
                ceiling(self.h3_completion_p50_upper_ms),
                ceiling(self.h3_completion_p99_upper_ms)
            );
        }
        for (proto, tail) in &self.completion_tail {
            for (lower, count) in &tail.above_us {
                if *count > 0 {
                    println!(
                        "{proto} completions over {} ms, {count} sampled",
                        *lower as f64 / 1000.
                    );
                }
            }
        }
        println!(
            "Matching upstream errors, PHP {} 5xx ({} 503), proxy {} 5xx ({} 503)",
            n(self.php_5xx),
            n(self.php_503),
            n(self.proxy_5xx),
            n(self.proxy_503)
        );
        println!(
            "Send stalls, {} HTTP/2 resets and {} HTTP/3 resets",
            n(self.h2_send_stall_resets),
            n(self.h3_send_stall_resets)
        );
        println!(
            "{} timed handlers, p50/p99 bucket ceilings {} / {}",
            n(self.timed_handlers),
            ceiling(self.handler_p50_upper_ms),
            ceiling(self.handler_p99_upper_ms)
        );
        println!(
            "PHP mean acquisition {} us, mean dispatch {} ms, mean first byte {} ms ({} observations)",
            f(self.php_acquire_mean_us),
            f(self.php_dispatch_mean_ms),
            f(self.php_ttfb_mean_ms),
            n(self.php_ttfb_count)
        );
        for (proto, timing) in &self.php_ttfb_by_protocol {
            if timing.count > 0 {
                println!(
                    "PHP {proto} first byte, {} observations, mean {} ms, p50/p99 bucket ceilings {} / {}",
                    timing.count,
                    f(timing.mean_ms),
                    ceiling(timing.p50_upper_ms),
                    ceiling(timing.p99_upper_ms)
                );
            }
        }
        if let Some(enabled) = self.fast_html_zstd_enabled {
            let scope = match (enabled, self.fast_html_zstd_h3_only) {
                (true, Some(true)) => "on for HTTP/3 PHP pages only",
                (true, _) => "on",
                _ => "off",
            };
            println!("Fast HTML zstd preset {scope}");
        }
        println!(
            "Origin cache excluding loopback, {} hits, {} misses, {}% hits",
            n(self.cache_hits_non_loopback),
            n(self.cache_misses_non_loopback),
            f(self.cache_hit_percent)
        );
        println!(
            "Process RSS {} MiB, swap {} MiB, {} major faults",
            mib(self.rss_bytes),
            mib(self.swap_bytes),
            n(self.major_faults)
        );
        println!(
            "Per request, {} us of web process CPU and {} minor faults",
            f(self.cpu_us_per_request),
            f(self.minor_faults_per_request)
        );
        println!(
            "Web process minor faults {}, major faults per request {}",
            n(self.minor_faults),
            self.major_faults_per_request
                .map_or_else(|| "n/a".into(), |x| format!("{x:.6}"))
        );
    }
}

pub(crate) fn run(root: &Path, opts: Options) -> Result<()> {
    let mut errors = Vec::new();
    let config = if opts.metrics_only {
        None
    } else {
        match check(root, &opts) {
            Ok(summary) => {
                if summary.errors != 0 {
                    errors.push(
                        "Configuration errors. Run check --strict --format json for details."
                            .to_string(),
                    );
                }
                Some(summary)
            }
            Err(_) => {
                errors.push("Cannot validate the configuration. Check the selected root and run check --strict.".to_string());
                None
            }
        }
    };
    let runtime = if opts.offline {
        None
    } else {
        match window(&opts) {
            Ok(window) => Some(window),
            Err(err) => {
                errors.push(format!(
                    "Cannot read metrics at {} ({err})",
                    opts.metrics_addr
                ));
                None
            }
        }
    };
    let advice = runtime.as_ref().map(Window::advice).unwrap_or_default();
    match opts.format {
        migration::CheckFormat::Json => println!(
            "{}",
            serde_json::json!({
                "version": 1, "ok": errors.is_empty(), "configuration": config,
                "runtime": runtime, "advice": advice, "errors": errors,
            })
        ),
        migration::CheckFormat::Text => {
            if let Some(config) = config {
                println!(
                    "Configuration for {} listeners, {} errors, {} warnings",
                    config.listener_mode, config.errors, config.warnings
                );
                for (code, count) in config.codes {
                    println!("  {code} ({count})");
                }
            }
            if let Some(runtime) = runtime {
                runtime.display();
            }
            for line in errors.iter().map(String::as_str).chain(advice) {
                println!("- {line}");
            }
        }
    }
    ensure!(
        errors.is_empty(),
        "diagnostics incomplete or configuration invalid"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn response(body: &str) -> Vec<u8> {
        format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
    }

    #[test]
    fn offline_does_not_accept_connection_options() {
        use clap::Parser;
        assert!(
            crate::Cli::try_parse_from(["httpjet", "doctor", "--offline", "--packaged-listeners"])
                .is_ok()
        );
        for args in [
            vec!["--metrics-only"],
            vec!["--seconds", "0"],
            vec!["--metrics-addr", "127.0.0.1:9090"],
        ] {
            assert!(
                crate::Cli::try_parse_from(
                    ["httpjet", "doctor", "--offline"].into_iter().chain(args)
                )
                .is_err()
            );
        }
    }

    #[test]
    fn refuses_remote_addresses_and_partial_or_wrong_endpoints() {
        assert!(
            scrape("192.0.2.1:9090".parse().unwrap())
                .unwrap_err()
                .to_string()
                .contains("loopback")
        );
        assert!(parse(&response("hello")).is_err());
        let text = "httpjet_requests_total 10\nhttpjet_active_connections 2\n";
        let mut truncated = response(text);
        truncated.pop();
        assert!(parse(&truncated).is_err());
        assert!(parse(&response(&text.repeat(2))).is_err());
        assert!(parse(&response(&text.replace("10", "NaN"))).is_err());
        assert!(parse(&response(&text.replace("10", "-1"))).is_err());
    }

    #[test]
    fn warm_window_excludes_loopback_and_untimed_samples() {
        let text = "httpjet_requests_total 200\nhttpjet_active_connections 3\n\
            httpjet_cache_hits 110\nhttpjet_cache_hits_loopback 100\n\
            httpjet_cache_misses 35\nhttpjet_cache_misses_loopback 5\n\
            httpjet_handler_observed_seconds_bucket{le=\"0.001\"} 80\n\
            httpjet_handler_observed_seconds_bucket{le=\"0.01\"} 99\n\
            httpjet_handler_observed_seconds_bucket{le=\"+Inf\"} 100\n\
            httpjet_handler_observed_seconds_count 100\nhttpjet_process_cpu_seconds_total 1.5\n\
            httpjet_process_minor_faults_total 40\nhttpjet_process_swap_bytes 2000\n";
        let current = parse(&response(text)).unwrap();
        let old = current.keys().map(|k| (k.clone(), 0.)).collect();
        let report = analyze(Some(&old), &current, Some(5.)).unwrap();
        assert_eq!(report.cache_hit_percent, Some(25.));
        assert_eq!(report.handler_p50_upper_ms, Some(1.));
        assert_eq!(report.handler_p99_upper_ms, Some(10.));
        assert_eq!(report.minor_faults_per_request, Some(0.2));
        assert_eq!(report.cpu_us_per_request, Some(7500.));
        assert_eq!(report.swap_bytes, Some(2000));
        assert!(report.php_dispatch_mean_ms.is_none());
        let idle = analyze(Some(&current), &current, Some(5.)).unwrap();
        assert!(idle.handler_p50_upper_ms.is_none());
        assert!(idle.cache_hit_percent.is_none());
        assert!(idle.cpu_us_per_request.is_none());
        assert!(!idle.advice().is_empty());
        assert!(analyze(Some(&current), &old, Some(5.)).is_err());
    }

    #[test]
    fn tail_counts_work_on_legacy_metrics_and_partial_timings_are_withheld() {
        let base = concat!(
            "httpjet_requests_total 46000\nhttpjet_active_connections 10\n",
            "httpjet_proto_h2 45779\n",
            "httpjet_path_elapsed_seconds_count{proto=\"h2\"} 179\n",
            "httpjet_path_elapsed_seconds_bucket{proto=\"h2\",le=\"0.032768\"} 176\n",
            "httpjet_path_elapsed_seconds_bucket{proto=\"h2\",le=\"0.065536\"} 177\n",
            "httpjet_path_elapsed_seconds_bucket{proto=\"h2\",le=\"0.131072\"} 178\n",
            "httpjet_path_elapsed_seconds_bucket{proto=\"h2\",le=\"0.262144\"} 179\n",
            "httpjet_path_elapsed_seconds_bucket{proto=\"h2\",le=\"+Inf\"} 179\n",
        );
        let read = |extra: &str| {
            analyze(
                None,
                &parse(&response(&format!("{base}{extra}"))).unwrap(),
                None,
            )
            .unwrap()
        };
        let legacy = read("");
        let h2 = &legacy.completion_tail["h2"];
        assert_eq!(
            h2.above_us.values().copied().collect::<Vec<_>>(),
            [3, 2, 1, 0]
        );
        assert!(h2.bands.is_empty());
        assert!(!legacy.completion_tail.contains_key("h3"));
        assert!(
            legacy
                .advice()
                .iter()
                .any(|s| s.contains("second-slowest H2"))
        );

        let labels = "proto=\"h2\",lower_us=\"65536\"";
        let mut extra = format!(
            "httpjet_path_tail_samples_total{{{labels}}} 1\nhttpjet_path_tail_written_total{{{labels}}} 0\n"
        );
        assert!(read(&extra).completion_tail["h2"].bands.is_empty());
        for stage in TAIL_STEPS {
            let ns = match stage {
                "elapsed" => 85_000_000,
                "upstream" | "external" => 80_000_000,
                _ => 0,
            };
            extra.push_str(&format!(
                "httpjet_path_tail_nanoseconds_total{{{labels},stage=\"{stage}\"}} {ns}\n"
            ));
        }
        let report = read(&extra);
        let band = &report.completion_tail["h2"].bands[&65536];
        assert_eq!(band.samples, 1);
        assert_eq!(band.written, 0);
        assert_eq!(band.mean_ms["elapsed"], 85.);
        assert_eq!(band.mean_ms["upstream"], 80.);
        assert!(!band.mean_ms.contains_key("first_write"));
        let skew = read(&extra.replacen("} 1\n", "} 2\n", 1));
        assert!(skew.completion_tail["h2"].bands.is_empty());
        assert_eq!(skew.completion_tail["h2"].above_us[&65536], 2);
    }

    #[test]
    fn emitted_php_protocol_timings_reconcile_with_legacy_metrics_and_tsv() {
        use crate::telemetry::{ExtraSample, Telemetry};
        use hj_core::Proto;

        let t = Telemetry::default();
        let read = || {
            let mut body =
                String::from("httpjet_requests_total 20\nhttpjet_active_connections 3\n");
            t.render_into(&mut body);
            parse(&response(&body)).unwrap()
        };
        let observe = |proto, us| {
            let duration = Duration::from_micros(us);
            t.shard()
                .record_lsapi(proto, duration, Some((Duration::ZERO, duration)));
        };
        observe(Proto::Http3, 1000);
        let before = read();
        observe(Proto::Http10, 10);
        observe(Proto::Http1, 190);
        observe(Proto::Http2, 1250);
        observe(Proto::Http2, 8750);
        observe(Proto::Http3, 6_000_000);
        // No response bytes: dispatch consumes time without a TTFB observation.
        t.shard()
            .record_lsapi(Proto::Http2, Duration::from_secs(1), None);
        let after = read();
        let w = analyze(Some(&before), &after, Some(20.)).unwrap();
        assert_eq!(w.php_ttfb_count, Some(5));
        assert_eq!(after["lsapi_dispatch_seconds_count"], 7.);
        assert_eq!(after["lsapi_acquire_seconds_count"], 6.);
        let groups = w.php_ttfb_by_protocol;
        assert_eq!((groups["h1"].count, groups["h1"].mean_ms), (2, Some(0.1)));
        let h2 = &groups["h2"];
        assert_eq!((h2.count, h2.mean_ms), (2, Some(5.)));
        assert_eq!((h2.p50_upper_ms, h2.p99_upper_ms), (Some(2.5), Some(10.)));
        assert_eq!(groups["h3"].count, 1);
        assert_eq!(groups["h3"].p99_upper_ms, Some(f64::INFINITY));
        assert_eq!(
            w.above_highest_bucket,
            ["h3_php_ttfb_p50_upper_ms", "h3_php_ttfb_p99_upper_ms"]
        );
        let json = serde_json::to_value(&groups["h3"]).unwrap();
        assert!(json["p99_upper_ms"].is_null());
        let header = Telemetry::tsv_header();
        let row = t.snapshot_row(&ExtraSample::default());
        let fields: BTreeMap<_, _> = header.split('\t').zip(row.split('\t')).collect();
        assert_eq!(fields["lsapi_ttfb_count"], "6");
        assert_eq!(fields["lsapi_ttfb_sum_us"], "6011200");
        assert_eq!(fields["lsapi_ttfb_inf"], "1");
        assert!(!header.contains("by_protocol"));
    }

    #[test]
    fn h2_delivery_and_php_use_their_own_window_denominators() {
        let snap = |base: u64, connections: u64| {
            parse(&response(&format!(
                "httpjet_requests_total {requests}\nhttpjet_active_connections {connections}\n\
                 httpjet_proto_h2 {h2}\n\
                 httpjet_{H2_ELAPSED_COUNT} {samples}\n\
                 httpjet_{H2_BUCKET}0.0005\"}} {half}\n\
                 httpjet_{H2_BUCKET}0.004096\"}} {samples}\n\
                 httpjet_{H2_BUCKET}+Inf\"}} {samples}\n\
                 httpjet_proto_h3 {h3}\n\
                 httpjet_{H3_BUCKET}0.0005\"}} 900\n\
                 httpjet_{H3_BUCKET}0.032768\"}} {h3_total}\n\
                 httpjet_{H3_BUCKET}+Inf\"}} {h3_total}\n\
                 httpjet_{H3_ELAPSED_COUNT} {h3_total}\n\
                 httpjet_lsapi_ttfb_seconds_count {php}\nhttpjet_lsapi_ttfb_seconds_sum {base}\n\
                 httpjet_process_minor_faults_total {minor}\nhttpjet_process_major_faults_total {base}\n",
                requests = base * 1000, h2 = base * 900, samples = base * 4, half = base * 2,
                php = base * 200, minor = base * 100, h3 = base * 10, h3_total = 900 + base,
            ))).unwrap()
        };
        let (a, b) = (snap(2, 20), snap(3, 16));
        let w = analyze(Some(&a), &b, Some(30.)).unwrap();
        assert_eq!(w.active_connections_delta, Some(-4));
        assert!(w.php_ttfb_by_protocol.is_empty());
        assert_eq!(
            (w.h3_requests, w.h3_completions_sampled),
            (Some(10), Some(1))
        );
        assert_eq!(w.h3_completion_p99_upper_ms, Some(32.768));
        assert_eq!(
            (w.h2_requests, w.h2_completions_sampled),
            (Some(900), Some(4))
        );
        assert_eq!(
            (w.h2_completion_p50_upper_ms, w.h2_completion_p99_upper_ms),
            (Some(0.5), Some(4.096))
        );
        assert_eq!(
            (w.php_ttfb_count, w.php_ttfb_mean_ms),
            (Some(200), Some(5.))
        );
        assert_eq!(w.minor_faults, Some(100));
        assert_eq!(w.major_faults_per_request, Some(0.001));
        assert!(w.advice().iter().any(|s| s.contains("sampled H2")));
        assert_eq!(
            analyze(None, &b, None).unwrap().active_connections_delta,
            None
        );
        let empty = analyze(Some(&b), &b, Some(10.)).unwrap();
        assert_eq!(empty.h2_completion_p50_upper_ms, None);
        assert_eq!(empty.php_ttfb_mean_ms, None);
        assert_eq!(empty.major_faults_per_request, None);
        let mut bad = b.clone();
        bad.insert(format!("{H2_BUCKET}0.0005\"}}"), 30.);
        assert!(analyze(Some(&a), &bad, Some(1.)).is_err());
        let mut mismatched = b;
        mismatched.insert(H2_ELAPSED_COUNT.to_string(), 100.);
        assert!(analyze(Some(&a), &mismatched, Some(1.)).is_err());
    }

    #[test]
    fn upstream_errors_and_transport_resets_remain_separate() {
        let make = |n| {
            parse(&response(&format!(
                "httpjet_requests_total 32\nhttpjet_active_connections 1\n\
             httpjet_status_5xx 8\nhttpjet_{PHP_5XX} 5\nhttpjet_{PHP_503} {n}\n\
             httpjet_{PROXY_5XX} 2\nhttpjet_{PROXY_503} 1\nhttpjet_h3_send_stall_resets_total {n}\n"
            )))
            .unwrap()
        };
        let now = make(4);
        let window = analyze(None, &now, None).unwrap();
        assert_eq!((window.php_5xx, window.php_503), (Some(5), Some(4)));
        assert_eq!((window.proxy_5xx, window.proxy_503), (Some(2), Some(1)));
        assert_eq!(window.h2_send_stall_resets, None);
        assert_eq!(window.http_5xx, Some(8));
        assert!(window.advice().iter().any(|s| s.contains("flow control")));
        let mut old = make(1);
        old.insert(PHP_5XX.into(), 2.);
        old.insert("status_5xx".into(), 5.);
        let delta = analyze(Some(&old), &now, Some(5.)).unwrap();
        assert_eq!(delta.php_503, Some(3));
        assert_eq!(delta.proxy_5xx, Some(0));
        assert_eq!(delta.h3_send_stall_resets, Some(3));
        assert!(analyze(Some(&now), &old, Some(5.)).is_err());
    }

    #[test]
    fn detects_restart_even_when_requests_increase() {
        let old = Sample::from([
            ("requests_total".into(), 1.),
            ("active_connections".into(), 1.),
            ("process_start_ticks".into(), 50.),
        ]);
        let mut later = old.clone();
        later.insert("requests_total".into(), 100.);
        later.insert("process_start_ticks".into(), 90.);
        assert!(analyze(Some(&old), &later, Some(5.)).is_err());
    }

    #[test]
    fn pool_wait_and_backend_work_are_separate() {
        let mut w = Window {
            php_dispatch_mean_ms: Some(10.),
            php_acquire_mean_us: Some(2000.),
            ..Window::default()
        };
        assert!(w.advice().iter().any(|s| s.contains("saturation")));
        w.php_acquire_mean_us = Some(5.);
        assert!(!w.advice().iter().any(|s| s.contains("saturation")));
        assert!(w.advice().iter().any(|s| s.contains("renders")));
    }
}
