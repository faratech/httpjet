//! Shared, immutable-per-generation server state handed to every connection.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use tokio_util::sync::CancellationToken;

use hj_acl::AccessControl;
use hj_compress::{Compress, ExpiresRules};
use hj_core::Router;
use hj_core::config::{ExtAddress, ExtKind, ExtProcessor, ServerConfig};
use hj_fastcgi::{Endpoint as FastCgiEndpoint, FastCgi, FastCgiPool};
use hj_http::ServeConfig;
use hj_log::{AccessLogger, LogFormat};

/// (Tier 2) Access-log format: `HTTPJET_ACCESS_LOG_FORMAT=json` selects one
/// JSON object per line for log shippers; anything else is the Combined Log
/// Format. Process-lifetime, read once per logger construction.
/// A vhost access log's format: LiteSpeed `logHeaders` bit 1 appends the
/// Referer, bit 2 the User-Agent, bit 4 (`LOG_VHOST`) the Host (OLS
/// `AccessLog::log`); 3 is Combined, 7 CombinedHost.
pub(crate) fn vhost_access_log_format(log_headers: u8) -> LogFormat {
    match access_log_format() {
        LogFormat::Combined => LogFormat::from_log_headers(log_headers),
        other => other,
    }
}

/// Startup-configured JSON access-log toggle (`--access-log-format json` or
/// `HTTPJET_ACCESS_LOG_FORMAT=json`).
static ACCESS_LOG_JSON: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub(crate) fn configure_access_log_json(json: bool) {
    ACCESS_LOG_JSON.store(json, std::sync::atomic::Ordering::Relaxed);
}

pub(crate) fn access_log_format() -> LogFormat {
    if ACCESS_LOG_JSON.load(std::sync::atomic::Ordering::Relaxed)
        || std::env::var("HTTPJET_ACCESS_LOG_FORMAT").as_deref() == Ok("json")
    {
        LogFormat::Json
    } else {
        LogFormat::Combined
    }
}

use hj_lsapi::LsapiRegistry;
use hj_proxy::{Proxy, ProxyTarget};
use hj_rewrite::{HtaccessCache, RuleSet};
use hj_static::StaticFiles;

use crate::statcache::{DEFAULT_STAT_TTL, StatCache};

/// (Tier 2) Resolve the GeoIP/ASN label lists against the CidrList source.
/// Labels configured without a readable db, a malformed db, or a label the db
/// does not know are HARD build errors: an inert or silently-partial geo ACL
/// would admit denied regions instead of failing loudly.
pub(crate) fn build_geo_rules(server: &ServerConfig) -> Result<hj_acl::GeoRules, String> {
    let sec = &server.security;
    let configured = !sec.geo_allow.is_empty()
        || !sec.geo_deny.is_empty()
        || !sec.asn_allow.is_empty()
        || !sec.asn_deny.is_empty();
    if !configured {
        return Ok(hj_acl::GeoRules::default());
    }
    let Some(path) = &sec.geo_db_file else {
        return Err(
            "geoAllow/geoDeny/asnAllow/asnDeny configured but <geoipDBFile> is absent              — the rules would be inert"
                .to_string(),
        );
    };
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("reading geo db {}: {e}", path.display()))?;
    let source = hj_geo::CidrList::parse(&text)
        .map_err(|e| format!("parsing geo db {}: {e}", path.display()))?;
    hj_acl::GeoRules::resolve(
        &source,
        &sec.geo_allow,
        &sec.geo_deny,
        &sec.asn_allow,
        &sec.asn_deny,
    )
}

/// (Tier 2) Optional syslog sink for the UNIFIED access log, configured through
/// the process environment like the other process-lifetime log knobs:
///   - `HTTPJET_SYSLOG_TARGET` — `udp://host:port`, bare `host:port`, or a unix
///     dgram path (`/run/systemd/journal/syslog`). Absent = sink disabled.
///   - `HTTPJET_SYSLOG_FACILITY` (default `daemon`), `HTTPJET_SYSLOG_SEVERITY`
///     (default `info`), `HTTPJET_SYSLOG_RFC=3164` (default 5424),
///     `HTTPJET_SYSLOG_HOSTNAME` (default the server name).
/// An unreachable target disables the sink with a warning; file logging is
/// unaffected either way. Returns `None` when disabled.
fn build_syslog_tap(server: &ServerConfig) -> Option<hj_log::SyslogTap> {
    let raw = std::env::var("HTTPJET_SYSLOG_TARGET").ok()?;
    let target = match hj_log::SyslogTarget::parse(&raw) {
        Some(t) => t,
        None => {
            tracing::warn!(
                value = %raw,
                "HTTPJET_SYSLOG_TARGET is unparseable; syslog access-log sink disabled"
            );
            return None;
        }
    };
    let facility = std::env::var("HTTPJET_SYSLOG_FACILITY")
        .ok()
        .and_then(|v| hj_log::SyslogFacility::parse(&v))
        .unwrap_or(hj_log::SyslogFacility::Daemon);
    let severity = std::env::var("HTTPJET_SYSLOG_SEVERITY")
        .ok()
        .and_then(|v| hj_log::SyslogSeverity::parse(&v))
        .unwrap_or(hj_log::SyslogSeverity::Info);
    let rfc5424 = std::env::var("HTTPJET_SYSLOG_RFC").as_deref() != Ok("3164");
    let hostname =
        std::env::var("HTTPJET_SYSLOG_HOSTNAME").unwrap_or_else(|_| server.server_name.clone());
    let app_name =
        std::env::var("HTTPJET_SYSLOG_APP_NAME").unwrap_or_else(|_| "httpjet".to_string());
    match hj_log::SyslogTap::new(hj_log::SyslogConfig {
        target,
        facility,
        severity,
        app_name,
        hostname,
        rfc5424,
    }) {
        Ok(tap) => {
            tracing::info!("syslog access-log sink enabled");
            Some(tap)
        }
        Err(e) => {
            tracing::warn!(
                error = %e,
                "syslog sink unreachable at startup; disabled (file logging unaffected)"
            );
            None
        }
    }
}

/// (#248) A vhost's own access logger; its format carries the `logHeaders` fields.
#[derive(Clone)]
pub struct VhostAccessLogger {
    pub logger: Arc<AccessLogger>,
}

#[derive(Debug, Clone)]
pub struct XfCapsuleConfig {
    pub enabled: bool,
    pub vhosts: HashSet<String>,
    pub path_prefixes: Vec<String>,
    pub safe_get_mode: XfCapsuleSafeGetMode,
    pub stale_secs: u32,
    pub canary_percent: u8,
    pub allow_members: bool,
    pub member_canary_percent: u8,
    /// Store dedicated (admission-exempt) capsule entries in addition to the public mirror.
    pub dedicated_store: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XfCapsuleSafeGetMode {
    Prefixes,
    AllGetClassified,
}

impl XfCapsuleConfig {
    pub fn disabled() -> Self {
        Self {
            enabled: false,
            vhosts: HashSet::new(),
            path_prefixes: Vec::new(),
            safe_get_mode: XfCapsuleSafeGetMode::Prefixes,
            stale_secs: 0,
            canary_percent: 0,
            allow_members: false,
            member_canary_percent: 0,
            dedicated_store: false,
        }
    }
}

/// Rewrite-outcome-cache tuning (`--rewrite-outcome-ttl-ms` / `--rewrite-ua-classify`).
/// CLI-lifetime, carried across SIGHUP reloads like the other flag-derived state.
#[derive(Debug, Clone, Copy)]
pub struct RewriteTuning {
    /// Outcome-cache TTL. `Duration::ZERO` disables the cache entirely.
    pub outcome_ttl: std::time::Duration,
    /// Key UA-reading chains on the UA-cond match bitmap instead of the raw
    /// User-Agent string (deploy-time decision; default OFF).
    pub ua_classify: bool,
}

impl Default for RewriteTuning {
    fn default() -> Self {
        RewriteTuning {
            outcome_ttl: crate::pipeline::DEFAULT_REWRITE_OUTCOME_TTL,
            ua_classify: false,
        }
    }
}

/// State shared across all workers and connections. Cheap to clone (`Arc`).
pub struct ServerState {
    #[cfg(feature = "acme")]
    pub acme: Option<Arc<crate::acme_sites::Routes>>,
    pub generation: u64,
    /// Reused only by application-compatible reloads. Resource replacement must
    /// publish a fresh epoch together with its matching listener trust policy.
    pub(crate) trust_epoch: Arc<()>,
    /// Set by the first API transaction; subsequent reloads retain this epoch
    /// while generation separates response-cache entries across configurations.
    pub response_cache_epoch: Option<Arc<str>>,
    pub config_fingerprint: String,
    pub server: Arc<ServerConfig>,
    pub router: Arc<Router>,
    pub serve_config: ServeConfig,
    /// Server-wide byte budget shared by every layer that buffers request bodies
    /// into heap (io_uring H1/H2/H3 transport buffering + hj-lsapi collect_to_cap).
    /// Process-lifetime: carried across SIGHUP so reservations never straddle two caps.
    pub body_budget: Arc<hj_core::budget::BodyBufferBudget>,
    /// Process-lifetime request content-decoding policy. Gzip is the historical
    /// default; optional Brotli/zstd choices are injected from the CLI after
    /// boot construction and carried unchanged across configuration reloads.
    pub(crate) request_decompression: crate::uring::request_body::RequestDecompression,
    /// Optional loopback request-inspection sidecar. Process-lifetime CLI
    /// policy, carried unchanged across application configuration reloads.
    pub waf: Option<Arc<crate::waf::Inspector>>,
    /// Compile-time linked request/response extensions. Empty in the shipped
    /// binary; process-lifetime and carried unchanged across config reloads.
    pub extensions: Arc<hj_extension::ExtensionRegistry>,
    /// Terminal static-file handler.
    pub static_handler: StaticFiles,
    /// Per-vhost lsphp pool registry (None if PHP is disabled or the default
    /// pool failed to start). With suEXEC off this holds exactly one entry (the
    /// canonical `"php"` pool) behaving byte-for-byte like today's single pool.
    pub lsapi: Option<Arc<LsapiRegistry>>,
    /// Opt-in FastCGI handlers keyed by `(vhost scope, processor name)`.
    /// A scoped processor always wins over a global processor of the same name.
    pub fastcgi: HashMap<(Option<String>, String), Arc<FastCgi>>,
    /// True when any loaded vhost declares an explicit CGI/FastCGI suffix route.
    /// Kept independently of `fastcgi`: a declared route whose processor is
    /// missing must still resolve as executable and fail closed with 503.
    pub(crate) has_cgi_script_routes: bool,
    /// Reverse-proxy engine for this config generation. Reload retains unchanged
    /// upstream Arcs while obsolete named definitions drain with the old state.
    pub proxy: Arc<Proxy>,
    /// `.htaccess` parse cache (per-directory, mtime-invalidated).
    pub rewrite_cache: Arc<HtaccessCache>,
    /// Pre-parsed inline `<rewrite><rules>` per vhost (by vhost name).
    pub inline_rules: HashMap<String, Arc<RuleSet>>,
    /// Ext processors by name (proxy targets for vhost proxy contexts).
    pub ext_by_name: HashMap<String, ExtProcessor>,
    /// Pre-materialized global proxy targets keyed by processor name.
    pub proxy_targets: HashMap<String, Arc<hj_proxy::ProxyTarget>>,
    /// Pre-materialized vhost-local proxy targets keyed by `(vhost_name, processor_name)`.
    pub vhost_proxy_targets: HashMap<(String, String), Arc<hj_proxy::ProxyTarget>>,
    /// File suffixes routed to PHP (lowercased), from `phpConfig` (php, html).
    pub php_suffixes: HashSet<String>,
    /// IP allow/deny + trusted-proxy XFF resolution.
    pub acl: Arc<AccessControl>,
    /// Per-client-IP request throttle (Tier 1.1; disabled unless <perIpRate> > 0).
    /// Shared across reloads that keep the same limits, so a SIGHUP neither resets
    /// per-IP windows nor runs the counters backwards (#933).
    pub client_throttle: Arc<hj_acl::ClientThrottle>,
    /// Per-route per-IP request throttles keyed by vhost name (empty when unused).
    pub route_throttles:
        HashMap<String, Vec<(hj_core::config::RouteRateLimit, Arc<hj_acl::ClientThrottle>)>>,
    /// Checks of Basic logins: budgets, workers and known logins. Carried across reloads.
    pub login_checks: Arc<crate::pipeline::LoginChecks>,
    /// (Tier 2) Resolved GeoIP/ASN rules (empty/inert unless <geoipDBFile> plus
    /// label lists are configured). Judged against the RESOLVED client IP.
    pub geo: Arc<hj_acl::GeoRules>,
    /// gzip response compression (type-gated).
    pub compress: Arc<Compress>,
    pub buffered_work: Arc<crate::buffered_work::BufferedWork>,
    pub proxy_first_byte_routes: Arc<[crate::pipeline::FirstByteRoute]>,
    /// Host-owned expires transform state; invoked directly by
    /// `pipeline::apply_response_transforms` alongside the other fixed host
    /// stages (cache-small-static → expires → sub_filter → compress →
    /// deny-CDN-cache → advertise-h3) with no `#[async_trait]` `Box::pin`.
    pub expires_transform: Arc<crate::pipeline::ExpiresTransform>,
    /// Access logger (None if logging could not be set up).
    pub access_log: Option<Arc<AccessLogger>>,
    /// (#248) Per-vhost access loggers for vhosts declaring their OWN
    /// `<logging><accessLog useServer=0>` file, with the LSWS `logHeaders` bitmask
    /// (nonzero = emit request headers with each record). A vhost absent here
    /// rides the unified [`ServerState::access_log`].
    pub vhost_access_logs: HashMap<String, VhostAccessLogger>,
    /// (#248) Per-vhost rolling ERROR writers for vhosts declaring their own
    /// `<logging><log useServer=0>` file. Receives mirrored 5xx/handler errors.
    pub vhost_error_logs: HashMap<String, Arc<AccessLogger>>,
    /// Static-file body cache: a RAM-only store of its own, see [`static_store_config`].
    pub static_cache: Arc<hj_pagecache::PageStore>,
    /// TTL-coalesced `-f`/`-d` cache for the rewrite front-controller tests.
    pub stat_cache: Arc<StatCache>,
    /// (`--fast-early-bridge`) Mode and counters, kept across a reload.
    pub early_bridge: Arc<crate::pipeline::early_bridge::EarlyBridge>,
    /// TTL-coalesced cache of rewrite outcomes for `path_cacheable` rulesets
    /// (lets repeated requests skip full ruleset evaluation). TTL from
    /// `--rewrite-outcome-ttl-ms` (0 = off).
    pub rewrite_outcomes: Arc<crate::pipeline::RewriteOutcomeCache>,
    /// `--rewrite-ua-classify`: key UA-reading chains by the UA-cond match
    /// bitmap instead of the raw User-Agent (see `UaClassifyCache`).
    pub rewrite_ua_classify: bool,
    /// Bounded (ruleset id, UA) -> match-bitmap memo backing `rewrite_ua_classify`.
    /// Replaced on reload; in-flight requests retain their generation's memo.
    pub ua_classify: Arc<crate::pipeline::UaClassifyCache>,
    /// `Alt-Svc` header value advertising HTTP/3 (set when QUIC is enabled),
    /// pre-parsed to a `HeaderValue` once at startup so the per-response insert is a
    /// cheap clone instead of a `HeaderValue::from_str` parse + alloc on every TLS
    /// response (Alt-Svc is emitted on every h1/h2 response over HTTPS).
    pub alt_svc: Option<http::HeaderValue>,
    pub(crate) listener_mode: Option<crate::listener_plan::ListenerMode>,
    pub(crate) alt_svc_ports: std::collections::HashMap<u16, http::HeaderValue>,
    /// (#2 mTLS trust-boundary) Vhost names that are served by a secure listener
    /// mandating client-cert verification (`clientVerify == 2`, i.e. Cloudflare
    /// authenticated origin pull). A request for such a vhost arriving on a plain
    /// (non-TLS) listener bypasses that mTLS gate entirely, so the pipeline forces
    /// it to HTTPS instead of running the backend handlers unauthenticated. Empty
    /// when no listener requires client certs (then the plain listener is
    /// unrestricted, exactly as before).
    pub mtls_required_vhosts: HashSet<String>,
    /// Origin full-page cache (LSCache equivalent). `None` unless the operator
    /// passed `--page-cache`; when `None` the pipeline cache hooks are inert.
    pub page_cache: Option<Arc<hj_pagecache::PageStore>>,
    pub(crate) publications: Arc<crate::lscache::publication::Publisher>,
    /// (dedup) Per-vhost zstd dictionaries (+ optional global fallback) for INTERNALLY storing
    /// cached bodies far smaller (`--page-cache-dict-vhost`, `--page-cache-dict`). A vhost with no
    /// matching dict and no fallback stores identity (today's behaviour). When a dict resolves,
    /// `cache_store` dict-compresses the stored body (tagged with the dict's generation) and the
    /// serve/fill paths decode it by generation, regardless of vhost; served bytes are always
    /// standard codecs.
    pub page_cache_dicts: Arc<hj_compress::PageDictRegistry>,
    /// Single-flight registry for the page cache: collapses concurrent misses of the same
    /// key into one backend render (prevents a hot page's TTL-expiry stampede). Inert
    /// unless `page_cache` is `Some` — the pipeline only consults it on a cacheable miss.
    pub page_cache_inflight: Arc<crate::lscache::InflightRegistry>,
    /// Stale-while-revalidate background-refresh coordinator: one refresh per key,
    /// globally concurrency-capped. Inert unless `page_cache` is `Some` and an entry
    /// is served stale.
    pub page_cache_refresh: Arc<crate::lscache::RefreshRegistry>,
    /// (PC2-lazy) On-first-hit variant-fill coordinator: one fill per key, globally
    /// concurrency-capped. SEPARATE from `page_cache_refresh` (its own semaphore) so a burst of
    /// variant fills can't starve stale-while-revalidate refreshes. Inert unless `page_cache` is
    /// `Some` and an identity-only entry is hit.
    pub page_cache_variant_fill: Arc<crate::lscache::RefreshRegistry>,
    /// (off-path dict) Bounded pool for the DEFERRED dict-compress: the store path stores the body
    /// identity-only and replaces it with the dict-compressed form on this pool, so the level-19
    /// zstd never blocks the miss response that produced it. Separate from the variant-fill pool so
    /// neither starves the other. Inert unless `page_cache` is `Some` and `page_cache_dicts` is
    /// non-empty.
    pub page_cache_dict_fill: Arc<crate::lscache::RefreshRegistry>,
    /// Per-vhost dictionary recompression work/savings. Populated by store-time jobs and hit-path
    /// retries, so the map is bounded by configured cache vhosts and stays off request hot paths.
    pub page_cache_dict_metrics: Arc<dashmap::DashMap<String, Arc<DictRecompressMetrics>>>,
    /// (W-TinyLFU) Store-admission frequency sketch: only keys that show reuse are admitted to
    /// the cache, so the long tail behind Cloudflare can't churn out the hot set or waste
    /// precompression CPU. Preserved across config reloads (keeps learned frequencies). Inert
    /// unless `page_cache` is `Some` (recorded on lookup, consulted on store).
    pub page_cache_admission: Arc<hj_pagecache::AdmissionFilter>,
    /// (W-TinyLFU) Base admission bar (`--page-cache-admit-threshold`): the minimum frequency a
    /// cacheable response must show before it is stored. `2` = store on the 2nd sighting
    /// (miss-miss-hit, the long-tail-rejecting default); `1` = store on the 1st (miss-hit, cache
    /// everything). Size-weighting adds +1 per 256 KiB on top (see `lscache::admission_threshold`).
    pub page_cache_admit_base: u8,
    /// XenForo hot-capsule tier. Reuses the page cache store but keys public-equivalent
    /// capsule shells separately so cookie-bearing read requests can avoid PHP.
    pub xf_capsule: XfCapsuleConfig,
    /// Loopback page-cache purge and readiness endpoints (`/__hj_cache_purge`,
    /// `/__hj_cache_ready`). `None` unless `--page-cache` is on; then every hook is inert.
    pub purge: Option<crate::purge::PurgeEndpoint>,
    /// OPS counters, grouped (see [`Metrics`]). Each inner `Arc<AtomicU64>` is SHARED
    /// across config generations: a SIGHUP reload clones `metrics` (one Arc), so a
    /// `ConnGuard`/`RequestGuard` created under any generation, and the drain loop, all
    /// touch the one true counters (see [`ServerState::reload`]).
    pub metrics: Arc<Metrics>,
    /// In-process per-request telemetry (lock-free histograms + counters), shared
    /// across config generations exactly like `metrics` so a SIGHUP reload keeps
    /// the same accumulators (see [`ServerState::reload`]).
    pub telemetry: Arc<crate::telemetry::Telemetry>,
    /// (attribution) Per-request PHP slow/sample log (`--php-slow-log`), the
    /// per-URL/user-class breakdown behind the `lsapi_ttfb` histogram. Carried
    /// across config reloads like `telemetry` (one writer task for the process
    /// lifetime). `None` = disabled — zero work on the dispatch path.
    pub php_slow: Option<Arc<crate::phpslow::PhpSlowLog>>,
    /// (obs) When set (`--request-id-header`), echo the per-request correlation id
    /// as an `X-Request-Id` response header. CLI-lifetime, so it is carried across a
    /// SIGHUP reload from `old` (not re-derived from config).
    pub request_id_header: bool,
    /// (OPS2) Shutdown signal. The io_uring accept loops select on it (stop accepting
    /// + drain in-flight connections); the main loop then drains `active_conns`.
    pub shutdown: CancellationToken,
    pub(crate) esi_vhosts: Arc<std::collections::HashSet<String>>,
}

/// Runtime OPS counters, held behind one `Arc<Metrics>` on [`ServerState`] and carried
/// across a SIGHUP reload by a single `Arc` clone (so every config generation, every
/// `ConnGuard`/`RequestGuard`, and the drain loop share the same atomics). Each field is
/// itself an `Arc<AtomicU64>` so the guards capture exactly the handle they need.
#[repr(align(128))]
#[derive(Default)]
struct AtomicShard(AtomicU64);

/// Sharded per-worker counter across [`crate::telemetry::SHARDS`] 128 B cache lines
/// so hot per-request counters never ping-pong across cores.
pub struct PaddedAtomic(Box<[AtomicShard; crate::telemetry::SHARDS]>);

impl Default for PaddedAtomic {
    fn default() -> Self {
        Self(Box::new(std::array::from_fn(|_| AtomicShard::default())))
    }
}

impl PaddedAtomic {
    #[inline]
    pub fn fetch_add(&self, val: u64, order: Ordering) -> u64 {
        self.0
            .get(crate::telemetry::shard_index())
            .map_or(0, |shard| shard.0.fetch_add(val, order))
    }

    #[inline]
    pub fn load(&self, order: Ordering) -> u64 {
        self.0
            .iter()
            .fold(0u64, |acc, s| acc.wrapping_add(s.0.load(order)))
    }
}

/// Requests inside `pipeline::handle`, counted on one cache line per worker so the ±1 of
/// every bridged request does not bounce a line all workers share. A request can leave
/// on another worker than it entered on, so one shard may sit below zero; only the sum
/// means anything.
#[derive(Default)]
pub struct ActiveRequests(PaddedAtomic);

impl ActiveRequests {
    #[inline]
    pub fn enter(&self) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }

    #[inline]
    pub fn leave(&self) {
        self.0.fetch_add(u64::MAX, Ordering::Relaxed);
    }

    /// A read racing a request can see its leave without its enter; that is zero, not 2^64-1.
    pub fn load(&self) -> u64 {
        (self.0.load(Ordering::Relaxed) as i64).max(0) as u64
    }
}

/// Why an HTTP/1 connection ended. One connection records exactly one cause, so the
/// counts add up to the connections that ended (the h2 taxonomy is `hj_h2::server`'s).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum H1ConnEnd {
    /// Our keep-alive idle timer expired.
    Idle,
    /// The peer closed cleanly between requests.
    PeerEof,
    /// The peer closed before it sent a request.
    NoRequest,
    /// A read or write failed (reset, TLS closed without close_notify, send stall).
    IoError,
    /// The request asked for the connection to close (`Connection: close`, HTTP/1.0).
    ClientClose,
    /// The keep-alive request cap was reached.
    KeepaliveCap,
    /// The response had to end with a close.
    ResponseClose,
    /// A request we refused with a 4xx and closed.
    Refused,
    /// The request head or body did not arrive in time.
    RequestTimeout,
    /// The peer closed cleanly in the middle of a request.
    Truncated,
    /// A 503 for an exhausted body-buffer budget.
    Overload,
    /// The connection was handed to an upgraded protocol.
    Upgrade,
    /// Server shutdown or drain.
    Shutdown,
    /// Any other end.
    Other,
}

impl H1ConnEnd {
    pub const ALL: [H1ConnEnd; 14] = [
        H1ConnEnd::Idle,
        H1ConnEnd::PeerEof,
        H1ConnEnd::NoRequest,
        H1ConnEnd::IoError,
        H1ConnEnd::ClientClose,
        H1ConnEnd::KeepaliveCap,
        H1ConnEnd::ResponseClose,
        H1ConnEnd::Refused,
        H1ConnEnd::RequestTimeout,
        H1ConnEnd::Truncated,
        H1ConnEnd::Overload,
        H1ConnEnd::Upgrade,
        H1ConnEnd::Shutdown,
        H1ConnEnd::Other,
    ];

    pub fn label(self) -> &'static str {
        match self {
            H1ConnEnd::Idle => "idle",
            H1ConnEnd::PeerEof => "peer_eof",
            H1ConnEnd::NoRequest => "no_request",
            H1ConnEnd::IoError => "io_error",
            H1ConnEnd::ClientClose => "client_close",
            H1ConnEnd::KeepaliveCap => "keepalive_cap",
            H1ConnEnd::ResponseClose => "response_close",
            H1ConnEnd::Refused => "refused",
            H1ConnEnd::RequestTimeout => "request_timeout",
            H1ConnEnd::Truncated => "truncated",
            H1ConnEnd::Overload => "overload",
            H1ConnEnd::Upgrade => "upgrade",
            H1ConnEnd::Shutdown => "shutdown",
            H1ConnEnd::Other => "other",
        }
    }
}

/// Connection-end counts, indexed by [`H1ConnEnd`]. Written once per connection.
#[derive(Default)]
pub struct H1ConnEnds([AtomicU64; H1ConnEnd::ALL.len()]);

impl Metrics {
    #[inline]
    pub fn record_fast_memo_hit(&self) {
        self.fast_memo_hits.fetch_add(1, Ordering::Relaxed);
    }
}

impl H1ConnEnds {
    pub fn record(&self, end: H1ConnEnd) {
        if let Some(count) = self.0.get(end as usize) {
            count.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn snapshot(&self) -> impl Iterator<Item = (&'static str, u64)> + '_ {
        H1ConnEnd::ALL
            .iter()
            .zip(&self.0)
            .map(|(end, count)| (end.label(), count.load(Ordering::Relaxed)))
    }
}

/// 64-way cache-line-padded sharded counter. Eliminates cross-core MESI RFO
/// cache-line bouncing on hot per-request counters (`fast_memo_hits`,
/// `pagecache_variant_serves`) while preserving `.fetch_add` / `.load` API.
pub type ShardedAtomic = hj_cache::ShardedCounter;

#[derive(Default)]
pub struct NativeAuthMetrics {
    pub forward_auth_allow: AtomicU64,
    pub forward_auth_deny: AtomicU64,
    pub forward_auth_error: AtomicU64,
    pub forward_auth_timeout: AtomicU64,
    pub jwt_auth_allow: AtomicU64,
    pub jwt_auth_deny: AtomicU64,
    pub basic_auth_allow: AtomicU64,
    pub basic_auth_deny: AtomicU64,
    pub route_throttle_rejected: AtomicU64,
}

#[derive(Default)]
pub struct Metrics {
    /// (OPS1) Currently-open connections (the io_uring accept loop does ±1 around each
    /// connection task); the graceful-drain loop waits on this reaching the in-flight count.
    pub active_conns: Arc<AtomicU64>,
    /// (OPS2 / observability) Requests currently executing inside `pipeline::handle` (a
    /// guard ±1) — producing the response head, NOT spanning the streamed body — so it is
    /// a handler-concurrency gauge, not the drain signal.
    pub active_requests: Arc<ActiveRequests>,
    /// (OPS3) Local loopback purges received on /__hj_cache_purge and applied.
    pub purges_received: Arc<AtomicU64>,
    /// (#349) Finished-response memo hits served on the on-core fast path.
    pub fast_memo_hits: Arc<ShardedAtomic>,
    /// (#349) Finished-response memo stores (first full-pipeline serve per key/TTL).
    pub fast_memo_stores: Arc<AtomicU64>,
    /// (#349) Memo-eligible static requests whose `.htaccess` chain refused the store
    /// (a `MemoClass` blocker) — "why is this vhost not memoizing" in one number.
    pub fast_memo_ineligible: Arc<AtomicU64>,
    /// Static body encodings served after the current request's policy checks.
    pub static_variant_hits: Arc<ShardedAtomic>,
    /// Smaller encodings retained alongside a validated cached static file.
    pub static_variant_stores: AtomicU64,
    /// Optional publishes declined because of pressure or a changed entry.
    pub static_variant_rejects: AtomicU64,
    /// (#343 Step 1) Fast-path GET/HEAD requests carrying NO Cookie header.
    pub fast_cookie_none: Arc<ShardedAtomic>,
    /// (#343 Step 1) Cookied GET/HEAD requests whose cookie names include the
    /// configured member/session markers — presumed logged-in, not a fast-path
    /// extension candidate.
    pub fast_cookie_member_session: Arc<ShardedAtomic>,
    /// (#343 Step 1) Cookied GET/HEAD requests with NO member/session marker — the
    /// benign-cookie population an on-core fast-path extension could serve.
    pub fast_cookie_benign_only: Arc<ShardedAtomic>,
    /// Why on-core `fast_serve` requests bridged to the tokio pipeline, per reason.
    pub fast_bridge: Arc<crate::pipeline::fast_bridge::FastBridgeCounters>,
    /// Page-cache lookups split by caller (on-core probe vs dispatch) and outcome.
    pub pagecache_lookup: Arc<crate::lscache::LookupCounters>,
    /// TLS connections that completed a FULL handshake (rustls `HandshakeKind::Full`
    /// or `FullWithHelloRetryRequest`). Compared against `_resumed` to size the
    /// resumption win the client-verify `NoServerSessions` posture forfeits.
    pub tls_handshakes_full: Arc<AtomicU64>,
    /// TLS connections that completed a RESUMED handshake (session ticket/PSK).
    pub tls_handshakes_resumed: Arc<AtomicU64>,
    /// Full handshakes that needed a HelloRetryRequest (an extra round trip), a subset of
    /// `tls_handshakes_full`.
    pub tls_handshakes_hello_retry: Arc<AtomicU64>,
    /// H1 keep-alive connections closed by our idle timer vs. by the peer (the h2 split lives
    /// in `hj_h2::server::connection_close_counts`).
    pub h1_idle_closes: Arc<AtomicU64>,
    pub h1_peer_closes: Arc<AtomicU64>,
    /// Every HTTP/1 connection end, by cause.
    pub h1_conn_ends: Arc<H1ConnEnds>,
    /// Last accepted `/cache-entries` debug render, in unix milliseconds.
    pub cache_entries_last_ms: Arc<AtomicU64>,
    /// Accepted `/cache-entries` renders.
    pub cache_entries_renders: Arc<AtomicU64>,
    /// `/cache-entries` requests rejected by the debug-render throttle.
    pub cache_entries_throttled: Arc<AtomicU64>,
    /// Native middleware auth & per-route throttle counters (forward_auth, JWT,
    /// Basic Auth, and per-route 429s). Shared across SIGHUP reloads.
    pub native_auth: Arc<NativeAuthMetrics>,
    /// Rewrite-outcome cache hits (a memoized result skipped full chain evaluation).
    pub rewrite_outcome_hits: Arc<PaddedAtomic>,
    /// Rewrite-outcome cache misses (cacheable chain, evaluated + stored).
    pub rewrite_outcome_misses: Arc<PaddedAtomic>,
    /// Requests whose rewrite chain was not outcome-cacheable (an unkeyable
    /// per-request input — e.g. `%{HTTP_COOKIE}` — poisons the whole chain), or
    /// whose live env seed carried an assumed-empty name. Not counted when the
    /// cache is disabled outright (`--rewrite-outcome-ttl-ms 0`).
    pub rewrite_outcome_uncacheable: Arc<PaddedAtomic>,
    /// XenForo capsule hits served from the dedicated capsule key.
    pub xf_capsule_hits_dedicated: Arc<PaddedAtomic>,
    /// XenForo capsule stale hits served from the dedicated capsule key.
    pub xf_capsule_stale_hits_dedicated: Arc<AtomicU64>,
    /// XenForo capsule hits served from a safe public shell fallback.
    pub xf_capsule_hits_public_fallback: Arc<PaddedAtomic>,
    /// XenForo capsule stale hits served from a safe public shell fallback.
    pub xf_capsule_stale_hits_public_fallback: Arc<AtomicU64>,
    /// XenForo capsule misses on the dedicated capsule key.
    pub xf_capsule_misses_dedicated: Arc<AtomicU64>,
    /// XenForo capsule misses on the public shell fallback key.
    pub xf_capsule_misses_public_fallback: Arc<AtomicU64>,
    /// XenForo capsule requests bypassed because lookup preconditions failed.
    pub xf_capsule_bypass_not_allowed: Arc<AtomicU64>,
    /// Dedicated capsule shells stored. The dedicated key deliberately skips the W-TinyLFU
    /// admission gate (see `lscache::cache_store`), so this gauges the un-gated store rate —
    /// watch it against capsule evictions for LRU churn before adding a separate admission sketch.
    pub xf_capsule_dedicated_stores: Arc<AtomicU64>,
    /// Precompressed page-cache variants built by first-hit fills, and hits served from one,
    /// per codec (zstd, br, gzip — see `lscache::VARIANT_CODECS`).
    pub pagecache_variant_fills: Arc<[PaddedAtomic; 3]>,
    pub pagecache_variant_serves: Arc<[ShardedAtomic; 3]>,
    /// Cacheable misses forwarded while the backend was still writing them
    /// (`--page-cache-stream-fill-vhosts`), and how many of those were stored at the end.
    pub pagecache_stream_fills: Arc<AtomicU64>,
    pub pagecache_stream_fill_stores: Arc<AtomicU64>,
    /// Admitted variants the per-URL vary bookkeeping refused (base-hash collision, or the
    /// spec map's bounds could make no room).
    pub pagecache_url_vary_refused: Arc<AtomicU64>,
    /// Capsule hits served to a logged-in MEMBER request (member opt-in cookie present). Paired
    /// with `xf_capsule_hits_guest` this answers "are members actually hitting the capsule, or
    /// falling through to PHP?" — bumped at every capsule serve site alongside the per-source
    /// counters above.
    pub xf_capsule_hits_member: Arc<PaddedAtomic>,
    /// Capsule hits served to a GUEST request (no member candidate cookie).
    pub xf_capsule_hits_guest: Arc<PaddedAtomic>,
    /// Shell-age summary (Prometheus summary style): the sum of `now - stored_at` (seconds) over
    /// every capsule hit. `…/count` gives the mean served shell age — validates the stale window.
    pub xf_capsule_shell_age_secs_sum: Arc<PaddedAtomic>,
    /// Count of shell-age observations (one per capsule hit); denominator for the age summary.
    pub xf_capsule_shell_age_secs_count: Arc<PaddedAtomic>,
    /// Member capsule requests dropped because the deterministic member-canary bucket rejected
    /// them (the member opted in but their sticky bucket is outside the ramp). Makes the ramp
    /// denominator visible; distinct from `xf_capsule_bypass_not_allowed` (other precondition
    /// failures).
    pub xf_capsule_canary_filtered: Arc<AtomicU64>,
    /// (shared-paths) Member lookups routed to the PUBLIC cache tier because the request
    /// matched a `--page-cache-shared-paths` matcher and the sticky canary admitted it.
    /// Counted once per request (at the cache-lookup routing decision, not the store's).
    pub page_cache_shared_path_public_routes: Arc<AtomicU64>,
    /// (shared-paths) Member lookups that matched a `--page-cache-shared-paths` matcher but
    /// were kept on the private tier by the deterministic canary bucket (ramp denominator).
    pub page_cache_shared_path_canary_skipped: Arc<AtomicU64>,
}

#[derive(Default)]
pub struct DictRecompressMetrics {
    pub queued: AtomicU64,
    /// Finalize tasks NOT spawned: dict pool saturated (`DICT_FILL_CONCURRENCY`
    /// slots busy) or duplicate key in flight. A store burst that exceeds the
    /// pool leaves its overflow as full-size identity — this is the visibility
    /// for that (previously silent) degradation.
    pub dropped: AtomicU64,
    pub attempts: AtomicU64,
    pub completed: AtomicU64,
    /// Total of `skipped_by_reason`, kept as its own series for existing dashboards.
    pub skipped: AtomicU64,
    /// Indexed by [`DictSkip`].
    pub skipped_by_reason: [AtomicU64; DictSkip::ALL.len()],
    pub input_bytes: AtomicU64,
    pub output_bytes: AtomicU64,
    pub saved_bytes: AtomicU64,
    /// Per-vhost Unix timestamp for the rate-limited saturation warning.
    pub last_saturation_warn_epoch_secs: AtomicU64,
}

impl DictRecompressMetrics {
    pub fn skip(&self, why: DictSkip, n: u64) {
        self.skipped.fetch_add(n, Ordering::Relaxed);
        self.skipped_by_reason[why as usize].fetch_add(n, Ordering::Relaxed);
    }
}

/// Why a stored entry was left as its identity body instead of being dict-compressed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DictSkip {
    /// Already attempted, or no longer the current version when the job claimed it.
    Claimed,
    /// The resident body could not be read back for the hit-path retry.
    BodyMissing,
    /// The encode saved less than the 12.5% savings gate.
    Savings,
    /// Replaced, purged, or evicted while the encode ran.
    LostRace,
    /// Not a compressible content type (images, archives), so never encoded.
    ContentType,
    /// Below the compressor's minimum size (e.g. a cached redirect's empty body).
    TooSmall,
}

impl DictSkip {
    pub const ALL: [DictSkip; 6] = [
        DictSkip::Claimed,
        DictSkip::BodyMissing,
        DictSkip::Savings,
        DictSkip::LostRace,
        DictSkip::ContentType,
        DictSkip::TooSmall,
    ];

    pub fn label(self) -> &'static str {
        match self {
            DictSkip::Claimed => "claimed",
            DictSkip::BodyMissing => "body_missing",
            DictSkip::Savings => "savings",
            DictSkip::LostRace => "lost_race",
            DictSkip::ContentType => "content_type",
            DictSkip::TooSmall => "too_small",
        }
    }
}

/// Where a log file actually goes. Test and benchmark instances (the PGO gather, the h2spec
/// gate) load the PRODUCTION config; with `HTTPJET_LOG_DIR` set, every log file they would
/// open lands in that directory under its own file name instead, so they never write to,
/// rotate, or create root-owned files in the production log directory.
pub(crate) fn redirect_log_path(path: &std::path::Path) -> std::path::PathBuf {
    static DIR: std::sync::OnceLock<Option<std::path::PathBuf>> = std::sync::OnceLock::new();
    let dir = DIR.get_or_init(|| {
        std::env::var_os("HTTPJET_LOG_DIR")
            .filter(|v| !v.is_empty())
            .map(std::path::PathBuf::from)
    });
    match (dir, path.file_name()) {
        (Some(dir), Some(name)) => dir.join(name),
        _ => path.to_path_buf(),
    }
}

/// The log writers by the file they write.
///
/// Sites may name one log file. Each writer counts what it wrote and rotates the file by
/// that count, so two on one file would let it outgrow its limit, and the one that did
/// not rotate would go on writing to the archive, which may be compressed and deleted.
#[derive(Default)]
struct LogWriters(HashMap<std::path::PathBuf, AccessLogger>);

impl LogWriters {
    fn open(
        &mut self,
        path: &std::path::Path,
        format: LogFormat,
        spawn: impl FnOnce(&std::path::Path) -> AccessLogger,
    ) -> Arc<AccessLogger> {
        let path = log_file_identity(path);
        let writer = self.0.entry(path).or_insert_with_key(|path| spawn(path));
        Arc::new(writer.with_format(format))
    }
}

fn distinct_writers<'a>(
    loggers: impl Iterator<Item = &'a Arc<AccessLogger>>,
) -> Vec<&'a AccessLogger> {
    let mut writers: Vec<&AccessLogger> = Vec::new();
    for logger in loggers {
        if !writers.iter().any(|known| known.same_writer(logger)) {
            writers.push(logger);
        }
    }
    writers
}

/// The file behind a configured log path: redirected, with its directory's links resolved.
fn log_file_identity(path: &std::path::Path) -> std::path::PathBuf {
    let path = redirect_log_path(path);
    match (
        path.parent().map(std::path::Path::canonicalize),
        path.file_name(),
    ) {
        (Some(Ok(dir)), Some(name)) => dir.join(name),
        _ => path,
    }
}

/// The server's access log, for vhosts that declare none: its path, and the size and the
/// days it is kept to. It carries the access record of every vhost without its own file
/// (#248); at the former 10 MB x 7 days it was too thin for incident forensics.
fn unified_access_log(server: &ServerConfig) -> (std::path::PathBuf, (u64, u64)) {
    let setting = |name: &str, default: u64| {
        std::env::var(name)
            .ok()
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(default)
    };
    (
        server.server_root.join("logs/httpjet_access.log"),
        (
            setting("HTTPJET_ACCESS_ROLLING_BYTES", 50 * 1024 * 1024),
            setting("HTTPJET_ACCESS_KEEP_DAYS", 30),
        ),
    )
}

/// Vhosts whose log file the server or another vhost already writes with other rotation
/// settings. One writer serves the file, with the settings of the first.
pub(crate) fn conflicting_log_files(server: &ServerConfig) -> Vec<String> {
    let (unified, settings) = unified_access_log(server);
    let mut declared = HashMap::from([(
        log_file_identity(&unified),
        ("the server's access log".to_string(), settings),
    )]);
    let mut conflicts = Vec::new();
    for (name, decl) in &server.vhosts {
        let Some(config) = decl.config.as_deref() else {
            continue;
        };
        for log in [&config.error_log_file, &config.access_log_file]
            .into_iter()
            .flatten()
        {
            let settings = (log.rolling_bytes, log.keep_days);
            let path = log_file_identity(&log.path);
            let (first, used) = declared
                .entry(path)
                .or_insert_with(|| (format!("vhost '{name}'"), settings));
            if *used != settings {
                conflicts.push(format!(
                    "vhost '{name}' and {first} write {} with different rollingSize or keepDays: those of {first} apply",
                    log.path.display()
                ));
            }
        }
    }
    conflicts
}

/// The config-derived half of [`ServerState`] — everything rebuilt from a parsed
/// `ServerConfig`. A SIGHUP reload recomputes exactly this and carries the runtime
/// half (caches, pools, logger, counters, shutdown) over unchanged.
struct ConfigDerived {
    router: Arc<Router>,
    serve_config: ServeConfig,
    static_handler: StaticFiles,
    inline_rules: HashMap<String, Arc<RuleSet>>,
    ext_by_name: HashMap<String, ExtProcessor>,
    proxy_targets: HashMap<String, Arc<hj_proxy::ProxyTarget>>,
    vhost_proxy_targets: HashMap<(String, String), Arc<hj_proxy::ProxyTarget>>,
    php_suffixes: HashSet<String>,
    has_cgi_script_routes: bool,
    acl: Arc<AccessControl>,
    client_throttle: hj_acl::ClientThrottle,
    route_throttles:
        HashMap<String, Vec<(hj_core::config::RouteRateLimit, Arc<hj_acl::ClientThrottle>)>>,
    compress: Arc<Compress>,
    expires: Arc<ExpiresRules>,
    mtls_required_vhosts: HashSet<String>,
}

/// Validate every enabled proxy context against the exact processor lookup the
/// request pipeline uses: vhost-local first, then the last same-named global
/// declaration. An unresolved or wrong-kind route must not survive into a
/// generation where it could fall through to another terminal handler.
pub(crate) fn validate_proxy_contexts(server: &ServerConfig) -> Result<(), String> {
    for (vhost_name, declaration) in &server.vhosts {
        let Some(vhost) = declaration.config.as_ref() else {
            continue;
        };
        for context in vhost.contexts.iter().filter(|context| {
            context.enabled && context.kind == hj_core::config::ContextKind::Proxy
        }) {
            let Some(handler) = context
                .handler
                .as_deref()
                .filter(|handler| !handler.is_empty())
            else {
                return Err(format!(
                    "vhost {vhost_name:?} proxy context {:?} has no handler",
                    context.uri
                ));
            };
            let processor = vhost
                .extra_ext_processors
                .iter()
                .find(|processor| processor.name == handler)
                .or_else(|| {
                    server
                        .ext_processors
                        .iter()
                        .rev()
                        .find(|processor| processor.name == handler)
                });
            match processor {
                Some(processor) if processor.kind == ExtKind::Proxy => {}
                Some(processor) => {
                    return Err(format!(
                        "vhost {vhost_name:?} proxy context {:?} resolves handler {handler:?} to non-proxy processor kind {:?}",
                        context.uri, processor.kind
                    ));
                }
                None => {
                    return Err(format!(
                        "vhost {vhost_name:?} proxy context {:?} references unknown handler {handler:?}",
                        context.uri
                    ));
                }
            }
        }
    }
    Ok(())
}

/// Build the config-derived half from a parsed config. Used by both
/// [`ServerState::new`] (boot) and [`ServerState::reload`] (SIGHUP) so the two
/// can never drift.
fn build_config_derived(
    server: &Arc<ServerConfig>,
    cf_send_zstd: bool,
) -> Result<ConfigDerived, String> {
    validate_proxy_contexts(server)?;
    let router = Arc::new(Router::build(server.clone()));
    let serve_config = ServeConfig::from_tuning(&server.tuning);
    let php_suffixes = server
        .php_config
        .as_ref()
        .map(|p| p.suffixes.iter().map(|s| s.to_ascii_lowercase()).collect())
        .unwrap_or_default();
    // This summarizes DECLARED suffix routes, not successfully constructed
    // FastCGI processors. Keeping those concepts separate preserves the
    // source-disclosure guard: a route that names a missing processor must
    // still enter script dispatch and return 503. The common configuration has
    // no CGI routes, so request routing can skip both per-vhost suffix scans.
    let has_cgi_script_routes = server.vhosts.values().any(|declaration| {
        declaration.config.as_ref().is_some_and(|vhost| {
            vhost
                .script_handlers
                .iter()
                .any(|handler| handler.kind == hj_core::config::ContextKind::Cgi)
        })
    });

    // Pre-parse each vhost's inline rewrite rules once.
    let mut inline_rules = HashMap::new();
    for (name, decl) in &server.vhosts {
        if let Some(cfg) = &decl.config {
            if cfg.rewrite.enable && !cfg.rewrite.rules.trim().is_empty() {
                match RuleSet::parse(&cfg.rewrite.rules) {
                    Ok(rs) => {
                        inline_rules.insert(name.clone(), Arc::new(rs));
                    }
                    // Dropping the whole ruleset would fail OPEN (its [F] denies and
                    // [P] routes vanish silently); refuse the config instead, so a
                    // reload keeps the previous state and `check` reports it (#754/#755).
                    Err(e) => {
                        return Err(format!(
                            "vhost {name}: inline rewrite rules do not parse: {e}"
                        ));
                    }
                }
            }
        }
    }

    let ext_by_name: HashMap<String, ExtProcessor> = server
        .ext_processors
        .iter()
        .map(|e| (e.name.clone(), e.clone()))
        .collect();
    let proxy_targets: HashMap<String, Arc<hj_proxy::ProxyTarget>> = ext_by_name
        .iter()
        .filter(|(_, ep)| ep.kind == hj_core::config::ExtKind::Proxy)
        .map(|(name, ep)| {
            (
                name.clone(),
                Arc::new(hj_proxy::ProxyTarget::from_ext_processor(ep)),
            )
        })
        .collect();
    let mut vhost_proxy_targets: HashMap<(String, String), Arc<hj_proxy::ProxyTarget>> =
        HashMap::new();
    for (vhost_name, decl) in &server.vhosts {
        let Some(vh) = decl.config.as_deref() else {
            continue;
        };
        for ep in &vh.extra_ext_processors {
            if ep.kind == hj_core::config::ExtKind::Proxy {
                let target = Arc::new(
                    hj_proxy::ProxyTarget::from_ext_processor(ep)
                        .in_scope(format!("vhost:{vhost_name}")),
                );
                vhost_proxy_targets
                    .entry((vhost_name.clone(), ep.name.clone()))
                    .or_insert(target);
            }
        }
    }

    // (#2) Collect the set of vhosts whose trust model REQUIRES mTLS, i.e. they are mapped on a
    // secure listener with `clientVerify == 2` (require). ONLY mode 2 mandates a client cert; modes
    // 1 and 3 are OPTIONAL (OLS SSL_VERIFY_PEER — a missing cert is allowed), so they do not require
    // mTLS and must not be conflated with 2. These required vhosts must not be served on a
    // plain-HTTP listener without TLS.
    let mut mtls_required_vhosts: HashSet<String> = HashSet::new();
    for l in &server.listeners {
        let requires_cert = l.secure
            && l.tls
                .as_ref()
                .map(|t| t.client_verify == 2)
                .unwrap_or(false);
        if requires_cert {
            for m in &l.vhost_map {
                mtls_required_vhosts.insert(m.vhost.clone());
            }
        }
    }

    for listener in &server.listeners {
        listener.validate_proxy_protocol()?;
    }
    let acl = Arc::new(AccessControl::from_security(&server.security)?);
    let client_throttle = hj_acl::ClientThrottle::from_tuning(&server.tuning);
    let mut route_throttles = HashMap::new();
    for (vh_name, decl) in &server.vhosts {
        if let Some(vh_cfg) = decl.config.as_deref()
            && !vh_cfg.route_rate_limits.is_empty()
        {
            let entries = vh_cfg
                .route_rate_limits
                .iter()
                .map(|rule| {
                    let tuning = hj_core::config::Tuning {
                        per_ip_rate: rule.max_requests,
                        per_ip_rate_window: std::time::Duration::from_secs(rule.window_secs.max(1)),
                        ..Default::default()
                    };
                    (
                        rule.clone(),
                        Arc::new(hj_acl::ClientThrottle::from_tuning(&tuning)),
                    )
                })
                .collect();
            route_throttles.insert(vh_name.clone(), entries);
        }
    }
    let compress = Arc::new(Compress::from_tuning(&server.tuning).with_cf_send_zstd(cf_send_zstd));
    let expires = Arc::new(ExpiresRules::from_pairs(
        server
            .expires
            .by_type
            .iter()
            .map(|(t, v)| (t.clone(), v.clone())),
    ));

    Ok(ConfigDerived {
        router,
        serve_config,
        static_handler: StaticFiles::with_egress_conditions()
            .with_mime_types(server)
            .with_cf_send_zstd(cf_send_zstd),
        inline_rules,
        ext_by_name,
        proxy_targets,
        vhost_proxy_targets,
        php_suffixes,
        has_cgi_script_routes,
        acl,
        client_throttle,
        route_throttles,
        compress,
        expires,
        mtls_required_vhosts,
    })
}

/// The config-derived construction `ServerState::new` performs, minus every
/// side effect (no logger spawn, no socket, no connection): `check` runs it so the
/// deploy gate refuses exactly the configs boot and SIGHUP refuse (#884).
pub(crate) fn validate_serving_config(server: &Arc<ServerConfig>) -> Result<(), String> {
    build_config_derived(server, false)?;
    build_geo_rules(server)?;
    let budget = Arc::new(hj_core::budget::BodyBufferBudget::new(
        hj_core::budget::DEFAULT_BODY_BUFFER_MEM,
    ));
    configured_fastcgi_handlers(server, &budget)?;
    Ok(())
}

/// Vhosts whose per-vhost `<logging>` access/error file spec differs between two
/// configs. Those writers are process-lifetime, so a SIGHUP cannot apply the change.
pub(crate) fn vhost_log_spec_changes(old: &ServerConfig, new: &ServerConfig) -> Vec<String> {
    let spec = |cfg: &ServerConfig, name: &str| {
        cfg.vhosts
            .get(name)
            .and_then(|decl| decl.config.as_deref())
            .map(|vhost| (vhost.access_log_file.clone(), vhost.error_log_file.clone()))
            .unwrap_or_default()
    };
    let mut names: Vec<&String> = old.vhosts.keys().chain(new.vhosts.keys()).collect();
    names.sort_unstable();
    names.dedup();
    names
        .into_iter()
        .filter(|name| spec(old, name) != spec(new, name))
        .cloned()
        .collect()
}

fn configured_proxy_targets(server: &ServerConfig) -> Vec<ProxyTarget> {
    let mut targets: Vec<_> = server
        .ext_processors
        .iter()
        .filter(|processor| processor.kind == ExtKind::Proxy)
        .map(ProxyTarget::from_ext_processor)
        .collect();
    for (name, decl) in &server.vhosts {
        if let Some(vhost) = &decl.config {
            targets.extend(
                vhost
                    .extra_ext_processors
                    .iter()
                    .filter(|ep| ep.kind == ExtKind::Proxy)
                    .map(|ep| {
                        ProxyTarget::from_ext_processor(ep).in_scope(format!("vhost:{name}"))
                    }),
            );
        }
    }
    targets
}

fn configured_fastcgi_handlers(
    server: &ServerConfig,
    body_budget: &Arc<hj_core::budget::BodyBufferBudget>,
) -> Result<HashMap<(Option<String>, String), Arc<FastCgi>>, String> {
    fn insert(
        handlers: &mut HashMap<(Option<String>, String), Arc<FastCgi>>,
        scope: Option<String>,
        processor: &ExtProcessor,
        max_body: u64,
        body_budget: &Arc<hj_core::budget::BodyBufferBudget>,
    ) -> Result<(), String> {
        if processor.kind != ExtKind::FastCgi {
            return Ok(());
        }
        let endpoint = match &processor.address {
            ExtAddress::Tcp(address) => FastCgiEndpoint::Tcp(*address),
            ExtAddress::HostPort(address) if !address.trim().is_empty() => {
                FastCgiEndpoint::TcpHost(address.clone())
            }
            ExtAddress::Uds(path) if !path.as_os_str().is_empty() => {
                FastCgiEndpoint::Unix(path.clone())
            }
            _ => {
                return Err(format!(
                    "FastCGI processor {} has an empty address",
                    processor.name
                ));
            }
        };
        let pool = Arc::new(
            FastCgiPool::new(
                endpoint,
                processor.max_conns as usize,
                processor.init_timeout,
                processor.pc_keep_alive_timeout,
            )
            .map_err(|error| format!("FastCGI processor {}: {error}", processor.name))?,
        );
        let handler = FastCgi::new(pool)
            .max_body(max_body)
            .body_buffer_budget(Arc::clone(body_budget))
            .base_env(processor.env.clone())?;
        let key = (scope, processor.name.clone());
        if handlers.insert(key, Arc::new(handler)).is_some() {
            return Err(format!("duplicate FastCGI processor {}", processor.name));
        }
        Ok(())
    }

    let mut handlers = HashMap::new();
    for processor in &server.ext_processors {
        insert(
            &mut handlers,
            None,
            processor,
            server.tuning.max_req_body_size,
            body_budget,
        )?;
    }
    for (vhost_name, declaration) in &server.vhosts {
        if let Some(vhost) = &declaration.config {
            for processor in &vhost.extra_ext_processors {
                insert(
                    &mut handlers,
                    Some(vhost_name.clone()),
                    processor,
                    server.tuning.max_req_body_size,
                    body_budget,
                )?;
            }
        }
    }
    Ok(handlers)
}

/// Build the host-owned expires transform state. Called from both
/// `ServerState::new` and `reload` so the two generations stay identical.
fn build_expires_transform(
    expires: &Arc<ExpiresRules>,
    expires_enabled: bool,
    vhost_expires: &HashMap<String, Arc<ExpiresRules>>,
    vhost_expires_enabled: &HashMap<String, bool>,
) -> Arc<crate::pipeline::ExpiresTransform> {
    Arc::new(crate::pipeline::ExpiresTransform {
        expires: expires.clone(),
        expires_enabled,
        vhost_expires: vhost_expires.clone(),
        vhost_expires_enabled: vhost_expires_enabled.clone(),
    })
}

/// Per-vhost `<expires>` blocks, resolved the way OLS does: `enableExpires`
/// inherits the server value unless the vhost declares it, and the vhost's
/// `expiresByType` entries override per type on top of the server's. Rules stay
/// compiled independently of the enabled bit so a descendant `.htaccess`
/// `ExpiresActive On` can inherit them.
fn build_vhost_expires(
    server: &ServerConfig,
) -> (HashMap<String, Arc<ExpiresRules>>, HashMap<String, bool>) {
    let mut out = HashMap::new();
    let mut enabled_out = HashMap::new();
    for (name, decl) in &server.vhosts {
        let Some(cfg) = &decl.config else { continue };
        let Some(ex) = &cfg.expires else { continue };
        let enabled = if ex.enable_declared {
            ex.enabled
        } else {
            server.expires.enabled
        };
        // Keep MIME rules even while this level is disabled: a descendant
        // `.htaccess` may explicitly turn expiry back on and inherit them.
        let rules = ExpiresRules::from_pairs(
            server
                .expires
                .by_type
                .iter()
                .chain(ex.by_type.iter())
                .map(|(t, v)| (t.clone(), v.clone())),
        );
        out.insert(name.clone(), Arc::new(rules));
        enabled_out.insert(name.clone(), enabled);
    }
    (out, enabled_out)
}

/// RAM the static store may use beside a page cache whose own allowance is smaller. Small
/// hot tiers exist to send page bodies to tmpfs, and static files have no such tier.
const STATIC_MEM_FLOOR: u64 = 8 * 1024 * 1024;

/// Limits of the static-file store: the static tuning caps. With a page cache it comes on
/// top of that cache's RAM, so it also stays within the page cache's own RAM allowance for
/// bodies, and takes its per-file limit.
fn static_store_config(
    server: &ServerConfig,
    page_cache: Option<&hj_pagecache::PageStore>,
) -> hj_pagecache::StoreConfig {
    let caps = hj_cache::StaticCaps::from_tuning(&server.tuning);
    let mut max_mem_bytes = caps.total;
    let mut max_file = caps.max_object;
    if let Some(pages) = page_cache {
        let limits = pages.config();
        let allowance = if pages.has_disk() {
            limits.hot_mem_bytes
        } else {
            limits.max_mem_bytes
        };
        max_mem_bytes = max_mem_bytes.min(allowance.max(STATIC_MEM_FLOOR));
        max_file = limits.max_static_obj_bytes;
    }
    hj_pagecache::StoreConfig {
        max_mem_bytes: max_mem_bytes.max(1),
        max_disk_bytes: 0,
        store_path: None,
        hot_mem_bytes: 0,
        max_obj_bytes: max_file,
        max_static_obj_bytes: max_file,
        // An even split can be less than one large file, so only the total counts.
        shard_mem_bytes: max_mem_bytes,
        ..hj_pagecache::StoreConfig::default()
    }
}

impl ServerState {
    #[inline]
    pub(crate) fn alt_svc_for(&self, local: std::net::SocketAddr) -> Option<&http::HeaderValue> {
        if self.alt_svc_ports.is_empty() {
            self.alt_svc.as_ref()
        } else {
            self.alt_svc_ports.get(&local.port())
        }
    }

    pub(crate) fn fastcgi_handler(
        &self,
        vhost_name: &str,
        processor_name: &str,
    ) -> Option<&Arc<FastCgi>> {
        self.fastcgi
            .get(&(Some(vhost_name.to_string()), processor_name.to_string()))
            .or_else(|| self.fastcgi.get(&(None, processor_name.to_string())))
    }

    /// (#248) The access logger for a request served by `vhost_name`: the vhost's
    /// own `<logging><accessLog>` file when it declares one, else the unified log.
    #[inline]
    pub fn access_logger_for(&self, vhost_name: &str) -> Option<&Arc<AccessLogger>> {
        if self.vhost_access_logs.is_empty() {
            return self.access_log.as_ref();
        }
        self.vhost_access_logs
            .get(vhost_name)
            .map(|v| &v.logger)
            .or(self.access_log.as_ref())
    }

    /// Every access-log writer once, though several vhosts may write one file.
    pub fn access_log_writers(&self) -> Vec<&AccessLogger> {
        distinct_writers(
            self.access_log
                .iter()
                .chain(self.vhost_access_logs.values().map(|log| &log.logger)),
        )
    }

    /// Every error-log writer once; see [`Self::access_log_writers`].
    pub fn error_log_writers(&self) -> Vec<&AccessLogger> {
        distinct_writers(self.vhost_error_logs.values())
    }

    /// (#248) The vhost's own error-log writer, if its `<logging><log>` declares one.
    #[inline]
    pub fn vhost_error_logger(&self, vhost_name: &str) -> Option<&Arc<AccessLogger>> {
        if self.vhost_error_logs.is_empty() {
            return None;
        }
        self.vhost_error_logs.get(vhost_name)
    }

    // Boot-time constructor; the params mirror the CLI flags one-to-one.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        server: Arc<ServerConfig>,
        lsapi: Option<Arc<LsapiRegistry>>,
        alt_svc: Option<String>,
        page_cache: Option<Arc<hj_pagecache::PageStore>>,
        page_cache_dicts: Arc<hj_compress::PageDictRegistry>,
        page_cache_admit_base: u8,
        xf_capsule: XfCapsuleConfig,
        purge: Option<crate::purge::PurgeEndpoint>,
        cf_send_zstd: bool,
        php_slow: Option<Arc<crate::phpslow::PhpSlowLog>>,
        request_id_header: bool,
        rewrite_tuning: RewriteTuning,
    ) -> Result<Arc<Self>, String> {
        // (OPS2) One shutdown token the io_uring accept loops select on (stop accepting,
        // then drain in-flight connections before teardown).
        let shutdown = CancellationToken::new();
        let cd = build_config_derived(&server, cf_send_zstd)?;
        let static_cache = Arc::new(hj_pagecache::PageStore::new(static_store_config(
            &server,
            page_cache.as_deref(),
        )));

        // Spawn the access logger (we are inside the tokio runtime here).
        let mut log_writers = LogWriters::default();
        let access_log = {
            let (path, (rolling_bytes, keep_days)) = unified_access_log(&server);
            let format = crate::state::access_log_format();
            Some(log_writers.open(&path, format, |path| {
                let syslog = build_syslog_tap(&server);
                AccessLogger::spawn_coalesced(path, format, rolling_bytes, keep_days, true, syslog)
            }))
        };

        for conflict in conflicting_log_files(&server) {
            tracing::warn!("{conflict}");
        }
        // (#248) A handle on the rolling writer of each vhost's own access file.
        let mut vhost_access_logs: HashMap<String, VhostAccessLogger> = HashMap::new();
        let mut vhost_error_logs: HashMap<String, Arc<AccessLogger>> = HashMap::new();
        for (name, decl) in &server.vhosts {
            let Some(cfg) = decl.config.as_deref() else {
                continue;
            };
            // (#248) The per-vhost error file (rolling writer reused for arbitrary
            // error lines) is independent of whether an access file is declared.
            if let Some(err) = cfg.error_log_file.as_ref() {
                let format = crate::state::access_log_format();
                vhost_error_logs.insert(
                    name.clone(),
                    log_writers.open(&err.path, format, |path| {
                        AccessLogger::spawn(path, format, err.rolling_bytes, err.keep_days, false)
                    }),
                );
            }
            let Some(spec) = cfg.access_log_file.as_ref() else {
                continue;
            };
            tracing::info!(
                vhost = %name,
                path = %spec.path.display(),
                "per-vhost access log active (LSWS <logging><accessLog useServer=0>)"
            );
            let format = vhost_access_log_format(spec.log_headers);
            let logger = log_writers.open(&spec.path, format, |path| {
                AccessLogger::spawn_coalesced(
                    path,
                    format,
                    spec.rolling_bytes,
                    spec.keep_days,
                    false,
                    None,
                )
            });
            vhost_access_logs.insert(name.clone(), VhostAccessLogger { logger });
        }

        // Parse Alt-Svc once (unparseable degrades to none) and build the transform pipeline.
        let alt_svc = alt_svc.and_then(|s| hj_rewrite::constant_value(&s));
        let (vhost_expires, vhost_expires_enabled) = build_vhost_expires(&server);
        let expires_transform = build_expires_transform(
            &cd.expires,
            server.expires.enabled,
            &vhost_expires,
            &vhost_expires_enabled,
        );
        // Bound on concurrent stale-while-revalidate background renders. Kept small so a
        // burst of stale hits can't starve live traffic of lsphp workers; excess refreshes
        // are skipped (the stale entry stays servable and the next hit retries).
        const REFRESH_CONCURRENCY: usize = 8;
        // (PC2-lazy) Variant fills are short + lower-priority than refreshes; a small cap bounds
        // their CPU (excess fills are skipped and retried on the next hit).
        const VARIANT_FILL_CONCURRENCY: usize = 4;
        // Dictionary compression runs on every STORE (not just the first hit), so this cap is what
        // bounds its CPU against live traffic. Deliberately narrow: an encode is tens of ms, and a
        // dropped job is harmless — the identity entry stays fully servable and the next hit
        // retries it. Two slots clear the observed store rate several times over.
        const DICT_FILL_CONCURRENCY: usize = 2;
        // Telemetry carries a dense per-vhost index, built once here from the config
        // vhost names (captured before `server` is moved into the struct below) and
        // kept across SIGHUP via the shared `Arc`.
        let telemetry = Arc::new(crate::telemetry::Telemetry::new(
            server.vhosts.keys().cloned(),
        ));
        let proxy_targets = configured_proxy_targets(&server);
        let proxy = Arc::new(Proxy::with_targets(proxy_targets));
        let geo = Arc::new(build_geo_rules(&server)?);
        let body_budget = lsapi.as_ref().map(|r| r.body_budget()).unwrap_or_else(|| {
            Arc::new(hj_core::budget::BodyBufferBudget::new(
                hj_core::budget::DEFAULT_BODY_BUFFER_MEM,
            ))
        });
        let fastcgi = configured_fastcgi_handlers(&server, &body_budget)?;
        let extensions = Arc::new(crate::extensions::compiled_registry());
        for (name, kind) in extensions.registrations() {
            tracing::info!(extension = name, kind, "compile-time extension registered");
        }
        Ok(Arc::new(ServerState {
            esi_vhosts: Default::default(),
            generation: 1,
            trust_epoch: Arc::new(()),
            response_cache_epoch: None,
            #[cfg(feature = "acme")]
            acme: None,
            config_fingerprint: crate::admin::fingerprint(&server),
            server,
            router: cd.router,
            page_cache_inflight: Arc::new(crate::lscache::InflightRegistry::default()),
            page_cache_refresh: crate::lscache::RefreshRegistry::new(REFRESH_CONCURRENCY),
            page_cache_variant_fill: crate::lscache::RefreshRegistry::new(VARIANT_FILL_CONCURRENCY),
            page_cache_dict_fill: crate::lscache::RefreshRegistry::new(DICT_FILL_CONCURRENCY),
            page_cache_dict_metrics: Arc::new(dashmap::DashMap::new()),
            page_cache_admission: Arc::new(hj_pagecache::AdmissionFilter::new(
                page_cache
                    .as_ref()
                    .map(|c| c.config().max_mem_bytes)
                    .unwrap_or(128 * 1024 * 1024),
            )),
            page_cache_admit_base,
            xf_capsule,
            serve_config: cd.serve_config,
            // One server-wide buffered-body cap shared with the LSAPI handlers'
            // collect_to_cap (when PHP is enabled); transports reserve here too.
            body_budget,
            request_decompression: Default::default(),
            waf: None,
            extensions,
            static_handler: cd.static_handler,
            lsapi,
            fastcgi,
            has_cgi_script_routes: cd.has_cgi_script_routes,
            proxy,
            rewrite_cache: Arc::new(HtaccessCache::new()),
            inline_rules: cd.inline_rules,
            ext_by_name: cd.ext_by_name,
            proxy_targets: cd.proxy_targets,
            vhost_proxy_targets: cd.vhost_proxy_targets,
            php_suffixes: cd.php_suffixes,
            acl: cd.acl,
            client_throttle: Arc::new(cd.client_throttle),
            route_throttles: cd.route_throttles,
            login_checks: Arc::default(),
            geo,
            compress: cd.compress,
            buffered_work: Arc::default(),
            proxy_first_byte_routes: Arc::default(),
            expires_transform,
            access_log,
            vhost_access_logs,
            vhost_error_logs,
            static_cache,
            stat_cache: Arc::new(StatCache::new(DEFAULT_STAT_TTL)),
            early_bridge: Arc::default(),
            rewrite_outcomes: Arc::new(crate::pipeline::RewriteOutcomeCache::new(
                rewrite_tuning.outcome_ttl,
            )),
            rewrite_ua_classify: rewrite_tuning.ua_classify,
            ua_classify: Arc::new(crate::pipeline::UaClassifyCache::new()),
            alt_svc,
            alt_svc_ports: Default::default(),
            listener_mode: None,
            mtls_required_vhosts: cd.mtls_required_vhosts,
            page_cache,
            publications: Arc::default(),
            page_cache_dicts,
            purge,
            metrics: Arc::new(Metrics::default()),
            telemetry,
            php_slow,
            request_id_header,
            shutdown,
        }))
    }

    /// (OPS6) Build the next config generation for a SIGHUP hot-reload: recompute
    /// the config-derived half from `server`, and carry long-lived runtime state
    /// forward — the page cache stays warm, the lsphp pool keeps running, the
    /// access logger task is reused, and the shared counters + shutdown token are
    /// cloned so in-flight `ConnGuard`s and the drain loop all keep targeting the
    /// one true gauge. The proxy pool gets a filtered generation that retains
    /// Arcs only for definitions still present in the new config. The caller
    /// atomically swaps the result
    /// in (`ArcSwap::store`); new connections pick it up, in-flight ones finish on
    /// the generation they started with. Listener/TLS/lsphp-pool changes are NOT
    /// applied here (the sockets/acceptor/pool live outside `ServerState`) — the
    /// SIGHUP handler rejects a reload that touches those.
    pub fn reload(old: &ServerState, server: Arc<ServerConfig>) -> Result<Arc<Self>, String> {
        Self::reload_inner(
            old,
            server,
            #[cfg(feature = "acme")]
            None,
        )
    }

    #[cfg(feature = "acme")]
    pub(crate) fn reload_managed(
        old: &ServerState,
        server: Arc<ServerConfig>,
        routes: Option<Arc<crate::acme_sites::Routes>>,
    ) -> Result<Arc<Self>, String> {
        Self::reload_inner(old, server, routes)
    }

    fn reload_inner(
        old: &ServerState,
        server: Arc<ServerConfig>,
        #[cfg(feature = "acme")] routes: Option<Arc<crate::acme_sites::Routes>>,
    ) -> Result<Arc<Self>, String> {
        let generation = old
            .generation
            .checked_add(1)
            .ok_or("generation exhausted")?;
        #[cfg(feature = "acme")]
        if let Some(acme) = routes.as_ref().or(old.acme.as_ref()) {
            acme.validate_reload(server.clone())?;
        }
        // The startup check, again for a reloaded vhost set.
        if old
            .page_cache
            .as_ref()
            .is_some_and(|store| store.config().isolate_vhost_purges)
            && let Some((first, second)) =
                crate::lscache::purge_scope_collision(server.vhosts.keys())
        {
            return Err(format!(
                "vhosts '{first}' and '{second}' share a purge scope id under --page-cache-isolate-vhost-purges; rename one"
            ));
        }
        // CF_SEND_ZSTD is a process-lifetime CLI flag; carry it across SIGHUP by
        // reading it back off the old generation's Compress (its single home).
        let cd = build_config_derived(&server, old.compress.cf_send_zstd())?;
        // Rebuild the transform pipeline from the NEW expires/compress + carried-over
        // static cache/alt_svc, so the reloaded generation behaves identically.
        let (vhost_expires, vhost_expires_enabled) = build_vhost_expires(&server);
        let expires_transform = build_expires_transform(
            &cd.expires,
            server.expires.enabled,
            // Per-vhost <expires> is config-derived: a SIGHUP re-reads it live.
            &vhost_expires,
            &vhost_expires_enabled,
        );
        let proxy_targets = configured_proxy_targets(&server);
        let proxy = Arc::new(old.proxy.next_generation(proxy_targets));
        // (#234) The PageStore freezes its `StoreConfig` at BOOT (main.rs builds it
        // exactly once and this reload carries the same Arc forward), so a SIGHUP
        // edit to the server-level `<cache>` block silently keeps the boot-time
        // TTL/status/POST policy even though the reload logs success. Per-vhost
        // `<cache>` blocks DO hot-apply (`vhost_allows_public` reads them live) —
        // only these four boot-frozen fields can diverge. Say so loudly instead of
        // letting an operator believe a mitigation took effect.
        if old.page_cache.is_some() {
            let (o, n) = (&old.server.cache, &server.cache);
            if o.default_ttl_secs != n.default_ttl_secs
                || o.default_private_ttl_secs != n.default_private_ttl_secs
                || o.cacheable_status != n.cacheable_status
                || o.enable_post_cache != n.enable_post_cache
            {
                tracing::warn!(
                    old_ttl = o.default_ttl_secs,
                    new_ttl = n.default_ttl_secs,
                    "SIGHUP: server-level <cache> policy changed but the running page-cache \
                     store keeps its BOOT-time TTL/status/POST settings — RESTART httpjet to \
                     apply it (per-vhost <cache> blocks hot-apply; this warning does not)"
                );
            }
            // (#234 residual) The boot-frozen fields are NOT only those four: the
            // static-cache object caps are derived from <tuning> once at boot, so a
            // SIGHUP tuning edit also silently keeps the old behavior. Say so.
            let (ot, nt) = (&old.server.tuning, &server.tuning);
            if ot.max_mmap_file_size != nt.max_mmap_file_size
                || ot.max_cached_file_size != nt.max_cached_file_size
                || ot.total_in_mem_cache_size != nt.total_in_mem_cache_size
                || ot.total_mmap_cache_size != nt.total_mmap_cache_size
            {
                tracing::warn!(
                    "SIGHUP: <tuning> cache-size caps changed but maxStaticObjBytes was \
                     frozen from them at BOOT — RESTART httpjet to apply"
                );
            }
        }
        let geo = Arc::new(build_geo_rules(&server)?);
        let fastcgi = configured_fastcgi_handlers(&server, &old.body_budget)?;
        for vhost in vhost_log_spec_changes(&old.server, &server) {
            tracing::warn!(
                vhost = %vhost,
                "SIGHUP: per-vhost <logging> access/error log changed but the log writers \
                 are fixed at BOOT — RESTART httpjet to apply"
            );
        }
        Ok(Arc::new(ServerState {
            esi_vhosts: old.esi_vhosts.clone(),
            generation,
            trust_epoch: old.trust_epoch.clone(),
            response_cache_epoch: old.response_cache_epoch.clone(),
            #[cfg(feature = "acme")]
            acme: routes.or_else(|| old.acme.clone()),
            config_fingerprint: crate::admin::fingerprint(&server),
            server,
            router: cd.router,
            serve_config: cd.serve_config,
            // Process-lifetime budget: reservations in flight when a SIGHUP lands must
            // release against the SAME cap they were admitted under.
            body_budget: old.body_budget.clone(),
            request_decompression: old.request_decompression,
            waf: old.waf.clone(),
            extensions: old.extensions.clone(),
            static_handler: cd.static_handler,
            inline_rules: cd.inline_rules,
            ext_by_name: cd.ext_by_name,
            proxy_targets: cd.proxy_targets,
            vhost_proxy_targets: cd.vhost_proxy_targets,
            php_suffixes: cd.php_suffixes,
            acl: cd.acl,
            login_checks: old.login_checks.clone(),
            client_throttle: if old.client_throttle.same_limits(&cd.client_throttle) {
                old.client_throttle.clone()
            } else {
                cd.client_throttle.inherit_counters(&old.client_throttle);
                Arc::new(cd.client_throttle)
            },
            route_throttles: merge_route_throttles(&old.route_throttles, cd.route_throttles),
            geo,
            compress: cd.compress,
            buffered_work: old.buffered_work.clone(),
            proxy_first_byte_routes: old.proxy_first_byte_routes.clone(),
            expires_transform,
            mtls_required_vhosts: cd.mtls_required_vhosts,
            // ---- runtime half: carried forward (proxy filtered to new config) ----
            lsapi: old.lsapi.clone(),
            fastcgi,
            has_cgi_script_routes: cd.has_cgi_script_routes,
            proxy,
            // Candidate construction must not clear live caches. Separate generations
            // also prevent an in-flight old request repopulating the new rule memo.
            // The new cache starts from the files the old one parsed (each re-stat'd
            // before use), so a reload does not parse every access file again.
            rewrite_cache: Arc::new(HtaccessCache::seeded_from(&old.rewrite_cache)),
            static_cache: old.static_cache.clone(),
            stat_cache: old.stat_cache.clone(),
            early_bridge: old.early_bridge.clone(),
            rewrite_outcomes: Arc::new(old.rewrite_outcomes.empty_generation()),
            rewrite_ua_classify: old.rewrite_ua_classify,
            ua_classify: Arc::new(crate::pipeline::UaClassifyCache::new()),
            access_log: old.access_log.clone(),
            // (#248) Per-vhost log writers are process-lifetime like the unified one:
            // a SIGHUP that adds/removes a vhost log file takes effect on RESTART
            // (spawning duplicate writers per generation would double-write).
            vhost_access_logs: old.vhost_access_logs.clone(),
            vhost_error_logs: old.vhost_error_logs.clone(),
            page_cache: old.page_cache.clone(),
            publications: old.publications.clone(),
            page_cache_dicts: old.page_cache_dicts.clone(),
            page_cache_inflight: old.page_cache_inflight.clone(),
            page_cache_refresh: old.page_cache_refresh.clone(),
            page_cache_variant_fill: old.page_cache_variant_fill.clone(),
            page_cache_dict_fill: old.page_cache_dict_fill.clone(),
            page_cache_dict_metrics: old.page_cache_dict_metrics.clone(),
            // Preserve the learned admission frequencies across a config reload.
            page_cache_admission: old.page_cache_admission.clone(),
            page_cache_admit_base: old.page_cache_admit_base,
            xf_capsule: old.xf_capsule.clone(),
            purge: old.purge.clone(),
            alt_svc: old.alt_svc.clone(),
            alt_svc_ports: old.alt_svc_ports.clone(),
            listener_mode: old.listener_mode,
            // One Arc clone carries ALL counters across the generation (shared atomics).
            metrics: old.metrics.clone(),
            telemetry: old.telemetry.clone(),
            php_slow: old.php_slow.clone(),
            request_id_header: old.request_id_header,
            shutdown: old.shutdown.clone(),
        }))
    }

    /// Evaluate any per-route per-IP rate limits configured on `vhost` for `path`.
    /// Returns `Ok(())` when admitted, or `Err(retry_after_secs)` when throttled.
    #[inline]
    pub fn allow_route_rate(
        &self,
        vhost: &str,
        client_ip: std::net::IpAddr,
        applies: impl Fn(&hj_core::config::RouteRateLimit) -> bool,
    ) -> Result<(), u64> {
        if self.route_throttles.is_empty() {
            return Ok(());
        }
        let Some(rules) = self.route_throttles.get(vhost) else {
            return Ok(());
        };
        for (rule, throttle) in rules {
            if applies(rule) && !throttle.allow(client_ip) {
                self.metrics
                    .native_auth
                    .route_throttle_rejected
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                return Err(rule.window_secs.max(1));
            }
        }
        Ok(())
    }
}

/// Carry per-route throttle state across `SIGHUP` reloads (parity with `client_throttle`).
fn merge_route_throttles(
    old: &HashMap<String, Vec<(hj_core::config::RouteRateLimit, Arc<hj_acl::ClientThrottle>)>>,
    mut fresh: HashMap<String, Vec<(hj_core::config::RouteRateLimit, Arc<hj_acl::ClientThrottle>)>>,
) -> HashMap<String, Vec<(hj_core::config::RouteRateLimit, Arc<hj_acl::ClientThrottle>)>> {
    for (vh_name, rules) in &mut fresh {
        let Some(old_rules) = old.get(vh_name) else {
            continue;
        };
        for (rule, throttle_arc) in rules.iter_mut() {
            if let Some((_, prev)) = old_rules
                .iter()
                .find(|(r, _)| r.path_prefix == rule.path_prefix)
            {
                if prev.same_limits(throttle_arc) {
                    *throttle_arc = prev.clone();
                } else {
                    throttle_arc.inherit_counters(prev);
                }
            }
        }
    }
    fresh
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pipeline::e2e::remove_root;
    use hj_core::config::{Context, ContextKind, ExtAddress, VHostConfig, VHostDecl};
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    /// (#1240) A request may leave on another worker than it entered on. The gauge is
    /// the sum over the workers' lines, and a read that catches only the leave is zero.
    #[test]
    fn in_flight_requests_balance_across_threads() {
        let active = Arc::new(ActiveRequests::default());
        for _ in 0..3 {
            active.enter();
        }
        assert_eq!(active.load(), 3);
        let elsewhere = active.clone();
        std::thread::spawn(move || {
            for _ in 0..3 {
                elsewhere.leave();
            }
        })
        .join()
        .unwrap();
        assert_eq!(active.load(), 0);
        active.leave();
        assert_eq!(active.load(), 0, "an unmatched leave reads as zero");
        active.enter();
        assert_eq!(active.load(), 0);
        active.enter();
        assert_eq!(active.load(), 1);
    }

    #[test]
    fn static_files_take_their_limits_from_tuning_and_the_page_cache() {
        let server = ServerConfig::default();
        let caps = hj_cache::StaticCaps::from_tuning(&server.tuning);
        let alone = static_store_config(&server, None);
        assert_eq!(alone.max_mem_bytes, caps.total);
        assert_eq!(alone.max_static_obj_bytes, caps.max_object);

        let root = temp_root("static-limits");
        let tier = Some(root.clone());
        for (store_path, hot_mem_bytes, max_static_obj_bytes, allowance) in [
            (tier.clone(), 16 << 20, 1 << 20, 16 << 20),
            (tier, 1, 1 << 20, STATIC_MEM_FLOOR),
            (None, 16 << 20, 1 << 20, 32 << 20),
            (None, 16 << 20, 0, 32 << 20),
        ] {
            let pages = hj_pagecache::PageStore::new(hj_pagecache::StoreConfig {
                store_path,
                max_mem_bytes: 32 << 20,
                hot_mem_bytes,
                max_disk_bytes: 64 << 20,
                max_static_obj_bytes,
                ..Default::default()
            });
            let limits = static_store_config(&server, Some(&pages));
            assert_eq!(limits.max_mem_bytes, allowance);
            assert_eq!(limits.max_static_obj_bytes, max_static_obj_bytes);
            assert_eq!(limits.shard_mem_bytes, limits.max_mem_bytes);
            assert!(limits.store_path.is_none());
        }
        remove_root(&root);
    }

    /// #807/#808 prod-safety: the live LiteSpeed config (when present on this
    /// host) keeps its ACL verdicts: allow ALL plus trusted Cloudflare ranges.
    #[test]
    fn live_config_acl_and_contexts_are_unchanged() {
        let root = Path::new("/usr/local/lsws");
        if !root.join("conf/httpd_config.xml").is_file() {
            return;
        }
        let cfg = hj_config::load(root).expect("the live config must load");
        let acl = hj_acl::AccessControl::from_security(&cfg.security).unwrap();
        for ip in [
            "173.245.48.5",
            "104.16.0.1",
            "162.158.255.255",
            "198.41.128.1",
        ] {
            let ip: std::net::IpAddr = ip.parse().unwrap();
            assert!(acl.check_peer(ip).is_allowed(), "{ip}");
            assert!(acl.is_trusted(ip), "{ip}");
        }
        let ranges: Vec<(u32, u32)> = cfg
            .security
            .access_control
            .iter()
            .filter(|r| r.trusted)
            .map(|r| {
                assert!(r.allow, "{}", r.spec);
                let (addr, bits) = r.spec.split_once('/').unwrap();
                let first = u32::from(addr.parse::<std::net::Ipv4Addr>().unwrap());
                let bits: u32 = bits.parse().unwrap();
                (first, first | (u32::MAX >> bits))
            })
            .collect();
        for &(first, last) in &ranges {
            for v4 in [first, first + (last - first) / 2, last] {
                let v4 = std::net::Ipv4Addr::from(v4);
                for ip in [
                    std::net::IpAddr::V4(v4),
                    std::net::IpAddr::V6(v4.to_ipv6_mapped()),
                ] {
                    assert!(acl.check_peer(ip).is_allowed(), "{ip}");
                    assert!(acl.is_trusted(ip), "{ip}");
                }
            }
            for outside in [first.wrapping_sub(1), last.wrapping_add(1)] {
                let covered = ranges.iter().any(|&(f, l)| (f..=l).contains(&outside));
                let ip = std::net::IpAddr::V4(outside.into());
                assert!(acl.check_peer(ip).is_allowed(), "{ip}");
                assert_eq!(acl.is_trusted(ip), covered, "{ip}");
            }
        }
        let trusted_ranges = ranges.len();
        assert!(trusted_ranges >= 15, "{trusted_ranges}");
        for ip in [
            "fe80::1",
            "2606:4700::6810:1",
            "::",
            "::ffff:8.8.8.8",
            "8.8.8.8",
            "1.1.1.1",
            "203.0.113.7",
            "10.0.0.1",
            "127.0.0.1",
            "2001:db8::1",
            "::1",
        ] {
            let ip: std::net::IpAddr = ip.parse().unwrap();
            assert!(acl.check_peer(ip).is_allowed(), "{ip}");
            assert!(acl.check_client(ip, ip).is_allowed(), "{ip}");
            assert!(!acl.is_trusted(ip), "{ip}");
        }
        for decl in cfg.vhosts.values() {
            for c in decl.config.iter().flat_map(|v| v.contexts.iter()) {
                assert!(
                    matches!(c.kind, ContextKind::Static | ContextKind::Proxy) && c.allow_browse,
                    "{}: {c:?}",
                    decl.name
                );
            }
        }
    }

    #[test]
    fn vhost_expires_inherits_enable_and_overrides_per_type() {
        let server = r#"<httpServerConfig><serverName>x</serverName>
<expires><enableExpires>1</enableExpires><expiresByType>image/*=A604800, text/css=A3600</expiresByType></expires>
<virtualHostList>
<virtualHost><name>off</name><vhRoot>/tmp/off</vhRoot><configFile>/nonexistent/off.xml</configFile></virtualHost>
<virtualHost><name>typed</name><vhRoot>/tmp/typed</vhRoot><configFile>/nonexistent/typed.xml</configFile></virtualHost>
<virtualHost><name>plain</name><vhRoot>/tmp/plain</vhRoot><configFile>/nonexistent/plain.xml</configFile></virtualHost>
</virtualHostList></httpServerConfig>"#;
        let docs = std::collections::BTreeMap::from([
            (
                "off".to_string(),
                "<virtualHostConfig><docRoot>$VH_ROOT</docRoot><expires><enableExpires>0</enableExpires></expires></virtualHostConfig>"
                    .to_string(),
            ),
            (
                "typed".to_string(),
                "<virtualHostConfig><docRoot>$VH_ROOT</docRoot><expires><expiresByType>image/png=A60</expiresByType></expires></virtualHostConfig>"
                    .to_string(),
            ),
            (
                "plain".to_string(),
                "<virtualHostConfig><docRoot>$VH_ROOT</docRoot></virtualHostConfig>".to_string(),
            ),
        ]);
        let cfg = hj_config::parse_bundle(Path::new("/tmp"), server, &docs, "").unwrap();
        let (map, enabled) = build_vhost_expires(&cfg);

        let off = map
            .get("off")
            .expect("disabled vhost must suppress server rules");
        assert_eq!(off.lookup("image/png").unwrap().age_secs, 604800);
        assert_eq!(enabled.get("off"), Some(&false));

        let typed = map
            .get("typed")
            .expect("typed-only block inherits enabled=1");
        assert_eq!(typed.lookup("image/png").unwrap().age_secs, 60);
        assert_eq!(typed.lookup("image/jpeg").unwrap().age_secs, 604800);
        assert_eq!(typed.lookup("text/css").unwrap().age_secs, 3600);
        assert_eq!(enabled.get("typed"), Some(&true));

        assert!(!map.contains_key("plain"));
    }

    #[test]
    fn vhost_log_headers_bit_four_logs_the_host_field() {
        // LiteSpeed logHeaders: 1 Referer, 2 User-Agent, 4 Host (#825).
        if std::env::var("HTTPJET_ACCESS_LOG_FORMAT").as_deref() == Ok("json") {
            return;
        }
        // Prod's live configs use 3 and 7: those map to the unchanged formats.
        assert_eq!(vhost_access_log_format(7), LogFormat::CombinedHost);
        assert_eq!(vhost_access_log_format(3), LogFormat::Combined);
        // #917: bits 1/2 are honoured like OLS (0 = common, no header fields).
        assert_eq!(vhost_access_log_format(4), LogFormat::Headers(4));
        assert_eq!(vhost_access_log_format(1), LogFormat::Headers(1));
        assert_eq!(vhost_access_log_format(2), LogFormat::Headers(2));
        assert_eq!(vhost_access_log_format(0), LogFormat::Common);
    }

    #[test]
    fn unparsable_inline_rewrite_rules_refuse_the_config() {
        // #754/#755: dropping the vhost's whole inline ruleset would silently lose
        // its [F] denies, so the config is refused (a reload keeps the old state).
        let server = r#"<httpServerConfig><serverName>x</serverName>
<virtualHostList>
<virtualHost><name>vh</name><vhRoot>/tmp/vh</vhRoot><configFile>/nonexistent/vh.xml</configFile></virtualHost>
</virtualHostList></httpServerConfig>"#;
        let rules = |extra: &str| {
            format!(
                "<virtualHostConfig><docRoot>$VH_ROOT</docRoot><rewrite><enable>1</enable><rules>RewriteEngine On\nRewriteRule ^/internal/ - [F]\n{extra}</rules></rewrite></virtualHostConfig>"
            )
        };
        for (extra, ok) in [
            ("", true),
            (
                "RewriteRule \\.phps$ - [T=application/x-httpd-php-source]",
                false,
            ),
            // #1030: a map-driven deny would compare the literal `${...}` text.
            (
                "RewriteMap blocked txt:/etc/blocked.map\nRewriteCond ${blocked:%{REMOTE_ADDR}|ok} ^deny$\nRewriteRule .* - [F]",
                false,
            ),
            (
                "RewriteCond ${blocked:%{REMOTE_ADDR}|ok} ^deny$\nRewriteRule .* - [F]",
                false,
            ),
        ] {
            let docs = std::collections::BTreeMap::from([("vh".to_string(), rules(extra))]);
            let cfg =
                Arc::new(hj_config::parse_bundle(Path::new("/tmp"), server, &docs, "").unwrap());
            assert_eq!(build_config_derived(&cfg, false).is_ok(), ok, "{extra}");
        }
    }

    #[tokio::test]
    async fn vhost_error_log_opens_without_an_own_access_log() {
        let root = temp_root("error-log-only");
        let mut server = (*config(&root, vec![], vec![("site", processor("local", 8103))])).clone();
        let vhost = server
            .vhosts
            .get_mut("site")
            .and_then(|decl| decl.config.as_mut())
            .unwrap();
        Arc::make_mut(vhost).error_log_file = Some(hj_core::config::VhostLogFile {
            path: root.join("logs/site_error.log"),
            rolling_bytes: 0,
            keep_days: 0,
            log_headers: 0,
            log_notes: Vec::new(),
        });
        let state = state(Arc::new(server));
        assert!(state.vhost_error_logger("site").is_some());
        remove_root(&root);
    }

    fn temp_root(tag: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!(
            "httpjet-state-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(root.join("logs")).unwrap();
        root
    }

    fn processor(name: &str, port: u16) -> ExtProcessor {
        ExtProcessor {
            load_balance: Default::default(),
            name: name.into(),
            kind: ExtKind::Proxy,
            address: ExtAddress::HostPort(format!("127.0.0.1:{port}")),
            extra_addresses: Vec::new(),
            max_conns: 10,
            init_timeout: Duration::from_secs(5),
            retry_timeout: Duration::ZERO,
            pc_keep_alive_timeout: Duration::from_secs(60),
            resp_buffer: false,
            env: Vec::new(),
            auto_start: 0,
            path: None,
            backlog: 0,
            client_cert_file: None,
            client_key_file: None,
            instances: 1,
            run_on_startup: 0,
        }
    }

    fn proxy_context(handler: Option<&str>, enabled: bool) -> Context {
        Context {
            kind: ContextKind::Proxy,
            uri: "/api".into(),
            location: None,
            handler: handler.map(str::to_string),
            enabled,
            allow_browse: true,
            extra_headers: Vec::new(),
            inherit_extra_headers: true,
            add_default_charset: None,
            charset: None,
            cache_policy: None,
            max_body_override: None,
            bandwidth_limit: 0,
            timeout_override: None,
            sub_filter: None,
        }
    }

    fn config(
        root: &Path,
        global: Vec<ExtProcessor>,
        per_vhost: Vec<(&str, ExtProcessor)>,
    ) -> Arc<ServerConfig> {
        let mut server = ServerConfig {
            server_root: root.to_path_buf(),
            ext_processors: global,
            ..ServerConfig::default()
        };
        for (name, processor) in per_vhost {
            let vhost = VHostConfig {
                doc_root: root.to_path_buf(),
                extra_ext_processors: vec![processor],
                ..VHostConfig::default()
            };
            server.vhosts.insert(
                name.into(),
                VHostDecl {
                    name: name.into(),
                    vh_root: root.to_path_buf(),
                    config_file: PathBuf::new(),
                    allow_symbol_link: Some(true),
                    restrained: false,
                    enable_script: true,
                    config: Some(Arc::new(vhost)),
                },
            );
            server.vhost_order.push(name.into());
        }
        Arc::new(server)
    }

    fn state(server: Arc<ServerConfig>) -> Arc<ServerState> {
        ServerState::new(
            server,
            None,
            None,
            None,
            Arc::new(hj_compress::PageDictRegistry::empty()),
            1,
            XfCapsuleConfig::disabled(),
            None,
            false,
            None,
            false,
            RewriteTuning::default(),
        )
        .unwrap()
    }

    fn pooled(state: &ServerState, target: &ProxyTarget) -> Arc<hj_proxy::Upstream> {
        state
            .proxy
            .pool()
            .get_or_create(
                target,
                target.max_conns.unwrap(),
                target.keep_alive.unwrap(),
                target.connect_timeout.unwrap(),
            )
            .unwrap()
    }

    #[test]
    fn proxy_context_validation_requires_an_effective_proxy_processor() {
        let root = temp_root("proxy-context-validation");
        let mut server = (*config(
            &root,
            vec![processor("api", 8101)],
            vec![("site", processor("local", 8102))],
        ))
        .clone();
        let vhost = server
            .vhosts
            .get_mut("site")
            .unwrap()
            .config
            .as_mut()
            .unwrap();
        Arc::make_mut(vhost).contexts = vec![
            proxy_context(Some("api"), true),
            proxy_context(Some("missing-but-disabled"), false),
        ];
        assert!(validate_proxy_contexts(&server).is_ok());

        Arc::make_mut(
            server
                .vhosts
                .get_mut("site")
                .unwrap()
                .config
                .as_mut()
                .unwrap(),
        )
        .contexts[0]
            .handler = None;
        assert!(validate_proxy_contexts(&server).is_err());

        Arc::make_mut(
            server
                .vhosts
                .get_mut("site")
                .unwrap()
                .config
                .as_mut()
                .unwrap(),
        )
        .contexts[0]
            .handler = Some("typo".into());
        assert!(validate_proxy_contexts(&server).is_err());

        let vhost = Arc::make_mut(
            server
                .vhosts
                .get_mut("site")
                .unwrap()
                .config
                .as_mut()
                .unwrap(),
        );
        vhost.contexts[0].handler = Some("api".into());
        let mut shadow = processor("api", 8103);
        shadow.kind = ExtKind::FastCgi;
        vhost.extra_ext_processors.insert(0, shadow);
        assert!(
            validate_proxy_contexts(&server).is_err(),
            "a same-named local non-proxy must not fall back to a global proxy"
        );
    }

    #[tokio::test]
    async fn admin_write_network_validates_publishes_and_rejects_stale() {
        use crate::{
            admin_auth::AuthToken, admin_resources::ResourceRoots, admin_write::Control,
            config_transaction::Coordinator,
        };
        use arc_swap::ArcSwap;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        const TOKEN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        async fn send(
            addr: std::net::SocketAddr,
            method: &str,
            path: &str,
            revision: &str,
            body: &str,
            authorized: bool,
        ) -> (u16, serde_json::Value) {
            let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
            let auth = if authorized { TOKEN } else { "invalid" };
            let extra = if method == "GET" {
                String::new()
            } else {
                format!(
                    "If-Match: \"{revision}\"\r\nContent-Type: application/json\r\nContent-Length: {}\r\n",
                    body.len()
                )
            };
            let request = format!(
                "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {auth}\r\n{extra}\r\n{body}"
            );
            stream.write_all(request.as_bytes()).await.unwrap();
            let mut bytes = Vec::new();
            tokio::time::timeout(Duration::from_secs(5), stream.read_to_end(&mut bytes))
                .await
                .unwrap()
                .unwrap();
            let response = String::from_utf8(bytes).unwrap();
            let (head, body) = response.split_once("\r\n\r\n").unwrap();
            (
                head.split_whitespace().nth(1).unwrap().parse().unwrap(),
                serde_json::from_str(body).unwrap(),
            )
        }
        let root = temp_root("admin-write");
        let xml = "<httpServerConfig><serverName>fixture</serverName></httpServerConfig>";
        let cfg = Arc::new(hj_config::parse_bundle(&root, xml, &Default::default(), "").unwrap());
        let initial = state(cfg);
        let holder = Arc::new(ArcSwap::from(initial.clone()));
        let coordinator = Arc::new(Coordinator::new(holder.clone()).unwrap());
        let revision = coordinator.revision();
        let notifications = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let notify = notifications.clone();
        let control = Arc::new(Control::new(
            coordinator.clone(),
            Arc::new(ResourceRoots::new(std::slice::from_ref(&root)).unwrap()),
            false,
            None,
            Arc::new(move || {
                notify.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }),
        ));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(crate::admin_write::serve(
            listener,
            Arc::new(AuthToken::fixture(TOKEN.as_bytes())),
            control,
        ));
        let body = serde_json::json!({"server_xml": "<httpServerConfig><serverName>fixture</serverName><indexFiles>next.html</indexFiles></httpServerConfig>", "vhosts": [], "mime": "text/plain = txt"}).to_string();
        assert_eq!(
            send(addr, "PUT", "/v1/config", &revision, &body, false)
                .await
                .0,
            401
        );
        assert!(Arc::ptr_eq(&initial, &holder.load_full()));
        let validated = send(addr, "POST", "/v1/config/validate", &revision, &body, true).await;
        assert_eq!(validated.0, 200);
        assert_eq!(validated.1["published"], false);
        assert!(Arc::ptr_eq(&initial, &holder.load_full()));
        let committed = send(addr, "PUT", "/v1/config", &revision, &body, true).await;
        assert_eq!(committed.0, 200);
        assert_eq!(holder.load().server.index_files, vec!["next.html"]);
        assert_eq!(holder.load().generation, 2);
        assert_eq!(committed.1["persistence"], "volatile");
        assert_eq!(committed.1["revision"], coordinator.revision());
        assert_eq!(
            send(addr, "PUT", "/v1/config", &revision, &body, true)
                .await
                .0,
            412
        );
        let current = coordinator.revision();
        assert_eq!(
            send(addr, "PUT", "/v1/config", &current, "{broken secret", true)
                .await
                .0,
            400
        );
        assert_eq!(holder.load().generation, 2);
        assert_eq!(notifications.load(std::sync::atomic::Ordering::SeqCst), 1);
        let observed = send(addr, "GET", "/v1/revision", "", "", true).await;
        assert_eq!(observed.1["revision"], current);
        let restart = serde_json::json!({"server_xml": "<httpServerConfig><user>secret-user</user></httpServerConfig>", "vhosts": [], "mime": ""}).to_string();
        let rejected = send(addr, "PUT", "/v1/config", &current, &restart, true).await;
        assert_eq!(rejected.0, 409);
        assert_eq!(rejected.1, serde_json::json!({"error": "restart_required"}));
        assert_eq!(holder.load().generation, 2);
        let (a, b) = tokio::join!(
            send(addr, "PUT", "/v1/config", &current, &body, true),
            send(addr, "PUT", "/v1/config", &current, &body, true),
        );
        assert_eq!(usize::from(a.0 == 200) + usize::from(b.0 == 200), 1);
        assert!([200, 412, 503].contains(&a.0) && [200, 412, 503].contains(&b.0));
        assert_eq!(holder.load().generation, 3);
        assert_eq!(notifications.load(std::sync::atomic::Ordering::SeqCst), 2);
        coordinator.close();
        initial.shutdown.cancel();
        tokio::time::timeout(Duration::from_secs(2), task)
            .await
            .unwrap()
            .unwrap();
        remove_root(&root);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn admin_write_keeps_php_launch_override_through_validation_and_publish() {
        use crate::{
            admin_protocol::{Operation, Request},
            admin_resources::ResourceRoots,
            admin_write::Control,
            config_transaction::Coordinator,
        };
        let root = temp_root("admin-php-bin");
        let xml = "<httpServerConfig><phpConfig>\
            <phpHandler><id>php</id><command>/fixture/xml/php</command></phpHandler>\
            <maxConns>6</maxConns></phpConfig></httpServerConfig>";
        let mut cfg = hj_config::parse_bundle(&root, xml, &Default::default(), "").unwrap();
        let override_path = root.join("launch-php");
        crate::apply_php_bin(&mut cfg, Some(&override_path));
        let holder = Arc::new(arc_swap::ArcSwap::from(state(Arc::new(cfg))));
        let coordinator = Arc::new(Coordinator::new(holder.clone()).unwrap());
        let control = Control::new(
            coordinator.clone(),
            Arc::new(ResourceRoots::new(std::slice::from_ref(&root)).unwrap()),
            false,
            None,
            Arc::new(|| {}),
        )
        .with_php_bin(Some(override_path.clone()));
        let request = |operation, xml: &str| Request {
            operation,
            revision: Some(coordinator.revision()),
            body: serde_json::to_vec(&serde_json::json!({"server_xml":xml,"vhosts":[],"mime":""}))
                .unwrap(),
        };
        let rev = coordinator.revision();
        assert_eq!(
            control.execute(request(Operation::Validate, xml)).await.0,
            200
        );
        assert_eq!(coordinator.revision(), rev);
        assert_eq!(
            control.execute(request(Operation::Publish, xml)).await.0,
            200
        );
        assert_ne!(coordinator.revision(), rev);
        assert_eq!(
            holder.load().server.php_config.as_ref().unwrap().command,
            override_path
        );
        let rejected = control
            .execute(request(Operation::Publish, &xml.replace(">6<", ">8<")))
            .await;
        assert_eq!(rejected.0, 409);
        assert!(rejected.1.contains("restart_required"));
        remove_root(&root);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn admin_write_publishes_prepared_tcp_trust_generation() {
        use crate::{
            admin_protocol::{Operation, Request},
            admin_resources::ResourceRoots,
            admin_write::{Control, TcpReplacementPolicy},
            config_transaction::Coordinator,
            listener_plan::{TcpLaunchPolicy, UdsLaunchPolicy},
            resource_generation::TransportResources,
            uring::{ListenerBinding, pipeline_admission, spawn_uring_http, spawn_uring_uds},
        };
        use arc_swap::ArcSwap;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let root = temp_root("admin-tcp-resource");
        let xml = |name: &str| {
            format!(
                "<httpServerConfig><listenerList><listener><name>{name}</name>\
                 <address>127.0.0.1:1</address><secure>0</secure></listener>\
                 </listenerList></httpServerConfig>"
            )
        };
        let initial_xml = xml("old-http");
        let cfg = Arc::new(
            hj_config::parse_bundle(&root, &initial_xml, &Default::default(), "").unwrap(),
        );
        let initial = state(cfg);
        let holder = Arc::new(ArcSwap::from(initial.clone()));
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let admission = pipeline_admission(holder.clone());
        let workers = spawn_uring_http(
            holder.clone(),
            Arc::from("old-http"),
            address,
            1,
            Some(vec![listener]),
            admission.clone(),
            ListenerBinding::default(),
        )
        .unwrap();
        let uds_path = root.join("http.sock");
        let uds_workers = spawn_uring_uds(
            holder.clone(),
            Arc::from("old-http"),
            uds_path.clone(),
            None,
            admission.clone(),
        )
        .unwrap();
        let coordinator = Arc::new(
            Coordinator::new(holder.clone())
                .unwrap()
                .with_tcp_launch_policy(TcpLaunchPolicy {
                    mode: crate::listener_plan::ListenerMode::Legacy,
                    http: address,
                    https: None,
                })
                .with_uds_launch_policy(UdsLaunchPolicy {
                    path: uds_path.clone(),
                }),
        );
        coordinator
            .install_initial_resources(
                TransportResources::new(initial.trust_epoch.clone(), vec![workers, uds_workers])
                    .unwrap(),
            )
            .unwrap();
        let control = Control::new(
            coordinator.clone(),
            Arc::new(ResourceRoots::new(std::slice::from_ref(&root)).unwrap()),
            false,
            None,
            Arc::new(|| {}),
        )
        .with_tcp_replacement(TcpReplacementPolicy {
            acme_bootstrap: false,
            ktls: false,
            admission,
        });
        let replacement_xml = xml("new-http");
        let request = |operation| Request {
            operation,
            revision: Some(coordinator.revision()),
            body: serde_json::json!({
                "server_xml": &replacement_xml,
                "vhosts": [],
                "mime": ""
            })
            .to_string()
            .into_bytes(),
        };
        let validated = control.execute(request(Operation::Validate)).await;
        assert_eq!(
            validated.0, 200,
            "resource validation response: {validated:?}"
        );
        assert!(Arc::ptr_eq(&initial, &holder.load_full()));
        let mut validation_probe = tokio::net::UnixStream::connect(&uds_path).await.unwrap();
        validation_probe
            .write_all(b"GET / HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut validation_response = Vec::new();
        tokio::time::timeout(
            Duration::from_secs(5),
            validation_probe.read_to_end(&mut validation_response),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(validation_response.starts_with(b"HTTP/1.1 "));
        let response = control.execute(request(Operation::Publish)).await;
        assert_eq!(
            response.0, 200,
            "resource publication response: {response:?}"
        );
        assert_eq!(holder.load().generation, 2);
        assert_eq!(holder.load().server.listeners[0].name, "new-http");
        assert!(!Arc::ptr_eq(
            &initial.trust_epoch,
            &holder.load().trust_epoch
        ));

        let mut client = tokio::net::TcpStream::connect(address).await.unwrap();
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut response = Vec::new();
        tokio::time::timeout(Duration::from_secs(5), client.read_to_end(&mut response))
            .await
            .unwrap()
            .unwrap();
        assert!(response.starts_with(b"HTTP/1.1 "));

        let mut uds_client = tokio::net::UnixStream::connect(&uds_path).await.unwrap();
        uds_client
            .write_all(b"GET / HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut uds_response = Vec::new();
        tokio::time::timeout(
            Duration::from_secs(5),
            uds_client.read_to_end(&mut uds_response),
        )
        .await
        .unwrap()
        .unwrap();
        assert!(uds_response.starts_with(b"HTTP/1.1 "));

        // No periodic reaper runs here. Publishing more than the number of
        // retirement slots must still succeed once old workers have exited.
        for name in ["third-http", "fourth-http", "fifth-http"] {
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            loop {
                let mut update = request(Operation::Publish);
                update.body = serde_json::to_vec(&serde_json::json!({
                    "server_xml":xml(name),"vhosts":[],"mime":""
                }))
                .unwrap();
                let result = control.execute(update).await;
                if result.0 == 200 {
                    break;
                }
                assert_eq!(result.0, 503, "{result:?}");
                assert!(result.1.contains("retirement_busy"), "{result:?}");
                assert!(
                    std::time::Instant::now() < deadline,
                    "finished slots were not reclaimed"
                );
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        }
        let last = coordinator.revision();
        coordinator.close();
        let closed = control.execute(request(Operation::Validate)).await;
        assert_eq!(closed.0, 503, "{closed:?}");
        assert!(closed.1.contains("shutting_down"));
        assert_eq!(coordinator.revision(), last);
        initial.shutdown.cancel();
        coordinator.finish_shutdown();
        remove_root(&root);
    }

    #[tokio::test]
    async fn admin_cancelled_writer_releases_admission_without_publishing() {
        use crate::{
            admin_protocol::{Operation, Request},
            admin_resources::ResourceRoots,
            admin_write::Control,
            config_transaction::Coordinator,
        };
        use arc_swap::ArcSwap;
        let root = temp_root("admin-cancel");
        let xml = "<httpServerConfig/>";
        let cfg = Arc::new(hj_config::parse_bundle(&root, xml, &Default::default(), "").unwrap());
        let initial = state(cfg);
        let holder = Arc::new(ArcSwap::from(initial.clone()));
        let coordinator = Arc::new(Coordinator::new(holder.clone()).unwrap());
        let control = Arc::new(Control::new(
            coordinator.clone(),
            Arc::new(ResourceRoots::new(std::slice::from_ref(&root)).unwrap()),
            false,
            None,
            Arc::new(|| {}),
        ));
        let request = || Request {
            operation: Operation::Publish,
            revision: Some(coordinator.revision()),
            body: serde_json::json!({"server_xml": xml, "vhosts": [], "mime": ""})
                .to_string()
                .into_bytes(),
        };
        let held = coordinator.begin().await;
        let pending_request = request();
        let pending_control = control.clone();
        let pending = tokio::spawn(async move { pending_control.execute(pending_request).await });
        tokio::time::timeout(Duration::from_secs(2), async {
            while control.available_candidates() != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(control.execute(request()).await.0, 503);
        let read = tokio::time::timeout(
            Duration::from_secs(1),
            control.execute(Request {
                operation: Operation::Revision,
                revision: None,
                body: Vec::new(),
            }),
        )
        .await
        .unwrap();
        assert_eq!(read.0, 200);
        pending.abort();
        assert!(pending.await.unwrap_err().is_cancelled());
        assert_eq!(control.available_candidates(), 1);
        assert!(Arc::ptr_eq(&initial, &holder.load_full()));
        // A writer waiting for SIGHUP also has a bounded lock-acquisition deadline.
        let timed_out = control.execute(request()).await;
        assert_eq!(timed_out, (503, "{\"error\":\"busy\"}".into()));
        assert_eq!(control.available_candidates(), 1);
        drop(held);
        assert_eq!(control.execute(request()).await.0, 200);
        assert_eq!(holder.load().generation, 2);
        remove_root(&root);
    }

    /// Regression (#933): a reload keeps the per-IP throttle (windows and counters)
    /// when its limits are unchanged, and continues the counters when they change.
    #[tokio::test]
    async fn reload_keeps_client_throttle_state() {
        let root = temp_root("throttle-reload");
        let mut base = (*config(&root, Vec::new(), Vec::new())).clone();
        base.tuning.per_ip_rate = 2;
        base.tuning.per_ip_rate_window = std::time::Duration::from_secs(60);
        let cfg = Arc::new(base);
        let old = state(cfg.clone());
        let ip: std::net::IpAddr = "203.0.113.9".parse().unwrap();
        assert!(old.client_throttle.allow(ip));
        assert!(old.client_throttle.allow(ip));
        assert!(!old.client_throttle.allow(ip));
        let next = ServerState::reload(&old, cfg.clone()).unwrap();
        assert!(
            !next.client_throttle.allow(ip),
            "window survives the reload"
        );
        assert_eq!(next.client_throttle.allowed_total(), 2);
        let mut changed = (*cfg).clone();
        changed.tuning.per_ip_rate = 5;
        let third = ServerState::reload(&next, Arc::new(changed)).unwrap();
        assert_eq!(third.client_throttle.allowed_total(), 2);
        assert_eq!(third.client_throttle.rejected_total(), 2);
        remove_root(&root);
    }

    #[tokio::test]
    async fn peer_ranges_remain_with_their_accepted_connection_generation() {
        use crate::serving_generation::ServingView;
        let root = temp_root("peer-ranges");
        let mut cfg = (*config(&root, Vec::new(), Vec::new())).clone();
        cfg.listeners.push(hj_core::config::Listener {
            name: "edge".into(),
            address: "127.0.0.1:2080".into(),
            secure: false,
            proxy_protocol: true,
            proxy_protocol_peers: vec!["192.0.2.0/24".into()],
            uds_path: None,
            tls: None,
            vhost_map: vec![],
        });
        let initial = state(Arc::new(cfg.clone()));
        let holder = Arc::new(arc_swap::ArcSwap::from(initial.clone()));
        let old = ServingView::new(holder.clone()).pin_connection();
        cfg.listeners[0].proxy_protocol_peers = vec!["2001:db8::/48".into()];
        let mut replacement = ServerState::reload(&initial, Arc::new(cfg.clone())).unwrap();
        Arc::get_mut(&mut replacement).unwrap().trust_epoch = Arc::new(());
        holder.store(replacement);
        let new = ServingView::new(holder.clone()).pin_connection();
        for (ip, before, after) in [
            ("192.0.2.1", true, false),
            ("::ffff:192.0.2.1", true, false),
            ("2001:db8::1", false, true),
            ("198.51.100.1", false, false),
        ] {
            let ip = ip.parse().unwrap();
            assert_eq!(old.load().router.proxy_sender_allowed("edge", ip), before);
            assert_eq!(new.load().router.proxy_sender_allowed("edge", ip), after);
        }
        cfg.listeners[0].proxy_protocol_peers.clear();
        assert!(ServerState::reload(&holder.load(), Arc::new(cfg)).is_err());
        assert!(
            new.load()
                .router
                .proxy_sender_allowed("edge", "2001:db8::1".parse().unwrap())
        );
        remove_root(&root);
    }

    #[tokio::test]
    async fn reload_candidate_owns_fresh_rewrite_caches() {
        let root = temp_root("candidate-caches");
        let cfg = config(&root, Vec::new(), Vec::new());
        let old = state(cfg.clone());
        let rules =
            hj_rewrite::Htaccess::parse("RewriteEngine On\nRewriteRule ^ /next [L]").unwrap();
        old.ua_classify.get_or_compute(&rules.rules, "test-agent");
        assert_eq!(old.ua_classify.len(), 1);
        let next = ServerState::reload(&old, cfg.clone()).unwrap();
        assert!(!Arc::ptr_eq(&old.rewrite_cache, &next.rewrite_cache));
        assert!(!Arc::ptr_eq(&old.rewrite_outcomes, &next.rewrite_outcomes));
        assert!(!Arc::ptr_eq(&old.ua_classify, &next.ua_classify));
        assert_eq!(old.ua_classify.len(), 1);
        assert_eq!(next.ua_classify.len(), 0);
        drop(next);
        let mut invalid = (*cfg).clone();
        invalid.security.geo_allow.push("US".into());
        assert!(ServerState::reload(&old, Arc::new(invalid)).is_err());
        assert_eq!(old.ua_classify.len(), 1);
        remove_root(&root);
    }

    #[tokio::test]
    async fn connection_views_follow_only_compatible_application_generations() {
        use crate::config_transaction::{Coordinator, PublishError};
        use crate::serving_generation::ServingView;
        let root = temp_root("connection-generations");
        let cfg = config(&root, Vec::new(), Vec::new());
        let initial = state(cfg.clone());
        let holder = Arc::new(arc_swap::ArcSwap::from(initial.clone()));
        let worker = ServingView::new(holder.clone());
        let early_connection = worker.pin_connection();
        let application = ServerState::reload(&initial, cfg.clone()).unwrap();
        assert!(Arc::ptr_eq(&initial.trust_epoch, &application.trust_epoch));
        holder.store(application.clone());
        assert!(Arc::ptr_eq(&early_connection.load_full(), &application));
        let later_connection = worker.pin_connection();

        // A trust-epoch change requires the resource publication path; the
        // existing application-only writer must not silently accept it.
        let mut replacement = ServerState::reload(&application, cfg).unwrap();
        Arc::get_mut(&mut replacement).unwrap().trust_epoch = Arc::new(());
        let coordinator = Coordinator::new(holder.clone()).unwrap();
        let transaction = coordinator.begin().await;
        let revision = transaction.revision();
        assert_eq!(
            transaction.publish(&revision, replacement.clone()),
            Err(PublishError::ResourceRequired)
        );
        assert!(Arc::ptr_eq(&holder.load_full(), &application));

        // Model a future complete resource-bundle publication. Each old
        // connection stays with its acceptance snapshot, never the new trust.
        holder.store(replacement.clone());
        assert!(Arc::ptr_eq(&early_connection.load_full(), &initial));
        assert!(Arc::ptr_eq(&later_connection.load_full(), &application));
        assert!(Arc::ptr_eq(
            &ServingView::new(holder).pin_connection().load_full(),
            &replacement
        ));
        remove_root(&root);
    }

    #[tokio::test]
    async fn transaction_preconditions_serialize_writers_and_reject_old_incarnations() {
        use crate::config_transaction::{Coordinator, PublishError};
        use arc_swap::ArcSwap;
        let root = temp_root("transaction-publication");
        let cfg = config(&root, Vec::new(), Vec::new());
        let old = state(cfg.clone());
        let holder = Arc::new(ArcSwap::from(old.clone()));
        let coordinator = Arc::new(Coordinator::new(holder.clone()).unwrap());
        let first = coordinator.begin().await;
        let old_revision = first.revision();
        let next = ServerState::reload(&old, cfg.clone()).unwrap();

        // A second writer must wait, then observe the published generation.
        let waiting = coordinator.clone();
        let task = tokio::spawn(async move {
            let transaction = waiting.begin().await;
            (transaction.current.generation, transaction.revision())
        });
        tokio::task::yield_now().await;
        assert!(!task.is_finished());
        first.publish(&old_revision, next.clone()).unwrap();
        let (generation, new_revision) = task.await.unwrap();
        assert_eq!(generation, 2);
        assert_ne!(old_revision, new_revision);
        assert!(Arc::ptr_eq(&holder.load_full(), &next));

        let rejected = coordinator.begin().await;
        let third = ServerState::reload(&next, cfg.clone()).unwrap();
        assert_eq!(
            rejected.publish(&old_revision, third.clone()),
            Err(PublishError::Conflict)
        );
        assert!(Arc::ptr_eq(&holder.load_full(), &next));

        let invalid = coordinator.begin().await;
        let revision = invalid.revision();
        assert_eq!(
            invalid.publish(&revision, next.clone()),
            Err(PublishError::InvalidGeneration)
        );
        assert!(Arc::ptr_eq(&holder.load_full(), &next));

        // A new coordinator models a process restart at the same generation.
        let restarted = Coordinator::new(Arc::new(ArcSwap::from(next.clone()))).unwrap();
        let transaction = restarted.begin().await;
        assert_ne!(transaction.revision(), new_revision);
        assert_eq!(
            transaction.publish(&new_revision, third),
            Err(PublishError::Conflict)
        );

        // Dropping validation-only work never publishes a generation.
        drop(coordinator.begin().await);
        assert!(Arc::ptr_eq(&holder.load_full(), &next));
        let pending = coordinator.begin().await;
        let revision = pending.revision();
        let prepared = ServerState::reload(&next, cfg.clone()).unwrap();
        coordinator.close();
        assert_eq!(
            pending.publish(&revision, prepared),
            Err(PublishError::Closed)
        );
        assert!(Arc::ptr_eq(&holder.load_full(), &next));
        let mut exhausted = state(cfg.clone());
        Arc::get_mut(&mut exhausted).unwrap().generation = u64::MAX;
        assert!(
            matches!(ServerState::reload(&exhausted, cfg), Err(error) if error == "generation exhausted")
        );
        remove_root(&root);
    }

    #[tokio::test]
    async fn resource_publication_bounds_retirement_without_joining_under_lock() {
        use crate::config_transaction::{Coordinator, PublishError};
        use crate::resource_generation::TransportResources;
        use std::sync::mpsc;
        use std::time::Duration;
        struct Signals {
            activated: mpsc::Receiver<u64>,
            stopped: mpsc::Receiver<()>,
            release: mpsc::Sender<()>,
        }
        fn resources(
            state: &Arc<ServerState>,
            holder: &Arc<arc_swap::ArcSwap<ServerState>>,
        ) -> (TransportResources, Signals) {
            let mut group =
                crate::uring::WorkerGroup::for_epoch(&state.shutdown, state.trust_epoch.clone());
            let gate = group.activation_gate();
            let (activated_tx, activated) = mpsc::channel();
            let (stopped_tx, stopped) = mpsc::channel();
            let (release, release_rx) = mpsc::channel();
            let holder = holder.clone();
            group
                .spawn(std::thread::Builder::new(), move |shutdown| {
                    let runtime = tokio::runtime::Builder::new_current_thread()
                        .build()
                        .unwrap();
                    if runtime.block_on(gate.wait()) {
                        activated_tx.send(holder.load().generation).unwrap();
                        runtime.block_on(shutdown.cancelled());
                        stopped_tx.send(()).unwrap();
                        // Deliberately keep retirement unfinished until released.
                        // Dropping the test's sender also releases on a panic path.
                        let _ = release_rx.recv();
                    } else {
                        let _ = activated_tx.send(0);
                        let _ = stopped_tx.send(());
                    }
                })
                .unwrap();
            (
                TransportResources::new(state.trust_epoch.clone(), vec![group]).unwrap(),
                Signals {
                    activated,
                    stopped,
                    release,
                },
            )
        }
        fn next(old: &Arc<ServerState>) -> Arc<ServerState> {
            let mut state = ServerState::reload(old, old.server.clone()).unwrap();
            Arc::get_mut(&mut state).unwrap().trust_epoch = Arc::new(());
            state
        }
        let root = temp_root("resource-publication");
        let initial = state(config(&root, Vec::new(), Vec::new()));
        let holder = Arc::new(arc_swap::ArcSwap::from(initial.clone()));
        let coordinator = Coordinator::new(holder.clone()).unwrap();
        let (owned, first) = resources(&initial, &holder);
        coordinator.install_initial_resources(owned).unwrap();
        assert_eq!(
            first
                .activated
                .recv_timeout(Duration::from_secs(2))
                .unwrap(),
            1
        );

        let second_state = next(&initial);
        for rejection in ["revision", "owner_epoch", "unchanged_epoch", "cancelled"] {
            let submitted = if rejection == "unchanged_epoch" {
                ServerState::reload(&initial, initial.server.clone()).unwrap()
            } else {
                second_state.clone()
            };
            let owner_state = if rejection == "owner_epoch" {
                &initial
            } else {
                &submitted
            };
            let (owned, rejected) = resources(owner_state, &holder);
            if rejection == "cancelled" {
                owned.stop();
            }
            let transaction = coordinator.begin().await;
            let revision = if rejection == "revision" {
                "stale-revision".into()
            } else {
                transaction.revision()
            };
            let expected = if rejection == "revision" {
                PublishError::Conflict
            } else {
                PublishError::ResourceRequired
            };
            assert_eq!(
                transaction.publish_resources(&revision, submitted, owned),
                Err(expected)
            );
            assert_eq!(
                rejected
                    .activated
                    .recv_timeout(Duration::from_secs(2))
                    .unwrap(),
                0
            );
            assert!(Arc::ptr_eq(&holder.load_full(), &initial));
            assert!(
                first.stopped.try_recv().is_err(),
                "rejected candidate must not stop the active set"
            );
        }
        let (owned, second) = resources(&second_state, &holder);
        let transaction = coordinator.begin().await;
        let revision = transaction.revision();
        transaction
            .publish_resources(&revision, second_state.clone(), owned)
            .unwrap();
        first.stopped.recv_timeout(Duration::from_secs(2)).unwrap();
        assert_eq!(
            second
                .activated
                .recv_timeout(Duration::from_secs(2))
                .unwrap(),
            2
        );
        assert_eq!(
            coordinator.reap_retired(),
            0,
            "unfinished workers retain their slot"
        );

        let third_state = next(&second_state);
        let (owned, third) = resources(&third_state, &holder);
        let transaction = coordinator.begin().await;
        let revision = transaction.revision();
        transaction
            .publish_resources(&revision, third_state.clone(), owned)
            .unwrap();
        second.stopped.recv_timeout(Duration::from_secs(2)).unwrap();
        assert_eq!(
            third
                .activated
                .recv_timeout(Duration::from_secs(2))
                .unwrap(),
            3
        );

        let fourth_state = next(&third_state);
        let preflight = coordinator.begin().await;
        assert!(matches!(
            preflight.candidate_view(fourth_state.clone()),
            Err(PublishError::RetirementBusy)
        ));
        drop(preflight);
        let (owned, rejected) = resources(&fourth_state, &holder);
        let transaction = coordinator.begin().await;
        let revision = transaction.revision();
        assert_eq!(
            transaction.publish_resources(&revision, fourth_state.clone(), owned),
            Err(PublishError::RetirementBusy)
        );
        assert_eq!(
            rejected
                .activated
                .recv_timeout(Duration::from_secs(2))
                .unwrap(),
            0
        );
        assert!(Arc::ptr_eq(&holder.load_full(), &third_state));

        first.release.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(2), async {
            while coordinator.reap_retired() == 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        let (owned, fourth) = resources(&fourth_state, &holder);
        let transaction = coordinator.begin().await;
        let revision = transaction.revision();
        transaction
            .publish_resources(&revision, fourth_state.clone(), owned)
            .unwrap();
        third.stopped.recv_timeout(Duration::from_secs(2)).unwrap();
        assert_eq!(
            fourth
                .activated
                .recv_timeout(Duration::from_secs(2))
                .unwrap(),
            4
        );

        coordinator.close();
        fourth.stopped.recv_timeout(Duration::from_secs(2)).unwrap();
        let fifth_state = next(&fourth_state);
        let preflight = coordinator.begin().await;
        assert!(matches!(
            preflight.candidate_view(fifth_state.clone()),
            Err(PublishError::Closed)
        ));
        drop(preflight);
        let (owned, rejected) = resources(&fifth_state, &holder);
        let transaction = coordinator.begin().await;
        let revision = transaction.revision();
        assert_eq!(
            transaction.publish_resources(&revision, fifth_state, owned),
            Err(PublishError::Closed)
        );
        assert_eq!(
            rejected
                .activated
                .recv_timeout(Duration::from_secs(2))
                .unwrap(),
            0
        );
        assert!(Arc::ptr_eq(&holder.load_full(), &fourth_state));
        second.release.send(()).unwrap();
        third.release.send(()).unwrap();
        fourth.release.send(()).unwrap();
        coordinator.finish_shutdown();
        coordinator.finish_shutdown(); // idempotent, with no remaining owners
        drop(coordinator);
        remove_root(&root);
    }

    #[tokio::test]
    async fn reload_bounds_replaced_named_pool_generations_and_keeps_unchanged() {
        let root = temp_root("reload-pool");
        let a = processor("api", 8002);
        let b = processor("api", 8003);
        let cfg_a = config(&root, vec![a.clone()], Vec::new());
        let cfg_b = config(&root, vec![b.clone()], Vec::new());
        let target_a = ProxyTarget::from_ext_processor(&a);
        let target_b = ProxyTarget::from_ext_processor(&b);

        let mut generation = state(cfg_a.clone());
        let upstream_a = pooled(&generation, &target_a);
        let unchanged = ServerState::reload(&generation, cfg_a.clone()).unwrap();
        assert_eq!(unchanged.proxy.pool().len(), 1);
        assert!(Arc::ptr_eq(&upstream_a, &pooled(&unchanged, &target_a)));
        generation = unchanged;

        for (server, target) in [
            (cfg_b.clone(), &target_b),
            (cfg_a.clone(), &target_a),
            (cfg_b.clone(), &target_b),
            (cfg_a.clone(), &target_a),
        ] {
            let next = ServerState::reload(&generation, server).unwrap();
            assert_eq!(next.proxy.pool().len(), 0);
            pooled(&next, target);
            assert_eq!(next.proxy.pool().len(), 1);
            generation = next;
        }
    }

    #[tokio::test]
    async fn admin_reads_published_generation_without_mutation_or_paths() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let root = temp_root("admin-snapshot");
        let cfg = config(&root, Vec::new(), Vec::new());
        let old = state(cfg.clone());
        let next = ServerState::reload(&old, cfg).unwrap();
        assert_eq!(old.generation, 1);
        assert_eq!(next.generation, 2);
        assert_eq!(old.config_fingerprint, next.config_fingerprint);
        let holder = Arc::new(arc_swap::ArcSwap::from(old));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(crate::admin::serve(listener, holder.clone()));
        for (method, generation) in [("GET", 1), ("POST", 2), ("GET", 2)] {
            let mut socket = tokio::net::TcpStream::connect(addr).await.unwrap();
            socket
                .write_all(
                    format!("{method} /v1/status HTTP/1.1\r\nHost: {addr}\r\n\r\n").as_bytes(),
                )
                .await
                .unwrap();
            let mut response = String::new();
            tokio::time::timeout(
                std::time::Duration::from_secs(2),
                socket.read_to_string(&mut response),
            )
            .await
            .unwrap()
            .unwrap();
            if method == "GET" {
                assert!(response.starts_with("HTTP/1.1 200"));
                assert!(response.contains(&format!("\"generation\":{generation}")));
                assert!(!response.contains(root.to_str().unwrap()));
            } else {
                assert!(response.starts_with("HTTP/1.1 405"));
            }
            holder.store(next.clone());
        }
        task.abort();
        let _ = task.await;
    }

    #[tokio::test]
    async fn reload_retains_same_name_endpoints_from_distinct_vhosts() {
        let root = temp_root("reload-vhosts");
        let a = processor("shared", 8101);
        let b = processor("shared", 8102);
        let server = config(
            &root,
            Vec::new(),
            vec![("one", a.clone()), ("two", b.clone())],
        );
        let target_a = ProxyTarget::from_ext_processor(&a);
        let target_b = ProxyTarget::from_ext_processor(&b);
        let old = state(server.clone());
        let target_a = target_a.in_scope("vhost:one");
        let target_b = target_b.in_scope("vhost:two");
        let upstream_a = pooled(&old, &target_a);
        let upstream_b = pooled(&old, &target_b);
        let next = ServerState::reload(&old, server).unwrap();

        assert_eq!(next.proxy.pool().len(), 2);
        assert!(Arc::ptr_eq(&upstream_a, &pooled(&next, &target_a)));
        assert!(Arc::ptr_eq(&upstream_b, &pooled(&next, &target_b)));
    }

    /// Regression (#884): `check` runs the FastCGI construction serve runs, so a
    /// processor serve refuses fails the gate too.
    #[test]
    fn validate_serving_config_refuses_what_serve_refuses() {
        let root = temp_root("validate-serving");
        let fcgi = |name: &str| ExtProcessor {
            kind: ExtKind::FastCgi,
            ..processor(name, 9000)
        };
        assert!(validate_serving_config(&config(&root, vec![fcgi("ok")], Vec::new())).is_ok());

        let zero = ExtProcessor {
            max_conns: 0,
            ..fcgi("zero")
        };
        assert!(validate_serving_config(&config(&root, vec![zero], Vec::new())).is_err());

        let duplicate = config(&root, vec![fcgi("dup"), fcgi("dup")], Vec::new());
        assert!(validate_serving_config(&duplicate).is_err());

        let unsafe_env = ExtProcessor {
            env: vec![("BAD NAME".into(), "x".into())],
            ..fcgi("env")
        };
        assert!(validate_serving_config(&config(&root, vec![unsafe_env], Vec::new())).is_err());
        remove_root(&root);
    }

    /// Regression (#886): a per-vhost <logging> change is detected so SIGHUP can warn
    /// that it only applies on restart.
    #[test]
    fn vhost_log_spec_changes_name_the_changed_vhosts() {
        let root = temp_root("log-spec-changes");
        let base = config(
            &root,
            Vec::new(),
            vec![("a", processor("p", 1)), ("b", processor("q", 2))],
        );
        assert!(vhost_log_spec_changes(&base, &base).is_empty());

        let with = |log: hj_core::config::VhostLogFile, error: bool| {
            let mut server = (*base).clone();
            let decl = server.vhosts.get_mut("b").unwrap();
            let mut vhost = (**decl.config.as_ref().unwrap()).clone();
            if error {
                vhost.error_log_file = Some(log);
            } else {
                vhost.access_log_file = Some(log);
            }
            decl.config = Some(Arc::new(vhost));
            server
        };
        let log = hj_core::config::VhostLogFile {
            path: root.join("logs/b.access.log"),
            rolling_bytes: 1,
            keep_days: 1,
            log_headers: 0,
            log_notes: Vec::new(),
        };
        let added = with(log.clone(), false);
        assert_eq!(vhost_log_spec_changes(&base, &added), vec!["b".to_string()]);
        assert_eq!(vhost_log_spec_changes(&added, &base), vec!["b".to_string()]);
        let headers = with(
            hj_core::config::VhostLogFile {
                log_headers: 3,
                log_notes: Vec::new(),
                ..log.clone()
            },
            false,
        );
        assert_eq!(
            vhost_log_spec_changes(&added, &headers),
            vec!["b".to_string()]
        );
        assert_eq!(
            vhost_log_spec_changes(&base, &with(log, true)),
            vec!["b".to_string()]
        );
        remove_root(&root);
    }
}
