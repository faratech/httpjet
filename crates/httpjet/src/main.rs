//! httpjet — a Rust drop-in replacement for LiteSpeed.
//!
//! `check` loads and summarizes the LiteSpeed config. `serve` runs the full
//! LSWS-compatible edge: HTTP/1.1, native HTTP/2, HTTP/3, TLS/mTLS, rewrite,
//! proxy, static files, LSAPI/PHP, logging, and the LSCache-equivalent page cache.
//! Production is systemd/socket-activation managed on :80/:443; test instances
//! should use alternate ports and their own lsphp socket.

#[cfg(feature = "acme")]
mod acme_runtime;
#[cfg(feature = "acme")]
mod acme_sites;
mod admin;
mod admin_auth;
mod admin_protocol;
mod admin_resources;
mod admin_submission;
mod admin_write;
mod allocount;
mod buffered_work;
mod config_root;
mod config_transaction;
mod doctor;
mod extensions;
mod listener_plan;
mod lscache;
mod memtrim;
mod metrics;
#[cfg(feature = "ocsp")]
mod ocsp_runtime;
#[cfg(feature = "otel")]
mod otel;
mod phpslow;
mod pipeline;
mod purge;
mod readiness;
mod resource_generation;
mod script_memo;
mod secret_file;
mod server;
mod serving_generation;
mod statcache;
mod state;
mod tcp_candidate;
mod telemetry;
mod uring;
mod waf;

/// Process-wide allocator. mimalloc replaces glibc malloc to cut arena-lock /
/// futex contention under the multi-thread tokio runtime — the bottleneck
/// `RESULTS.md` named (futex ≈75% of syscall time). Applies to every crate.
/// Under `--features allocount` it is wrapped to count allocations (the h2
/// alloc-campaign measurement harness); a normal/PGO build uses plain mimalloc.
#[cfg(not(any(feature = "allocount", miri)))]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

#[cfg(feature = "allocount")]
#[global_allocator]
static GLOBAL: allocount::Counting = allocount::Counting;

use std::collections::{HashMap, HashSet};
use std::ffi::OsStr;
use std::net::SocketAddr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, PermissionsExt};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use clap::{Parser, Subcommand, ValueEnum};
use hj_core::config::ExtKind;

use crate::state::{ServerState, XfCapsuleSafeGetMode};

#[derive(Parser, Debug)]
#[command(
    name = "httpjet",
    version,
    about = "Rust drop-in replacement for LiteSpeed"
)]
struct Cli {
    /// Server root containing conf/httpd_config.xml or httpjet.toml. Defaults to
    /// HTTPJET_ROOT, the installed /etc/httpjet tree, or the legacy /usr/local/lsws tree.
    #[arg(long)]
    root: Option<PathBuf>,

    /// Path to a declarative httpjet.toml configuration file (mutually exclusive with --root).
    #[arg(long, conflicts_with = "root")]
    config: Option<PathBuf>,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand, Debug)]
// Parsed once at startup; the Serve-vs-Check size gap is irrelevant (and boxing
// a clap subcommand's args struct is awkward).
#[allow(clippy::large_enum_variant)]
enum Command {
    /// Load and print a summary of the parsed configuration.
    Check {
        /// Lint the vhost/listener topology and exit non-zero on findings:
        /// docroots shared by two vhosts (error), apex domains mapped without
        /// their `www.` twin, vhosts with no exact vhostMap domain. Also
        /// prints a `vhost-map-fingerprint:` diagnostic for comparing local
        /// check output over time; split-DNS nodes are not expected to match.
        #[arg(long)]
        strict: bool,
        /// Recursively inspect reachable access files and report ignored directives.
        #[arg(long)]
        scan_access_files: bool,
        /// Allow recursive inspection into this external symlink target directory.
        /// Repeat for each directory you intend to inspect.
        #[arg(long, requires = "scan_access_files")]
        scan_access_root: Vec<PathBuf>,
        #[arg(long, value_enum, default_value = "text")]
        format: migration::CheckFormat,
        #[arg(long, value_enum, default_value = "xml")]
        listener_mode: listener_plan::ListenerMode,
        /// Read listener mode and addresses from the packaged service settings.
        #[arg(long, conflicts_with = "listener_mode")]
        packaged_listeners: bool,
    },
    /// Inspect configuration and local runtime metrics without changing the server.
    Doctor(doctor::Options),
    /// Serve the configured vhosts.
    Serve(ServeArgs),
    /// (OPS7) Run a standalone, persistent lsphp pool (the LSAPI "external app"
    /// half of a zero-downtime deploy): bind the socket, spawn + supervise lsphp,
    /// and park until SIGTERM. `serve --lsphp-external <socket>` connects to it,
    /// so the web tier can restart without cold-starting PHP.
    Lsphp(LsphpArgs),
    /// Ask the running standalone lsphp supervisor to replace its worker
    /// generation without closing the systemd-owned LSAPI listener.
    LsphpReload(LsphpReloadArgs),
    /// Scaffold a clean, commented starter httpjet.toml configuration file.
    Init {
        /// Output path for the generated TOML config file.
        #[arg(short, long, default_value = "httpjet.toml")]
        output: PathBuf,
        /// Overwrite the output file if it already exists.
        #[arg(long)]
        force: bool,
    },
}

#[derive(Parser, Debug)]
struct LsphpArgs {
    /// Socket lsphp listens on (the same path `serve --lsphp-external` dials).
    #[arg(long, default_value = "/tmp/php8-httpjet.sock")]
    php_socket: PathBuf,
    /// LSAPI child count. 0 (default) = honor the lsws config's
    /// `PHP_LSAPI_CHILDREN` / `maxConns`; > 0 overrides it. Persistent
    /// supervision normalizes values below 2 to 2.
    #[arg(long, default_value_t = 0)]
    php_children: u32,
    /// Override the lsphp binary path from the config (for isolated testing or
    /// staged PGO binaries without editing LiteSpeed XML).
    #[arg(long)]
    php_bin: Option<PathBuf>,
    /// Root-only control socket used by `lsphp-reload`. Default:
    /// `<php-socket>.control`, beside the pool's own LSAPI socket, so a test
    /// pool can never answer the production control path. Production passes
    /// /run/httpjet/lsphp-control.sock explicitly in the systemd unit.
    #[arg(long)]
    control_socket: Option<PathBuf>,
    /// Shared generation epoch observed by external LSAPI client pools.
    /// Default: `<php-socket>.generation`, so a test pool can never advance
    /// the production epoch (which would drop the live web tier's pooled
    /// connections and retire its workers against a foreign marker).
    /// Production passes /run/httpjet/lsphp.generation explicitly.
    #[arg(long)]
    generation_file: Option<PathBuf>,
}

#[derive(Parser, Debug)]
struct LsphpReloadArgs {
    /// Root-only control socket exposed by the standalone lsphp supervisor.
    #[arg(long, default_value = "/run/httpjet/lsphp-control.sock")]
    control_socket: PathBuf,
    /// Maximum time to wait for candidate readiness and old-generation drain.
    #[arg(long, default_value_t = 90)]
    timeout_secs: u64,
}

fn h3_udp_settings(
    engine: Option<uring::h3::H3EngineMode>,
    gso: Option<uring::h3::GsoSegments>,
    batch: Option<uring::h3::SendBatch>,
) -> (uring::h3::GsoSegments, uring::h3::SendBatch) {
    use uring::h3::{GsoSegments, H3EngineMode, SendBatch};

    let defaults = match (engine, std::env::consts::ARCH) {
        (None | Some(H3EngineMode::Auto | H3EngineMode::Accelerated), "x86_64") => {
            (GsoSegments::FortyEight, SendBatch::Sixteen)
        }
        (None | Some(H3EngineMode::Auto | H3EngineMode::Accelerated), "aarch64") => {
            (GsoSegments::ThirtyTwo, SendBatch::Four)
        }
        _ => (GsoSegments::Ten, SendBatch::One),
    };
    (gso.unwrap_or(defaults.0), batch.unwrap_or(defaults.1))
}

#[test]
fn h3_udp_settings_keep_legacy_and_independent_operator_overrides() {
    use uring::h3::{GsoSegments as G, H3EngineMode as Mode, SendBatch as B};

    let defaults = match std::env::consts::ARCH {
        "x86_64" => (G::FortyEight, B::Sixteen),
        "aarch64" => (G::ThirtyTwo, B::Four),
        _ => (G::Ten, B::One),
    };
    assert_eq!(h3_udp_settings(None, None, None), defaults);
    assert_eq!(
        h3_udp_settings(Some(Mode::Legacy), None, None),
        (G::Ten, B::One)
    );
    for mode in [Mode::Auto, Mode::Accelerated] {
        assert_eq!(h3_udp_settings(Some(mode), None, None), defaults);
        assert_eq!(
            h3_udp_settings(Some(mode), Some(G::Ten), None),
            (G::Ten, defaults.1)
        );
        assert_eq!(
            h3_udp_settings(Some(mode), None, Some(B::One)),
            (defaults.0, B::One)
        );
        assert_eq!(
            h3_udp_settings(Some(mode), None, Some(B::Eight)),
            (defaults.0, B::Eight)
        );
        assert_eq!(
            h3_udp_settings(Some(mode), Some(G::Twenty), Some(B::One)),
            (G::Twenty, B::One)
        );
    }
}

#[derive(Parser, Debug)]
#[command(group(clap::ArgGroup::new("waf_backend").args(["waf_sidecar_addr", "waf_modsecurity_rules"])))]
struct ServeArgs {
    /// Atomically publish this process's PID after worker activation. The absolute
    /// path must be fresh and its parent directory owned by root or this account.
    #[arg(long)]
    ready_file: Option<PathBuf>,
    #[cfg(feature = "ocsp")]
    #[command(flatten)]
    ocsp: ocsp_runtime::OcspArgs,
    #[cfg(feature = "acme")]
    #[command(flatten)]
    acme: acme_runtime::AcmeArgs,
    /// Address for the plain-HTTP listener.
    #[arg(long)]
    http_addr: Option<SocketAddr>,
    /// Address for the TLS listener. Empty to disable.
    #[arg(long)]
    https_addr: Option<String>,
    /// XML addresses are used by default; explicit legacy address flags retain the first-pair launch.
    #[arg(long, value_enum)]
    listener_mode: Option<listener_plan::ListenerMode>,
    #[arg(long, hide = true, conflicts_with_all = ["listener_mode", "http_addr", "https_addr"])]
    packaged_listeners: bool,
    /// Share one upstream HTTP/2 connection per gRPC backend peer.
    #[arg(long)]
    grpc_shared_upstreams: bool,
    /// Enable WebSocket extended CONNECT on HTTP/2 connections.
    #[arg(long)]
    h2_websockets: bool,
    /// Virtual host names allowed to assemble application ESI templates.
    #[arg(long, value_delimiter = ',')]
    esi_vhosts: Vec<String>,
    /// Number of accept-loop workers (SO_REUSEPORT sockets). Defaults to CPUs.
    #[arg(long)]
    workers: Option<usize>,
    /// Threads of the runtime that runs bridged requests (the pipeline, LSAPI, proxy).
    /// Defaults to `--workers`. Fewer threads than serving cores means fewer idle threads
    /// for a bridged request to wake: on a host whose cores are mostly waiting on PHP, every
    /// spare worker is a futex wake-up and a context switch per request.
    #[arg(long)]
    bridge_workers: Option<usize>,
    /// HTTP/2 SETTINGS_HEADER_TABLE_SIZE this server advertises: the HPACK dynamic table
    /// the client (Cloudflare) may fill with request headers it repeats, so they arrive as
    /// one-byte indexes instead of literals. Default 4096 (the RFC default); at most 65536.
    #[arg(long, default_value_t = 4096, value_parser = clap::value_parser!(u32).range(0..=65536))]
    h2_header_table_size: u32,
    /// HTTP/3 request engine (default: auto). Auto and accelerated use the
    /// shared on-core cache path with bridge fallback. Legacy always bridges.
    #[arg(long, value_enum)]
    h3_engine: Option<uring::h3::H3EngineMode>,
    /// HTTP/3 GSO segment cap. Explicit accelerated and auto modes default to
    /// 48 on x86_64 and 20 on aarch64. All other configurations default to 10.
    #[arg(long, value_enum)]
    h3_gso_segments: Option<uring::h3::GsoSegments>,
    /// UDP messages per send syscall. Explicit accelerated and auto modes
    /// default to 16 on x86_64 and 4 on aarch64. All other configurations use 1.
    #[arg(long, value_enum)]
    h3_send_batch: Option<uring::h3::SendBatch>,
    /// Request an ACK from supporting HTTP/3 peers after more than N
    /// ack-eliciting packets (8 requests an ACK on the ninth). 0 disables the request.
    #[arg(long, default_value_t = 8, value_parser = clap::value_parser!(u32).range(0..=255))]
    h3_ack_eliciting_threshold: u32,
    /// The max_ack_delay requested along with --h3-ack-eliciting-threshold.
    #[arg(long, default_value_t = 500, value_parser = clap::value_parser!(u32).range(1..=25_000))]
    h3_max_ack_delay_us: u32,
    /// HTTP/3 QUIC congestion controller (default: cubic).
    #[arg(long, value_enum, default_value_t = uring::h3::H3CongestionController::Cubic)]
    h3_cc: uring::h3::H3CongestionController,
    /// Access log line format (`clf` = Apache/LiteSpeed Combined, `json` = structured JSON Lines).
    #[arg(long, value_parser = ["clf", "json"])]
    access_log_format: Option<String>,

    /// Local testing / explicit rollback only: drop the mandatory Cloudflare
    /// client-cert requirement so TLS content can be tested locally without a
    /// Cloudflare-issued client cert.
    /// Without this flag, clientVerify=2 validates every presented certificate
    /// during TLS. A peer that presents none completes the handshake, then the
    /// request pipeline rejects it before dispatch (except the loopback exemption).
    #[arg(long)]
    no_mtls: bool,
    /// (#296) Do not pin the per-core io_uring transport threads to their CPU
    /// cores. Pinning is automatic (and only) when the worker count equals the
    /// number of CPUs allowed by the process affinity mask. A busy TLS worker
    /// waiting for its CPU may temporarily use a sibling or small local cluster.
    /// This flag disables both initial pinning and adaptive placement.
    #[arg(long)]
    no_core_pinning: bool,
    /// Kill switch for listener CPU steering. Pinned TCP workers normally ask the
    /// kernel (SO_INCOMING_CPU) for the connections whose SYN arrived on their
    /// CPU, so RSS/RPS placement and the serving core coincide.
    #[arg(long)]
    no_cpu_steering: bool,
    /// (#486) Idle window in seconds for connections whose peer presented a VERIFIED client
    /// certificate (in prod, only Cloudflare's authenticated-origin-pull cert). Cloudflare never
    /// resumes TLS to the origin, so closing a connection it would have reused costs a full
    /// TCP + TLS + mTLS handshake. 0 (default) keeps the normal 90 s floor for everyone;
    /// uncertified peers always keep it.
    #[arg(long, default_value_t = 0)]
    trusted_proxy_idle_secs: u64,
    /// Above this many open connections, certified connections fall back to the normal idle
    /// floor (bounds idle state during a connection surge).
    #[arg(long, default_value_t = 6000)]
    trusted_proxy_idle_max_conns: u64,
    /// TLS 1.3 session tickets issued per full handshake (default 1 for non-mTLS;
    /// mTLS listeners always emit 0). 0 stops minting them and shrinks the session
    /// cache to TLS 1.2 session IDs.
    #[arg(long, default_value_t = 1)]
    tls_session_tickets: usize,
    /// Opt-in classical-only TLS key exchange (X25519 / P-256 / P-384), excluding
    /// hybrid post-quantum ML-KEM groups for lower handshake CPU where PQ KX is not
    /// required.
    #[arg(long)]
    tls_kx_classical: bool,
    /// (#330) io_uring ring setup for the per-core transport runtimes.
    /// `coop` (default) = COOP_TASKRUN + SUBMIT_ALL. With the default response memo
    /// it measured +28% RPS / -27% CPU per cookieless H2 cache hit on x86
    /// (2026-11-07); alone it was neutral on aarch64. `legacy` = flagless rings;
    /// `defer` (+SINGLE_ISSUER + DEFER_TASKRUN) measured ~-2% on the GCE guest.
    /// Ring size always stays default — ring memory is memlock-charged and bigger
    /// rings under the prod unit's LimitMEMLOCK bankrupt late runtimes (2026-08-27
    /// crash-loop). Unsupported flags fall back to plain rings per-thread with a warning.
    #[arg(long, default_value = "coop", value_parser = ["legacy", "coop", "defer"])]
    uring_ring: String,
    /// (#334) Disable multishot accept: submit one accept SQE per connection
    /// (the pre-multishot behavior) instead of one armed SQE per listener.
    #[arg(long)]
    no_multishot_accept: bool,
    /// (#349) Disable the finished-response memo on the on-core static fast
    /// path (default ON; per-thread, 1 s TTL, byte-identity-gated — see
    /// `pipeline::fast_memo`). Env `HJ_FAST_MEMO=0` is equivalent.
    #[arg(long)]
    no_fast_memo: bool,
    /// Bridge a cookieless request early when the page cache cannot answer the path
    /// and the static branch would decline. `scripts` checks configured script
    /// suffixes. `on` also checks route-shaped paths. `off` disables early bridging.
    /// `shadow` counts predictions without bridging. By default x86_64 and
    /// AArch64 check script suffixes on all protocols.
    /// Env `HJ_FAST_EARLY_BRIDGE` is equivalent.
    #[arg(long)]
    fast_early_bridge: Option<String>,
    /// (Tier 1.1) Per-client-IP request throttle: max requests per client IP per
    /// second. 0 (default) = disabled — overrides the `<perIpRate>` tuning field
    /// when set. Protects the origin from single-source floods; a shared NAT
    /// egress aggregates many visitors, so size accordingly.
    #[arg(long)]
    per_ip_rate: Option<u32>,
    /// (Tier 2) Additionally serve plain HTTP on this unix domain socket (H1 +
    /// h2c prior knowledge, one accept core). Peers have no address: ACLs and
    /// logs see fabricated loopback and the access log renders `unix:` — the
    /// socket file's mode/owner is the real access boundary. A socket-activated
    /// fd at the same path (socket unit) is adopted for zero-downtime restarts.
    #[arg(long)]
    http_uds: Option<PathBuf>,
    /// Do not spawn lsphp; PHP requests fall back to static serving.
    #[arg(long)]
    no_php: bool,
    /// LSAPI worker children for the lsphp pool. 0 (default) = honor the lsws
    /// config's `PHP_LSAPI_CHILDREN` / `maxConns` (true drop-in). A value > 0 is
    /// an explicit override (e.g. to cap concurrency on a shared box); values
    /// below 2 are normalized to 2 for persistent supervision.
    #[arg(long, default_value_t = 0)]
    php_children: u32,
    /// Socket path for httpjet's OWN lsphp pool — deliberately separate from the
    /// production php8.sock so the two never contend.
    #[arg(long, default_value = "/tmp/php8-httpjet.sock")]
    php_socket: PathBuf,
    /// Override the lsphp binary path from the config (for isolated testing or
    /// staged PGO binaries without editing LiteSpeed XML).
    #[arg(long)]
    php_bin: Option<PathBuf>,
    /// (OPS7) EXTERNAL lsphp: connect to an lsphp master already listening on this
    /// socket (run by a separate `httpjet lsphp` process) instead of spawning one.
    /// Lets the web tier restart for a zero-downtime binary deploy without cold-
    /// starting PHP. Overrides --php-socket. Mutually exclusive with spawning.
    #[arg(long)]
    lsphp_external: Option<PathBuf>,
    /// Shared lsphp generation epoch used to invalidate pooled external
    /// connections after a supervisor reload or restart. When supplied with
    /// --lsphp-external, startup fails if the 16-byte mapping cannot be opened.
    #[arg(long)]
    lsphp_generation_file: Option<PathBuf>,
    /// Small PHP POSTs whose response the client never reads (beacons), answered
    /// `204` as soon as the whole request is on the wire to PHP; the script's own
    /// response is read afterwards and discarded, except that purge headers the script
    /// itself sends are executed. Discarded: its body, its cookies (so a listed script
    /// must never start or end a session) and `.htaccess` header rules (the 204 carries
    /// none). A shutdown waits for listed requests still in flight within the connection
    /// drain's bound (15 s). Comma-separated matchers: `PATH?PARAM`
    /// (exact path whose query carries a non-empty `PARAM=`) or `PATH` (path prefix at
    /// a segment boundary); `/` is refused. Only POSTs of the on-core class qualify
    /// (buffered body up to 16 KiB). Empty = off.
    #[arg(long, default_value = "")]
    ack_first_paths: String,
    /// Listed requests in flight (waiting for a worker, being resent, or with the
    /// script running), at most; a listed request over the cap is served normally.
    #[arg(long, default_value_t = 32)]
    ack_first_max_inflight: usize,
    #[command(flatten)]
    page_cache: PageCacheArgs,
    #[command(flatten)]
    xf_capsule: XfCapsuleArgs,
    /// (CF_SEND_ZSTD) Compress responses to a trusted-proxy (Cloudflare) peer as zstd,
    /// ignoring the forwarded Accept-Encoding. CF asks the origin for br/gzip but decodes
    /// an origin `Content-Encoding: zstd` and re-encodes per browser at its edge — so this
    /// hands CF the cheapest-to-produce form (zstd ≪ brotli to compress) without changing
    /// what browsers receive. Officially unsupported CF↔origin; opt-in, default off. Never
    /// applies to untrusted (direct) clients. Off ⇒ byte-identical to today.
    #[arg(long, default_value_t = false)]
    cf_send_zstd: bool,
    /// (OPS1) Loopback-only Prometheus metrics endpoint address. Empty to
    /// disable. Exposes the page-cache hit/miss ratio (the key operational
    /// number once --page-cache is live) plus request/connection counters.
    #[arg(long, default_value = "127.0.0.1:9090")]
    metrics_addr: String,
    /// Opt-in read-only operational JSON endpoint (loopback TCP only).
    #[arg(long, value_parser = admin::parse_addr)]
    admin_addr: Option<SocketAddr>,
    /// Authenticated application-config writes on a separate loopback listener.
    #[arg(long, value_parser = admin::parse_addr, requires_all = ["admin_token_file", "admin_resource_root"])]
    admin_write_addr: Option<SocketAddr>,
    /// Private file containing a 64-character lowercase hexadecimal bearer token.
    #[arg(long, requires = "admin_write_addr")]
    admin_token_file: Option<PathBuf>,
    /// Allowed existing filesystem root for submitted resources; repeatable.
    #[arg(long, requires = "admin_write_addr")]
    admin_resource_root: Vec<PathBuf>,
    /// Opt-in HTTP request-inspection sidecar: `unix:/path` (its listener's uid
    /// is verified) or a loopback `ip:port` (unauthenticated). The sidecar must
    /// return 204 to allow or 403 to block; absent keeps the WAF seam inert.
    #[arg(long, value_parser = waf::parse_sidecar_addr)]
    waf_sidecar_addr: Option<waf::SidecarAddr>,
    /// Absolute path to the ModSecurity v3 shared library (GNU/libc builds).
    #[arg(long, requires = "waf_modsecurity_rules")]
    waf_modsecurity_library: Option<PathBuf>,
    /// Absolute path to a ModSecurity rule file, which may include OWASP CRS.
    #[arg(long, requires = "waf_modsecurity_library")]
    waf_modsecurity_rules: Option<PathBuf>,
    /// Run ModSecurity response phases. Requires bounded identity responses.
    #[arg(long, requires = "waf_modsecurity_rules")]
    waf_modsecurity_response: bool,
    /// Maximum ModSecurity response body in bytes (default 65536, maximum 1048576).
    #[arg(long, requires = "waf_modsecurity_response")]
    waf_response_body_max: Option<u64>,
    /// The uid a `unix:` sidecar must run as. Default: root or this process's uid.
    #[arg(long, requires = "waf_sidecar_addr")]
    waf_sidecar_uid: Option<u32>,
    #[arg(long, default_value = "/inspect", requires = "waf_sidecar_addr")]
    waf_sidecar_path: String,
    #[arg(long, default_value_t = 100, requires = "waf_backend")]
    waf_timeout_ms: u64,
    #[arg(long, default_value_t = 64 * 1024, requires = "waf_backend")]
    waf_body_max: u64,
    #[arg(long, default_value_t = 128, requires = "waf_backend")]
    waf_concurrency: usize,
    /// Continue after an inspection error. The default response is 503.
    #[arg(long, default_value_t = false, requires = "waf_backend")]
    waf_fail_open: bool,
    /// Additional request Content-Encoding values to decode before dispatch.
    /// Gzip remains enabled for compatibility; Brotli and zstd are opt-in.
    /// Accepted comma-separated values: br,zstd.
    #[arg(long, default_value = "")]
    request_decompression_extra: String,
    /// (telemetry) Append a cumulative per-request telemetry snapshot row to this
    /// file every --telemetry-flush-secs: durability across restarts + a
    /// self-contained time-series for the two-node A/B. Empty = no disk flush (the
    /// in-RAM aggregates + the :9090 endpoint still work). e.g. logs/telemetry.tsv
    #[arg(long, default_value = "")]
    telemetry_file: String,
    /// (telemetry) Snapshot flush interval in seconds (only used when
    /// --telemetry-file is set). Fixed RAM; ~1 MB/day on disk at the default.
    #[arg(long, default_value_t = 30)]
    telemetry_flush_secs: u64,
    /// (attribution) Per-request PHP render log: a TSV line for every LSAPI
    /// request whose render TTFB exceeds --php-slow-threshold-ms, plus a 1-in-128
    /// sample of ALL PHP requests as the population baseline — the per-URL /
    /// user-class attribution behind the lsapi_ttfb histogram. Rolls at 64 MiB,
    /// gzip archives, 30-day prune. Empty = disabled. e.g. logs/php-slow.tsv
    #[arg(long, default_value = "")]
    php_slow_log: String,
    /// (attribution) "Slow" threshold in milliseconds for --php-slow-log.
    #[arg(long, default_value_t = 50)]
    php_slow_threshold_ms: u64,
    /// (ops2/resilience) Total request processing deadline in milliseconds. When
    /// exceeded, the handler closes the connection (504); in OWNED/spawn mode the
    /// monitor also kills+restarts the worker (Tier-2). Under --lsphp-external (prod)
    /// there is no monitor in this process, so only the Tier-1 504 applies — a wedged
    /// worker is NOT auto-reclaimed here. 0 = no deadline (matches the LiteSpeed XML
    /// `maxProcessTime` 0-means-unlimited convention). Absent ⇒ the XML value if
    /// present, else no deadline. Must be conservative: too low kills slow renders.
    #[arg(long)]
    php_max_process_time_ms: Option<u64>,
    /// (obs) Echo the per-request correlation id (also in the access/error/php-slow
    /// logs) as an `X-Request-Id` response header, so a client/CDN can join a
    /// response to the server-side logs. Off by default.
    #[arg(long, default_value_t = false)]
    request_id_header: bool,
    /// Encode a buffered response body of at least this many bytes in 64 KiB
    /// slices, yielding to other requests between them. Zero disables it.
    #[arg(long, default_value_t = 0)]
    buffered_work_min_bytes: u64,
    /// Start sending a sized proxy GET when its first body bytes stall for 1 ms.
    /// Repeat for each VHOST=/path prefix. Late upstream errors abort the stream.
    #[arg(long = "proxy-first-byte-route", value_name = "VHOST=/path")]
    proxy_first_byte_routes: Vec<pipeline::FirstByteRoute>,
    /// (mem) Interval (seconds) for the background mimalloc OS-trim that calls
    /// mi_collect(force) to hand retained/cold arena pages back to the OS (counters
    /// the swap retention seen in prod after a burst). 0 = disable.
    #[arg(long, default_value_t = 120)]
    mimalloc_trim_secs: u64,
    /// (mem) Only run the mimalloc trim (periodic and after a connection close) when
    /// process RSS+swap (read from /proc/self/status) is at least this many MiB;
    /// 0 = always. Lets a healthy process skip the collect entirely. Default 768:
    /// above a cache-less steady state (~360 MiB). Size it above the deployment's
    /// healthy peak (a large page cache holds 1-2 GiB) so only genuine post-burst
    /// arena retention trips the safety-net reclaim.
    #[arg(long, default_value_t = 768)]
    mimalloc_trim_threshold_mib: u64,
    /// Bearer secret required for profiling and sensitive metrics diagnostics.
    /// Empty disables those routes; ordinary metrics scraping stays available.
    /// Visible in /proc/*/cmdline; prefer --profile-token-file.
    #[arg(long, default_value = "", conflicts_with = "profile_token_file")]
    profile_token: String,
    /// Extra directories (comma-separated) where a `.htaccess` AuthUserFile may live,
    /// besides the vhost docroot.
    #[arg(long, default_value = "")]
    auth_user_file_roots: String,
    /// File holding the --profile-token secret (single-link regular file owned by
    /// root or the serving user, no group/other permissions).
    #[arg(long)]
    profile_token_file: Option<PathBuf>,
    /// (rewrite) TTL in milliseconds for the rewrite-outcome cache (memoized
    /// rewrite decisions for `path_cacheable` chains, keyed by vhost/scheme/
    /// method/host/path/query + any keyable header vars). 0 disables the cache
    /// entirely. The default (1000 ms) matches the historical hard-coded TTL —
    /// it bounds `-f`/`-d` filesystem staleness exactly like the StatCache and
    /// lets `.htaccess` edits take effect within ~1 s.
    #[arg(long = "rewrite-outcome-ttl-ms", default_value_t = 1000)]
    rewrite_outcome_ttl_ms: u64,
    /// (rewrite) Key UA-reading rewrite chains by the bitmap of matching
    /// User-Agent RewriteConds instead of the raw UA string, when parse-time
    /// analysis proves the outcome depends on the UA only through those match
    /// results. Collapses real-world UA diversity (near-zero hit rate on raw
    /// UAs) onto a handful of outcome-cache entries. Default OFF — enabling is
    /// a deploy-time decision.
    #[arg(long = "rewrite-ua-classify", default_value_t = false)]
    rewrite_ua_classify: bool,
    /// (uring, STAGED) Kernel-TLS on the io_uring TLS path: after the rustls handshake,
    /// upgrade the socket to kTLS so H1/H2 serve plaintext over the raw fd (kernel
    /// encrypt/decrypt), removing the userspace AEAD copy on large-body egress. Runs
    /// only on the io_uring TLS path (the default transport). `auto` (default)
    /// requires a `--features ktls` build, a physical default-route NIC, and active
    /// `tls-hw-tx-offload`; otherwise it logs one reason and stays on rustls. `on`
    /// forces kTLS for isolated benchmarking and fails when the feature is absent;
    /// `off` never enables it. A bare `--ktls` remains an alias for `--ktls=on`.
    /// TLS 1.3 only (1.2 falls back to userspace); peer KeyUpdate is handled (RX
    /// rekey + reply). STAGED — validate on an alt port before production.
    #[arg(
        long = "ktls",
        value_enum,
        default_value_t = uring::ktls_policy::KtlsMode::Auto,
        num_args = 0..=1,
        default_missing_value = "on"
    )]
    ktls: uring::ktls_policy::KtlsMode,
}

/// The `--page-cache-*` flag family, grouped (clap-flattened into the serve args).
/// Every `long` name is EXPLICIT and must never change — the prod systemd drop-ins
/// pass these exact strings.
#[derive(clap::Args, Debug)]
struct PageCacheArgs {
    /// Enable the LSCache-equivalent origin full-page cache (OFF by default;
    /// opt-in / R&D). Per-vhost `<cache><enableCache>` + `.htaccess CacheLookup`
    /// still gate each request, and the app must opt responses in via
    /// `X-LiteSpeed-Cache-Control`. With this flag absent the cache is inert.
    #[arg(long = "page-cache")]
    enabled: bool,
    /// Disable the default-on per-worker memo of finalized public page-cache hits
    /// (cookieless GET only; entries keep exact freshness/Age/purge fences and the
    /// fast-memo budget).
    #[arg(long = "no-page-cache-response-memo")]
    no_response_memo: bool,
    /// RAM budget (bytes) for the in-process index: entry metadata + precompressed
    /// variants + any in-RAM body. With --page-cache-store-path, persisted (tmpfs)
    /// bodies do NOT count here — they are bounded by --page-cache-disk-mem instead —
    /// so this should be sized for metadata, not body bytes. Without a file tier it
    /// is the whole body budget, as before. Default 128 MiB.
    #[arg(long = "page-cache-mem", default_value_t = 128 * 1024 * 1024)]
    mem: u64,
    /// tmpfs file-tier footprint budget (bytes) for --page-cache-store-path: the disk
    /// LRU evicts the least-recently-served entry once charged file footprint under
    /// the store path exceeds this. tmpfs IS RAM, so size it against the box's
    /// headroom (with dict compression a 2 GiB cap holds the compressed equivalent
    /// of ~7–18 GiB of pages). 0 ⇒ fall back to --page-cache-mem. Ignored without a
    /// file tier. Default 2 GiB.
    #[arg(long = "page-cache-disk-mem", default_value_t = 2 * 1024 * 1024 * 1024)]
    disk_mem: u64,
    /// Directory for the PERSISTENT tmpfs file tier. The default is "none":
    /// bodies stay in the in-process RAM cache and flush on restart. Pass an
    /// explicit directory such as /dev/shm/jetcache to opt into the
    /// LiteSpeed-Enterprise-style store where bodies live as files and the cache
    /// survives restarts via a boot-time warm scan. The LiteSpeed config's
    /// cacheStorePath is intentionally NOT used.
    #[arg(long = "page-cache-store-path", default_value = "none")]
    store_path: String,
    /// Integrity key used for persistent cache containers.
    #[arg(
        long = "page-cache-integrity-key",
        default_value = "/usr/local/httpjet/conf/.jetcache.key"
    )]
    integrity_key: PathBuf,
    /// Refuse to start the file tier when the integrity key cannot be installed,
    /// instead of running with untagged containers.
    #[arg(long = "page-cache-integrity-required", default_value_t = false)]
    integrity_required: bool,
    /// Byte cap of the in-RAM hot tier in front of the file store (zero-syscall
    /// zero-copy serves for the hottest bodies). Only meaningful with
    /// --page-cache-store-path. Default 192 MiB.
    #[arg(long = "page-cache-hot-mem", default_value_t = 192 * 1024 * 1024)]
    hot_mem: u64,
    /// (dedup) Path to a shared zstd dictionary used to store cached bodies far smaller. CMS pages
    /// share ~60%+ of their bytes as position-shifted boilerplate that only a dictionary captures;
    /// with this set, `cache_store` dict-compresses the stored body (the SERVED bytes stay standard
    /// zstd/br/gzip — browsers/CF can't decode a private dict). Absent/empty/unreadable ⇒ bodies
    /// are stored as plain identity (today's behaviour). Build one from a reviewed local corpus
    /// with scripts/train-pagecache-dict-from-files.sh.
    #[arg(long = "page-cache-dict", default_value = "")]
    dict: String,
    /// Comma-separated `vhost=path` pairs: a PER-VHOST zstd dictionary, trained on that vhost's own
    /// content (train one local corpus per vhost). A
    /// shared dictionary trained on one site's boilerplate does little for a differently templated
    /// site, so each vhost compresses against its own. A vhost not listed here falls back to
    /// --page-cache-dict if set, else stores identity (today's behaviour). Example:
    /// `forum.example=conf/pagecache-forum.dict,moon.example=conf/pagecache-moon.dict`.
    #[arg(long = "page-cache-dict-vhost", default_value = "")]
    dict_vhost: String,
    /// Comma-separated `vhost=level` pairs overriding the internal zstd level (1-19, default
    /// 12) of that vhost's dictionary. A vhost whose compressed bodies round to the same 4 KiB
    /// tmpfs pages at a cheaper level gains nothing from 12: moontimenow's pages cost 5x less at
    /// level 3 with no footprint change (measured 2026-09-22). A malformed pair aborts startup.
    #[arg(long = "page-cache-dict-level", default_value = "")]
    dict_level: String,
    /// Comma-separated extra statuses (from 303, 404, 410) cached only when the app sends an
    /// explicit `X-LiteSpeed-Cache-Control: public`, with the TTL capped at 300 s and no
    /// stale windows. Empty = off (only 200/301 are cached).
    #[arg(long = "page-cache-opt-in-status", default_value = "")]
    opt_in_status: String,
    /// Comma-separated request-path prefixes under which an opted-in 303 may be stored
    /// (e.g. `/whats-new/`). A 303 anywhere else is never stored.
    #[arg(long = "page-cache-303-prefixes", default_value = "")]
    opt_in_303_prefixes: String,
    /// Comma-separated vhost names whose cacheable page-cache misses WITHOUT a Content-Length
    /// (progressive template output, e.g. moontimenow) are sent to the client as the backend
    /// writes them and stored once the backend finishes, instead of being buffered whole
    /// first. Only identity-encoded public 200s; a body that errors, is cut short or grows
    /// past the object cap is served but never stored. Empty = off.
    #[arg(long = "page-cache-stream-fill-vhosts", default_value = "")]
    stream_fill_vhosts: String,
    /// Progressive-fill vhosts that require two sightings before capturing an ordinary public body.
    #[arg(
        long = "page-cache-stream-fill-second-sighting-vhosts",
        default_value = ""
    )]
    stream_fill_second_sighting_vhosts: String,
    /// Comma-separated vhost names whose stored misses keep a dictionary-less zstd body
    /// (plain zstd) instead of being re-encoded against the vhost dictionary in the
    /// background. A miss answered with zstd (Cloudflare) stores the encode made for its own
    /// response, one encode instead of two; any other miss stores the identity and encodes it
    /// plain in the background. A zstd hit is served the stored bytes until the entry is hot
    /// enough for its L9 variant. The stored copy is larger than a dictionary-compressed one.
    /// Buffered misses only (not --page-cache-stream-fill-vhosts); with --xf-capsule dedicated
    /// storage, capsule renders keep the dictionary path. Empty = off.
    #[arg(long = "page-cache-egress-at-rest-vhosts", default_value = "")]
    egress_at_rest_vhosts: String,
    /// (W-TinyLFU) Base admission bar: minimum frequency a cacheable response must show before it
    /// is STORED. 2 = store on the 2nd sighting (miss-miss-hit; rejects the long-tail of
    /// one-hit-wonders — the default). 1 = store on the 1st sighting (miss-hit; cache everything —
    /// now cheap with --page-cache-dict, with the store's byte LRU protecting the hot set).
    /// Size-weighting adds +1 per 256 KiB on top. Watch httpjet_cache_hit_ratio_real to tune.
    #[arg(long = "page-cache-admit-threshold", default_value_t = 2)]
    admit_threshold: u8,
    /// Comma-separated public-vary cookie names: a cacheable public response may
    /// declare `X-LiteSpeed-Vary: cookie=NAME,...` and the entry is keyed by
    /// these cookies' values (shared, non-sensitive prefs). Default matches the
    /// XenForo style/language set.
    #[arg(
        long = "page-cache-vary-cookies",
        default_value = "xf_style_variation,xf_style_id,xf_language_id"
    )]
    vary_cookies: String,
    /// Comma-separated `name=value` pairs: a vary cookie carrying this value is keyed like no
    /// cookie (the app treats the default the same way). E.g. `xf_style_id=50`.
    #[arg(long = "page-cache-vary-default", default_value = "")]
    vary_defaults: String,
    /// Comma-separated cookie names that forbid public caching if a public
    /// response tries to Set-Cookie them (session guard). Default: XenForo.
    #[arg(
        long = "page-cache-private-cookies",
        default_value = "xf_session,xf_user"
    )]
    private_cookies: String,
    /// Enable the per-session PRIVATE cache tier: an `X-LiteSpeed-Cache-Control:
    /// private[,max-age=N]` response from a logged-in request is stored keyed by
    /// the session cookie and served only to that same session. OFF by default —
    /// without the flag a private opt-in bypasses exactly as before.
    #[arg(long = "page-cache-private")]
    private_enabled: bool,
    /// Request cookie whose VALUE keys a private entry's owner (the session).
    #[arg(
        long = "page-cache-private-session-cookie",
        default_value = "xf_session"
    )]
    private_session_cookie: String,
    /// Request cookie whose PRESENCE routes a request to the private tier
    /// (the logged-in marker; XenForo's remember cookie).
    #[arg(long = "page-cache-private-user-cookie", default_value = "xf_user")]
    private_user_cookie: String,
    /// (shared-paths) Comma-separated matchers for visitor-invariant endpoints that MEMBER
    /// (logged-in) requests may still read/populate on the PUBLIC cache tier — sharing one
    /// entry across guests and every member session instead of duplicating per session and
    /// re-rendering each member's first view through PHP. Two matcher forms: `PATH?PARAM`
    /// (path equals PATH exactly AND the query carries `PARAM=`, e.g. `proxy.php?image`)
    /// and `PATH` (path prefix, e.g. `/wf-unfurl/image`); a missing leading `/` is
    /// normalized on. ONLY list endpoints whose bytes are identical for every visitor
    /// (HMAC-gated image proxies) — never HTML pages. Malformed specs abort startup.
    /// Empty/absent = feature inert (kill switch; members keep today's private routing).
    /// GLOBAL like the other --page-cache-private-* knobs — not per-vhost — but a matching
    /// request still passes every per-vhost public gate (`vhost` cache policy, `.htaccess`
    /// CacheLookup) and every public-store guard before it is served or stored.
    #[arg(long = "page-cache-shared-paths", default_value = "")]
    shared_paths: String,
    /// (shared-paths) Deterministic percentage (0-100) of member requests matching
    /// --page-cache-shared-paths that actually route to the public tier; the rest keep
    /// today's private-tier behavior. Sticky per member (bucketed by a hash of the
    /// user/session cookie value, exactly like --xf-capsule-member-canary-percent), so one
    /// member never flickers between tiers. 100 = all matching requests.
    #[arg(long = "page-cache-shared-paths-canary-percent", default_value_t = 100)]
    shared_paths_canary_percent: u8,
    /// Scope the purges a response asks for (`X-LiteSpeed-Purge`, from a backend or an
    /// `.htaccess` `Header set`) to the vhost that sent it: a tag names that vhost's
    /// entries only and `*` clears that vhost only. OFF by default: tags are then one
    /// namespace for the whole server, so any vhost can purge every vhost's cache, which
    /// is right when all vhosts have one owner. Turn it on when they do not. The loopback
    /// `/__hj_cache_purge` endpoint speaks for the server either way. With a file tier,
    /// changing this flag clears the cache once at the next start.
    #[arg(long = "page-cache-isolate-vhost-purges")]
    isolate_vhost_purges: bool,
    /// Comma-separated vhost names put into "standards mode": they honor a standard
    /// `Cache-Control: public, max-age=N` as a cache opt-in (OpenLiteSpeed's `checkPublicCache`
    /// equivalent), get a default public cache policy when they declare no `<cache>` block, and
    /// default `CacheLookup` to on — so a non-LiteSpeed app (e.g. moon.example) caches like a
    /// standards-compliant shared cache. ALLOWLIST, not a global switch: a vhost not listed is
    /// unaffected (X-LiteSpeed opt-in only), so opting one content site in can't make an
    /// unrelated vhost (status/admin API) cache a response it merely marked public. All other
    /// guards (GET-only, Set-Cookie/private-cookie, vary, status, self-redirect) always apply.
    #[arg(long = "page-cache-standard-vhosts", default_value = "")]
    standard_vhosts: String,
    /// Stale-while-revalidate window (seconds) applied when the app declares none. 0 = off
    /// (serve only fresh unless the app sets stale-while-revalidate / max-stale).
    #[arg(long = "page-cache-stale-default-secs", default_value_t = 0)]
    stale_default_secs: u32,
    /// Hard cap (seconds) on the stale-while-revalidate window honored from the app.
    #[arg(long = "page-cache-stale-max-secs", default_value_t = 86_400)]
    stale_max_secs: u32,
    /// Hard cap (seconds) on the stale-if-error window honored from the app.
    #[arg(long = "page-cache-stale-if-error-max-secs", default_value_t = 86_400)]
    stale_if_error_max_secs: u32,
    /// Stale-if-error window (seconds) applied when the app declares none: how long past
    /// freshness a public entry stays servable as a backend-5xx fallback (a brief lsphp/DB
    /// outage serves slightly-stale pages instead of error pages). 0 = off (the prior
    /// behavior: only an app-declared stale-if-error window arms the fallback).
    #[arg(long = "page-cache-stale-if-error-default-secs", default_value_t = 0)]
    stale_if_error_default_secs: u32,
}

/// XenForo hot-capsule tier. It reuses the page cache store but serves a
/// public-equivalent shell from a separate key space before PHP/LSAPI.
#[derive(clap::Args, Debug)]
struct XfCapsuleArgs {
    /// Enable XenForo public-shell capsules. Requires --page-cache; otherwise inert.
    #[arg(long = "xf-capsule")]
    capsule_enabled: bool,
    /// Comma-separated resolved vhost names allowed to serve capsules. Empty
    /// DISABLES the capsule tier for every vhost (#239 fail-closed default).
    #[arg(long = "xf-capsule-vhosts", default_value = "")]
    vhosts: String,
    /// Comma-separated request-path prefixes eligible for capsule lookup/store.
    #[arg(
        long = "xf-capsule-paths",
        default_value = "/,/forums/,/threads/,/whats-new/,/help/"
    )]
    paths: String,
    /// Capsule route coverage. `prefixes` honors --xf-capsule-paths;
    /// `all-get-classified` uses a conservative unsafe-route classifier.
    #[arg(
        long = "xf-capsule-safe-get-mode",
        value_enum,
        default_value = "prefixes"
    )]
    safe_get_mode: XfCapsuleSafeGetCliMode,
    /// Stale-while-revalidate window for capsule shell entries. This is applied
    /// to public-shell capsule stores even if the app declares a smaller window.
    #[arg(long = "xf-capsule-stale-secs", default_value_t = 86_400)]
    stale_secs: u32,
    /// Deterministic percentage of eligible requests that may be served a capsule hit.
    #[arg(long = "xf-capsule-canary-percent", default_value_t = 100)]
    canary_percent: u8,
    /// Allow explicitly-marked member-cookie requests to receive public-shell capsules.
    #[arg(long = "xf-capsule-members", default_value_t = false)]
    allow_members: bool,
    /// Deterministic percentage of eligible member-cookie requests that may receive capsules.
    #[arg(long = "xf-capsule-member-canary-percent", default_value_t = 0)]
    member_canary_percent: u8,
    /// Also store every capsule-capable page under a DEDICATED (admission-exempt) key. Off by
    /// default since 2026-10-04: members are served from the shell-capable PUBLIC entry, which
    /// keeps one copy per page and lets the admission gate govern every store.
    #[arg(long = "xf-capsule-dedicated-store", default_value_t = false)]
    dedicated_store: bool,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum XfCapsuleSafeGetCliMode {
    Prefixes,
    AllGetClassified,
}

fn read_profile_token_file(path: &std::path::Path) -> anyhow::Result<String> {
    use anyhow::Context as _;
    use std::io::Read;
    let (file, _) = secret_file::open_private_regular_file(path)
        .with_context(|| format!("--profile-token-file {}", path.display()))?;
    let mut token = String::new();
    file.take(4096)
        .read_to_string(&mut token)
        .with_context(|| format!("--profile-token-file {}", path.display()))?;
    let token = token.trim();
    anyhow::ensure!(
        !token.is_empty(),
        "--profile-token-file {} is empty",
        path.display()
    );
    Ok(token.to_string())
}

fn install_page_cache_integrity_key(path: &std::path::Path) -> std::io::Result<()> {
    match secret_file::open_private_regular_file(path) {
        Ok((file, _)) => hj_pagecache::diskstore::install_integrity_key(file),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            hj_pagecache::diskstore::create_integrity_key(path)
        }
        Err(e) => Err(e),
    }
}

fn integrity_boot_decision(error: &std::io::Error, required: bool) -> anyhow::Result<()> {
    if required {
        anyhow::bail!(
            "--page-cache-integrity-required: the jetcache integrity key is unusable: {error}"
        );
    }
    Ok(())
}

fn normalize_capsule_prefix(prefix: String) -> Option<String> {
    let prefix = prefix.trim();
    if prefix.is_empty() {
        return None;
    }
    if prefix == "/" {
        return Some("/".to_string());
    }
    let mut p = if prefix.starts_with('/') {
        prefix.to_string()
    } else {
        format!("/{prefix}")
    };
    if !p.ends_with('/') {
        p.push('/');
    }
    Some(p)
}

fn xf_capsule_config(args: &XfCapsuleArgs, page_cache_enabled: bool) -> state::XfCapsuleConfig {
    if !args.capsule_enabled || !page_cache_enabled {
        return state::XfCapsuleConfig::disabled();
    }
    let vhosts = split_csv(&args.vhosts)
        .into_iter()
        .map(|v| v.to_ascii_lowercase())
        .collect::<HashSet<_>>();
    let path_prefixes = split_csv(&args.paths)
        .into_iter()
        .filter_map(normalize_capsule_prefix)
        .collect::<Vec<_>>();
    state::XfCapsuleConfig {
        enabled: true,
        vhosts,
        path_prefixes,
        safe_get_mode: match args.safe_get_mode {
            XfCapsuleSafeGetCliMode::Prefixes => XfCapsuleSafeGetMode::Prefixes,
            XfCapsuleSafeGetCliMode::AllGetClassified => XfCapsuleSafeGetMode::AllGetClassified,
        },
        stale_secs: args.stale_secs,
        canary_percent: args.canary_percent.min(100),
        allow_members: args.allow_members,
        member_canary_percent: args.member_canary_percent.min(100),
        dedicated_store: args.dedicated_store,
    }
}

fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    if let Some(Command::Init { output, force }) = &cli.command {
        return run_init(output, *force);
    }
    let root = if let Some(cfg_path) = cli.config {
        cfg_path
    } else {
        config_root::resolve(
            cli.root,
            std::env::var_os("HTTPJET_ROOT"),
            std::path::Path::new("/etc/httpjet"),
        )?
    };
    match cli.command.unwrap_or(Command::Check {
        strict: false,
        scan_access_files: false,
        scan_access_root: Vec::new(),
        format: migration::CheckFormat::Text,
        listener_mode: listener_plan::ListenerMode::Xml,
        packaged_listeners: false,
    }) {
        Command::Check {
            strict,
            scan_access_files,
            scan_access_root,
            format,
            listener_mode,
            packaged_listeners,
        } => {
            // One-shot CLI command: restore default SIGPIPE so piping `httpjet check`
            // into `head`/`jq`/`grep -q` exits cleanly instead of panicking on EPIPE.
            // (Never done in `serve`, where network sockets must ignore SIGPIPE.)
            unsafe {
                libc::signal(libc::SIGPIPE, libc::SIG_DFL);
            }
            let listener_mode = if packaged_listeners {
                listener_plan::packaged_settings(&root)?.mode
            } else {
                listener_mode
            };
            // One-shot config dump: plain stdout logging is enough.
            tracing_subscriber::fmt()
                .with_env_filter(default_env_filter())
                .with_writer(std::io::stderr)
                .init();
            run_check(
                &root,
                strict,
                scan_access_files,
                &scan_access_root,
                format,
                listener_mode,
            )
        }
        // `serve` installs its own layered subscriber (stdout + persistent error
        // log) inside the runtime — see `init_logging`.
        Command::Doctor(args) => {
            // As in `check`: a closed pipe ends the command instead of panicking.
            unsafe {
                libc::signal(libc::SIGPIPE, libc::SIG_DFL);
            }
            doctor::run(&root, args)
        }
        Command::Serve(args) => serve(&root, args),
        Command::Lsphp(args) => lsphp(&root, args),
        Command::LsphpReload(args) => lsphp_reload(args),
        Command::Init { output, force } => run_init(&output, force),
    }
}

fn run_init(output: &std::path::Path, force: bool) -> anyhow::Result<()> {
    if output.exists() && !force {
        anyhow::bail!(
            "{} already exists (pass --force to overwrite)",
            output.display()
        );
    }
    const STARTER_TOML: &str = r#"# httpjet declarative configuration (generated by `httpjet init`)
# Validate with: httpjet --config httpjet.toml check
# Serve with:    httpjet --config httpjet.toml serve

[server]
name = "httpjet"
user = "httpjet"
group = "httpjet"
quic_enable = true
health_path = "/healthz"
# access_log_format = "json"

[tuning]
max_connections = 65000
max_req_body_size = "32M"
enable_gzip = true
enable_brotli = true
enable_zstd = true

[[listeners]]
name = "http"
address = "*:8080"

# Uncomment for HTTPS / HTTP/2 / HTTP/3:
# [[listeners]]
# name = "https"
# address = "*:8443"
# secure = true
# [listeners.tls]
# cert = "/etc/httpjet/tls/default.crt"
# key = "/etc/httpjet/tls/default.key"

[[vhosts]]
name = "default"
domains = ["localhost", "*"]
root = "/var/www/httpjet"
# force_https = true
# spa_fallback = "/index.html"
# autoindex = false

# [vhosts.error_pages]
# 404 = "/404.html"

# Example reverse-proxy route with strip_prefix, rate limiting, and CORS:
# [[vhosts.routes]]
# path = "/api/"
# proxy = "http://127.0.0.1:9000"
# strip_prefix = true
# rate_limit = 60
# rate_limit_window_secs = 60
# [vhosts.routes.cors]
# allow_origins = ["https://app.example.com"]
# allow_credentials = true
"#;
    if let Some(parent) = output.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(output, STARTER_TOML)?;
    println!("Wrote starter config to {}", output.display());
    Ok(())
}

/// The tracing env-filter: `RUST_LOG` if set, else `info`.
fn default_env_filter() -> tracing_subscriber::EnvFilter {
    tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"))
}

/// Handle for the SIGUSR2 runtime log-level toggle (the reloadable `EnvFilter`).
type LogReloadHandle =
    tracing_subscriber::reload::Handle<tracing_subscriber::EnvFilter, tracing_subscriber::Registry>;

/// Install the global tracing subscriber for `serve`: a reloadable `EnvFilter`
/// gate, the stdout `fmt` layer (→ systemd prod log), and an [`hj_log::ErrorLogLayer`]
/// persisting WARN+ events to a rolling `logs/httpjet_error.log` so faults survive
/// journal rotation. Also installs a panic hook. MUST be called within a tokio
/// runtime context (the error logger spawns a writer task). Returns the reload
/// handle (SIGUSR2) and the error logger (SIGUSR1 reopen).
fn init_logging(root: &std::path::Path) -> (LogReloadHandle, hj_log::ErrorLogger, String) {
    use tracing_subscriber::prelude::*;
    let boot_directive = boot_filter_directive();
    let (filter_layer, reload_handle) =
        tracing_subscriber::reload::Layer::new(tracing_subscriber::EnvFilter::new(&boot_directive));
    // keep_days=30 (unlike access/php-slow at 7): errors are low-volume but
    // high-value — postmortems reach back weeks, so they get the deeper window.
    let log_base = if root
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("toml"))
    {
        root.parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| std::path::Path::new("."))
    } else {
        root
    };
    let err_logger = hj_log::ErrorLogger::spawn(
        state::redirect_log_path(&log_base.join("logs/httpjet_error.log")),
        20 * 1024 * 1024,
        30,
        true,
    );
    tracing_subscriber::registry()
        .with(filter_layer)
        .with(tracing_subscriber::fmt::layer())
        .with(hj_log::ErrorLogLayer::new(err_logger.clone()))
        .init();
    install_panic_hook();
    (reload_handle, err_logger, boot_directive)
}

fn boot_filter_directive() -> String {
    match std::env::var(tracing_subscriber::EnvFilter::DEFAULT_ENV) {
        Ok(v) if !v.trim().is_empty() && tracing_subscriber::EnvFilter::try_new(&v).is_ok() => v,
        _ => "info".to_string(),
    }
}

/// The SIGUSR2 filter: the boot directives with only httpjet's own level
/// changed. A bare `httpjet=debug` would make every other target (hj_* crates,
/// the panic hook) default to OFF, silently dropping their WARN/ERROR events.
fn sigusr2_directive(boot: &str, debug_on: bool) -> String {
    if !debug_on {
        return boot.to_string();
    }
    let mut parts: Vec<&str> = boot
        .split(',')
        .map(str::trim)
        .filter(|d| {
            !d.is_empty() && {
                let target = d.split(['=', '[']).next().unwrap_or("");
                target != "httpjet"
            }
        })
        .collect();
    parts.push("httpjet=debug");
    parts.join(",")
}

/// Route panics into `tracing::error!(target:"panic", …)` (→ the structured error
/// log) *in addition to* the default hook (backtrace to stderr → systemd prod log).
/// Without this, a panicking spawned task vanishes with no structured record.
fn install_panic_hook() {
    let default = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let location = info
            .location()
            .map(|l| format!("{}:{}", l.file(), l.line()))
            .unwrap_or_default();
        let msg = info
            .payload()
            .downcast_ref::<&str>()
            .copied()
            .or_else(|| info.payload().downcast_ref::<String>().map(String::as_str))
            .unwrap_or("<non-string panic payload>");
        tracing::error!(target: "panic", location = %location, "panic: {msg}");
        default(info);
    }));
}

/// Split a comma-separated CLI list into trimmed, non-empty entries.
fn split_csv(s: &str) -> Vec<String> {
    s.split(',')
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty())
        .collect()
}

/// Load + prepare a page-cache dict from `path`; `role` (a vhost name, or "fallback") is only for
/// the log line. `None` on a missing/unreadable/empty file — logged, never fatal.
fn load_page_dict(path: &str, role: &str, level: i32) -> Option<Arc<hj_compress::PageDict>> {
    match std::fs::read(path) {
        Ok(bytes) => match hj_compress::PageDict::new(bytes, level) {
            Some(d) => {
                tracing::info!(path = %path, role = %role, level, dict_bytes = d.raw_len(), generation = d.generation(), "page-cache dedup dictionary loaded");
                Some(Arc::new(d))
            }
            None => {
                tracing::warn!(path = %path, role = %role, "page-cache dict file is empty; dedup disabled for this entry");
                None
            }
        },
        Err(e) => {
            tracing::warn!(error = %e, path = %path, role = %role, "page-cache dict unreadable; dedup disabled for this entry");
            None
        }
    }
}

/// Parse `--page-cache-dict-level`: `vhost=level` pairs, level 1-19. Vhost names are lowercased
/// to match the registry.
fn parse_dict_levels(spec: &str) -> Result<HashMap<String, i32>, String> {
    let mut levels = HashMap::new();
    for entry in split_csv(spec) {
        let (vhost, level) = entry
            .split_once('=')
            .ok_or_else(|| format!("{entry:?}: expected vhost=level"))?;
        let vhost = vhost.trim().to_ascii_lowercase();
        let level: i32 = level
            .trim()
            .parse()
            .map_err(|_| format!("{entry:?}: level is not a number"))?;
        if vhost.is_empty() || !(1..=19).contains(&level) {
            return Err(format!(
                "{entry:?}: expected a vhost and a level from 1 to 19"
            ));
        }
        levels.insert(vhost, level);
    }
    Ok(levels)
}

/// Parse `--page-cache-vary-default` as `cookie=value` pairs. A malformed pair is a startup
/// error: silently dropping it would fold a non-default variant into the default entry.
fn parse_vary_defaults(spec: &str) -> Result<Vec<(String, String)>, String> {
    if spec.split(',').any(|entry| entry.trim().is_empty()) && !spec.trim().is_empty() {
        return Err(format!("{spec:?}: empty entry"));
    }
    split_csv(spec)
        .into_iter()
        .map(|entry| {
            let (name, value) = entry
                .split_once('=')
                .ok_or_else(|| format!("{entry:?}: expected cookie=value"))?;
            let (name, value) = (name.trim(), value.trim());
            if name.is_empty() || value.is_empty() {
                return Err(format!("{entry:?}: expected cookie=value"));
            }
            Ok((name.to_string(), value.to_string()))
        })
        .collect()
}

/// Parse `--page-cache-opt-in-status`: only 303, 404 and 410 may be admitted this way.
fn parse_opt_in_status(spec: &str) -> Result<Vec<u16>, String> {
    split_csv(spec)
        .into_iter()
        .map(|code| match code.parse::<u16>() {
            Ok(status @ (303 | 404 | 410)) => Ok(status),
            _ => Err(format!("{code:?}: only 303, 404 and 410 may be opted in")),
        })
        .collect()
}

/// httpjet's OWN persistent file-tier root when the operator explicitly asks for
/// the default file store. Deliberately NOT LiteSpeed's `cacheStorePath`
/// (`/dev/shm/lscache`): sharing that directory risks colliding with a resurrected
/// LiteSpeed, and httpjet's boot scan unlinks foreign `.tmp` and unparseable
/// `.pc` files it finds anywhere under its root.
const DEFAULT_PAGE_CACHE_STORE_PATH: &str = "/dev/shm/jetcache";
const PAGE_CACHE_MAX_OBJECT_BYTES: u64 = 100 * 1024 * 1024;
/// Level of the dictionary-less page-cache codec. Its bodies arrive already encoded for
/// egress (`--page-cache-egress-at-rest-vhosts`), so it only ever decodes.
const PLAIN_AT_REST_LEVEL: i32 = 3;
pub(crate) const RUNTIME_THREAD_STACK_BYTES: usize = 2 * 1024 * 1024;

/// The runtime the request pipeline and its blocking work run on. Built before any serving
/// thread is placed.
pub(crate) fn pipeline_runtime(
    workers: usize,
) -> std::io::Result<(tokio::runtime::Runtime, Arc<pipeline::PipelineLogs>)> {
    let logs = pipeline::PipelineLogs::new(workers);
    let worker_logs = logs.clone();
    let defaults = Arc::new(uring::ThreadDefaults::of_this_thread());
    // Every lsphp is forked from the spawner thread, which a runtime worker starts.
    let spawner = Arc::clone(&defaults);
    hj_lsapi::supervisor::on_spawner_start(move || spawner.restore());
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(workers)
        .thread_stack_size(RUNTIME_THREAD_STACK_BYTES)
        .on_thread_start(move || {
            defaults.restore();
            worker_logs.attach();
        })
        .on_thread_park(|| {
            pipeline::flush_access_chunks();
            uring::place_pipeline_worker();
            memtrim::collect_if_requested_on_thread();
        })
        .on_thread_stop(|| {
            pipeline::flush_access_chunks();
            memtrim::force_collect();
        })
        .enable_all()
        .build()?;
    Ok((runtime, logs))
}

/// Resolve the file-tier root from the CLI value. Empty/`none`/`off`/`ram` keep the
/// page cache RAM-only; `default`/`jetcache` select httpjet's own tmpfs root; any
/// other value is taken verbatim. The LiteSpeed config's `cacheStorePath` is
/// intentionally NOT consulted.
/// Persisted entries carry their tags in the form the purge scope had when they were
/// stored, and a purge in the other form would miss them. A marker inside the store
/// root (owned by the service like the entries, and living exactly as long as they
/// do; the scan reads only the fan-out directories) records the scoped form. Returns
/// whether it disagrees with `isolate`, after bringing it in line.
fn purge_scope_changed(store_root: &std::path::Path, isolate: bool) -> bool {
    let marker = store_root.join(".vhost-scoped-tags");
    let marked = std::fs::symlink_metadata(&marker).is_ok();
    if marked == isolate {
        return false;
    }
    let updated = if isolate {
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&marker)
            .map(drop)
    } else {
        std::fs::remove_file(&marker)
    };
    if let Err(error) = updated {
        tracing::warn!(%error, marker = %marker.display(), "cannot update the purge-scope marker; the page cache is cleared at every start until it can be");
    }
    true
}

fn resolve_page_cache_store_path(cli: &str) -> Option<std::path::PathBuf> {
    match cli.trim() {
        "" | "none" | "off" | "ram" => None,
        "default" | "jetcache" => Some(std::path::PathBuf::from(DEFAULT_PAGE_CACHE_STORE_PATH)),
        p => Some(std::path::PathBuf::from(p)),
    }
}

/// SIGHUP/SIGUSR1/SIGUSR2 streams, installed before slow startup work (#946).
/// Installing a tokio stream replaces the default action (terminate) for the
/// process lifetime and queues one delivery, so a signal sent mid-startup (the
/// cert-reload hook's HUP racing a restart) is acted on once the serve loop runs
/// instead of killing the process. SIGTERM keeps its default action until the
/// loop, so a stop during startup still exits at once.
struct ControlSignals {
    hup: tokio::signal::unix::Signal,
    usr1: tokio::signal::unix::Signal,
    usr2: tokio::signal::unix::Signal,
}

impl ControlSignals {
    /// Must be called inside a runtime context with the signal driver enabled.
    fn install() -> std::io::Result<Self> {
        use tokio::signal::unix::{SignalKind, signal};
        Ok(Self {
            hup: signal(SignalKind::hangup())?,
            usr1: signal(SignalKind::user_defined1())?,
            usr2: signal(SignalKind::user_defined2())?,
        })
    }
}

fn serve(root: &std::path::Path, args: ServeArgs) -> anyhow::Result<()> {
    // (#945) Before anything can fork/exec (the in-process lsphp pool spawns long
    // before the listeners are adopted), so no child inherits the public sockets.
    server::cloexec_activation_fds();
    pipeline::ack_first::configure(
        pipeline::ack_first::parse(&args.ack_first_paths)
            .map_err(|e| anyhow::anyhow!("--ack-first-paths: {e}"))?,
        args.ack_first_max_inflight,
    );
    let request_decompression =
        uring::request_body::RequestDecompression::parse_extra(&args.request_decompression_extra)
            .map_err(anyhow::Error::msg)?;
    let admin_write_config = match args.admin_write_addr {
        Some(addr) => {
            let token = admin_auth::AuthToken::load(
                args.admin_token_file
                    .as_deref()
                    .ok_or_else(|| anyhow::anyhow!("admin token file required"))?,
            )
            .map_err(|_| anyhow::anyhow!("invalid admin token file"))?;
            let roots = admin_resources::ResourceRoots::new(&args.admin_resource_root)
                .map_err(|_| anyhow::anyhow!("invalid admin resource roots"))?;
            Some((addr, Arc::new(token), Arc::new(roots)))
        }
        None => None,
    };
    #[cfg(not(feature = "otel"))]
    anyhow::ensure!(
        std::env::var("HTTPJET_OTEL").as_deref() != Ok("1")
            && std::env::var("HTTPJET_OTEL_METRICS").as_deref() != Ok("1"),
        "HTTPJET_OTEL requires a build with --features otel"
    );
    #[cfg(feature = "otel")]
    let _otel = otel::init()?;
    let workers = args
        .workers
        .or_else(|| std::thread::available_parallelism().ok().map(|n| n.get()))
        .unwrap_or(4)
        .max(1);
    // (#235) tokio panics on worker_threads(0); an explicit --workers 0 used to take
    // the whole process down at startup. Clamp to 1 and tell the operator.
    if args.workers == Some(0) {
        eprintln!("--workers 0 is invalid; running with 1 worker");
    }
    let bridge_workers = args.bridge_workers.unwrap_or(workers).max(1);
    uring::set_h2_header_table_size(args.h2_header_table_size);
    let (rt, pipeline_logs) = pipeline_runtime(bridge_workers)?;
    let signals = {
        let _enter = rt.enter();
        ControlSignals::install()?
    };

    // Initialize logging FIRST: inside the runtime context (the persistent error
    // logger spawns a writer task) and BEFORE config load, so startup warnings are
    // captured. The `enter` guard is scoped and dropped before `block_on`.
    let (reload_handle, err_logger, boot_directive) = {
        let _enter = rt.enter();
        init_logging(root)
    };

    let mut cfg = hj_config::load(root)?;
    apply_php_bin(&mut cfg, args.php_bin.as_deref());

    let (gso_segments, send_batch) =
        h3_udp_settings(args.h3_engine, args.h3_gso_segments, args.h3_send_batch);
    let h3_engine = args.h3_engine.unwrap_or_default();
    uring::h3::configure_engine_mode(h3_engine);
    uring::h3::configure_gso_segments(gso_segments);
    uring::h3::configure_ack_frequency(args.h3_ack_eliciting_threshold, args.h3_max_ack_delay_us);
    uring::h3::configure_congestion_controller(args.h3_cc);
    match args.access_log_format.as_deref() {
        Some("json") => state::configure_access_log_json(true),
        Some("clf") => state::configure_access_log_json(false),
        _ => {
            if let Some(json) = cfg.access_log_json {
                state::configure_access_log_json(json);
            }
        }
    }
    uring::h3::configure_send_batch(send_batch);
    tracing::info!(segments = ?gso_segments, batch = ?send_batch, "HTTP/3 GSO segment limit selected");

    tracing::info!(engine = ?h3_engine, "HTTP/3 request engine selected");

    uring::configure_trusted_proxy_idle(
        args.trusted_proxy_idle_secs,
        args.trusted_proxy_idle_max_conns,
    );
    hj_tls::configure_session_tickets(args.tls_session_tickets);
    hj_tls::configure_classical_kx(args.tls_kx_classical);

    if args.no_core_pinning {
        uring::CORE_PINNING.store(false, std::sync::atomic::Ordering::Relaxed);
        tracing::info!("--no-core-pinning: per-core transport threads left unpinned");
    }
    if args.no_cpu_steering {
        uring::CPU_STEERING.store(false, std::sync::atomic::Ordering::Relaxed);
        tracing::info!("--no-cpu-steering: listeners keep hash placement");
    }
    // Capture the process CPU mask before any transport thread pins itself.
    let _ = uring::allowed_cpus();

    if args.no_multishot_accept {
        uring::MULTISHOT_ACCEPT.store(false, std::sync::atomic::Ordering::Relaxed);
        tracing::info!("--no-multishot-accept: single-shot accept SQE per connection");
    }

    let early_bridge_override = std::env::var("HJ_FAST_EARLY_BRIDGE").ok();
    let early_bridge_mode = match early_bridge_override
        .as_deref()
        .or(args.fast_early_bridge.as_deref())
    {
        Some(mode) => pipeline::early_bridge::Mode::parse(mode).ok_or_else(|| {
            anyhow::anyhow!(
                "--fast-early-bridge: expected off, shadow, scripts or on, got {mode:?}"
            )
        })?,
        None => pipeline::early_bridge::Mode::default_for(std::env::consts::ARCH),
    };
    pipeline::early_bridge::DEFAULT_MODE.store(
        early_bridge_mode as u8,
        std::sync::atomic::Ordering::Relaxed,
    );
    if early_bridge_mode != pipeline::early_bridge::Mode::Off {
        tracing::info!(mode = ?early_bridge_mode, "fast early bridge enabled (--fast-early-bridge)");
    }

    if std::env::var_os("HJ_MEMO_ADMISSION").is_some_and(|v| v == "0") {
        pipeline::fast_memo::PRESSURE_ADMISSION.store(false, std::sync::atomic::Ordering::Relaxed);
    }
    if args.no_fast_memo || std::env::var("HJ_FAST_MEMO").is_ok_and(|v| v == "0") {
        pipeline::fast_memo::ENABLED.store(false, std::sync::atomic::Ordering::Relaxed);
        tracing::info!("fast_memo disabled (--no-fast-memo / HJ_FAST_MEMO=0)");
    }

    let ring_mode = match args.uring_ring.as_str() {
        "legacy" => uring::RING_LEGACY,
        "defer" => uring::RING_DEFER,
        _ => uring::RING_COOP,
    };
    uring::RING_MODE.store(ring_mode, std::sync::atomic::Ordering::Relaxed);
    if ring_mode != uring::RING_COOP {
        tracing::info!(mode = %args.uring_ring, "--uring-ring: non-default ring setup selected");
    }

    // Local-test override: relax the mandatory client-cert check so TLS can be
    // tested locally without a Cloudflare-issued client cert.
    apply_no_mtls(&mut cfg, args.no_mtls);
    if args.no_mtls {
        tracing::warn!(
            "--no-mtls: client-cert verification DISABLED (local testing / explicit rollback only)"
        );
    }
    if let Some(rate) = args.per_ip_rate {
        cfg.tuning.per_ip_rate = rate;
        if rate > 0 {
            tracing::info!(
                rate,
                window_secs = cfg.tuning.per_ip_rate_window.as_secs(),
                "per-IP request throttle ENABLED (--per-ip-rate)"
            );
        }
    }
    let server = Arc::new(cfg);

    let explicit_addresses = args.http_addr.is_some() || args.https_addr.is_some();
    let listener_mode = args.listener_mode.unwrap_or(if explicit_addresses {
        listener_plan::ListenerMode::Legacy
    } else {
        listener_plan::ListenerMode::Xml
    });
    if listener_mode == listener_plan::ListenerMode::Xml && explicit_addresses {
        anyhow::bail!(
            "--listener-mode xml conflicts with --http-addr/--https-addr; XML listener addresses are authoritative"
        );
    }
    let legacy_http = args
        .http_addr
        .unwrap_or_else(|| SocketAddr::from(([127, 0, 0, 1], 8080)));
    let legacy_https = match args
        .https_addr
        .as_deref()
        .unwrap_or("127.0.0.1:4443")
        .trim()
    {
        "" => None,
        value => Some(
            value
                .parse::<SocketAddr>()
                .map_err(|error| anyhow::anyhow!("invalid --https-addr {value:?}: {error}"))?,
        ),
    };
    let tcp_launch_policy = if args.packaged_listeners {
        listener_plan::packaged_settings(&root)?
    } else {
        listener_plan::TcpLaunchPolicy {
            mode: listener_mode,
            http: legacy_http,
            https: legacy_https,
        }
    };
    let listener_mode = tcp_launch_policy.mode;
    let uds_launch_policy = args
        .http_uds
        .clone()
        .map(|path| listener_plan::UdsLaunchPolicy { path });
    let tcp_plan = tcp_launch_policy
        .plan(&server)?
        .with_uds(uds_launch_policy.as_ref())?;
    #[cfg(feature = "ocsp")]
    let http_addr = tcp_plan
        .primary_http()
        .map(|target| target.address)
        .unwrap_or_else(|| SocketAddr::from(([127, 0, 0, 1], 0)));
    let https_addr = tcp_plan.primary_https().map(|target| target.address);
    #[cfg(feature = "acme")]
    let mut acme = acme_sites::Prepared::open(&args.acme, server.clone(), tcp_launch_policy)?;
    // (OPS9) The `_reloadable` variants also return a CertReloadHandle: the cert
    // material lives behind an ArcSwap inside the (fixed) ServerConfig, so SIGHUP
    // can re-read renewed cert files and swap them in without a restart.
    hj_tls::install_crypto_provider()?;
    #[cfg(feature = "acme")]
    let acme_bootstrap = args.acme.acme_bootstrap;
    #[cfg(not(feature = "acme"))]
    let acme_bootstrap = false;
    let ktls_decision = uring::ktls_policy::resolve(args.ktls)?;
    let want_ktls = ktls_decision.enabled;
    tracing::info!(
        mode = ?args.ktls,
        enabled = ktls_decision.enabled,
        interface = ktls_decision.interface.as_deref().unwrap_or("none"),
        driver = ktls_decision.driver.as_deref().unwrap_or("none"),
        reason = %ktls_decision.reason,
        "kTLS startup policy resolved"
    );
    let mut tls_configs = std::collections::HashMap::new();
    for target in tcp_plan.targets.iter().filter(|target| target.identity.tls) {
        let listener = target
            .listener
            .ok_or_else(|| anyhow::anyhow!("TLS listener configuration is missing"))?;
        #[cfg(feature = "acme")]
        let acme_bootstrap = acme_bootstrap
            || acme
                .as_ref()
                .is_some_and(|sites| sites.bootstrap_for(&target.identity.name));
        tls_configs.insert(
            target.identity.name.clone(),
            listener_plan::ListenerTlsConfig::prepare(
                &server,
                listener,
                acme_bootstrap,
                want_ktls,
            )?,
        );
    }
    // TCP and QUIC share the installed provider. Its first use of the OS
    // random source can take tens of milliseconds on a cold process. Do
    // that work before a handshake or its QUIC timers are in progress.
    // Discard the probe. Handshakes obtain fresh randomness as usual.
    if let Some(tls) = tls_configs.values().find_map(|bundle| bundle.tcp.as_ref()) {
        tls.crypto_provider()
            .secure_random
            .fill(&mut [0u8; 1])
            .map_err(|_| anyhow::anyhow!("TLS random source initialization failed"))?;
    }
    let alt_svc = https_addr
        .filter(|_| server.quic_enable)
        .map(|address| format!("h3=\":{}\"; ma=86400", address.port()));
    let alt_svc_ports: std::collections::HashMap<u16, http::HeaderValue> = tcp_plan
        .targets
        .iter()
        .filter(|target| target.identity.tls && server.quic_enable)
        .map(|target| {
            let port = target.address.port();
            Ok((port, alt_svc_value(port)?))
        })
        .collect::<anyhow::Result<_>>()?;

    #[cfg(feature = "ocsp")]
    let mut ocsp_managers = Vec::new();
    #[cfg(feature = "ocsp")]
    {
        if args.ocsp.enabled() && tls_configs.is_empty() {
            anyhow::bail!("OCSP requires an enabled TLS listener");
        }
        for target in tcp_plan.targets.iter().filter(|target| target.identity.tls) {
            let bundle = tls_configs
                .get_mut(&target.identity.name)
                .ok_or_else(|| anyhow::anyhow!("prepared TLS material is missing"))?;
            if let Some(manager) = ocsp_runtime::prepare(
                &args.ocsp,
                http_addr,
                Some(target.address),
                &mut bundle.tcp,
                &mut bundle.ktls,
                &mut bundle.quic,
                std::iter::once(bundle.certificates.clone()),
            )? {
                ocsp_managers.push(manager);
            }
        }
    }

    #[cfg(feature = "acme")]
    if let Some(prepared) = acme.as_mut() {
        prepared.attach_handles(
            tls_configs
                .iter()
                .map(|(name, tls)| (name.clone(), tls.certificates.clone()))
                .collect(),
        )?;
    }
    #[cfg(feature = "acme")]
    let acme_targets = acme.as_ref().map(acme_sites::Prepared::certificate_targets);
    #[cfg(feature = "acme")]
    let acme_control = acme.as_ref().map(acme_sites::Prepared::control);

    let php_socket = args.php_socket.clone();
    let php_children = args.php_children;
    let no_php = args.no_php;
    let lsphp_external = args.lsphp_external.clone();
    let metrics_addr = args.metrics_addr.trim().to_string();
    let admin_addr = args.admin_addr;
    pipeline::set_auth_user_file_roots(
        split_csv(&args.auth_user_file_roots)
            .into_iter()
            .map(PathBuf::from)
            .collect(),
    );
    let profile_token = match &args.profile_token_file {
        Some(path) => Some(read_profile_token_file(path)?),
        None => {
            let t = args.profile_token.trim();
            if !t.is_empty() {
                tracing::warn!(
                    "--profile-token is visible in /proc/*/cmdline; use --profile-token-file"
                );
            }
            (!t.is_empty()).then(|| t.to_string())
        }
    };

    drop(tcp_plan);
    rt.block_on(async move {
        let tcp_plan = tcp_launch_policy.plan(&server)?.with_uds(uds_launch_policy.as_ref())?;
        // Build the per-vhost lsphp pool REGISTRY. With suEXEC off (the default)
        // it holds exactly ONE pool (the canonical "php" key) on the existing
        // separate socket, the server user/group, no chroot — byte-for-byte
        // today's single-pool behavior. The registry lazily starts additional
        // jailed pools on demand only when suEXEC is on + we are root + a vhost
        // resolves to distinct credentials. Each pool owns its own
        // {supervisor, pool, monitor, handler} quartet (the wiring main.rs used to
        // build by hand). We eagerly start the default "php" pool so the hot path
        // is a pure map lookup.
        let php_registry: Option<Arc<hj_lsapi::LsapiRegistry>> = match (&server.php_config, no_php) {
            (Some(php), false) => {
                // External lsphp (--lsphp-external) overrides the spawn socket; we
                // then build a CLIENT-ONLY registry below (no spawn/supervise).
                let lsphp_sock = lsphp_external.as_deref().unwrap_or(php_socket.as_path());
                let mut sup_cfg = hj_lsapi::SupervisorConfig::from_php_config(
                    php,
                    lsphp_sock,
                    &server.user,
                    &server.group,
                );
                // Honor the lsws config's child count by default (from_php_config
                // read it from PHP_LSAPI_CHILDREN / maxConns); --php-children > 0
                // is an explicit operator override.
                if php_children > 0 {
                    sup_cfg.children = php_children;
                }
                sup_cfg.normalize();
                // The supervisor sets LSAPI_CHILDREN/PHP_LSAPI_CHILDREN
                // authoritatively from sup_cfg.children, so drop the raw env
                // duplicates to keep a single source of truth.
                sup_cfg
                    .env
                    .retain(|(k, _)| k != "PHP_LSAPI_CHILDREN" && k != "LSAPI_CHILDREN");
                let effective_php_children = sup_cfg.children;

                // Idle TTL for pooled keep-alive sockets = PC keep-alive.
                let idle_ttl = if php.pc_keep_alive_timeout.is_zero() {
                    std::time::Duration::from_secs(30)
                } else {
                    php.pc_keep_alive_timeout
                };

                // 0 means "no limit" — matching the LiteSpeed XML `maxProcessTime` convention
                // (hj-config maps 0/absent/garbage to None) — NOT an instant Duration::ZERO
                // deadline that 504s every request (#136). An EXPLICIT 0 overrides the XML value
                // (the operator chose no limit); only an ABSENT flag falls back to the XML.
                let max_process_time = match args.php_max_process_time_ms {
                    Some(0) => None,
                    Some(ms) => Some(Duration::from_millis(ms)),
                    None => php.max_process_time,
                };
                // The Tier-2 kill (monitor-driven worker SIGKILL + restart) only exists in
                // OWNED/spawn mode: external mode has no monitor in this process, so a wedged
                // worker producing no output is never reclaimed here. Warn so the operator knows
                // the flag gives Tier-1 (504) only under --lsphp-external (#138).
                if max_process_time.is_some() && lsphp_external.is_some() {
                    tracing::warn!(
                        "--php-max-process-time-ms with --lsphp-external enforces only the Tier-1 \
                         504 deadline in this process; the Tier-2 hung-worker kill/restart lives in \
                         the separate `httpjet lsphp` pool and does not fire for wedged workers"
                    );
                }

                let registry = if lsphp_external.is_some() {
                    let registry = hj_lsapi::LsapiRegistry::new_external(
                        sup_cfg,
                        idle_ttl,
                        max_process_time,
                        server.tuning.max_req_body_size,
                    );
                    if let Some(path) = args.lsphp_generation_file.as_deref()
                        && !registry.set_external_generation_file(path)
                    {
                        return Err(anyhow::anyhow!(
                            "explicit external lsphp generation file {} is unavailable or malformed",
                            path.display()
                        ));
                    }
                    registry
                } else {
                    hj_lsapi::LsapiRegistry::new(
                        sup_cfg,
                        idle_ttl,
                        max_process_time,
                        server.tuning.max_req_body_size,
                    )
                };
                // Eagerly resolve the default "php" pool. When spawning, this
                // starts lsphp (a failure disables PHP → static fallback). In
                // external mode it just wires the client pool (no connect yet — the
                // first request dials), so it cannot fail here.
                match registry.start_default().await {
                    Ok(_) => {
                        if lsphp_external.is_some() {
                            tracing::info!(socket = %lsphp_sock.display(), "lsphp EXTERNAL pool wired (client-only; master owned by httpjet-lsphp)");
                        } else {
                            tracing::info!(socket = %php_socket.display(), children = effective_php_children, "lsphp default pool started (registry up)");
                        }
                        Some(registry)
                    }
                    Err(e) => {
                        tracing::error!(error = %e, "lsphp failed to start; PHP disabled (static fallback)");
                        None
                    }
                }
            }
            _ => None,
        };

        // (dedup) Load the per-vhost zstd dictionaries (+ optional global fallback) if configured +
        // the cache is on. A missing/unreadable/empty file logs a warning and disables dedup for
        // that entry (bodies stored as identity) — never fatal. Held behind an Arc on ServerState.
        // Loaded BEFORE the store is built: the store's boot scan needs the dict GENERATIONS to
        // keep persisted dict-compressed bodies.
        let dict_levels = parse_dict_levels(&args.page_cache.dict_level)
            .map_err(|e| anyhow::anyhow!("--page-cache-dict-level: {e}"))?;
        let opt_in_status = parse_opt_in_status(&args.page_cache.opt_in_status)
            .map_err(|e| anyhow::anyhow!("--page-cache-opt-in-status: {e}"))?;
        let vary_defaults = parse_vary_defaults(&args.page_cache.vary_defaults)
            .map_err(|e| anyhow::anyhow!("--page-cache-vary-default: {e}"))?;
        let opt_in_303_prefixes = split_csv(&args.page_cache.opt_in_303_prefixes);
        if let Some(bad) = opt_in_303_prefixes.iter().find(|p| !p.starts_with('/')) {
            anyhow::bail!("--page-cache-303-prefixes: {bad:?} must start with '/'");
        }
        let page_cache_dicts: Arc<hj_compress::PageDictRegistry> = if args.page_cache.enabled {
            let fallback = if !args.page_cache.dict.trim().is_empty() {
                load_page_dict(
                    args.page_cache.dict.trim(),
                    "fallback",
                    hj_compress::DEFAULT_DICT_LEVEL,
                )
            } else {
                None
            };
            let mut by_vhost = HashMap::new();
            for entry in split_csv(&args.page_cache.dict_vhost) {
                match entry.split_once('=') {
                    Some((vhost, path)) if !vhost.trim().is_empty() && !path.trim().is_empty() => {
                        let vhost = vhost.trim().to_ascii_lowercase();
                        let level = dict_levels
                            .get(&vhost)
                            .copied()
                            .unwrap_or(hj_compress::DEFAULT_DICT_LEVEL);
                        if let Some(d) = load_page_dict(path.trim(), &vhost, level) {
                            by_vhost.insert(vhost, d);
                        }
                    }
                    _ => tracing::warn!(entry = %entry, "page-cache-dict-vhost entry malformed (expected vhost=path); skipping"),
                }
            }
            Arc::new(
                hj_compress::PageDictRegistry::new(by_vhost, fallback)
                    .with_plain(PLAIN_AT_REST_LEVEL),
            )
        } else {
            Arc::new(hj_compress::PageDictRegistry::empty().with_plain(PLAIN_AT_REST_LEVEL))
        };

        // (shared-paths) Parsed unconditionally so a malformed spec aborts startup even
        // when --page-cache is off (a typo must fail the deploy, not silently disable
        // the allowlist on the next flag flip).
        let shared_public_paths = hj_pagecache::parse_shared_paths(&args.page_cache.shared_paths)
            .map_err(|e| anyhow::anyhow!("--page-cache-shared-paths: {e}"))?;

        // Origin full-page cache (LSCache equivalent). Built only when the
        // operator passes --page-cache; otherwise `None` and the pipeline pays a
        // single always-false branch. Limits come from the server `<cache>` block.
        lscache::init_cache_codec_workers(workers, args.page_cache.enabled);
        let page_cache = if args.page_cache.enabled {
            let cc = &server.cache;
            let store_path = resolve_page_cache_store_path(&args.page_cache.store_path);
            // (security #260) Integrity key for persisted HJPC containers: a same-uid
            // writer (compromised lsphp) can no longer forge/relocate entries that the
            // boot scan adopts. Without --page-cache-integrity-required a key failure
            // logs loudly and runs untagged (httpjet_pagecache_integrity_active 0).
            if store_path.is_some() {
                // Persistent, pre-provisioned (0400, owned by the serving user) so the
                // tag survives reboots. Same-uid lsphp can read it too — an accepted
                // residual documented in issue #260 and SECURITY.md.
                if let Err(e) = install_page_cache_integrity_key(&args.page_cache.integrity_key)
                {
                    integrity_boot_decision(&e, args.page_cache.integrity_required)?;
                    tracing::warn!(error = %e, "jetcache integrity key unavailable; persisted containers run WITHOUT integrity tags");
                }
            }
            let static_caps = hj_cache::CacheCaps::from_tuning(&server.tuning);
            let store_cfg = hj_pagecache::StoreConfig {
                response_memo: !args.page_cache.no_response_memo,
                max_mem_bytes: args.page_cache.mem,
                max_disk_bytes: args.page_cache.disk_mem,
                store_path: store_path.clone(),
                hot_mem_bytes: args.page_cache.hot_mem,
                expected_dict_gens: page_cache_dicts.all_generations(),
                max_obj_bytes: PAGE_CACHE_MAX_OBJECT_BYTES,
                max_static_obj_bytes: static_caps.max_mmap_file,
                default_public_ttl: std::time::Duration::from_secs(cc.default_ttl_secs as u64),
                default_private_ttl: std::time::Duration::from_secs(
                    cc.default_private_ttl_secs as u64,
                ),
                cacheable_status: cc.cacheable_status.clone(),
                opt_in_status: opt_in_status.clone(),
                opt_in_303_prefixes: opt_in_303_prefixes.clone(),
                cache_post: cc.enable_post_cache,
                vary_cookies: split_csv(&args.page_cache.vary_cookies),
                vary_defaults: vary_defaults.clone(),
                private_cookies: split_csv(&args.page_cache.private_cookies),
                standard_cc_vhosts: split_csv(&args.page_cache.standard_vhosts),
                stream_fill_vhosts: split_csv(&args.page_cache.stream_fill_vhosts),
                stream_fill_second_sighting_vhosts: split_csv(
                    &args.page_cache.stream_fill_second_sighting_vhosts,
                ),
                egress_at_rest_vhosts: split_csv(&args.page_cache.egress_at_rest_vhosts),
                path_presence: early_bridge_mode != pipeline::early_bridge::Mode::Off,
                default_stale_secs: args.page_cache.stale_default_secs,
                default_sie_secs: args.page_cache.stale_if_error_default_secs,
                max_stale_secs: args.page_cache.stale_max_secs,
                max_stale_if_error_secs: args.page_cache.stale_if_error_max_secs,
                private_enabled: args.page_cache.private_enabled,
                private_session_cookie: args.page_cache.private_session_cookie.trim().to_string(),
                private_user_cookie: args.page_cache.private_user_cookie.trim().to_string(),
                shared_public_paths: shared_public_paths.clone(),
                shared_paths_canary_percent: args.page_cache.shared_paths_canary_percent.min(100),
                isolate_vhost_purges: args.page_cache.isolate_vhost_purges,
            };
            if cc.enable_post_cache {
                tracing::warn!(
                    "enablePostCache is on but POST page caching is not implemented; POST responses are never cached (#593)"
                );
            }
            tracing::info!(
                mem_bytes = args.page_cache.mem,
                default_ttl_secs = cc.default_ttl_secs,
                vary_cookies = %args.page_cache.vary_cookies,
                "origin page cache ENABLED (--page-cache)"
            );
            if args.page_cache.private_enabled {
                tracing::info!(
                    session_cookie = %args.page_cache.private_session_cookie,
                    user_cookie = %args.page_cache.private_user_cookie,
                    default_ttl_secs = cc.default_private_ttl_secs,
                    "per-session PRIVATE cache tier ENABLED (--page-cache-private)"
                );
            }
            if !shared_public_paths.is_empty() {
                tracing::info!(
                    matchers = ?shared_public_paths,
                    canary_percent = args.page_cache.shared_paths_canary_percent.min(100),
                    "member shared-path PUBLIC routing ENABLED (--page-cache-shared-paths)"
                );
            }
            if args.page_cache.isolate_vhost_purges {
                // A vhost's purge scope is its 32-bit id: two names sharing one would
                // share their purges.
                if let Some((first, second)) = lscache::purge_scope_collision(server.vhosts.keys())
                {
                    anyhow::bail!(
                        "--page-cache-isolate-vhost-purges: vhosts '{first}' and '{second}' share a purge scope id; rename one"
                    );
                }
            }
            let page_store = Arc::new(hj_pagecache::PageStore::new(store_cfg));
            if let Some(p) = &store_path
                && page_store.has_disk()
                && purge_scope_changed(p, args.page_cache.isolate_vhost_purges)
            {
                tracing::warn!(
                    isolate = args.page_cache.isolate_vhost_purges,
                    "--page-cache-isolate-vhost-purges changed: clearing the persisted page cache, whose entries carry the other tag form"
                );
                page_store.purge_all();
            }
            if let Some(p) = &store_path {
                if page_store.has_disk() {
                    tracing::info!(
                        path = %p.display(),
                        hot_mem_bytes = args.page_cache.hot_mem,
                        disk_mem_bytes = args.page_cache.disk_mem,
                        "PERSISTENT tmpfs file tier ENABLED (--page-cache-store-path)"
                    );
                } else {
                    tracing::error!(
                        path = %p.display(),
                        "PERSISTENT tmpfs file tier requested but unavailable; page cache is RAM-only"
                    );
                }
            }
            Some(page_store)
        } else {
            None
        };

        // (OPS3) Cross-node purge coherence — built only alongside the page cache,
        // and only when at least one peer is given. Inbound purges are authenticated
        // purely by the private/LAN source-IP gate (no shared secret).
        let purge = page_cache.is_some().then(|| {
            tracing::info!("page-cache purge endpoint enabled (loopback-only)");
            purge::PurgeEndpoint::new()
        });

        // Honor the `CF_SEND_ZSTD` env var too (clap's `env` feature isn't enabled), so
        // either `--cf-send-zstd` or `CF_SEND_ZSTD=1` turns it on.
        let cf_send_zstd = args.cf_send_zstd
            || std::env::var("CF_SEND_ZSTD")
                .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
                .unwrap_or(false);
        // (attribution) Per-request PHP slow/sample log — spawned here (inside the
        // runtime) and carried across SIGHUP reloads via ServerState::reload.
        let php_slow = {
            let p = args.php_slow_log.trim();
            (!p.is_empty()).then(|| {
                let p = state::redirect_log_path(std::path::Path::new(p));
                tracing::info!(path = %p.display(), threshold_ms = args.php_slow_threshold_ms, "php slow-request log ENABLED");
                phpslow::PhpSlowLog::spawn(p, args.php_slow_threshold_ms)
            })
        };
        let xf_capsule = xf_capsule_config(&args.xf_capsule, args.page_cache.enabled);
        if args.xf_capsule.capsule_enabled && !args.page_cache.enabled {
            tracing::warn!("xf-capsule requested without --page-cache; capsule tier disabled");
        } else if xf_capsule.enabled {
            tracing::info!(
                vhosts = ?xf_capsule.vhosts,
                paths = ?xf_capsule.path_prefixes,
                canary_percent = xf_capsule.canary_percent,
                allow_members = xf_capsule.allow_members,
                member_canary_percent = xf_capsule.member_canary_percent,
                safe_get_mode = ?xf_capsule.safe_get_mode,
                stale_secs = xf_capsule.stale_secs,
                "XenForo hot capsule tier ENABLED (--xf-capsule)"
            );
            // (#96/#239) Surface the silent-footgun configs: since the closed-default
            // fix, an empty vhost set DISABLES the capsule tier entirely — warn so an
            // operator who expected it on understands why nothing is served. Also:
            // allow_members with a 0% member canary looks enabled but serves no
            // members at all.
            if xf_capsule.vhosts.is_empty() {
                tracing::warn!(
                    "xf-capsule: --xf-capsule-vhosts is empty — the capsule tier is DISABLED for every vhost; pass an explicit list (e.g. windowsforum.com) to enable it"
                );
            }
            if xf_capsule.allow_members && xf_capsule.member_canary_percent == 0 {
                tracing::warn!(
                    "xf-capsule: --xf-capsule-members is set but --xf-capsule-member-canary-percent is 0 — NO members will be served capsules (set a non-zero member canary to ramp)"
                );
            }
        }
        let rewrite_tuning = crate::state::RewriteTuning {
            outcome_ttl: std::time::Duration::from_millis(args.rewrite_outcome_ttl_ms),
            ua_classify: args.rewrite_ua_classify,
        };
        if args.rewrite_outcome_ttl_ms == 0 {
            tracing::info!("rewrite-outcome cache DISABLED (--rewrite-outcome-ttl-ms 0)");
        } else if args.rewrite_outcome_ttl_ms != 1000 || args.rewrite_ua_classify {
            tracing::info!(
                ttl_ms = args.rewrite_outcome_ttl_ms,
                ua_classify = args.rewrite_ua_classify,
                "rewrite-outcome cache tuning"
            );
        }
        let mut state = ServerState::new(server.clone(), php_registry.clone(), alt_svc, page_cache, page_cache_dicts, args.page_cache.admit_threshold, xf_capsule, purge, cf_send_zstd, php_slow, args.request_id_header, rewrite_tuning).map_err(anyhow::Error::msg)?;
        uring::H2_WEBSOCKETS.store(args.h2_websockets, std::sync::atomic::Ordering::Relaxed);
        if !args.esi_vhosts.is_empty() {
            let enabled: std::collections::HashSet<_> = args.esi_vhosts.iter()
                .map(|name| name.trim().to_ascii_lowercase()).collect();
            for name in &enabled {
                anyhow::ensure!(
                    server.vhosts.contains_key(name),
                    "ESI vhost {:?} is not configured", name,
                );
            }
            Arc::get_mut(&mut state).expect("startup state is unshared").esi_vhosts = Arc::new(enabled);
        }
        if args.grpc_shared_upstreams {
            let boot = Arc::get_mut(&mut state).expect("startup state is unshared");
            Arc::get_mut(&mut boot.proxy).expect("startup proxy is unshared").set_shared_grpc(true);
        }
        for entry in &args.proxy_first_byte_routes {
            anyhow::ensure!(server.vhosts.contains_key(&entry.host), "proxy-first-byte-route vhost {:?} is not configured",entry.host);
        }
        Arc::get_mut(&mut state)
            .ok_or_else(|| anyhow::anyhow!("boot state was shared before proxy route configuration"))?
            .proxy_first_byte_routes = args.proxy_first_byte_routes.clone().into();
        state.buffered_work.set_threshold(args.buffered_work_min_bytes);
        let state = {
            let mut state = state;
            Arc::get_mut(&mut state)
                .expect("unshared boot state")
                .request_decompression = request_decompression;
            if request_decompression.brotli || request_decompression.zstd {
                tracing::info!(
                    brotli = request_decompression.brotli,
                    zstd = request_decompression.zstd,
                    "additional request decompression ENABLED"
                );
            }
            state
        };
        #[cfg(feature = "acme")]
        let state = {
            let mut state = state;
            if let Some(prepared) = &acme {
                Arc::get_mut(&mut state).expect("unshared boot state").acme = Some(prepared.routing.clone());
            }
            state
        };
        let state = {
            let mut state = state;
            let policy = if args.waf_fail_open {
                waf::FailurePolicy::Open
            } else {
                waf::FailurePolicy::Closed
            };
            if let Some(address) = args.waf_sidecar_addr.clone() {
                let sidecar = waf::Sidecar::new(
                    address,
                    args.waf_sidecar_uid,
                    args.waf_sidecar_path.clone(),
                    std::time::Duration::from_millis(args.waf_timeout_ms),
                    args.waf_body_max,
                    args.waf_concurrency,
                    policy,
                )?;
                Arc::get_mut(&mut state).expect("unshared boot state").waf = Some(Arc::new(sidecar.into()));
            } else if let (Some(library), Some(rules)) =
                (&args.waf_modsecurity_library, &args.waf_modsecurity_rules)
            {
                let inspector = waf::Inspector::embedded(
                    library, rules, std::time::Duration::from_millis(args.waf_timeout_ms),
                    args.waf_body_max,
                    args.waf_modsecurity_response.then(|| args.waf_response_body_max.unwrap_or(64 * 1024)),
                    args.waf_concurrency, policy,
                )?;
                Arc::get_mut(&mut state).expect("unshared boot state").waf = Some(Arc::new(inspector));
            }
            state
        };
        let mut state = state;
        Arc::get_mut(&mut state).ok_or_else(|| anyhow::anyhow!("boot state was shared before listener configuration"))?
            .listener_mode = Some(listener_mode);
        if alt_svc_ports.len() > 1 {
            Arc::get_mut(&mut state).ok_or_else(|| anyhow::anyhow!("boot state was shared before listener configuration"))?
                .alt_svc_ports = alt_svc_ports;
        }
        if state.page_cache.is_some() {
            let admission = Arc::downgrade(&state.page_cache_admission);
            let runtime = tokio::runtime::Handle::current();
            state.page_cache_admission.set_aging_wakeup(move || {
                let admission = admission.clone();
                runtime.spawn_blocking(move || {
                    if let Some(admission) = admission.upgrade() {
                        admission.drain_aging();
                    }
                });
            });
        }
        // (persist) Rebuild the page-cache index from the tmpfs file tier in the
        // background — the server serves from request #1, with not-yet-scanned keys
        // simply missing during the ~seconds-long walk. Each kept key pre-warms the
        // W-TinyLFU admission sketch so a post-restart refresh of a warm entry isn't
        // rejected by an empty-sketch frequency bar.
        if let Some(pc) = state.page_cache.as_ref().filter(|pc| pc.has_disk()) {
            let pc = pc.clone();
            let admission = state.page_cache_admission.clone();
            tokio::task::spawn_blocking(move || {
                let sum = pc.load_from_disk(|key| admission.record(lscache::hash_key(key)));
                if sum.loaded > 0 {
                    memtrim::force_collect_logged("page-cache warm scan complete");
                }
            });
        }
        if let Some(pc) = state.page_cache.as_ref() {
            // 30 s maintenance tick (off the runtime — spawn_blocking, sync work). This runs in
            // RAM-only mode too: expiry-heap reclamation and bounded purge-epoch pruning are not
            // file-tier concerns, and otherwise a long-lived RAM-only process retains both forever.
            // `maintenance()` drains each shard's deadline min-heap (reclaiming past-deadline entries
            // through the one synchronous teardown funnel: file unlink + budget drop + tag GC),
            // evicts idle hot-tier bodies, and prunes the bounded tag_purge_epoch map. There is no
            // reconcile/orphan/missing-file reclaimer: the bespoke sharded store unlinks a superseded
            // tmpfs file SYNCHRONOUSLY under the owning shard lock on the calling thread, so a
            // fileless live entry (the old `entries ≫ .pc files` strand) is structurally
            // unrepresentable — `entries == .pc files` holds after every op, no settle required.
            let pc = pc.clone();
            let shutdown = state.shutdown.clone();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = tokio::time::sleep(std::time::Duration::from_secs(30)) => {
                            let pc = pc.clone();
                            let _ = tokio::task::spawn_blocking(move || {
                                pc.maintenance(std::time::Duration::from_secs(90));
                                memtrim::collect_if_requested_on_thread();
                            }).await;
                        }
                        _ = shutdown.cancelled() => break,
                    }
                }
            });
        }
        prewarm_access_files(&state).await;
        memtrim::force_collect_logged("prewarm_access_files complete");

        // (OPS6) Hold the live config behind an ArcSwap so a SIGHUP reload can swap
        // it under the accept loops without disturbing in-flight connections. Keep
        // the gen-0 `state` Arc for the metrics endpoint + the drain loop (the
        // runtime half — counters, shutdown, caches, pools — is shared across
        // generations, so gen-0 reflects current totals after any reload).
        let holder: Arc<ArcSwap<ServerState>> = Arc::new(ArcSwap::from(state.clone()));
        let transactions = config_transaction::Coordinator::new(holder.clone())?
            .with_tcp_launch_policy(tcp_launch_policy);
        let transactions = if let Some(path) = args.http_uds.clone() {
            transactions.with_uds_launch_policy(listener_plan::UdsLaunchPolicy { path })
        } else {
            transactions
        };
        #[cfg(feature = "acme")]
        let transactions = transactions.with_acme_targets(acme_targets);
        #[cfg(feature = "ocsp")]
        let transactions = transactions.with_ocsp_policy(args.ocsp.clone());
        let transactions = Arc::new(transactions);
        let admin_write_listener = if let Some((addr, token, roots)) = admin_write_config {
            Some((tokio::net::TcpListener::bind(addr).await?, token, roots))
        } else {
            None
        };
        state.proxy.pool().activate_health_checks();
        let admin_listener = if let Some(addr) = admin_addr {
            Some(tokio::net::TcpListener::bind(addr).await?)
        } else {
            None
        };

        let mut inherited = server::listeners_from_plan(&tcp_plan, listener_mode, server.quic_enable)?;
        let xml_reload_workers = (listener_mode == listener_plan::ListenerMode::Xml && inherited.is_none())
            .then_some(workers);
        let bridge_admission = uring::pipeline_admission(holder.clone());
        let mut transport_workers = Vec::new();
        let mut quic_resources = Vec::new();
        let mut handles: Vec<tokio::task::JoinHandle<()>> = vec![tokio::spawn(pipeline_logs.clone().run())];
        for target in &tcp_plan.targets {
            let inherited_tcp = inherited.as_mut().map(|fds| fds.tcp.remove(&target.identity)
                .ok_or_else(|| anyhow::anyhow!("socket activation omitted listener {}", target.identity.name))).transpose()?;
            let binding = uring::ListenerBinding {
                proxy_protocol: target.listener.is_some_and(|listener| listener.proxy_protocol),
            };
            let group = if target.identity.tls {
                let bundle = tls_configs.get_mut(&target.identity.name)
                    .ok_or_else(|| anyhow::anyhow!("listener {} TLS material is missing", target.identity.name))?;
                let listener = target.listener.ok_or_else(|| anyhow::anyhow!("TLS listener configuration is missing"))?;
                uring::spawn_uring_https(transactions.serving_view(), target.identity.name.clone(), target.address, workers,
                    bundle.tcp.take().ok_or_else(|| anyhow::anyhow!("TLS configuration was already consumed"))?,
                    uring::ClientAuth::for_listener(listener), bundle.ktls.clone(), inherited_tcp,
                    bridge_admission.clone(), binding)?
            } else {
                uring::spawn_uring_http(transactions.serving_view(), target.identity.name.clone(), target.address, workers,
                    inherited_tcp, bridge_admission.clone(), binding)?
            };
            transport_workers.push(group);
            tracing::info!(listener = %target.identity.name, address = %target.address, tls = target.identity.tls,
                workers, "TCP listener prepared");
            if target.identity.tls {
                let bundle = tls_configs.get_mut(&target.identity.name)
                    .ok_or_else(|| anyhow::anyhow!("TLS material is missing"))?;
                if let Some(quic) = bundle.quic.take() {
                    let udp = inherited.as_mut().map(|fds| fds.quic.remove(&target.identity.name)
                        .ok_or_else(|| anyhow::anyhow!("socket activation omitted QUIC listener {}", target.identity.name))).transpose()?;
                    let listener = target.listener.ok_or_else(|| anyhow::anyhow!("QUIC listener configuration is missing"))?;
                    let (group, policy) = uring::spawn_uring_h3(transactions.serving_view(), target.identity.name.clone(),
                        target.address, workers, quic, uring::ClientAuth::for_listener(listener), udp,
                        bridge_admission.clone())?;
                    quic_resources.push(resource_generation::QuicResources::new(target.identity.name.clone(), group, policy, &state.trust_epoch)?);
                }
            }
        }
        for target in &tcp_plan.unix {
            let unix = inherited.as_mut().map(|fds| fds.unix.remove(&target.path)
                .ok_or_else(|| anyhow::anyhow!("socket activation omitted Unix listener {}", target.name))).transpose()?;
            transport_workers.push(uring::spawn_uring_uds(holder.clone(), target.name.clone(), target.path.clone(),
                unix.map(uring::UdsListenerInput::Inherited), bridge_admission.clone())?);
        }

        // (OPS1) Loopback metrics endpoint (default 127.0.0.1:9090; empty = off).
        if !metrics_addr.is_empty() {
            // The independent admin listener does not expose metrics control routes.
            match metrics_addr.parse::<SocketAddr>() {
                Ok(addr) if !metrics::metrics_bind_allowed(&addr) => {
                    tracing::error!(
                        %addr,
                        "refusing non-loopback --metrics-addr: the metrics endpoint is a \
                         local diagnostics surface (authenticated cache-URL enumeration, \
                         process stats, /__alloc-count?reset, profiling /debug/pprof/profile) and is \
                         documented loopback-only — not binding it (use 127.0.0.1 or ::1)"
                    );
                }
                Ok(addr) => match tokio::net::TcpListener::bind(addr).await {
                    Ok(listener) => {
                        handles.push(tokio::spawn(metrics::serve_metrics(
                            listener,
                            holder.clone(),
                            profile_token.clone(),
                        )));
                        tracing::info!(%addr, "metrics endpoint up (Prometheus text)");
                    }
                    Err(e) => tracing::error!(error = %e, %addr, "failed to bind metrics endpoint"),
                },
                Err(e) => tracing::error!(error = %e, addr = %metrics_addr, "invalid --metrics-addr"),
            }
        }
        if let Some(listener) = admin_listener {
            handles.push(tokio::spawn(admin::serve(listener, holder.clone())));
        }
        if let Some((listener, token, roots)) = admin_write_listener {
            let admission = bridge_admission.clone();
            let control = Arc::new(admin_write::Control::new(
                transactions.clone(), roots, args.no_mtls, args.per_ip_rate,
                Arc::new(move || admission.limit_changed()),
            )
            .with_php_bin(args.php_bin.clone())
            .with_tcp_replacement(admin_write::TcpReplacementPolicy {
                #[cfg(feature = "acme")]
                acme_bootstrap: args.acme.acme_bootstrap,
                #[cfg(not(feature = "acme"))]
                acme_bootstrap: false,
                ktls: want_ktls,
                admission: bridge_admission.clone(),
            }));
            tracing::info!(address = %listener.local_addr()?, "authenticated config-write endpoint active; changes are volatile");
            handles.push(tokio::spawn(admin_write::serve(listener, token, control)));
        }

        // (mem) Periodic mimalloc OS-trim: return retained/cold arena memory so it
        // does not accumulate as swapped-out dirty pages on a memory-pressured box.
        if args.mimalloc_trim_secs > 0 {
            let effective_trim_mib = if args.page_cache.enabled
                && args.mimalloc_trim_threshold_mib == 768
            {
                let floor_mib = args
                    .page_cache
                    .mem
                    .saturating_add(args.page_cache.hot_mem)
                    / (1024 * 1024)
                    + 512;
                args.mimalloc_trim_threshold_mib.max(floor_mib)
            } else {
                args.mimalloc_trim_threshold_mib
            };
            let threshold_bytes = effective_trim_mib.saturating_mul(1024 * 1024);
            memtrim::configure_connection_close_trim(threshold_bytes);
            handles.push(tokio::spawn(memtrim::run_trim(
                std::time::Duration::from_secs(args.mimalloc_trim_secs),
                threshold_bytes,
                state.shutdown.clone(),
            )));
        } else {
            memtrim::disable_connection_close_trim();
        }

        // (telemetry) Periodic disk snapshot of the in-RAM aggregates (durability
        // across restarts + a self-contained time-series for the two-node A/B).
        let telemetry_file =
            state::redirect_log_path(std::path::Path::new(args.telemetry_file.trim()));
        let telemetry_sampler = Arc::new(telemetry::TelemetrySampler::new(state.clone()));
        let periodic_flush = (!args.telemetry_file.trim().is_empty() && args.telemetry_flush_secs > 0).then(|| {
            tokio::spawn(telemetry::run_flush(
                telemetry_sampler.clone(),
                telemetry_file.clone(),
                std::time::Duration::from_secs(args.telemetry_flush_secs),
                state.shutdown.clone(),
            ))
        });

        tracing::info!(workers, vhosts = state.server.vhosts.len(), "httpjet serving. Ctrl-C to stop.");
        #[cfg(feature = "acme")]
        let acme_handle = acme.map(|acme| {
            let shutdown = state.shutdown.clone();
            tokio::spawn(async move {
                if let Err(error) = acme.run(shutdown).await {
                    tracing::error!(%error, "ACME manager stopped; operator reconciliation required");
                }
            })
        });
        // Serve until SIGINT/SIGTERM (systemctl stop / kill). SIGUSR1 reopens the
        // logs (logrotate); SIGUSR2 toggles the log level at runtime — neither
        // exits, so the wait is a loop.
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigterm = signal(SignalKind::terminate()).expect("install SIGTERM handler");
        // Installed at startup; a delivery queued since then is handled on the
        // first loop iteration (HUP reloads, USR1 reopens, USR2 toggles).
        let ControlSignals {
            hup: mut sighup,
            usr1: mut sigusr1,
            usr2: mut sigusr2,
        } = signals;
        // All transport groups and process-level setup are ready before any
        // worker accepts. A startup error above retires still-inactive groups.
        let resources = resource_generation::TransportResources::new(
            state.trust_epoch.clone(), transport_workers,
        )?;
        let mut resources = resources;
        for (name, bundle) in tls_configs {
            resources = resources.with_certificate(uring::worker_group::TcpListenerId { name, tls: true }, bundle.certificates)?;
        }
        #[cfg(feature = "ocsp")]
        for manager in ocsp_managers { resources = resources.with_ocsp(manager, &state.shutdown)?; }
        let mut ready_file = args.ready_file.as_deref().map(readiness::ReadyFile::prepare).transpose()?;
        transactions
            .install_initial_resources_with_quic_endpoints(resources, quic_resources)
            .map_err(|_| anyhow::anyhow!("resource ownership installation rejected"))?;
        if let Some(marker) = ready_file.as_mut() {
            marker.publish()?;
        }
        systemd_notify("READY=1\nSTATUS=HTTP listeners ready")?;
        #[cfg(feature = "acme")]
        if let Some(control) = &acme_control { control.activate(); }
        let mut resource_reaper = tokio::time::interval(std::time::Duration::from_secs(1));
        let mut debug_on = false;
        loop {
            tokio::select! {
                _ = resource_reaper.tick() => { transactions.reap_retired(); },
                _ = tokio::signal::ctrl_c() => break,
                _ = sigterm.recv() => break,
                _ = sighup.recv() => {
                    // (OPS6) Hot-reload the config: re-parse the XML and atomically
                    // swap the live config generation. Connections + the page cache
                    // + the lsphp pool are untouched; new connections pick up the new
                    // config, in-flight ones finish on the one they started with.
                    // A parse error or a change that needs a restart (listener/TLS
                    // sockets, lsphp pool) is logged and the current config kept —
                    // the reload can never take the edge down.
                    tracing::info!("SIGHUP: reloading config");
                    let applied = 'reload: {
                        match hj_config::load(root) {
                            Ok(mut cfg) => {
                                // Re-apply the same CLI overrides the boot config got, so
                                // the comparison + the swapped generation stay consistent
                                // with the already-built TLS acceptor (else --no-mtls would
                                // make every reload look like a TLS change and get rejected).
                                apply_no_mtls(&mut cfg, args.no_mtls);
                                apply_php_bin(&mut cfg, args.php_bin.as_deref());
                                if let Some(rate) = args.per_ip_rate {
                                    cfg.tuning.per_ip_rate = rate;
                                }
                                let new_server = Arc::new(cfg);
                                // A finished generation can still occupy a retirement slot
                                // until the periodic reaper's next tick.
                                transactions.reap_retired();
                                let Ok(transaction) = tokio::time::timeout(
                                    config_transaction::BEGIN_TIMEOUT,
                                    transactions.begin(),
                                )
                                .await
                                else {
                                    tracing::warn!("SIGHUP: a configuration transaction is in progress; reload skipped — send SIGHUP again");
                                    break 'reload false;
                                };
                                let revision = transaction.revision();
                                let cur = transaction.current.clone();
                                let resource_change = listener_sig(&cur.server) != listener_sig(&new_server)
                                    || cur.server.quic_enable != new_server.quic_enable;
                                let reload_resources = resource_change && listener_mode == listener_plan::ListenerMode::Xml;
                                let restart = if reload_resources {
                                    (php_pool_sig(&cur.server) != php_pool_sig(&new_server)
                                        || xml_reload_workers.is_none() && cur.server.quic_enable != new_server.quic_enable)
                                        .then_some("lsphp pool or socket-activated QUIC mode changed")
                                } else {
                                    hard_config_change(&cur.server, &new_server)
                                };
                                if let Some(reason) = restart {
                                    tracing::warn!(
                                        reason,
                                        "SIGHUP: change requires a restart — keeping current config (hot-reload covers vhost/rewrite/access/expires/tuning only)"
                                    );
                                    break 'reload false;
                                } else if let Some(vhosts) = reload_would_brick_vhosts(&cur.server, &new_server) {
                                    // A per-vhost file that now fails to parse/read would regress a live
                                    // host to a silent 404 (config==None passes hard_config_change since
                                    // vhost content is the soft-reloadable half). Refuse the swap and
                                    // keep the working config rather than brick the host on a bad reload.
                                    tracing::error!(
                                        vhosts = %vhosts,
                                        "SIGHUP: reload would 404 mapped vhost(s) whose per-vhost config file failed to load — keeping current config"
                                    );
                                    break 'reload false;
                                } else {
                                    // Complete fallible application-state construction
                                    // before touching independent certificate resolvers.
                                    // Multi-resource atomic publication is tracked in #428.
                                    #[cfg(feature = "acme")]
                                    let managed_update = match acme_control.as_ref().map(|control| control.prepare_reload(new_server.clone())).transpose() {
                                        Ok(update) => update,
                                        Err(error) => {
                                            tracing::error!(%error, "SIGHUP: managed sites rejected, retaining current generation");
                                            break 'reload false;
                                        }
                                    };
                                    #[cfg(feature = "acme")]
                                    let candidate = ServerState::reload_managed(&cur, new_server.clone(), managed_update.as_ref().map(|update| update.routing()));
                                    #[cfg(not(feature = "acme"))]
                                    let candidate = ServerState::reload(&cur, new_server.clone());
                                    let next = match candidate {
                                        Ok(next) => next,
                                        Err(error) => {
                                            tracing::error!(%error, "SIGHUP: reload rejected, keeping the current generation");
                                            break 'reload false;
                                        }
                                    };
                                    if reload_resources {
                                        let mut next = next;
                                        let candidate = Arc::get_mut(&mut next).expect("unpublished reload candidate");
                                        candidate.trust_epoch = Arc::new(());
                                        if let Err(error) = update_quic_advertisement(candidate, tcp_launch_policy) {
                                            tracing::warn!(%error, "SIGHUP: invalid listener advertisement; keeping active listeners");
                                            break 'reload false;
                                        }
                                        let resources = transaction.prepare_tcp_tls(next.clone(), acme_bootstrap, want_ktls)
                                            .and_then(|tls| transaction.prepare_reload_tcp_workers(
                                                next.clone(), tls, bridge_admission.clone(), xml_reload_workers
                                            ));
                                        let resources = match resources {
                                            Ok(resources) => resources,
                                            Err(error) => {
                                                tracing::warn!(%error, "SIGHUP: listener change rejected; keeping active listeners");
                                                break 'reload false;
                                            }
                                        };
                                        #[cfg(feature = "acme")]
                                        let transaction = transaction.with_acme_update(managed_update);
                                        if let Err(error) = transaction.publish_resources(&revision, next, resources) {
                                            tracing::error!(?error, "SIGHUP: listener publication rejected; keeping active listeners");
                                            break 'reload false;
                                        }
                                        bridge_admission.limit_changed();
                                        tracing::info!("SIGHUP: listener generation replaced and old connections draining");
                                        break 'reload true;
                                    }
                                    // (OPS9) Live cert reload: re-read the (possibly
                                    // renewed) cert files and swap them into the running
                                    // resolver — new handshakes use the new certs, no
                                    // restart. A load failure keeps the current certs.
                                    // Application candidate validation has already passed.
                                    if let Err(e) = transaction.reload_certificates(&new_server) {
                                        tracing::error!(error = %e, "SIGHUP: active TLS certificate reload failed; retaining certificates whose reload failed");
                                    }
                                    // (audit) Be precise about what "certs" means: only the
                                    // SNI/default SERVER certs are swapped. The client-cert
                                    // verifier (CA trust store) is baked into the immutable
                                    // rustls config at boot — a renewed/rotated origin-pull CA
                                    // needs a restart, and the log must not claim otherwise.
                                    let has_ca_listener = new_server.listeners.iter().any(|l| {
                                        l.tls.as_ref().is_some_and(|t| t.ca_cert_file.is_some())
                                    });
                                    if has_ca_listener {
                                        tracing::warn!(
                                            "SIGHUP: client-CA trust stores are BOOT-frozen; if an origin-pull CA changed, RESTART httpjet"
                                        );
                                    }
                                    #[cfg(feature = "acme")]
                                    let transaction = transaction.with_acme_update(managed_update);
                                    if let Err(error) = transaction.publish(&revision, next) {
                                        tracing::error!(?error, "SIGHUP: publication conflict; keeping current config");
                                        break 'reload false;
                                    }
                                    bridge_admission.limit_changed();
                                    tracing::info!("SIGHUP: config hot-reloaded (config + SNI server certs; client-CA stores boot-frozen; cache + lsphp + connections preserved)");
                                }
                            }
                            Err(e) => {
                                tracing::error!(error = %e, "SIGHUP: config reload FAILED — keeping current config");
                                break 'reload false;
                            }
                        }
                        true
                    };
                    if !applied {
                        refresh_current_certificates(&transactions).await;
                    }
                }
                _ = sigusr1.recv() => {
                    // (OPS4) logrotate moved/renamed the files: reopen by inode so we
                    // stop writing to the rotated-away descriptors. Non-blocking.
                    tracing::info!("SIGUSR1: reopening access + error logs");
                    if let Some(log) = &state.access_log {
                        log.reopen();
                    }
                    // (#248) Per-vhost access + error writers rotate with everything else.
                    for v in state.vhost_access_logs.values() {
                        v.logger.reopen();
                    }
                    for e in state.vhost_error_logs.values() {
                        e.reopen();
                    }
                    if let Some(sl) = &state.php_slow {
                        sl.reopen();
                    }
                    err_logger.reopen();
                }
                _ = sigusr2.recv() => {
                    // (OPS5) Toggle httpjet's log level at runtime — turn up verbosity
                    // on a live issue without a restart; off restores the boot filter.
                    debug_on = !debug_on;
                    let directive = sigusr2_directive(&boot_directive, debug_on);
                    match reload_handle.reload(tracing_subscriber::EnvFilter::new(&directive)) {
                        Ok(()) => tracing::info!(level = %directive, "SIGUSR2: log level toggled"),
                        Err(e) => tracing::error!(error = %e, "SIGUSR2: log-level reload failed"),
                    }
                }
            }
        }
        // (OPS2) Graceful drain. Cancel the shared shutdown token: the accept loops
        // stop taking new connections, and every live connection's serve loop calls
        // hyper's `graceful_shutdown` — finishing its in-flight request/response
        // (including a streaming body) then closing, and closing idle keep-alives
        // promptly (GOAWAY / Connection: close). We then wait for `active_conns` to
        // reach zero so nothing is killed mid-response on a deploy/monit restart.
        // A stream idle on its backend (SSE/long-poll) is ended by its core after
        // `SHUTDOWN_IDLE_GRACE`; anything else is bounded by the cores' own drain
        // grace, which `finish_shutdown` below joins on — so this wait uses that same
        // bound (a shorter one only moved the wait into the join, #1034), kept under
        // the unit's TimeoutStopSec=20 with headroom for the lsphp drain below.
        drop(ready_file);
        let _ = systemd_notify("STOPPING=1\nSTATUS=Draining HTTP connections");
        tracing::info!("shutdown signal received; draining connections");
        transactions.close();
        state.shutdown.cancel();
        holder.load().proxy.pool().stop_health_checks();
        let drain_budget = uring::URING_DRAIN_GRACE;
        let drain_start = std::time::Instant::now();
        loop {
            let open = state.metrics.active_conns.load(std::sync::atomic::Ordering::Relaxed);
            if open == 0 && pipeline::ack_first::in_flight() == 0 {
                break;
            }
            if drain_start.elapsed() >= drain_budget {
                tracing::warn!(
                    open_conns = open,
                    ack_first_in_flight = pipeline::ack_first::in_flight(),
                    "drain budget exceeded; stopping with connections still open"
                );
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        tracing::info!(
            drained_ms = drain_start.elapsed().as_millis() as u64,
            "connections drained; stopping"
        );
        if !state.publications.close_and_drain(std::time::Duration::from_secs(2)).await {
            tracing::warn!("timed out draining bounded public cache writes");
        }
        #[cfg(feature = "acme")]
        if let Some(mut handle) = acme_handle {
            // Give the ACME task a bounded window to complete cooperative DNS-01 TXT
            // cleanup after `state.shutdown.cancel()` before aborting it.
            if tokio::time::timeout(std::time::Duration::from_secs(5), &mut handle)
                .await
                .is_err()
            {
                tracing::warn!("ACME shutdown cleanup timed out after 5s; aborting task");
                handle.abort();
            }
        }
        for h in handles {
            h.abort();
        }
        transactions.finish_shutdown();
        pipeline_logs.close();
        // Workers publish pending replay counts as they exit. A periodic append
        // already in progress must finish before the final sample can rotate.
        if let Some(writer) = periodic_flush
            && tokio::time::timeout(writer_drain_budget(drain_start.elapsed()),
                telemetry::finish_flush(writer, &telemetry_sampler, &telemetry_file)).await.is_err()
        {
            tracing::warn!("final telemetry drain timed out");
        }
        // Drain every started lsphp pool. drain_all preserves the Phase-3
        // cancel-before-drain semantics per pool: it cancels each monitor ticker
        // (so the monitor does not fight the intentional stop with a restart),
        // bounds the ticker stop, then gracefully drains the supervisor. The
        // supervisor's own Drop is the final backstop for any child.
        let php_drain = if let Some(registry) = &php_registry {
            let result = registry.drain_all().await;
            if result.is_ok() {
                tracing::info!("lsphp pools drained");
            }
            result
        } else {
            Ok(())
        };

        // Transport workers have joined and shipped their final access chunks.
        // Keep the application runtime alive until the writers drain that queue.
        let mut log_drains = tokio::task::JoinSet::new();
        for logger in state
            .access_log_writers()
            .into_iter()
            .chain(state.error_log_writers())
            .chain(state.php_slow.as_deref().map(phpslow::PhpSlowLog::writer))
        {
            log_drains.spawn(logger.clone().shutdown());
        }
        if tokio::time::timeout(writer_drain_budget(drain_start.elapsed()), async {
            while let Some(result) = log_drains.join_next().await {
                if let Err(error) = result {
                    tracing::warn!(%error, "log writer drain failed");
                }
            }
        })
        .await
        .is_err()
        {
            tracing::warn!("log drain timed out");
        }
        finish_error_log(err_logger, php_drain,writer_drain_budget(drain_start.elapsed())).await?;
        Ok::<_, anyhow::Error>(())
    })
}

// The shortest web service stop window is 20s. Account for time already
// spent on connections, PHP, and the preceding writers, leaving a second
// for runtime teardown. Each individual writer phase remains bounded at 2s.
fn writer_drain_budget(elapsed: std::time::Duration) -> std::time::Duration {
    std::time::Duration::from_secs(19)
        .saturating_sub(elapsed)
        .min(std::time::Duration::from_secs(2))
}

// The global tracing subscriber keeps its own handle past the end of serve().
async fn finish_error_log(
    logger: hj_log::ErrorLogger,
    php_drain: std::io::Result<()>,
    wait: std::time::Duration,
) -> std::io::Result<()> {
    if let Err(error) = &php_drain {
        tracing::error!(%error, "lsphp pool drain failed");
    }
    if tokio::time::timeout(wait, logger.shutdown()).await.is_err() {
        eprintln!("httpjet: final error-log drain timed out");
    }
    php_drain
}

/// Detect systemd socket activation for the standalone lsphp pool. If
/// `httpjet-lsphp.socket` handed us a `ListenStream` fd, adopt it so the lsphp
/// master accepts on the PERSISTENT (systemd-owned) socket — which survives a
/// restart of `httpjet-lsphp.service`, so the web tier never sees ECONNREFUSED
/// during a restart. Returns `Ok(None)` when not socket-activated (the self-bind
/// fallback for alt-port / manual runs). Mirrors [`server::listeners_from_env`].
fn lsphp_listen_fd_from_env() -> std::io::Result<Option<std::os::fd::OwnedFd>> {
    use std::os::fd::FromRawFd;
    let pid = std::env::var("LISTEN_PID")
        .ok()
        .and_then(|s| s.parse::<u32>().ok());
    let n = std::env::var("LISTEN_FDS")
        .ok()
        .and_then(|s| s.parse::<i32>().ok());
    let (Some(pid), Some(n)) = (pid, n) else {
        return Ok(None);
    };
    // This is consumed once, and the spawned lsphp master uses `env_clear`, so retaining
    // LISTEN_* avoids unsafe process-global environment mutation in Rust 2024.
    if pid != std::process::id() {
        return Ok(None);
    }
    if n != 1 {
        return Err(std::io::Error::other(format!(
            "httpjet-lsphp.socket must pass exactly ONE ListenStream fd, got {n}"
        )));
    }
    // systemd passes activation fds starting at fd 3 (SD_LISTEN_FDS_START).
    // SAFETY: systemd handed us fd 3; we take sole ownership for the process lifetime.
    let sock = unsafe { socket2::Socket::from_raw_fd(3) };
    server::set_cloexec(&sock)?;
    let domain = sock.domain()?;
    let ty = sock.r#type()?;
    if domain != socket2::Domain::UNIX || ty != socket2::Type::STREAM {
        return Err(std::io::Error::other(
            "socket-activation fd 3 is not an AF_UNIX stream socket",
        ));
    }
    Ok(Some(std::os::fd::OwnedFd::from(sock)))
}

/// Default per-pool state path: `<php-socket>.<suffix>`. Keeping the derived
/// defaults beside the pool's own LSAPI socket means an R&D `httpjet lsphp`
/// that overrides only --php-socket can neither fail on the root-owned
/// /run/httpjet directory nor write the production generation/control state.
fn lsphp_sibling_path(socket: &std::path::Path, suffix: &str) -> PathBuf {
    let mut path = socket.as_os_str().to_os_string();
    path.push(".");
    path.push(suffix);
    PathBuf::from(path)
}

struct ControlSocketGuard(PathBuf);

impl Drop for ControlSocketGuard {
    fn drop(&mut self) {
        if std::fs::symlink_metadata(&self.0).is_ok_and(|meta| meta.file_type().is_socket()) {
            let _ = std::fs::remove_file(&self.0);
        }
    }
}

/// The control socket is bound, chmodded and renamed into place by name, so its
/// directory gets the same owner/mode stance as the generation file's.
fn prepare_lsphp_control_dir(path: &std::path::Path) -> std::io::Result<()> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(std::path::Path::new("."));
    std::fs::create_dir_all(parent)?;
    hj_lsapi::validate_operator_dir(parent, "lsphp control socket dir")
}

fn bind_lsphp_control(
    path: &std::path::Path,
) -> std::io::Result<(tokio::net::UnixListener, ControlSocketGuard)> {
    prepare_lsphp_control_dir(path)?;
    match std::fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_socket() => {
            if std::os::unix::net::UnixStream::connect(path).is_ok() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::AddrInUse,
                    format!("lsphp control socket {} is already active", path.display()),
                ));
            }
            std::fs::remove_file(path)?;
        }
        Ok(_) => {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                format!(
                    "refusing to replace non-socket control path {}",
                    path.display()
                ),
            ));
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    // Bind inside a fresh 0700 directory, tighten the socket, then rename it into
    // place, so the control socket is never reachable under the umask's mode. The
    // process umask is not flipped: the pool spawns lsphp children concurrently.
    let parent = path.parent().unwrap_or(std::path::Path::new("."));
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let staging = parent.join(format!(".{name}.{}.bind", std::process::id()));
    if std::fs::symlink_metadata(&staging).is_ok_and(|meta| meta.is_dir()) {
        std::fs::remove_dir_all(&staging)?;
    }
    std::fs::DirBuilder::new().mode(0o700).create(&staging)?;
    let staged = staging.join("sock");
    let bound = tokio::net::UnixListener::bind(&staged).and_then(|listener| {
        std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(0o600))?;
        std::fs::rename(&staged, path)?;
        Ok(listener)
    });
    let _ = std::fs::remove_dir_all(&staging);
    Ok((bound?, ControlSocketGuard(path.to_path_buf())))
}

fn systemd_notify(message: &str) -> std::io::Result<()> {
    let Some(socket_name) = std::env::var_os("NOTIFY_SOCKET") else {
        return Ok(());
    };
    send_systemd_notify(socket_name.as_os_str(), message)
}

fn send_systemd_notify(socket_name: &OsStr, message: &str) -> std::io::Result<()> {
    let name = socket_name.as_bytes();
    if name.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "NOTIFY_SOCKET is empty",
        ));
    }

    let raw_fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if raw_fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };
    let mut address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    address.sun_family = libc::AF_UNIX as libc::sa_family_t;
    let path_capacity = address.sun_path.len();
    let address_len = if name[0] == b'@' {
        if name.len() > path_capacity {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "abstract NOTIFY_SOCKET name is too long",
            ));
        }
        for (dst, src) in address.sun_path[1..].iter_mut().zip(&name[1..]) {
            *dst = *src as libc::c_char;
        }
        std::mem::offset_of!(libc::sockaddr_un, sun_path) + name.len()
    } else {
        if name.len() >= path_capacity {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "NOTIFY_SOCKET path is too long",
            ));
        }
        for (dst, src) in address.sun_path.iter_mut().zip(name) {
            *dst = *src as libc::c_char;
        }
        std::mem::offset_of!(libc::sockaddr_un, sun_path) + name.len() + 1
    };
    let sent = unsafe {
        libc::sendto(
            fd.as_raw_fd(),
            message.as_ptr().cast(),
            message.len(),
            libc::MSG_NOSIGNAL,
            (&raw const address).cast(),
            address_len as libc::socklen_t,
        )
    };
    if sent < 0 {
        return Err(std::io::Error::last_os_error());
    }
    if sent as usize != message.len() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::WriteZero,
            "short write to NOTIFY_SOCKET",
        ));
    }
    Ok(())
}

async fn write_control_response(stream: &mut tokio::net::UnixStream, response: &str) {
    use tokio::io::AsyncWriteExt;
    if let Err(e) = stream.write_all(response.as_bytes()).await {
        tracing::warn!(error = %e, "failed to write lsphp control response");
    }
}

async fn run_lsphp_control(
    listener: tokio::net::UnixListener,
    _guard: ControlSocketGuard,
    registry: Arc<hj_lsapi::LsapiRegistry>,
    publisher: Arc<hj_lsapi::ExternalGenerationWriter>,
    shutdown: tokio_util::sync::CancellationToken,
) -> std::io::Result<()> {
    use tokio::io::AsyncBufReadExt;

    loop {
        let accepted = tokio::select! {
            _ = shutdown.cancelled() => return Ok(()),
            accepted = listener.accept() => accepted,
        };
        // Accept/credential errors here are per-connection (ECONNABORTED,
        // EMFILE) — never a reason to tear down the whole PHP pool. The brief
        // sleep keeps a persistently failing listener from spinning hot.
        let stream = match accepted {
            Ok((stream, _)) => stream,
            Err(error) => {
                tracing::warn!(%error, "transient lsphp control accept failure");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let credentials = match stream.peer_cred() {
            Ok(credentials) => credentials,
            Err(error) => {
                tracing::warn!(%error, "could not read lsphp control peer credentials");
                continue;
            }
        };
        if credentials.uid() != 0 {
            let mut stream = stream;
            write_control_response(&mut stream, "ERR root credentials required\n").await;
            continue;
        }

        let mut reader = tokio::io::BufReader::new(stream);
        let mut command = String::new();
        match tokio::time::timeout(Duration::from_secs(5), reader.read_line(&mut command)).await {
            Ok(Ok(0)) => continue,
            Ok(Ok(_)) => {}
            Ok(Err(e)) => {
                tracing::warn!(error = %e, "failed to read lsphp control request");
                continue;
            }
            Err(_) => {
                let mut stream = reader.into_inner();
                write_control_response(&mut stream, "ERR control request timed out\n").await;
                continue;
            }
        }
        let mut stream = reader.into_inner();
        if command.trim() != "reload" {
            write_control_response(&mut stream, "ERR unsupported command\n").await;
            continue;
        }

        let _ = systemd_notify("STATUS=Starting candidate lsphp generation");
        let generation_before = publisher.load();
        match registry.hot_reload_default().await {
            Ok(_) => {
                let published_generation = publisher.load();
                if published_generation <= generation_before {
                    return Err(std::io::Error::other(
                        "lsphp promotion completed without advancing the published generation",
                    ));
                }
                let forced_cleanup_total =
                    registry.default_forced_cleanup_count().unwrap_or_default();
                let _ = systemd_notify(&format!(
                    "STATUS=lsphp generation {published_generation} ready; forced_cleanup_total={forced_cleanup_total}"
                ));
                tracing::info!(
                    generation = published_generation,
                    forced_cleanup_total,
                    "lsphp generation {published_generation} ready"
                );
                write_control_response(
                    &mut stream,
                    &format!(
                        "OK generation={published_generation} forced_cleanup_total={forced_cleanup_total}\n"
                    ),
                )
                .await;
            }
            Err(e) => {
                let published_generation = publisher.load();
                tracing::error!(
                    error = %e,
                    generation_before,
                    published_generation,
                    "lsphp hot reload failed"
                );
                let _ = systemd_notify(&format!(
                    "STATUS=lsphp reload failed; published_generation={published_generation}"
                ));
                write_control_response(
                    &mut stream,
                    &format!(
                        "ERR published_generation={published_generation} reload failed: {e}\n"
                    ),
                )
                .await;
            }
        }
    }
}

fn lsphp_reload(args: LsphpReloadArgs) -> anyhow::Result<()> {
    use std::io::{BufRead, Write};

    let mut stream = std::os::unix::net::UnixStream::connect(&args.control_socket)?;
    let timeout = Duration::from_secs(args.timeout_secs.max(1));
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    stream.write_all(b"reload\n")?;
    stream.flush()?;
    let mut response = String::new();
    std::io::BufReader::new(stream).read_line(&mut response)?;
    let response = response.trim();
    if let Some(detail) = response.strip_prefix("OK ") {
        println!("lsphp reload complete: {detail}");
        return Ok(());
    }
    if let Some(detail) = response.strip_prefix("ERR ") {
        anyhow::bail!("lsphp reload failed: {detail}");
    }
    anyhow::bail!("invalid response from lsphp control socket: {response:?}")
}

/// (OPS7) Run a standalone, persistent lsphp pool until SIGTERM — the LSAPI
/// "external app" half of a zero-downtime deploy. Binds (or adopts, under socket
/// activation) the socket, spawns + supervises lsphp (reusing the normal registry),
/// then parks. The web tier (`serve --lsphp-external <socket>`) connects to this
/// socket as a pure client, so it can restart for a binary upgrade without
/// cold-starting PHP.
fn lsphp(root: &std::path::Path, args: LsphpArgs) -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(default_env_filter())
        .init();
    // Adopt a systemd socket-activated listen fd if present (clears LISTEN_* env).
    let inherited_fd = lsphp_listen_fd_from_env()?;
    let rt = tokio::runtime::Builder::new_multi_thread()
        .thread_stack_size(RUNTIME_THREAD_STACK_BYTES)
        .on_thread_park(memtrim::collect_if_requested_on_thread)
        .on_thread_stop(memtrim::force_collect)
        .enable_all()
        .build()?;
    // (#946) HUP/USR1/USR2 must never default-terminate the pool (and with it
    // every PHP worker). Deliberately log-and-ignore: a reload is a privileged,
    // candidate-first operation reached through the root-only control socket
    // (`systemctl reload httpjet-lsphp`); a stray HUP must not trigger one.
    let mut signals = {
        let _enter = rt.enter();
        ControlSignals::install()?
    };
    let mut cfg = hj_config::load(root)?;
    apply_php_bin(&mut cfg, args.php_bin.as_deref());
    let server = Arc::new(cfg);
    let php = server
        .php_config
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("no <phpConfig> in the config — nothing to run"))?
        .clone();

    rt.block_on(async move {
        let generation_file = args
            .generation_file
            .clone()
            .unwrap_or_else(|| lsphp_sibling_path(&args.php_socket, "generation"));
        let control_socket = args
            .control_socket
            .clone()
            .unwrap_or_else(|| lsphp_sibling_path(&args.php_socket, "control"));
        // Refuse an unsafe control directory before any state file or worker exists.
        prepare_lsphp_control_dir(&control_socket)?;
        let generation_publisher = Arc::new(hj_lsapi::ExternalGenerationWriter::open_or_create(
            &generation_file,
        )?);
        // Same SupervisorConfig the in-process pool would build (children/env/socket).
        let mut sup_cfg = hj_lsapi::SupervisorConfig::from_php_config(
            &php,
            &args.php_socket,
            &server.user,
            &server.group,
        );
        if args.php_children > 0 {
            sup_cfg.children = args.php_children;
        }
        sup_cfg.normalize();
        sup_cfg
            .env
            .retain(|(k, _)| k != "PHP_LSAPI_CHILDREN" && k != "LSAPI_CHILDREN");
        let idle_ttl = if php.pc_keep_alive_timeout.is_zero() {
            std::time::Duration::from_secs(30)
        } else {
            php.pc_keep_alive_timeout
        };

        // The deploy script also checks this; retain a startup guard for manual units.
        let children = sup_cfg.children;
        let backlog = sup_cfg.backlog;
        if children > backlog {
            tracing::warn!(
                children = children,
                max_backlog = backlog,
                "lsphp worker cap exceeds configured listen backlog; queued dials may fail under load"
            );
        }

        let registry = hj_lsapi::LsapiRegistry::new(
            sup_cfg,
            idle_ttl,
            php.max_process_time,
            server.tuning.max_req_body_size,
        );
        // Hand the inherited socket-activation fd to the default pool's supervisor (if any),
        // so lsphp adopts the persistent socket instead of binding the path.
        let socket_activated = inherited_fd.is_some();
        if let Some(fd) = inherited_fd {
            registry.set_listen_fd(fd);
        }
        let hook_publisher = generation_publisher.clone();
        let promotion_hook: hj_lsapi::PromotionHook = Arc::new(move |core_generation, marker| {
            let published_generation =
                hook_publisher.advance_with_marker(core_generation, marker);
            tracing::info!(
                core_generation,
                generation = published_generation,
                "lsphp generation epoch published"
            );
        });
        if !registry.set_default_promotion_hook(promotion_hook) {
            return Err(std::io::Error::other(
                "failed to install the default lsphp promotion hook before startup",
            )
            .into());
        }
        registry.start_default().await?;
        let _core_generation = registry.default_generation().ok_or_else(|| {
            std::io::Error::other("default lsphp pool started without a generation")
        })?;
        let published_generation = generation_publisher.load();
        let (control_listener, control_guard) = bind_lsphp_control(&control_socket)?;
        let forced_cleanup_total = registry
            .default_forced_cleanup_count()
            .unwrap_or_default();
        tracing::info!(
            socket = %args.php_socket.display(),
            children = children,
            socket_activated,
            generation = published_generation,
            forced_cleanup_total,
            control_socket = %control_socket.display(),
            "standalone lsphp pool up; serving LSAPI until SIGTERM"
        );
        systemd_notify(&format!(
            "READY=1\nSTATUS=lsphp generation {published_generation} ready; forced_cleanup_total={forced_cleanup_total}"
        ))?;
        tracing::info!(
            generation = published_generation,
            forced_cleanup_total,
            "lsphp generation {published_generation} ready"
        );

        use tokio::signal::unix::{signal, SignalKind};
        let mut sigterm = signal(SignalKind::terminate()).expect("install SIGTERM handler");
        let control_shutdown = tokio_util::sync::CancellationToken::new();
        let mut control_task = tokio::spawn(run_lsphp_control(
            control_listener,
            control_guard,
            registry.clone(),
            generation_publisher.clone(),
            control_shutdown.clone(),
        ));
        let control_error = loop {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => break None,
                _ = sigterm.recv() => break None,
                result = &mut control_task => break Some(match result {
                    Ok(Ok(())) => anyhow::anyhow!("lsphp control server exited unexpectedly"),
                    Ok(Err(error)) => error.into(),
                    Err(error) => anyhow::anyhow!("lsphp control task failed: {error}"),
                }),
                _ = signals.hup.recv() => tracing::warn!(
                    "SIGHUP ignored; reload the pool with `systemctl reload httpjet-lsphp` (httpjet lsphp-reload)"
                ),
                _ = signals.usr1.recv() => tracing::info!("SIGUSR1 ignored (the lsphp pool keeps no log files to reopen)"),
                _ = signals.usr2.recv() => tracing::info!("SIGUSR2 ignored"),
            }
        };
        let _ = systemd_notify("STOPPING=1\nSTATUS=Draining lsphp pool");
        if control_error.is_none() {
            control_shutdown.cancel();
            if tokio::time::timeout(Duration::from_secs(5), &mut control_task)
                .await
                .is_err()
            {
                tracing::warn!("lsphp control task did not stop within 5s; aborting it");
                control_task.abort();
                let _ = control_task.await;
            }
        }
        // Without a new epoch the web tier keeps reusing keep-alive sockets to
        // this family and the drain always runs to its grace deadline.
        let retired_generation = generation_publisher.retire_all();
        let forced_cleanup_before = registry
            .default_forced_cleanup_count()
            .unwrap_or_default();
        tracing::info!(
            generation = retired_generation,
            "shutdown signal received; retirement epoch published, draining lsphp pool"
        );
        let drain_started = std::time::Instant::now();
        let drain_result = registry.drain_all().await;
        let forced_cleanup_total = registry
            .default_forced_cleanup_count()
            .unwrap_or_default();
        tracing::info!(
            drain_ms = drain_started.elapsed().as_millis() as u64,
            forced_cleanups = forced_cleanup_total.saturating_sub(forced_cleanup_before),
            forced_cleanup_total,
            "lsphp stop drain finished"
        );
        if let Err(error) = drain_result {
            tracing::error!(%error, "lsphp pool failed to drain completely; exiting with failure");
            let _ = systemd_notify("STATUS=lsphp shutdown cleanup failed");
            if let Some(control_error) = &control_error {
                tracing::error!(error = %control_error, "lsphp control server also failed before shutdown");
            }
            return Err(error.into());
        }
        tracing::info!("lsphp pool drained; exiting");
        if let Some(error) = control_error {
            return Err(error);
        }
        Ok::<_, anyhow::Error>(())
    })
}

/// Apply the `--no-mtls` local-test override to a freshly-parsed config: relax
/// the mandatory client-cert check on every secure listener. Applied identically
/// at boot AND on every SIGHUP reload so the running TLS acceptor, the
/// `mtls_required_vhosts` set, and the hot-reload comparison all stay consistent.
fn apply_no_mtls(cfg: &mut hj_core::config::ServerConfig, no_mtls: bool) {
    if no_mtls {
        for l in &mut cfg.listeners {
            if let Some(tls) = l.tls.as_mut() {
                tls.client_verify = 0;
            }
        }
    }
}

/// A rejected reload still re-reads the CURRENT config's certificate files: certbot's renewal
/// hook sends SIGHUP, and an unrelated config problem must not leave a renewed certificate
/// unloaded until the old one expires. Same paths, so no candidate's certificate is published.
async fn refresh_current_certificates(transactions: &config_transaction::Coordinator) {
    let Ok(transaction) =
        tokio::time::timeout(config_transaction::BEGIN_TIMEOUT, transactions.begin()).await
    else {
        tracing::warn!(
            "SIGHUP: a configuration transaction is in progress; certificates not re-read"
        );
        return;
    };
    match transaction.reload_certificates(&transaction.current.server) {
        Ok(()) => tracing::info!(
            "SIGHUP: certificates re-read from the current config; the config change was rejected"
        ),
        Err(error) => tracing::error!(
            %error,
            "SIGHUP: re-reading certificates from the current config failed; keeping the loaded ones"
        ),
    }
}

/// (OPS6) Decide whether a re-parsed config can be hot-reloaded. Returns
/// `Some(reason)` when a change touches state that lives OUTSIDE the swappable
/// `ServerState` — the bound listener sockets / TLS acceptor, or the lsphp pool —
/// so applying it via an `ArcSwap` swap would be inconsistent (e.g. the router's
/// mTLS-required set would change while the TLS acceptor stays put) or simply
/// ineffective. Such a change needs a restart; everything else (vhosts, rewrite,
/// access control, expires, tuning) is safe to swap. `None` ⇒ safe to hot-reload.
fn update_quic_advertisement(
    state: &mut ServerState,
    policy: listener_plan::TcpLaunchPolicy,
) -> anyhow::Result<()> {
    let plan = policy.plan(&state.server)?;
    let ports = plan
        .targets
        .iter()
        .filter(|target| target.identity.tls && state.server.quic_enable)
        .map(|target| {
            let port = target.address.port();
            Ok((port, alt_svc_value(port)?))
        })
        .collect::<anyhow::Result<std::collections::HashMap<_, _>>>()?;
    state.alt_svc = plan
        .primary_https()
        .and_then(|target| ports.get(&target.address.port()))
        .cloned();
    state.alt_svc_ports = if ports.len() > 1 {
        ports
    } else {
        Default::default()
    };
    Ok(())
}

fn alt_svc_value(port: u16) -> anyhow::Result<http::HeaderValue> {
    hj_rewrite::constant_value(&format!("h3=\":{port}\"; ma=86400"))
        .ok_or_else(|| anyhow::anyhow!("invalid Alt-Svc value for port {port}"))
}

fn hard_config_change(
    old: &hj_core::config::ServerConfig,
    new: &hj_core::config::ServerConfig,
) -> Option<&'static str> {
    if listener_sig(old) != listener_sig(new) || old.quic_enable != new.quic_enable {
        return Some("listener address / TLS / PROXY-protocol binding changed");
    }
    if php_pool_sig(old) != php_pool_sig(new) {
        return Some("lsphp pool config changed");
    }
    None
}

/// Signature of the listener BINDINGS + TLS material (NOT the vhost map — routing
/// is rebuilt on reload). A change here means sockets/acceptor must be rebuilt.
fn listener_sig(c: &hj_core::config::ServerConfig) -> String {
    let mut s = String::new();
    for l in &c.listeners {
        s.push_str(&format!(
            "{}|{}|{}|{:?}|{}|{:?}|{:?}\n",
            l.name,
            l.address,
            l.secure,
            l.tls,
            l.proxy_protocol,
            l.proxy_protocol_peers,
            l.uds_path
        ));
    }
    s
}

/// Apply `--php-bin` override consistently across boot, SIGHUP reload, and `lsphp`.
fn apply_php_bin(cfg: &mut hj_core::config::ServerConfig, php_bin: Option<&std::path::Path>) {
    if let (Some(bin), Some(php)) = (php_bin, cfg.php_config.as_mut()) {
        php.command = bin.to_path_buf();
    }
}

/// Signature of the lsphp POOL-affecting config (the live pool is shared across
/// reloads and never restarted here, so a change to these needs a restart). The
/// `suffixes` are deliberately excluded — routing-only, and rebuilt on reload.
fn php_pool_sig(c: &hj_core::config::ServerConfig) -> String {
    match &c.php_config {
        None => String::from("none"),
        Some(p) => {
            // The registry retains the whole pool config, server credentials, and
            // LSAPI body cap across SIGHUP. Only suffix routing is rebuilt in the
            // swappable ServerState, so remove that one soft field from the clone.
            let mut retained = p.clone();
            retained.suffixes.clear();
            format!(
                "{:?}|{:?}|{}|{retained:?}",
                c.user, c.group, c.tuning.max_req_body_size
            )
        }
    }
}

/// (Tier 2) Would a PROXY-protocol-enabled listener with this bind address be
/// reachable by untrusted direct peers? Wildcard and public unicast binds warn;
/// loopback/private/link-local binds are the normal on-box LB topology and don't.
/// Unparseable hosts (hostnames) don't warn — nothing classifiable is claimed.
fn pp_bind_is_public(address: &str) -> bool {
    let host = address.rsplit_once(':').map_or(address, |(h, _)| h);
    let host = host.trim_start_matches('[').trim_end_matches(']');
    if host.is_empty() || host == "*" || host == "0.0.0.0" || host == "::" {
        return true;
    }
    match host.parse::<std::net::IpAddr>() {
        Ok(ip) => !match ip {
            std::net::IpAddr::V4(v4) => v4.is_loopback() || v4.is_private() || v4.is_link_local(),
            std::net::IpAddr::V6(v6) => {
                v6.is_loopback() || v6.is_unique_local() || v6.is_unicast_link_local()
            }
        },
        Err(_) => false,
    }
}

#[cfg(test)]
fn check(root: &std::path::Path, strict: bool) -> anyhow::Result<()> {
    run_check(
        root,
        strict,
        false,
        &[],
        migration::CheckFormat::Text,
        listener_plan::ListenerMode::Legacy,
    )
}

fn check_source(root: &std::path::Path) -> (bool, PathBuf) {
    let is_toml = root
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("toml"))
        || (!root.join("conf/httpd_config.xml").exists()
            && (root.join("httpjet.toml").is_file() || root.join("conf/httpjet.toml").is_file()));
    let config_source = if root
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("toml"))
    {
        root.to_path_buf()
    } else if is_toml {
        let root_toml = root.join("httpjet.toml");
        if root_toml.is_file() {
            root_toml
        } else {
            root.join("conf/httpjet.toml")
        }
    } else {
        root.join("conf/httpd_config.xml")
    };
    (is_toml, config_source)
}

fn check_diagnostics(
    root: &std::path::Path,
    config_source: PathBuf,
    cfg: &hj_config::ServerConfig,
    skipped: &[hj_config::SkippedVhost],
    mode: listener_plan::ListenerMode,
    diagnostics: &mut Vec<migration::Diagnostic>,
) -> u64 {
    let (warnings, errors, fingerprint) = topology_report(cfg, skipped, mode);
    let source = config_source;
    for explanation in warnings {
        let mut finding = migration::Diagnostic::error(&source, "topology_warning", explanation);
        finding.severity = "warning";
        diagnostics.push(finding);
    }
    for explanation in errors {
        diagnostics.push(migration::Diagnostic::error(
            &source,
            "topology_error",
            explanation,
        ));
    }
    if let Err(error) = hj_acl::AccessControl::from_security(&cfg.security) {
        diagnostics.push(migration::Diagnostic::error(
            &source,
            "access_control_rejected",
            error,
        ));
    }
    for explanation in lint_unsupported_features(cfg, root) {
        let mut finding = migration::Diagnostic::error(&source, "unsupported_setting", explanation);
        finding.severity = "warning";
        diagnostics.push(finding);
    }
    for nf in lint_native_middleware(cfg) {
        let mut finding = migration::Diagnostic::error(&source, nf.code, nf.message);
        finding.severity = nf.severity;
        diagnostics.push(finding);
    }
    if let Err(error) = state::validate_serving_config(&Arc::new(cfg.clone())) {
        diagnostics.push(migration::Diagnostic::error(
            &source,
            "serving_configuration_rejected",
            error,
        ));
    }
    for (name, declaration) in &cfg.vhosts {
        if let Some(vhost) = declaration.config.as_ref()
            && vhost.rewrite.enable
            && let Err(error) = hj_rewrite::RuleSet::parse_deferred(&vhost.rewrite.rules)
        {
            diagnostics.push(migration::Diagnostic::error(
                &declaration.config_file,
                "rewrite_configuration_rejected",
                format!("vhost {name}: {error}"),
            ));
        }
    }
    for (index, listener) in cfg
        .listeners
        .iter()
        .filter(|listener| listener.secure)
        .enumerate()
    {
        if let Err(error) = hj_tls::install_crypto_provider().and_then(|()| {
            hj_tls::PreparedListenerTls::prepare(cfg, listener, false, cfg.quic_enable, false)
        }) {
            let mut finding = migration::Diagnostic::error(
                &source,
                "listener_tls_rejected",
                format!("listener {}: {error:#}", listener.name),
            );
            if mode == listener_plan::ListenerMode::Legacy && index > 0 {
                finding.severity = "warning";
            }
            diagnostics.push(finding);
        }
    }
    fingerprint
}

fn run_check(
    root: &std::path::Path,
    strict: bool,
    recursive: bool,
    additional_roots: &[PathBuf],
    format: migration::CheckFormat,
    mode: listener_plan::ListenerMode,
) -> anyhow::Result<()> {
    let (is_toml, config_source) = check_source(root);
    let (cfg, skipped) = match hj_config::load_report(root) {
        Ok(loaded) => loaded,
        Err(error) => {
            let mut finding = migration::Diagnostic::error(
                &config_source,
                "configuration_rejected",
                error.to_string(),
            );
            if let hj_config::ConfigError::InvalidValue {
                path, directive, ..
            } = &error
            {
                finding.file = path.clone();
                finding.directive = (*directive).to_owned();
                if matches!(*directive, "autoIndex" | "autoIndexURI") {
                    finding.code = "xml_autoindex_rejected";
                }
            }
            if matches!(format, migration::CheckFormat::Json) {
                println!(
                    "{}",
                    serde_json::json!({"version": 1, "ok": false, "diagnostics": [finding]})
                );
            } else if finding.code == "xml_autoindex_rejected" {
                println!(
                    "  lint ERROR: {} [{}] {}: {}",
                    finding.file.display(),
                    finding.code,
                    finding.directive,
                    finding.explanation
                );
            }
            return Err(error.into());
        }
    };
    let mut diagnostics = if is_toml {
        Vec::new()
    } else {
        migration::collect(root, &cfg, recursive, additional_roots)
    };
    if matches!(format, migration::CheckFormat::Json) {
        let fingerprint =
            check_diagnostics(root, config_source, &cfg, &skipped, mode, &mut diagnostics);
        let ok = diagnostics
            .iter()
            .all(|finding| finding.severity != "error");
        println!(
            "{}",
            serde_json::json!({"version": 1, "ok": ok, "root": cfg.server_root,
            "listener_mode": mode.as_str(),
            "access_file_coverage": if recursive { "recursive" } else { "document_roots" },
            "vhost_map_fingerprint": format!("fnv1a64:{fingerprint:016x}"),
            "diagnostics": diagnostics})
        );
        if strict && !ok {
            anyhow::bail!("strict configuration check failed");
        }
        return Ok(());
    }
    for finding in &diagnostics {
        println!(
            "  lint {}: {}:{} [{}] {} {}: {}",
            finding.severity.to_ascii_uppercase(),
            finding.file.display(),
            finding.line,
            finding.code,
            finding.directive,
            finding.action,
            finding.explanation
        );
    }
    check_text(root, strict, cfg, skipped, mode)?;
    if strict
        && diagnostics
            .iter()
            .any(|finding| finding.severity == "error")
    {
        anyhow::bail!("strict compatibility check failed");
    }
    Ok(())
}

fn check_text(
    root: &std::path::Path,
    strict: bool,
    cfg: hj_config::ServerConfig,
    skipped: Vec<hj_config::SkippedVhost>,
    mode: listener_plan::ListenerMode,
) -> anyhow::Result<()> {
    let cfg = Arc::new(cfg);
    hj_acl::AccessControl::from_security(&cfg.security).map_err(anyhow::Error::msg)?;
    // Serving refuses a vhost whose inline rules do not parse (#754/#755), so the
    // deploy-time `check --strict` must fail on them too.
    for (name, decl) in &cfg.vhosts {
        if let Some(vhost) = &decl.config
            && vhost.rewrite.enable
            && !vhost.rewrite.rules.trim().is_empty()
        {
            hj_rewrite::RuleSet::parse_deferred(&vhost.rewrite.rules).map_err(|e| {
                anyhow::anyhow!("vhost {name}: inline rewrite rules do not parse: {e}")
            })?;
        }
    }
    println!("httpjet config check — root: {}", cfg.server_root.display());
    println!("  server name : {}", cfg.server_name);
    println!("  run as      : {}:{}", cfg.user, cfg.group);
    println!("  QUIC enabled: {}", cfg.quic_enable);
    if let Some(hp) = cfg.health_path.as_deref() {
        println!("  health path : {hp}");
    }
    if let Some(json) = cfg.access_log_json {
        println!("  access log  : {}", if json { "json" } else { "clf" });
    }
    println!(
        "  tuning      : maxConn={} keepAlive={:?} maxBody={}MiB",
        cfg.tuning.max_connections,
        cfg.tuning.keep_alive_timeout,
        cfg.tuning.max_req_body_size / (1024 * 1024)
    );
    println!(
        "  per-IP throttle: {}",
        if cfg.tuning.per_ip_rate == 0 {
            "disabled".to_string()
        } else {
            format!(
                "{} req / {}s per client IP",
                cfg.tuning.per_ip_rate,
                cfg.tuning.per_ip_rate_window.as_secs()
            )
        }
    );

    // Geo rules are validated exactly as boot and SIGHUP reload validate them: a
    // missing/unreadable db or an unknown label refuses to serve, so the deploy
    // gate must refuse too (#839).
    crate::state::build_geo_rules(&cfg).map_err(anyhow::Error::msg)?;

    // (#593) POST page caching is not implemented in the cache glue; the
    // knob must not be silently inert.
    if cfg.cache.enable_post_cache {
        println!(
            "  lint WARN : enablePostCache is on but POST responses are never cached by httpjet — the setting is INERT"
        );
    }

    // (Tier 2) The syslog access-log sink is env-configured; surface it so `check`
    // shows where access lines are being shipped.
    if let Ok(t) = std::env::var("HTTPJET_SYSLOG_TARGET")
        && !t.is_empty()
    {
        println!("  syslog sink : {t}");
    }

    println!("  listeners ({}):", cfg.listeners.len());
    for l in &cfg.listeners {
        let tls = match &l.tls {
            Some(t) => {
                // XML alone never starts responder traffic; runtime requires an
                // explicit endpoint and an OCSP-enabled build. Do not imply active.
                let stapling = if t.enable_stapling {
                    "requested(requires --features ocsp and --ocsp-responder)"
                } else {
                    "off"
                };
                format!(
                    " TLS[clientVerify={} stapling={} ca={}]",
                    t.client_verify,
                    stapling,
                    t.ca_cert_file
                        .as_ref()
                        .map(|p| p.display().to_string())
                        .unwrap_or_default()
                )
            }
            None => String::new(),
        };
        println!(
            "    - {} @ {} ({} maps){}{}",
            l.name,
            l.address,
            l.vhost_map.len(),
            tls,
            if l.proxy_protocol {
                " proxyProtocol"
            } else {
                ""
            }
        );
        // (Tier 2) TLS-over-UDS is unsupported (no SNI/ALPN on AF_UNIX).
        if l.uds_path.is_some() && (l.secure || l.tls.is_some()) {
            println!(
                "  lint WARN : listener '{}' combines a unix: address with TLS — TLS-over-UDS is unsupported and the TLS half will not serve",
                l.name
            );
        }
        if l.uds_path.is_some() {
            println!(
                "  lint WARN : listener '{}' is unix: — every peer appears as loopback, so the loopback-gated /__hj_cache_purge and /__hj_cache_ready endpoints and the mTLS loopback exemption are open to any process that can connect; the socket file's mode is the boundary",
                l.name
            );
        }
        // (Tier 2) The PROXY header overrides the client address, so a pp-enabled
        // listener is safe only when its direct peers are the trusted LB.
        if l.proxy_protocol && pp_bind_is_public(&l.address) {
            println!(
                "  lint WARN : proxyProtocol on listener '{}' binds a wildcard/public address ({}); only proxyProtocolPeers may assert client identity; restrict direct reachability to those trusted load balancers",
                l.name, l.address
            );
        }
    }

    println!("  ext processors ({}):", cfg.ext_processors.len());
    for e in &cfg.ext_processors {
        let kind = match e.kind {
            ExtKind::Proxy => "proxy",
            ExtKind::Lsapi => "lsapi",
            ExtKind::FastCgi => "fastcgi",
        };
        println!("    - {} [{}] -> {:?}", e.name, kind, e.address);
    }

    if let Some(php) = &cfg.php_config {
        println!(
            "  php         : {} suffixes={:?} detached={}",
            php.command.display(),
            php.suffixes,
            php.detached_mode
        );
    }

    let loaded = cfg.vhosts.values().filter(|d| d.config.is_some()).count();
    println!("  vhosts ({}, {} files loaded):", cfg.vhosts.len(), loaded);
    for name in &cfg.vhost_order {
        let Some(decl) = cfg.vhosts.get(name) else {
            continue;
        };
        let docroot = decl
            .config
            .as_ref()
            .map(|c| c.doc_root.display().to_string())
            .unwrap_or_else(|| "<not loaded>".into());
        println!("    - {:<28} -> {}", name, docroot);
        for line in vhost_status_lines(name, decl, &skipped) {
            println!("{line}");
        }
        let mut docroot_htaccess = None;
        if let Some(c) = decl.config.as_ref()
            && c.overrides_enabled(c.rewrite.auto_load_htaccess)
            && let Ok(text) =
                std::fs::read_to_string(c.doc_root.join(c.access_file_name_or_default()))
        {
            println!("      fast_memo: {}", describe_memo_eligibility(&text));
            docroot_htaccess = Some(text);
        }
        if let Some(c) = decl.config.as_ref() {
            println!(
                "      page_cache: {}",
                describe_page_cache_keying(c, docroot_htaccess.as_deref())
            );
            if let Some(mw) = describe_native_middleware(c) {
                println!("      middleware: {mw}");
            }
        }
    }

    let unsupported = lint_unsupported_features(&cfg, root);
    for w in &unsupported {
        println!("  lint WARN : {w}");
    }
    let mw_findings = lint_native_middleware(&cfg);
    let mut mw_errors = 0usize;
    for f in &mw_findings {
        if f.severity == "error" {
            mw_errors += 1;
            println!("  lint ERROR: [{}] {}", f.code, f.message);
        } else {
            println!("  lint WARN : [{}] {}", f.code, f.message);
        }
    }

    println!("  listener mode: {}", mode.as_str());
    let topology = lint_topology_with_mode(&cfg, &skipped, strict, mode);
    // Serve refuses these configs at ServerState::new; the gate must too (#884).
    state::validate_serving_config(&cfg).map_err(anyhow::Error::msg)?;
    lint_listener_tls_with_mode(&cfg, strict, mode)?;
    if strict && mw_errors > 0 {
        anyhow::bail!("strict check failed: {mw_errors} native middleware error(s)");
    }
    topology
}

struct NativeMiddlewareFinding {
    severity: &'static str,
    code: &'static str,
    message: String,
}

fn lint_native_middleware(cfg: &hj_config::ServerConfig) -> Vec<NativeMiddlewareFinding> {
    let mut out = Vec::new();
    for name in &cfg.vhost_order {
        let Some(decl) = cfg.vhosts.get(name) else {
            continue;
        };
        let Some(vh) = decl.config.as_ref() else {
            continue;
        };
        let is_bcrypt = |hash: &str| {
            ["$2a$", "$2b$", "$2y$"]
                .iter()
                .any(|scheme| hash.starts_with(scheme))
        };
        for ba in &vh.basic_auth {
            if let Some(ref p) = ba.htpasswd_file {
                match std::fs::File::open(p).and_then(hj_rewrite::auth::read_htpasswd) {
                    Err(e) => out.push(NativeMiddlewareFinding {
                        severity: "error",
                        code: "basic_auth_htpasswd_unreadable",
                        message: format!(
                            "vhost {name}: basic_auth ({}) htpasswd_file '{}' is unreadable: {e}",
                            ba.path_prefix,
                            p.display()
                        ),
                    }),
                    Ok(entries) => {
                        let refused = entries.iter().filter(|e| !is_bcrypt(&e.hash)).count();
                        if refused > 0 {
                            out.push(NativeMiddlewareFinding {
                                severity: "warning",
                                code: "basic_auth_non_bcrypt_hash",
                                message: format!(
                                    "vhost {name}: basic_auth ({}) htpasswd_file '{}': {refused} of {} users have no bcrypt hash; their logins will fail (create them with htpasswd -B)",
                                    ba.path_prefix,
                                    p.display(),
                                    entries.len()
                                ),
                            });
                        }
                    }
                }
            }
            for (user, hash) in &ba.users {
                if !is_bcrypt(hash) {
                    out.push(NativeMiddlewareFinding {
                        severity: "warning",
                        code: "basic_auth_non_bcrypt_hash",
                        message: format!(
                            "vhost {name}: basic_auth ({}) user '{user}' does not look like a bcrypt hash ($2a$/$2b$/$2y$); login will fail",
                            ba.path_prefix
                        ),
                    });
                }
            }
        }
        for jwt in &vh.jwt_auth {
            if jwt.issuer.is_none() && jwt.audience.is_none() {
                out.push(NativeMiddlewareFinding {
                    severity: "warning",
                    code: "jwt_auth_unscoped",
                    message: format!(
                        "vhost {name}: jwt_auth ({}) checks neither issuer nor audience — any token signed by its keys is accepted, including one a shared identity provider issued for another application; set audience (and issuer)",
                        jwt.path_prefix
                    ),
                });
            }
        }
        for cors in &vh.cors {
            if cors.allow_origins.is_empty() {
                out.push(NativeMiddlewareFinding {
                    severity: "warning",
                    code: "cors_empty_origins",
                    message: format!(
                        "vhost {name}: cors ({}) has empty allow_origins — rule is inert",
                        cors.path_prefix
                    ),
                });
            }
        }
        if vh.doc_root.is_dir() {
            if let Some(ref spa) = vh.spa_fallback {
                let target = vh.doc_root.join(spa.trim_start_matches('/'));
                if !target.is_file() {
                    out.push(NativeMiddlewareFinding {
                        severity: "warning",
                        code: "native_mw_missing_page",
                        message: format!(
                            "vhost {name}: spa_fallback '{spa}' does not exist under doc_root '{}'",
                            vh.doc_root.display()
                        ),
                    });
                }
            }
            for (code, page) in &vh.error_pages {
                let target = vh.doc_root.join(page.trim_start_matches('/'));
                if !target.is_file() {
                    out.push(NativeMiddlewareFinding {
                        severity: "warning",
                        code: "native_mw_missing_page",
                        message: format!(
                            "vhost {name}: error_pages[{code}] '{page}' does not exist under doc_root '{}'",
                            vh.doc_root.display()
                        ),
                    });
                }
            }
        }
    }
    out
}

fn describe_native_middleware(vh: &hj_config::VHostConfig) -> Option<String> {
    if !vh.has_native_middleware() {
        return None;
    }
    let mut parts = Vec::new();
    if vh.force_https {
        parts.push("force_https".to_string());
    }
    if let Some(ref spa) = vh.spa_fallback {
        parts.push(format!("spa={spa}"));
    }
    if !vh.redirects.is_empty() {
        parts.push(format!("redirects={}", vh.redirects.len()));
    }
    if !vh.strip_prefix_routes.is_empty() {
        parts.push(format!("strip_prefix={}", vh.strip_prefix_routes.len()));
    }
    if !vh.cors.is_empty() {
        parts.push(format!("cors={}", vh.cors.len()));
    }
    if !vh.basic_auth.is_empty() {
        parts.push(format!("basic_auth={}", vh.basic_auth.len()));
    }
    if !vh.forward_auth.is_empty() {
        parts.push(format!("forward_auth={}", vh.forward_auth.len()));
    }
    if !vh.jwt_auth.is_empty() {
        parts.push(format!("jwt_auth={}", vh.jwt_auth.len()));
    }
    if !vh.route_rate_limits.is_empty() {
        parts.push(format!("rate_limits={}", vh.route_rate_limits.len()));
    }
    if !vh.route_headers.is_empty() {
        parts.push(format!("route_headers={}", vh.route_headers.len()));
    }
    if !vh.error_pages.is_empty() {
        parts.push(format!("error_pages={}", vh.error_pages.len()));
    }
    if vh.autoindex {
        parts.push("autoindex".to_string());
    }
    Some(parts.join(", "))
}

/// `check`'s load/disable status lines for one vhost. scripts/deploy-lscache.sh
/// greps the `DISABLED-VHOST:` lines (#1011).
fn vhost_status_lines(
    name: &str,
    decl: &hj_config::VHostDecl,
    skipped: &[hj_config::SkippedVhost],
) -> Vec<String> {
    let mut lines = Vec::new();
    if let Some(skip) = skipped.iter().find(|s| s.name == name) {
        lines.push(format!("      not loaded: {}", skip.error));
    }
    if decl.config.as_ref().is_some_and(|c| c.disabled) {
        lines.push(
            "      disabled: every request answers 403 (enabled=0 or suspendedVhosts)".into(),
        );
        lines.push(format!("DISABLED-VHOST: {name}"));
    }
    lines
}

/// Load each secure listener's TLS material (default cert/key, SNI certs, client
/// verifier) exactly as serve does — file reads only, never a bind (#884). Serve loads
/// the FIRST secure listener; a failure there refuses to boot, so it is an error
/// under --strict. Later secure listeners are not served, so theirs only warn.
fn lint_listener_tls_with_mode(
    cfg: &hj_config::ServerConfig,
    strict: bool,
    mode: listener_plan::ListenerMode,
) -> anyhow::Result<()> {
    let mut failures = 0usize;
    for (index, listener) in cfg.listeners.iter().filter(|l| l.secure).enumerate() {
        let prepared = hj_tls::install_crypto_provider().and_then(|()| {
            hj_tls::PreparedListenerTls::prepare(cfg, listener, false, cfg.quic_enable, false)
        });
        let Err(error) = prepared else {
            continue;
        };
        if strict && (mode == listener_plan::ListenerMode::Xml || index == 0) {
            failures += 1;
            println!(
                "  lint ERROR: listener '{}' TLS does not load: {error:#}",
                listener.name
            );
        } else {
            println!(
                "  lint WARN : listener '{}' TLS does not load: {error:#}",
                listener.name
            );
        }
    }
    if failures > 0 {
        anyhow::bail!("strict lint failed: secure listener TLS material does not load");
    }
    Ok(())
}

/// One tag of a LiteSpeed XML file; comments, declarations and processing
/// instructions are skipped. LiteSpeed matches element names case-insensitively
/// (OLS `XmlNode`), so lints compare `name` with `eq_ignore_ascii_case`.
struct XmlTag<'a> {
    start: usize,
    name: &'a str,
    closing: bool,
    empty: bool,
    /// Byte offset just past the tag's `>`.
    end: usize,
}

fn xml_tags(text: &str) -> impl Iterator<Item = XmlTag<'_>> {
    let mut pos = 0;
    std::iter::from_fn(move || {
        loop {
            let open = pos + text.get(pos..)?.find('<')?;
            let after = text.get(open + 1..)?;
            if let Some(comment) = after.strip_prefix("!--") {
                pos = open + 4 + comment.find("-->")? + 3;
                continue;
            }
            if let Some(cdata) = after.strip_prefix("![CDATA[") {
                pos = open + 9 + cdata.find("]]>")? + 3;
                continue;
            }
            let gt = open + 1 + after.find('>')?;
            pos = gt + 1;
            let inner = text.get(open + 1..gt)?;
            if inner.starts_with(['!', '?']) {
                continue;
            }
            let (closing, inner) = match inner.strip_prefix('/') {
                Some(rest) => (true, rest),
                None => (false, inner),
            };
            let name = inner
                .split(|c: char| c.is_ascii_whitespace() || c == '/')
                .next()
                .unwrap_or_default();
            if !name.is_empty() {
                return Some(XmlTag {
                    start: open,
                    name,
                    closing,
                    empty: !closing && inner.ends_with('/'),
                    end: pos,
                });
            }
        }
    })
}

/// Text content of the first `<tag>` element in `text`.
fn first_element_text<'a>(text: &'a str, tag: &str) -> Option<&'a str> {
    let open =
        xml_tags(text).find(|t| !t.closing && !t.empty && t.name.eq_ignore_ascii_case(tag))?;
    let rest = text.get(open.end..)?;
    rest.get(..rest.find('<')?)
}

/// Children of the server's first `<security><CGIRLimit>`: httpjet runs no CGI daemon
/// and, like OLS's local workers, gives lsphp none of these limits (#1037), so every
/// child is ignored.
fn ignored_cgi_rlimit_children(text: &str) -> Vec<&str> {
    let mut open: Vec<&str> = Vec::new();
    let mut block: Option<usize> = None;
    let mut ignored: Vec<&str> = Vec::new();
    for tag in xml_tags(text) {
        if tag.closing {
            open.pop();
            if block == Some(open.len()) {
                break;
            }
            continue;
        }
        if let Some(depth) = block {
            if open.len() == depth + 1
                && !ignored
                    .iter()
                    .any(|seen| seen.eq_ignore_ascii_case(tag.name))
            {
                ignored.push(tag.name);
            }
        } else if tag.name.eq_ignore_ascii_case("CGIRLimit")
            && open
                .last()
                .is_some_and(|parent| parent.eq_ignore_ascii_case("security"))
        {
            if tag.empty {
                break;
            }
            block = Some(open.len());
        }
        if !tag.empty {
            open.push(tag.name);
        }
    }
    ignored
}

/// (audit 2026-08-30) Surface config that httpjet parses but does not implement, or
/// accepts without effect: the worst failure mode of a drop-in replacement is a
/// directive that reports success and does nothing. Warnings only (never strict
/// failures) — the config is the operator's, the feature gap is ours to own.
fn lint_unsupported_features(cfg: &hj_config::ServerConfig, root: &std::path::Path) -> Vec<String> {
    let mut warnings = Vec::new();

    // LiteSpeed server-level elements with no httpjet implementation. Scanned in the
    // raw XML because the deserializer (deliberately) ignores unknown elements.
    let mut texts: Vec<(String, String)> = Vec::new();
    let server_xml = root.join("conf/httpd_config.xml");
    if let Ok(t) = std::fs::read_to_string(&server_xml) {
        let file = server_xml.display().to_string();
        let ignored = ignored_cgi_rlimit_children(&t);
        if !ignored.is_empty() {
            let inherited = ignored.iter().any(|name| {
                [
                    "memSoftLimit",
                    "memHardLimit",
                    "procSoftLimit",
                    "procHardLimit",
                ]
                .iter()
                .any(|limit| limit.eq_ignore_ascii_case(name))
            });
            warnings.push(format!(
                "element <CGIRLimit> in {file} is not implemented: httpjet runs no CGI daemon and lsphp workers take only the external app's own limits; {} ignored{}",
                ignored
                    .iter()
                    .map(|name| format!("<{name}>"))
                    .collect::<Vec<_>>()
                    .join(", "),
                if inherited {
                    " (LiteSpeed also uses its memory/process limits as the default for external apps that set none)"
                } else {
                    ""
                }
            ));
        }
        texts.push((file, t));
    }
    for decl in cfg.vhosts.values() {
        if let Ok(t) = std::fs::read_to_string(&decl.config_file) {
            texts.push((decl.config_file.display().to_string(), t));
        }
    }
    // Spelled as LiteSpeed's admin definitions (DTblDef.php) name them.
    const UNIMPLEMENTED: &[&str] = &[
        "lsrecaptcha",
        "censorshipControl",
        "requiredPermissionMask",
        "restrictedPermissionMask",
        "restrictedScriptPermissionMask",
        "restrictedDirPermissionMask",
    ];
    for (file, text) in &texts {
        for tag in ["connTimeout", "keepAliveTimeout"] {
            let Some(raw) = first_element_text(text, tag).map(str::trim) else {
                continue;
            };
            if raw.parse::<u64>().is_ok_and(|v| !(1..=10_000).contains(&v)) {
                warnings.push(format!(
                    "<{tag}>{raw}</{tag}> in {file} is outside LiteSpeed's range [1, 10000]; httpjet uses its default instead"
                ));
            }
        }
        for tag in UNIMPLEMENTED {
            if xml_tags(text).any(|t| !t.closing && t.name.eq_ignore_ascii_case(tag)) {
                warnings.push(format!(
                    "element <{tag}> in {file} is not implemented by httpjet — it is ignored (e.g. reCAPTCHA/censorship protection is NOT active)"
                ));
            }
        }
    }

    for e in &cfg.ext_processors {
        if e.instances > 1 {
            warnings.push(format!(
                "extProcessor {} requests instances={} but httpjet always uses a single fixed upstream — no load balancing or failover (requests never reach instances 2..N)",
                e.name, e.instances
            ));
        }
        if e.resp_buffer {
            warnings.push(format!(
                "extProcessor {} sets respBuffer but httpjet always streams proxy responses — the directive has no effect",
                e.name
            ));
        }
    }

    for (name, decl) in &cfg.vhosts {
        let Some(config) = decl.config.as_ref() else {
            continue;
        };
        for ctx in &config.contexts {
            if ctx.kind == hj_config::ContextKind::Cgi {
                warnings.push(format!(
                    "vhost {name}: CGI context {} is not implemented — requests there are not executed as CGI",
                    ctx.uri
                ));
            }
        }

        if config.rewrite.enable
            && let Ok(rules) = hj_rewrite::RuleSet::parse_deferred(&config.rewrite.rules)
        {
            for subst in rules.substituted_proxy_authorities() {
                warnings.push(substituted_proxy_warning(
                    name,
                    "inline rewrite rules",
                    subst,
                ));
            }
        }

        // Lint parsed auth groups: comments are not directives and sibling
        // metadata is not guaranteed to match the same resource.
        let htaccess = config.doc_root.join(config.access_file_name_or_default());
        if config.overrides_enabled(config.rewrite.auto_load_htaccess)
            && let Ok(text) = std::fs::read_to_string(&htaccess)
        {
            match hj_rewrite::Htaccess::parse_deferred(&text) {
                Ok(ht) => {
                    // (#603) The page cache folds a UA *class* into its key only for
                    // classifiable RewriteCond reads (under --rewrite-ua-classify); any
                    // other User-Agent read yields UA-conditional responses it caches
                    // without a UA dimension.
                    let unclassifiable_ua = ht.memo.vary_headers.iter().any(|v| v == "user-agent")
                        || (ht.rules.reads_user_agent() && !ht.rules.ua_classify_eligible());
                    if unclassifiable_ua {
                        warnings.push(format!(
                            "vhost {name}: {} reads User-Agent in a way the page cache cannot classify; UA-conditional responses (Header ... env=, [E=]) would be cached without a UA dimension",
                            htaccess.display()
                        ));
                    }
                    for subst in ht.rules.substituted_proxy_authorities() {
                        warnings.push(substituted_proxy_warning(
                            name,
                            &htaccess.display().to_string(),
                            subst,
                        ));
                    }
                    for lineno in ht.auth_warnings() {
                        warnings.push(format!(
                        "vhost {name}: {}:{lineno} authentication configuration may be incomplete or unsupported; unresolved matching resources fail closed (403)",
                        htaccess.display()
                    ));
                    }
                    for user_file in ht.auth_user_files() {
                        if let Err(hj_rewrite::auth::AuthFileError::OutsideAllowedRoots {
                            ..
                        }) = hj_rewrite::auth::open_user_file(user_file, &config.doc_root, &[])
                        {
                            warnings.push(format!(
                                "vhost {name}: {} AuthUserFile {} is outside the docroot; requests answer 500 unless --auth-user-file-roots allows it",
                                htaccess.display(),
                                user_file.display()
                            ));
                        }
                    }
                }
                Err(err) => warnings.push(format!(
                    "vhost {name}: {} could not be parsed; access fails closed: {err}",
                    htaccess.display()
                )),
            }
        }
    }

    warnings
}

/// A `[P]` rule whose upstream host comes from a substitution is an open proxy by
/// construction; the pipeline withholds Cookie/Authorization from it.
fn substituted_proxy_warning(vhost: &str, source: &str, subst: &str) -> String {
    format!(
        "vhost {vhost}: {source} [P] target {subst} takes its scheme/host from a substitution; the request can choose the upstream, so Cookie and Authorization are not forwarded to it (use a literal upstream host)"
    )
}

/// One-line `fast_memo` verdict for a docroot `.htaccess` (the on-core static
/// memo stores only under a chain every file of which is `MemoClass`-eligible):
/// what it varies on, or the first blocking directive and its line.
/// (#857) Whether the vhost's inline rules and docroot `.htaccess` keep its
/// responses shareable by the page cache (a deeper `.htaccess` is judged per
/// request). An unkeyed read bypasses the cache for every request it governs.
fn describe_page_cache_keying(c: &hj_core::config::VHostConfig, htaccess: Option<&str>) -> String {
    if c.rewrite.enable
        && !c.rewrite.rules.trim().is_empty()
        && let Ok(rs) = hj_rewrite::RuleSet::parse_deferred(&c.rewrite.rules)
        && !rs.page_cache_keyed()
        && let Some(var) = rs.page_cache_unkeyed.as_deref()
    {
        return format!("bypass — inline rewrite reads %{{{var}}}");
    }
    let Some(text) = htaccess else {
        return "keyed".to_string();
    };
    match hj_rewrite::Htaccess::parse_deferred(text) {
        Ok(h) => match h.page_cache_unkeyed_reason() {
            Some(reason) => format!("bypass — {reason}"),
            None => "keyed".to_string(),
        },
        Err(e) => format!("bypass — .htaccess parse error: {e}"),
    }
}

fn describe_memo_eligibility(text: &str) -> String {
    let h = match hj_rewrite::Htaccess::parse_deferred(text) {
        Ok(h) => h,
        Err(e) => return format!("ineligible — .htaccess parse error: {e}"),
    };
    if !h.memo.eligible {
        return match h.memo.blockers.first() {
            Some((0, reason)) => format!("ineligible — {reason} (rewrite ruleset)"),
            Some((line, reason)) => format!("ineligible — {reason} at line {line}"),
            None => "ineligible".to_string(),
        };
    }
    let mut vary = h.memo.vary_headers.clone();
    if h.rules
        .cache_key_vars
        .contains(&hj_rewrite::CacheKeyVar::UserAgent)
    {
        vary.push(
            if h.rules.ua_classify_eligible() {
                "ua-class"
            } else {
                "user-agent"
            }
            .to_string(),
        );
    }
    if vary.is_empty() {
        "eligible".to_string()
    } else {
        format!("eligible [vary: {}]", vary.join(", "))
    }
}

/// Vhosts that are mapped on a listener (exact or wildcard) but whose per-vhost config file did NOT
/// load (config == None) — each would 404 every request to its host. Config-load tolerates a bad
/// per-vhost file with a warn+continue, so this is the seam where that becomes visible. Shared by
/// [`lint_topology`] (deploy gate) and the SIGHUP reload guard.
fn mapped_unloaded_vhosts(cfg: &hj_config::ServerConfig) -> Vec<&str> {
    let all_mapped: std::collections::HashSet<&str> = cfg
        .listeners
        .iter()
        .flat_map(|l| l.vhost_map.iter())
        .map(|m| m.vhost.as_str())
        .collect();
    let mut out: Vec<&str> = cfg
        .vhost_order
        .iter()
        .filter(|name| {
            all_mapped.contains(name.as_str())
                && cfg
                    .vhosts
                    .get(name.as_str())
                    .is_none_or(|v| v.config.is_none())
        })
        .map(|s| s.as_str())
        .collect();
    // A map naming a vhost absent from virtualHostList routes nowhere (Router::resolve
    // yields None, a bare 404) — the same outage as an unloaded file (#885).
    let mut undeclared: Vec<&str> = all_mapped
        .into_iter()
        .filter(|name| !cfg.vhosts.contains_key(*name))
        .collect();
    undeclared.sort_unstable();
    out.extend(undeclared);
    out
}

/// For a SIGHUP hot-reload: the mapped vhosts the new config would newly break (config file fails
/// to load) that the current config still serves fine — i.e. a regression that would silently 404
/// a live host. `None` = no regression (a host already broken before the reload doesn't block it).
fn reload_would_brick_vhosts(
    cur: &hj_config::ServerConfig,
    new: &hj_config::ServerConfig,
) -> Option<String> {
    let cur_unloaded: std::collections::HashSet<&str> =
        mapped_unloaded_vhosts(cur).into_iter().collect();
    let regressed: Vec<&str> = mapped_unloaded_vhosts(new)
        .into_iter()
        .filter(|v| !cur_unloaded.contains(v))
        .collect();
    (!regressed.is_empty()).then(|| regressed.join(", "))
}

/// How long startup waits for [`prewarm_access_files`] before serving without it.
const ACCESS_FILE_PREWARM_BUDGET: std::time::Duration = std::time::Duration::from_secs(3);

/// Parse every vhost's docroot access file before the first connection is accepted.
/// The requests that arrive right after a (re)start then find it cached instead of
/// each waiting on the parse. The rewrite prefilters are built in the background.
async fn prewarm_access_files(state: &Arc<ServerState>) {
    let mut files: Vec<(std::path::PathBuf, String)> = Vec::new();
    for decl in state.server.vhosts.values() {
        let Some(config) = decl.config.as_ref() else {
            continue;
        };
        if !config.overrides_enabled(config.rewrite.auto_load_htaccess) {
            continue;
        }
        let file = (
            config.doc_root.clone(),
            config.access_file_name_or_default().to_owned(),
        );
        if !files.contains(&file) {
            files.push(file);
        }
    }
    if files.is_empty() {
        hj_rewrite::settle_prefilter_builds(memtrim::lower_background_thread_priority);
        return;
    }
    let started = std::time::Instant::now();
    let cache = state.rewrite_cache.clone();
    let warmed = tokio::task::spawn_blocking(move || {
        let mut parsed = Vec::new();
        for (dir, name) in &files {
            if let Some(ht) = cache.get_or_load_named(dir, name) {
                parsed.push(ht);
            }
        }
        // Build docroot dense DFA prefilters before accepting connections so
        // `hj-prefilter` never contends with live serving cores right after boot.
        // Each load also queued its file for that thread, which may hold some of
        // them: wait for it, and only then lower its priority for later builds.
        for ht in &parsed {
            ht.build_prefilter();
        }
        hj_rewrite::settle_prefilter_builds(memtrim::lower_background_thread_priority);
        parsed.len()
    });
    match tokio::time::timeout(ACCESS_FILE_PREWARM_BUDGET, warmed).await {
        Ok(Ok(files)) => tracing::info!(
            files,
            elapsed_ms = started.elapsed().as_millis() as u64,
            "docroot access files parsed before serving"
        ),
        Ok(Err(error)) => tracing::warn!(%error, "docroot access file pre-warm failed"),
        Err(_) => tracing::warn!(
            budget_secs = ACCESS_FILE_PREWARM_BUDGET.as_secs(),
            "docroot access file pre-warm is still running; serving starts without it"
        ),
    }
}

/// Vhost/listener topology lints + a local topology fingerprint. Every shape
/// here is a generalization of a real foreign-host leak; the test names use reserved domains.
/// a missing `www.` mapping falling to the `*` catch-all.
fn topology_report(
    cfg: &hj_config::ServerConfig,
    skipped: &[hj_config::SkippedVhost],
    mode: listener_plan::ListenerMode,
) -> (Vec<String>, Vec<String>, u64) {
    let mut warnings: Vec<String> = Vec::new();
    let mut errors: Vec<String> = Vec::new();

    // Canonicalized listener -> sorted (domain -> vhost) table. Feeds both the
    // www-symmetry lint and the diagnostic fingerprint, so it represents exactly
    // what is routable on this node. Wildcards participate.
    let mut table: Vec<String> = Vec::new();
    for l in &cfg.listeners {
        let mut maps: Vec<(String, &str)> = l
            .vhost_map
            .iter()
            .flat_map(|m| {
                m.domains
                    .iter()
                    .map(move |d| (d.to_ascii_lowercase(), m.vhost.as_str()))
            })
            .collect();
        maps.sort();
        for (domain, vhost) in &maps {
            table.push(format!("{}\t{}\t{}", l.name, domain, vhost));
        }
        let exact: std::collections::HashSet<&str> = maps
            .iter()
            .filter(|(d, _)| d != "*")
            .map(|(d, _)| d.as_str())
            .collect();
        // www-symmetry: an apex mapped without its `www.` twin is the exact shape
        // of the regression (www.publisher.example → `*` → foreign vhost).
        for (domain, vhost) in &maps {
            if domain == "*" || domain.starts_with("www.") {
                continue;
            }
            // Only apexes (one dot) — `news.forum.example` has no conventional www twin.
            if domain.matches('.').count() == 1 {
                let www = format!("www.{domain}");
                if !exact.contains(www.as_str()) {
                    warnings.push(format!(
                        "listener {}: apex '{}' (vhost {}) has no '{}' mapping — that host falls to the catch-all",
                        l.name, domain, vhost, www
                    ));
                }
            }
        }
    }

    // A declared vhost with no exact domain on any listener is reachable only via
    // `*` (or not at all) — flag it so an accidental mapping deletion is loud.
    let mapped: std::collections::HashSet<&str> = cfg
        .listeners
        .iter()
        .flat_map(|l| l.vhost_map.iter())
        .filter(|m| m.domains.iter().any(|d| d != "*"))
        .map(|m| m.vhost.as_str())
        .collect();
    for name in &cfg.vhost_order {
        if !mapped.contains(name.as_str()) {
            warnings.push(format!(
                "vhost '{name}' has no exact vhostMap domain on any listener"
            ));
        }
    }

    // `serve` starts one plain and one TLS listener: the first of each kind, the plain
    // role falling back to the first listener (`TcpLaunchPolicy::plan`). The lints above
    // read every listener, so a host mapped only on a later one looked routable while
    // it actually fell to the served listener's catch-all or a 404.
    if mode == listener_plan::ListenerMode::Legacy {
        let served_plain = cfg
            .listeners
            .iter()
            .position(|l| !l.secure)
            .or((!cfg.listeners.is_empty()).then_some(0));
        let served_secure = cfg.listeners.iter().position(|l| l.secure);
        let pairs = |l: &hj_config::Listener| -> std::collections::BTreeSet<(String, String)> {
            l.vhost_map
                .iter()
                .flat_map(|m| {
                    m.domains
                        .iter()
                        .map(move |d| (d.to_ascii_lowercase(), m.vhost.clone()))
                })
                .collect()
        };
        for (index, l) in cfg.listeners.iter().enumerate() {
            if Some(index) == served_plain || Some(index) == served_secure || l.uds_path.is_some() {
                continue;
            }
            let served = if l.secure {
                served_secure
            } else {
                served_plain
            };
            let served_pairs = served
                .and_then(|i| cfg.listeners.get(i))
                .map(pairs)
                .unwrap_or_default();
            let unserved: Vec<String> = pairs(l)
                .difference(&served_pairs)
                .map(|(domain, vhost)| format!("{domain} -> {vhost}"))
                .collect();
            if unserved.is_empty() {
                warnings.push(format!(
                "listener '{}' ({}) is never started: only the first plain and the first TLS listener are served",
                l.name, l.address
            ));
            } else {
                errors.push(format!(
                "listener '{}' ({}) is never started, so its mappings are not routed as written: {}",
                l.name,
                l.address,
                unserved.join(", ")
            ));
            }
        }
    } else {
        let policy = listener_plan::TcpLaunchPolicy {
            mode,
            http: SocketAddr::from(([127, 0, 0, 1], 8080)),
            https: None,
        };
        if let Err(error) = policy.plan(cfg).and_then(|plan| plan.with_uds(None)) {
            errors.push(error.to_string());
        }
    }
    // The router keys routes by listener name, so a second listener of the same name
    // replaces the first one's routes while TLS still comes from the first.
    let mut listener_names = std::collections::HashSet::new();
    for l in &cfg.listeners {
        if !listener_names.insert(l.name.as_str()) {
            errors.push(format!(
                "listener name '{}' is declared more than once",
                l.name
            ));
        }
    }

    // OLS mapDomainList normalizations the router applies (#940): a configured port is ignored,
    // and a domain a second vhost also claims (directly or via its `www.` form) keeps the first.
    for l in &cfg.listeners {
        warnings.extend(l.domain_routes().warnings);
    }

    // A non-"*" wildcard vhostMap domain (e.g. "*.example.com") is stored as a LITERAL exact key
    // the router never matches (httpjet has no glob matcher, unlike OLS) — those hosts silently fall
    // to the "*" default vhost. Warn (not error: it degrades to the catch-all, not an invariant
    // break). Mirrors the parse-time tracing::warn, but visible in the println-based `check` output.
    for l in &cfg.listeners {
        for m in &l.vhost_map {
            for d in m
                .domains
                .iter()
                .filter(|d| hj_config::is_unsupported_wildcard_domain(d))
            {
                warnings.push(format!(
                    "listener {}: vhostMap domain '{}' (vhost {}) uses an unsupported wildcard pattern; use '*.example.com' or '*'",
                    l.name, d, m.vhost
                ));
            }
        }
    }

    // Two vhosts sharing a docroot breaks the isolation invariant every path-keyed
    // cache (static cache, statcache, htaccess cache) relies on — hard error.
    let mut by_docroot: std::collections::BTreeMap<String, Vec<&str>> = Default::default();
    for name in &cfg.vhost_order {
        if let Some(c) = cfg.vhosts.get(name).and_then(|v| v.config.as_ref()) {
            by_docroot
                .entry(c.doc_root.display().to_string())
                .or_default()
                .push(name);
        }
    }
    for (docroot, vhosts) in &by_docroot {
        if vhosts.len() > 1 {
            errors.push(format!(
                "docroot '{}' is shared by vhosts {:?}",
                docroot, vhosts
            ));
        }
    }

    // A vhost that is MAPPED on a listener but whose per-vhost config file failed to load is
    // reachable by routing yet answers 503 to EVERY request — a per-host outage (a bad reload,
    // a partial deploy/rsync, or a permission change). Hard error so `check --strict` and the
    // deploy gate catch the broken file before traffic does.
    let mapped_unloaded = mapped_unloaded_vhosts(cfg);
    let skip_reason = |name: &str| {
        skipped
            .iter()
            .find(|s| s.name == name)
            .map(|s| format!(" ({})", s.error))
            .unwrap_or_default()
    };
    for &name in &mapped_unloaded {
        if cfg.vhosts.contains_key(name) {
            errors.push(format!(
                "vhost '{name}' is mapped on a listener but its per-vhost config file did not load{} — every request to it answers 503",
                skip_reason(name)
            ));
        } else {
            errors.push(format!(
                "vhostMap names vhost '{name}', which is not declared in virtualHostList — every request to its domains would 404"
            ));
        }
    }

    // Serve skips a vhost without a document root, as OLS does (#1010); until then it
    // refused the whole load, so the gate still refuses one even when unmapped.
    for skip in skipped {
        if matches!(skip.error, hj_config::ConfigError::MissingDirective { .. })
            && !mapped_unloaded.contains(&skip.name.as_str())
        {
            errors.push(format!(
                "vhost '{}' did not load: {}",
                skip.name, skip.error
            ));
        }
    }

    // (audit 2026-08-30) Same class, one step later in the chain: a LOADED vhost whose
    // docroot is missing (typo'd path, un-rsynced tree, deleted directory) passes every
    // other check and then 404s everything. `check` runs on the box that serves, so an
    // existence probe is meaningful here. Hard error under --strict for exactly the
    // mapped-and-loaded vhosts the deploy gate cares about.
    for (name, decl) in &cfg.vhosts {
        let Some(config) = decl.config.as_ref() else {
            continue;
        };
        let dr = &config.doc_root;
        match std::fs::metadata(dr) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                errors.push(format!(
                    "vhost '{name}' docroot {} does not exist — every request to it would 404",
                    dr.display()
                ));
            }
            Ok(m) if !m.is_dir() => {
                errors.push(format!(
                    "vhost '{name}' docroot {} is not a directory",
                    dr.display()
                ));
            }
            _ => {}
        }
    }

    if let Err(error) = state::validate_proxy_contexts(cfg) {
        errors.push(error);
    }
    warnings.extend(state::conflicting_log_files(cfg));

    table.sort();
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for line in &table {
        for &b in line.as_bytes() {
            h ^= b as u64;
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
        h ^= 0x0a;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    (warnings, errors, h)
}

#[cfg(test)]
fn lint_topology(
    cfg: &hj_config::ServerConfig,
    skipped: &[hj_config::SkippedVhost],
    strict: bool,
) -> anyhow::Result<()> {
    lint_topology_with_mode(cfg, skipped, strict, listener_plan::ListenerMode::Legacy)
}

fn lint_topology_with_mode(
    cfg: &hj_config::ServerConfig,
    skipped: &[hj_config::SkippedVhost],
    strict: bool,
    mode: listener_plan::ListenerMode,
) -> anyhow::Result<()> {
    let (warnings, errors, fingerprint) = topology_report(cfg, skipped, mode);
    println!("  vhost-map-fingerprint: fnv1a64:{fingerprint:016x}");
    for warning in &warnings {
        println!("  lint WARN : {warning}");
    }
    for error in &errors {
        println!("  lint ERROR: {error}");
    }
    if strict && !errors.is_empty() {
        anyhow::bail!(
            "strict lint failed: {} error(s), {} warning(s)",
            errors.len(),
            warnings.len()
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn final_writer_wait_is_bounded_by_the_remaining_stop_window() {
        use std::time::Duration;
        assert_eq!(writer_drain_budget(Duration::ZERO), Duration::from_secs(2));
        assert_eq!(
            writer_drain_budget(Duration::from_millis(18500)),
            Duration::from_millis(500)
        );
        assert_eq!(writer_drain_budget(Duration::from_secs(21)), Duration::ZERO);
    }

    #[tokio::test]
    async fn shutdown_flushes_the_main_log_even_on_php_drain_failure() {
        use std::io::Read;
        use tracing_subscriber::prelude::*;
        for failed in [false, true] {
            let dir = std::env::temp_dir()
                .join(format!("hj-shutdown-log-{}-{failed}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            let logger = hj_log::ErrorLogger::spawn(dir.join("server.log"), 64, 0, true);
            let subscriber =
                tracing_subscriber::registry().with(hj_log::ErrorLogLayer::new(logger.clone()));
            let _keep = tracing::subscriber::set_default(subscriber);
            tracing::warn!(padding = %"x".repeat(128),"final warning before exit");
            let drain = if failed {
                Err(std::io::Error::other("fixture-drain-error"))
            } else {
                Ok(())
            };
            let result = finish_error_log(
                logger,
                drain,
                writer_drain_budget(std::time::Duration::ZERO),
            )
            .await;
            assert_eq!(result.is_err(), failed);
            let mut archive = false;
            let mut text = String::new();
            for entry in std::fs::read_dir(&dir).unwrap() {
                let path = entry.unwrap().path();
                if path.extension().is_some_and(|ext| ext == "gz") {
                    archive = true;
                    flate2::read::GzDecoder::new(std::fs::File::open(path).unwrap())
                        .read_to_string(&mut text)
                        .unwrap();
                } else {
                    text.push_str(&std::fs::read_to_string(path).unwrap());
                }
            }
            assert!(archive);
            assert_eq!(text.matches("final warning before exit").count(), 1);
            assert_eq!(
                text.matches("fixture-drain-error").count(),
                usize::from(failed)
            );
            std::fs::remove_dir_all(dir).unwrap();
        }
    }

    /// (#857) prod-safety: on the live host, every vhost's inline rules and
    /// docroot `.htaccess` stay page-cache keyed, so the unkeyed-input bypass
    /// never withdraws a live site from the cache.
    #[test]
    fn live_vhosts_stay_page_cache_keyed() {
        let root = std::path::Path::new("/usr/local/lsws");
        if !root.join("conf/httpd_config.xml").is_file() {
            return;
        }
        let cfg = hj_config::load(root).expect("the live config must load");
        let mut checked = 0;
        for (name, decl) in &cfg.vhosts {
            let Some(c) = decl.config.as_ref() else {
                continue;
            };
            let htaccess = c
                .overrides_enabled(c.rewrite.auto_load_htaccess)
                .then(|| std::fs::read_to_string(c.doc_root.join(c.access_file_name_or_default())))
                .and_then(Result::ok);
            assert_eq!(
                describe_page_cache_keying(c, htaccess.as_deref()),
                "keyed",
                "vhost {name}"
            );
            checked += 1;
        }
        assert!(checked > 0);
        if let Ok(text) = std::fs::read_to_string("/web/public_html/.htaccess") {
            let h = hj_rewrite::Htaccess::parse(&text).unwrap();
            assert!(h.page_cache_keyed(), "{:?}", h.page_cache_unkeyed_reason());
        }
    }

    #[test]
    fn page_cache_keying_reports_the_first_unkeyed_read() {
        let mut c = hj_core::config::VHostConfig::default();
        assert_eq!(
            describe_page_cache_keying(&c, Some("SetEnvIf Remote_Addr ^1 A=1\n")),
            "bypass — set_env_if_remote at line 1"
        );
        assert_eq!(
            describe_page_cache_keying(&c, Some("SetEnvIf Origin ^a A=1\n")),
            "keyed"
        );
        c.rewrite.enable = true;
        c.rewrite.rules = "RewriteCond %{SERVER_PORT} ^8080$\nRewriteRule ^ /x [L]".into();
        assert_eq!(
            describe_page_cache_keying(&c, None),
            "bypass — inline rewrite reads %{SERVER_PORT}"
        );
    }

    #[test]
    fn sigusr2_toggle_keeps_non_httpjet_targets() {
        use std::sync::{Arc, Mutex};
        use tracing_subscriber::prelude::*;

        struct Capture(Arc<Mutex<Vec<String>>>);
        impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Capture {
            fn on_event(
                &self,
                event: &tracing::Event<'_>,
                _: tracing_subscriber::layer::Context<'_, S>,
            ) {
                self.0
                    .lock()
                    .unwrap()
                    .push(event.metadata().target().to_string());
            }
        }

        for boot in ["info", "httpjet=info,hj_pagecache=warn"] {
            let seen = Arc::new(Mutex::new(Vec::new()));
            let (filter, handle) =
                tracing_subscriber::reload::Layer::new(tracing_subscriber::EnvFilter::new(boot));
            let subscriber = tracing_subscriber::registry()
                .with(filter)
                .with(Capture(seen.clone()));
            tracing::subscriber::with_default(subscriber, || {
                let mut debug_on = false;
                for round in 0..2 {
                    debug_on = !debug_on;
                    handle
                        .reload(tracing_subscriber::EnvFilter::new(sigusr2_directive(
                            boot, debug_on,
                        )))
                        .unwrap();
                    seen.lock().unwrap().clear();
                    tracing::error!(target: "hj_pagecache", "e");
                    tracing::debug!(target: "httpjet", "d");
                    tracing::debug!(target: "httpjet::pipeline", "d");
                    let got = seen.lock().unwrap().clone();
                    assert!(
                        got.iter().any(|t| t == "hj_pagecache"),
                        "boot={boot} round={round}: hj_pagecache error dropped ({got:?})"
                    );
                    let debug_seen = got.iter().filter(|t| t.starts_with("httpjet")).count();
                    assert_eq!(debug_seen, if debug_on { 2 } else { 0 }, "boot={boot}");
                }
            });
        }
        assert_eq!(
            sigusr2_directive("httpjet=info,hj_pagecache=warn", true),
            "hj_pagecache=warn,httpjet=debug"
        );
        assert_eq!(sigusr2_directive("info", true), "info,httpjet=debug");
    }

    #[test]
    fn opt_in_status_accepts_only_redirect_and_gone_codes() {
        assert_eq!(
            parse_opt_in_status("404, 410,303").unwrap(),
            vec![404, 410, 303]
        );
        assert!(parse_opt_in_status("").unwrap().is_empty());
        for bad in ["500", "302", "200", "abc"] {
            assert!(parse_opt_in_status(bad).is_err(), "{bad} must be rejected");
        }
    }

    #[test]
    fn vary_default_pairs_reject_malformed_entries() {
        assert_eq!(
            parse_vary_defaults("xf_style_id=50").unwrap(),
            vec![("xf_style_id".to_string(), "50".to_string())]
        );
        assert!(parse_vary_defaults("").unwrap().is_empty());
        for bad in ["xf_style_id", "=50", "xf_style_id=", "a=1,,b=2"] {
            assert!(parse_vary_defaults(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn dict_levels_parse_and_reject_typos() {
        let levels = parse_dict_levels(" MoonTimeNow.com=3 , windowsforum.com=12 ").unwrap();
        assert_eq!(levels.get("moontimenow.com"), Some(&3));
        assert_eq!(levels.get("windowsforum.com"), Some(&12));
        assert!(parse_dict_levels("").unwrap().is_empty());
        for bad in [
            "moontimenow.com",
            "moontimenow.com=fast",
            "moontimenow.com=0",
            "=3",
            "a=20",
        ] {
            assert!(parse_dict_levels(bad).is_err(), "{bad} must be rejected");
        }
    }

    fn parsed_ktls_mode(args: &[&str]) -> uring::ktls_policy::KtlsMode {
        let cli = Cli::try_parse_from(["httpjet", "serve"].into_iter().chain(args.iter().copied()))
            .expect("serve CLI should parse");
        let Some(Command::Serve(args)) = cli.command else {
            panic!("expected serve command");
        };
        args.ktls
    }

    #[test]
    fn ring_and_response_memo_default_on_and_stay_selectable() {
        let serve = |args: &[&str]| {
            let cli =
                Cli::try_parse_from(["httpjet", "serve"].into_iter().chain(args.iter().copied()))
                    .expect("serve CLI should parse");
            let Some(Command::Serve(args)) = cli.command else {
                panic!("expected serve command");
            };
            args
        };
        let default = serve(&[]);
        assert_eq!(default.uring_ring, "coop");
        assert!(!default.page_cache.no_response_memo);
        let legacy = serve(&["--uring-ring", "legacy"]);
        assert_eq!(legacy.uring_ring, "legacy");
        assert!(!legacy.page_cache.no_response_memo);
        assert!(
            serve(&["--no-page-cache-response-memo"])
                .page_cache
                .no_response_memo
        );
    }

    #[test]
    fn h3_cli_defaults_to_auto_without_udp_tuning_and_accepts_legacy() {
        use uring::h3::{GsoSegments, H3EngineMode, SendBatch};

        let auto_defaults = match std::env::consts::ARCH {
            "x86_64" => (GsoSegments::FortyEight, SendBatch::Sixteen),
            "aarch64" => (GsoSegments::ThirtyTwo, SendBatch::Four),
            _ => (GsoSegments::Ten, SendBatch::One),
        };
        for (flags, expected_mode, expected_udp) in [
            (None, None, auto_defaults),
            (
                Some("--h3-engine=legacy"),
                Some(H3EngineMode::Legacy),
                (GsoSegments::Ten, SendBatch::One),
            ),
        ] {
            let cli = Cli::try_parse_from(["httpjet", "serve"].into_iter().chain(flags)).unwrap();
            let Some(Command::Serve(args)) = cli.command else {
                panic!("expected serve command");
            };
            assert_eq!(args.h3_engine, expected_mode);
            assert_eq!(
                args.h3_engine.unwrap_or_default(),
                expected_mode.unwrap_or(H3EngineMode::Auto),
            );
            assert_eq!(
                h3_udp_settings(args.h3_engine, args.h3_gso_segments, args.h3_send_batch),
                expected_udp,
            );
        }
    }

    #[test]
    fn ktls_cli_defaults_auto_and_accepts_explicit_policy() {
        use uring::ktls_policy::KtlsMode;

        assert_eq!(parsed_ktls_mode(&[]), KtlsMode::Auto);
        assert_eq!(parsed_ktls_mode(&["--ktls=auto"]), KtlsMode::Auto);
        assert_eq!(parsed_ktls_mode(&["--ktls=on"]), KtlsMode::On);
        assert_eq!(parsed_ktls_mode(&["--ktls=off"]), KtlsMode::Off);
        assert_eq!(parsed_ktls_mode(&["--ktls"]), KtlsMode::On);
        assert!(Cli::try_parse_from(["httpjet", "serve", "--ktls=invalid"]).is_err());
    }

    #[cfg(feature = "acme")]
    #[test]
    fn an_order_can_be_recovered_for_an_enrolled_vhost() {
        let base = ["httpjet", "serve", "--acme-reconcile-order"];
        let enrolled = ["a=https://ca/1", "--acme-vhosts=a", "--acme-accept-terms"];
        assert!(Cli::try_parse_from(base.into_iter().chain(enrolled)).is_ok());
        let manifest = ["https://ca/1", "--acme-sites=/sites.json"];
        assert!(Cli::try_parse_from(base.into_iter().chain(manifest)).is_err());
    }

    #[test]
    fn admin_write_cli_requires_explicit_auth_and_roots() {
        let base = ["httpjet", "serve"];
        assert!(Cli::try_parse_from(base).is_ok());
        for args in [
            vec!["--admin-write-addr", "127.0.0.1:9092"],
            vec!["--admin-token-file", "/token"],
            vec!["--admin-resource-root", "/content"],
            vec![
                "--admin-write-addr",
                "0.0.0.0:9092",
                "--admin-token-file",
                "/token",
                "--admin-resource-root",
                "/content",
            ],
        ] {
            assert!(Cli::try_parse_from(base.into_iter().chain(args)).is_err());
        }
        assert!(
            Cli::try_parse_from(base.into_iter().chain([
                "--admin-write-addr",
                "127.0.0.1:9092",
                "--admin-token-file",
                "/token",
                "--admin-resource-root",
                "/content",
                "--admin-resource-root",
                "/resources",
            ]))
            .is_ok()
        );
    }

    #[test]
    fn pp_bind_classifier_warns_only_on_public_reachable_binds() {
        // Wildcard / any-address binds are reachable by untrusted direct peers.
        for a in ["*:80", "0.0.0.0:443", "[::]:80", "[::]:443"] {
            assert!(pp_bind_is_public(a), "{a} must warn");
        }
        // Public unicast warns; loopback/private/link-local are the on-box LB topology.
        assert!(pp_bind_is_public("203.0.113.7:80"));
        for a in [
            "127.0.0.1:8080",
            "10.0.0.3:443",
            "192.168.1.10:80",
            "169.254.1.2:80",
            "[::1]:443",
            "[fd00::3]:443",
        ] {
            assert!(!pp_bind_is_public(a), "{a} must not warn");
        }
        // A hostname bind claims nothing classifiable — no warning.
        assert!(!pp_bind_is_public("origin.example.com:443"));
    }

    /// Regression (#605): `check` surfaces a connection timeout LiteSpeed would reject.
    #[test]
    fn out_of_range_connection_timeouts_are_linted() {
        let dir = std::env::temp_dir().join(format!(
            "hj-lint-timeouts-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(dir.join("conf")).unwrap();
        std::fs::write(
            dir.join("conf/httpd_config.xml"),
            b"<httpServerConfig><tuning><connTimeout>0</connTimeout>\
              <keepAliveTimeout>5</keepAliveTimeout></tuning></httpServerConfig>",
        )
        .unwrap();
        let cfg = hj_config::ServerConfig {
            server_root: dir.clone(),
            ..Default::default()
        };
        let warnings = lint_unsupported_features(&cfg, &dir);
        assert!(
            warnings
                .iter()
                .any(|w| w.contains("<connTimeout>0</connTimeout>")),
            "{warnings:?}"
        );
        assert!(
            !warnings.iter().any(|w| w.contains("keepAliveTimeout")),
            "an in-range value is not linted: {warnings:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// #1032: the lints match element names as LiteSpeed does (case-insensitively,
    /// never inside comments), and `<CGIRLimit>` reports every child it carries, CPU
    /// limits included: none of them reaches lsphp (#1037).
    #[test]
    fn unsupported_element_lints_match_litespeed_names() {
        let dir = std::env::temp_dir().join(format!(
            "hj-lint-names-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(dir.join("conf")).unwrap();
        let lint = |xml: &str| {
            std::fs::write(dir.join("conf/httpd_config.xml"), xml).unwrap();
            lint_unsupported_features(&hj_config::ServerConfig::default(), &dir)
        };

        let warnings = lint(
            "<httpServerConfig>\
               <!-- <censorshipControl> is only mentioned here -->\
               <tuning><ConnTimeout>99999</ConnTimeout></tuning>\
               <security>\
                 <fileAccessControl>\
                   <RestrictedScriptPermissionMask>000</RestrictedScriptPermissionMask>\
                 </fileAccessControl>\
                 <cgirlimit>\
                   <CPUSoftLimit>300</CPUSoftLimit><maxCGIInstances>100</maxCGIInstances>\
                   <procSoftLimit>1400</procSoftLimit><cgroups/>\
                 </cgirlimit>\
                 <censorshipRuleSet><enabled>0</enabled></censorshipRuleSet>\
               </security>\
               <LSRecaptcha><enabled>0</enabled></LSRecaptcha>\
             </httpServerConfig>",
        );
        let has = |needle: &str| warnings.iter().any(|w| w.contains(needle));
        assert!(
            has("<CGIRLimit> in")
                && has(
                    "<CPUSoftLimit>, <maxCGIInstances>, <procSoftLimit>, <cgroups> ignored (LiteSpeed also"
                ),
            "{warnings:?}"
        );
        assert!(!has("<enabled>"), "{warnings:?}");
        let cpu_only = lint(
            "<httpServerConfig><security><CGIRLimit>\
               <CPUSoftLimit>300</CPUSoftLimit><CPUHardLimit>600</CPUHardLimit>\
             </CGIRLimit></security></httpServerConfig>",
        );
        assert!(
            cpu_only
                .iter()
                .any(|w| w.contains("<CPUSoftLimit>, <CPUHardLimit> ignored")),
            "CPU-only limits are inert, so they are reported: {cpu_only:?}"
        );
        assert!(has("element <lsrecaptcha> in"), "{warnings:?}");
        assert!(
            has("element <restrictedScriptPermissionMask> in"),
            "{warnings:?}"
        );
        assert!(has("<connTimeout>99999</connTimeout>"), "{warnings:?}");
        assert!(
            !has("censorshipControl"),
            "a comment is not an element: {warnings:?}"
        );

        for quiet in [
            "<httpServerConfig><security><CGIRLimit/><censorshipControl>\
               <enableCensorship>0</enableCensorship></censorshipControl></security>\
             </httpServerConfig>",
            "<httpServerConfig><CGIRLimit><minUID>11</minUID></CGIRLimit></httpServerConfig>",
        ] {
            let warnings = lint(quiet);
            assert!(
                !warnings.iter().any(|w| w.contains("CGIRLimit")),
                "{quiet}: {warnings:?}"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unsupported_feature_and_missing_docroot_lints() {
        let dir = std::env::temp_dir().join(format!(
            "hj-lint-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(dir.join("conf")).unwrap();

        // Server XML carrying an unimplemented LiteSpeed element.
        std::fs::write(
            dir.join("conf/httpd_config.xml"),
            b"<server><lsrecaptcha><siteKey>k</siteKey></lsrecaptcha></server>",
        )
        .unwrap();

        // One vhost: docroot deliberately missing; a CGI context; a config file with
        // instances>1 + respBuffer on its ext processor... (ext processors live on the
        // server config below).
        let vhost_xml = dir.join("conf/vhost.xml");
        std::fs::write(&vhost_xml, b"<vhost></vhost>").unwrap();

        let mut cfg = hj_config::ServerConfig {
            server_root: dir.clone(),
            ..Default::default()
        };
        let mut vhost = hj_config::VHostConfig::default();
        vhost.doc_root = dir.join("missing-docroot");
        vhost.contexts = vec![hj_config::Context {
            kind: hj_config::ContextKind::Cgi,
            uri: "/cgi-bin/".into(),
            location: None,
            handler: None,
            enabled: true,
            allow_browse: true,
            extra_headers: Vec::new(),
            inherit_extra_headers: true,
            add_default_charset: None,
            charset: None,
            cache_policy: None,
            bandwidth_limit: 0,
            max_body_override: None,
            timeout_override: None,
            sub_filter: None,
        }];
        cfg.vhosts.insert(
            "t.example".into(),
            hj_config::VHostDecl {
                name: "t.example".into(),
                vh_root: dir.clone(),
                config_file: vhost_xml,
                allow_symbol_link: None,
                restrained: false,
                enable_script: true,
                config: Some(Arc::new(vhost)),
            },
        );

        let warnings = lint_unsupported_features(&cfg, &dir);
        assert!(
            warnings
                .iter()
                .any(|w| w.contains("<lsrecaptcha>") && w.contains("not implemented")),
            "lsrecaptcha must be surfaced: {warnings:?}"
        );
        assert!(
            warnings
                .iter()
                .any(|w| w.contains("CGI context /cgi-bin/ is not implemented")),
            "cgi context must be surfaced: {warnings:?}"
        );
        drop(cfg);

        // lint_topology (strict): the missing docroot is a hard error.
        let mut cfg2 = hj_config::ServerConfig {
            server_root: dir.clone(),
            ..Default::default()
        };
        let mut vhost2 = hj_config::VHostConfig::default();
        vhost2.doc_root = dir.join("missing-docroot");
        cfg2.vhosts.insert(
            "t.example".into(),
            hj_config::VHostDecl {
                name: "t.example".into(),
                vh_root: dir.clone(),
                config_file: dir.join("conf/vhost.xml"),
                allow_symbol_link: None,
                restrained: false,
                enable_script: true,
                config: Some(Arc::new(vhost2)),
            },
        );
        assert!(
            lint_topology(&cfg2, &[], true).is_err(),
            "a missing docroot must fail the strict deploy gate"
        );
        assert!(
            lint_topology(&cfg2, &[], false).is_ok(),
            "non-strict check keeps it a printed warning"
        );

        let _ = std::fs::remove_dir_all(dir);
    }

    fn topology_config(dir: &std::path::Path, mapped: &str) -> hj_config::ServerConfig {
        let mut cfg = hj_config::ServerConfig {
            server_root: dir.to_path_buf(),
            ..Default::default()
        };
        let mut vhost = hj_config::VHostConfig::default();
        vhost.doc_root = dir.to_path_buf();
        cfg.vhosts.insert(
            "real".into(),
            hj_config::VHostDecl {
                name: "real".into(),
                vh_root: dir.to_path_buf(),
                config_file: dir.join("vhost.xml"),
                allow_symbol_link: None,
                restrained: false,
                enable_script: true,
                config: Some(Arc::new(vhost)),
            },
        );
        cfg.vhost_order.push("real".into());
        cfg.listeners.push(hj_config::Listener {
            name: "Default".into(),
            secure: false,
            address: "127.0.0.1:1".into(),
            vhost_map: vec![hj_config::VhostMap {
                vhost: mapped.into(),
                domains: vec!["example.com".into(), "www.example.com".into()],
            }],
            tls: None,
            uds_path: None,
            proxy_protocol: false,
            proxy_protocol_peers: vec![],
        });
        cfg
    }

    /// (#1199) Only the first plain and the first TLS listener are served. A later
    /// listener that maps something the served one does not is a strict error; one
    /// that repeats it is only noted; a repeated listener name is always an error.
    #[test]
    fn listeners_serve_never_starts_fail_the_strict_check() {
        let dir = std::env::temp_dir().join(format!("hj-extra-listener-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let base = topology_config(&dir, "real");
        let extra = |name: &str, secure: bool, domain: &str| hj_config::Listener {
            name: name.into(),
            secure,
            address: "127.0.0.1:2".into(),
            vhost_map: vec![hj_config::VhostMap {
                vhost: "real".into(),
                domains: vec![domain.into()],
            }],
            tls: None,
            uds_path: None,
            proxy_protocol: false,
            proxy_protocol_peers: vec![],
        };

        // The first TLS listener is served; so is the first plain one.
        let mut served = base.clone();
        served.listeners.push(extra("TLS", true, "example.com"));
        assert!(lint_topology(&served, &[], true).is_ok());

        // A second plain listener with a host of its own: never routed as written.
        let mut unrouted = base.clone();
        unrouted
            .listeners
            .push(extra("Second", false, "new.example.com"));
        assert!(lint_topology(&unrouted, &[], true).is_err());
        assert!(lint_topology(&unrouted, &[], false).is_ok());

        // A twin that only repeats the served listener's mapping changes no routing.
        let mut twin = base.clone();
        twin.listeners.push(extra("Twin", false, "example.com"));
        assert!(lint_topology(&twin, &[], true).is_ok());

        let mut duplicate = base.clone();
        duplicate
            .listeners
            .push(extra("Default", true, "example.com"));
        assert!(lint_topology(&duplicate, &[], true).is_err());
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Regression (#885): a vhostMap naming an undeclared vhost is a hard check
    /// error and blocks a SIGHUP / admin-write swap like an unloaded vhost file.
    #[test]
    fn vhost_map_naming_an_undeclared_vhost_is_an_error() {
        let dir = std::env::temp_dir().join(format!("hj-undeclared-map-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let good = topology_config(&dir, "real");
        let bad = topology_config(&dir, "renamed");
        assert!(mapped_unloaded_vhosts(&good).is_empty());
        assert_eq!(mapped_unloaded_vhosts(&bad), vec!["renamed"]);
        assert!(lint_topology(&good, &[], true).is_ok());
        assert!(lint_topology(&bad, &[], true).is_err());
        assert_eq!(
            reload_would_brick_vhosts(&good, &bad).as_deref(),
            Some("renamed")
        );
        assert!(reload_would_brick_vhosts(&bad, &bad).is_none());
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Regression (#1010): serve skips a vhost file without `<docRoot>`, but
    /// `check --strict` still refuses it, mapped or not; plain `check` passes.
    #[test]
    fn strict_check_refuses_a_vhost_without_doc_root() {
        let stub = "<virtualHostConfig></virtualHostConfig>";
        let root = crate::pipeline::e2e::write_stub_vhost_root("check-stub", stub);
        assert!(check(&root, false).is_ok());
        let err = check(&root, true).expect_err("strict refuses the stub vhost");
        assert!(err.to_string().contains("strict lint failed"), "{err:#}");
        let (cfg, skipped) = hj_config::load_report(&root).unwrap();
        assert_eq!(mapped_unloaded_vhosts(&cfg), vec!["stub"]);
        assert!(lint_topology(&cfg, &skipped, true).is_err());
        let lines = vhost_status_lines("stub", &cfg.vhosts["stub"], &skipped);
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(
            lines[0].contains("not loaded: missing <docRoot>"),
            "{lines:?}"
        );

        // Unmapped, it is unreachable but still a vhost that never loads.
        let mut unmapped = cfg.clone();
        for l in &mut unmapped.listeners {
            l.vhost_map.retain(|m| m.vhost != "stub");
        }
        assert!(mapped_unloaded_vhosts(&unmapped).is_empty());
        assert!(lint_topology(&unmapped, &skipped, true).is_err());
        assert!(lint_topology(&unmapped, &skipped, false).is_ok());
        assert!(lint_topology(&unmapped, &[], true).is_ok());
        let _ = std::fs::remove_dir_all(root);
    }

    /// Regression (#1011): `check` names each disabled vhost on a greppable line;
    /// a disabled vhost alone does not fail `check --strict` (the deploy gate does).
    #[test]
    fn check_reports_disabled_vhosts_on_a_greppable_line() {
        let root = crate::pipeline::e2e::write_stub_vhost_root(
            "check-disabled",
            "<virtualHostConfig><docRoot>$VH_ROOT</docRoot><enabled>0</enabled></virtualHostConfig>",
        );
        let (cfg, skipped) = hj_config::load_report(&root).unwrap();
        assert!(skipped.is_empty());
        let lines = vhost_status_lines("stub", &cfg.vhosts["stub"], &skipped);
        assert!(
            lines.iter().any(|l| l == "DISABLED-VHOST: stub"),
            "{lines:?}"
        );
        assert!(vhost_status_lines("good", &cfg.vhosts["good"], &skipped).is_empty());
        assert!(check(&root, true).is_ok());
        let _ = std::fs::remove_dir_all(root);
    }

    /// Regression (#884): a secure listener whose default cert/key serve cannot load
    /// fails `check --strict`.
    #[test]
    fn strict_check_loads_the_secure_listener_certificate() {
        let dir = std::env::temp_dir().join(format!("hj-check-tls-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut cfg = topology_config(&dir, "real");
        cfg.listeners.push(hj_config::Listener {
            name: "TLS".into(),
            secure: true,
            address: "127.0.0.1:2".into(),
            vhost_map: Vec::new(),
            tls: Some(hj_config::ListenerTls {
                key_file: dir.join("missing.key"),
                cert_file: dir.join("missing.crt"),
                cert_chain: false,
                ca_cert_file: None,
                client_verify: 0,
                verify_depth: 0,
                enable_stapling: false,
                crl_file: None,
            }),
            uds_path: None,
            proxy_protocol: false,
            proxy_protocol_peers: vec![],
        });
        assert!(lint_listener_tls_with_mode(&cfg, true, listener_plan::ListenerMode::Xml).is_err());
        assert!(
            lint_listener_tls_with_mode(&cfg, false, listener_plan::ListenerMode::Xml).is_ok(),
            "non-strict warns"
        );
        cfg.listeners[1].tls = None;
        assert!(
            lint_listener_tls_with_mode(&cfg, true, listener_plan::ListenerMode::Xml).is_err(),
            "no TLS block"
        );
        cfg.listeners.pop();
        assert!(
            lint_listener_tls_with_mode(&cfg, true, listener_plan::ListenerMode::Xml).is_ok(),
            "no secure listener"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn lsphp_default_state_paths_derive_from_the_pool_socket() {
        let socket = PathBuf::from("/tmp/php8-httpjet-test.sock");
        assert_eq!(
            lsphp_sibling_path(&socket, "generation"),
            PathBuf::from("/tmp/php8-httpjet-test.sock.generation")
        );
        assert_eq!(
            lsphp_sibling_path(&socket, "control"),
            PathBuf::from("/tmp/php8-httpjet-test.sock.control")
        );
    }

    #[test]
    fn systemd_notify_sends_to_filesystem_socket() {
        // Unix socket paths have a small, fixed sun_path buffer.
        let path = std::env::temp_dir().join(format!("hj-notify-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let receiver = std::os::unix::net::UnixDatagram::bind(&path).unwrap();
        receiver
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();

        send_systemd_notify(path.as_os_str(), "READY=1\nSTATUS=test").unwrap();
        let mut message = [0u8; 64];
        let received = receiver.recv(&mut message).unwrap();
        assert_eq!(&message[..received], b"READY=1\nSTATUS=test");
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn a_changed_purge_scope_is_reported_once_and_then_remembered() {
        let root = std::env::temp_dir().join(format!("hj-purge-scope-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let marker = root.join(".vhost-scoped-tags");
        let _ = std::fs::remove_file(&marker);
        assert!(
            !purge_scope_changed(&root, false),
            "unscoped is the starting form"
        );
        assert!(
            purge_scope_changed(&root, true),
            "turning isolation on clears once"
        );
        assert!(!purge_scope_changed(&root, true));
        assert!(
            purge_scope_changed(&root, false),
            "and turning it off clears once"
        );
        assert!(!purge_scope_changed(&root, false));
        assert!(std::fs::symlink_metadata(&marker).is_err());
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn page_cache_store_path_defaults_to_ram_only() {
        assert_eq!(resolve_page_cache_store_path(""), None);
        assert_eq!(resolve_page_cache_store_path("  "), None);
        assert_eq!(resolve_page_cache_store_path("none"), None);
        assert_eq!(
            resolve_page_cache_store_path("default"),
            Some(std::path::PathBuf::from("/dev/shm/jetcache"))
        );
        assert_eq!(
            resolve_page_cache_store_path("jetcache"),
            Some(std::path::PathBuf::from("/dev/shm/jetcache"))
        );
    }

    #[test]
    fn page_cache_store_path_cli_override_and_ram_rollback() {
        assert_eq!(
            resolve_page_cache_store_path("/dev/shm/custom"),
            Some(std::path::PathBuf::from("/dev/shm/custom"))
        );
        // The in-RAM-only rollback / kill-switch.
        assert_eq!(resolve_page_cache_store_path("none"), None);
        assert_eq!(resolve_page_cache_store_path("off"), None);
        assert_eq!(resolve_page_cache_store_path("ram"), None);
    }

    #[tokio::test]
    async fn control_socket_is_never_world_accessible() {
        use std::os::unix::fs::{FileTypeExt, PermissionsExt as _};
        let dir = std::env::temp_dir().join(format!("hj-control-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let path = dir.join("lsphp-control.sock");
        let (listener, guard) = bind_lsphp_control(&path).unwrap();
        let meta = std::fs::symlink_metadata(&path).unwrap();
        assert!(meta.file_type().is_socket());
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        let leftovers: Vec<_> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(
            leftovers,
            vec![std::ffi::OsString::from("lsphp-control.sock")]
        );
        let client = tokio::net::UnixStream::connect(&path);
        let (accepted, connected) = tokio::join!(listener.accept(), client);
        assert!(
            accepted.is_ok() && connected.is_ok(),
            "the renamed socket accepts"
        );
        drop(guard);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn lsphp_control_socket_dir_must_be_operator_owned() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = std::env::temp_dir().join(format!("hj-control-dir-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("lsphp-control.sock");

        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777)).unwrap();
        let refused = bind_lsphp_control(&path).map(drop).unwrap_err();
        assert_eq!(refused.kind(), std::io::ErrorKind::PermissionDenied);
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0, "{refused}");

        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        if rustix::process::geteuid().is_root() {
            std::os::unix::fs::chown(&dir, Some(65534), Some(65534)).unwrap();
            let refused = bind_lsphp_control(&path).map(drop).unwrap_err();
            assert_eq!(refused.kind(), std::io::ErrorKind::PermissionDenied);
            assert!(
                refused.to_string().contains("owned by uid 65534"),
                "{refused}"
            );
            assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
            std::os::unix::fs::chown(&dir, Some(0), Some(0)).unwrap();
        }

        let (_listener, guard) = bind_lsphp_control(&path).expect("an operator-owned 0755 dir");
        drop(guard);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn listener_signature_covers_proxy_protocol_and_uds() {
        let listener = hj_core::config::Listener {
            name: "edge".into(),
            address: "0.0.0.0:80".into(),
            secure: false,
            vhost_map: Vec::new(),
            tls: None,
            uds_path: None,
            proxy_protocol: false,
            proxy_protocol_peers: Vec::new(),
        };
        let base = hj_core::config::ServerConfig {
            listeners: vec![listener],
            ..Default::default()
        };
        assert_eq!(hard_config_change(&base, &base.clone()), None);
        let mut changed = base.clone();
        changed.listeners[0].proxy_protocol = true;
        assert!(hard_config_change(&base, &changed).is_some());
        let mut changed = base.clone();
        changed.listeners[0].proxy_protocol_peers = vec!["10.0.0.0/8".into()];
        assert!(hard_config_change(&base, &changed).is_some());
        let mut changed = base.clone();
        changed.listeners[0].uds_path = Some("/run/httpjet/http.sock".into());
        assert!(hard_config_change(&base, &changed).is_some());
    }

    #[test]
    fn strict_lint_rejects_auth_user_file_outside_allowed_roots() {
        let dir = std::env::temp_dir().join(format!("hj-auth-lint-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let doc_root = dir.join("docroot");
        std::fs::create_dir_all(&doc_root).unwrap();
        std::fs::create_dir_all(dir.join("conf")).unwrap();
        std::fs::write(dir.join("outside"), "Admin:password\n").unwrap();
        std::fs::write(dir.join("conf/users"), "Admin:password\n").unwrap();
        let vhost_xml = dir.join("conf/vhost.xml");
        std::fs::write(&vhost_xml, b"<vhost></vhost>").unwrap();
        let lint = |user_file: &std::path::Path| {
            std::fs::write(
                doc_root.join(".htaccess"),
                format!(
                    "AuthType Basic\nAuthUserFile {}\nRequire valid-user\n",
                    user_file.display()
                ),
            )
            .unwrap();
            let mut vhost = hj_config::VHostConfig::default();
            vhost.doc_root = doc_root.clone();
            vhost.rewrite.auto_load_htaccess = true;
            let mut cfg = hj_config::ServerConfig {
                server_root: dir.clone(),
                ..Default::default()
            };
            cfg.vhosts.insert(
                "t.example".into(),
                hj_config::VHostDecl {
                    name: "t.example".into(),
                    vh_root: dir.clone(),
                    config_file: vhost_xml.clone(),
                    allow_symbol_link: None,
                    restrained: false,
                    enable_script: true,
                    config: Some(Arc::new(vhost)),
                },
            );
            lint_unsupported_features(&cfg, &dir)
                .into_iter()
                .any(|w| w.contains("AuthUserFile"))
        };
        assert!(lint(&dir.join("outside")), "outside the docroot");
        assert!(
            lint(&dir.join("conf/users")),
            "$SERVER_ROOT/conf needs --auth-user-file-roots"
        );
        std::fs::write(doc_root.join("users"), "Admin:password\n").unwrap();
        assert!(!lint(std::path::Path::new("users")), "inside the docroot");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// `check` names a `[P]` rule (docroot `.htaccess` or inline) whose upstream host
    /// comes from a substitution; a literal upstream is not flagged.
    #[test]
    fn substituted_proxy_authorities_are_linted() {
        let dir = std::env::temp_dir().join(format!("hj-p-authority-lint-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let doc_root = dir.join("docroot");
        std::fs::create_dir_all(&doc_root).unwrap();
        std::fs::create_dir_all(dir.join("conf")).unwrap();
        let vhost_xml = dir.join("conf/vhost.xml");
        std::fs::write(&vhost_xml, b"<vhost></vhost>").unwrap();
        let lint = |htaccess: &str, inline: &str| {
            std::fs::write(doc_root.join(".htaccess"), htaccess).unwrap();
            let mut vhost = hj_config::VHostConfig::default();
            vhost.doc_root = doc_root.clone();
            vhost.rewrite.auto_load_htaccess = true;
            vhost.rewrite.enable = !inline.is_empty();
            vhost.rewrite.rules = inline.to_string();
            let mut cfg = hj_config::ServerConfig {
                server_root: dir.clone(),
                ..Default::default()
            };
            cfg.vhosts.insert(
                "t.example".into(),
                hj_config::VHostDecl {
                    name: "t.example".into(),
                    vh_root: dir.clone(),
                    config_file: vhost_xml.clone(),
                    allow_symbol_link: None,
                    restrained: false,
                    enable_script: true,
                    config: Some(Arc::new(vhost)),
                },
            );
            lint_unsupported_features(&cfg, &dir)
                .into_iter()
                .any(|w| w.contains("[P] target") && w.contains("from a substitution"))
        };
        assert!(lint(
            "RewriteEngine On\nRewriteRule ^p/(.*)$ http://$1 [P]\n",
            ""
        ));
        assert!(lint(
            "",
            "RewriteEngine On\nRewriteRule ^/p$ http://%{HTTP:X-Up}/x [P]\n"
        ));
        assert!(!lint(
            "RewriteEngine On\nRewriteRule ^p/(.*)$ http://127.0.0.1:8002/$1 [P]\n",
            "RewriteEngine On\nRewriteRule ^/m(.*)$ http://localhost:2812/$1 [P]\n"
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Regression (#603): `check` names a docroot chain whose User-Agent reads the page
    /// cache cannot fold into its key.
    #[test]
    fn unclassifiable_user_agent_reads_are_linted() {
        let dir = std::env::temp_dir().join(format!("hj-ua-lint-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let doc_root = dir.join("docroot");
        std::fs::create_dir_all(&doc_root).unwrap();
        std::fs::create_dir_all(dir.join("conf")).unwrap();
        let vhost_xml = dir.join("conf/vhost.xml");
        std::fs::write(&vhost_xml, b"<vhost></vhost>").unwrap();
        let lint = |htaccess: &str| {
            std::fs::write(doc_root.join(".htaccess"), htaccess).unwrap();
            let mut vhost = hj_config::VHostConfig::default();
            vhost.doc_root = doc_root.clone();
            vhost.rewrite.auto_load_htaccess = true;
            let mut cfg = hj_config::ServerConfig {
                server_root: dir.clone(),
                ..Default::default()
            };
            cfg.vhosts.insert(
                "t.example".into(),
                hj_config::VHostDecl {
                    name: "t.example".into(),
                    vh_root: dir.clone(),
                    config_file: vhost_xml.clone(),
                    allow_symbol_link: None,
                    restrained: false,
                    enable_script: true,
                    config: Some(Arc::new(vhost)),
                },
            );
            lint_unsupported_features(&cfg, &dir)
                .into_iter()
                .any(|w| w.contains("reads User-Agent"))
        };
        assert!(lint("SetEnvIf User-Agent Googlebot KNOWN_CRAWLER\n"));
        assert!(
            !lint(
                "RewriteEngine On\nRewriteCond %{HTTP_USER_AGENT} (Googlebot|Bingbot)\nRewriteRule .* - [E=KNOWN_CRAWLER:1]\n"
            ),
            "classifiable RewriteCond reads are folded as a UA class"
        );
        assert!(!lint(
            "RewriteEngine On\nRewriteRule ^old$ /new [R=301,L]\n"
        ));
        assert!(
            !lint(
                "RewriteEngine On\nRewriteCond %{HTTP_REFERER} !^$\nRewriteCond %{HTTP_USER_AGENT} Googlebot\nRewriteRule .* - [E=KNOWN_CRAWLER:1]\n"
            ),
            "a classifiable UA cond in a non-path-cacheable ruleset is still folded"
        );
        assert!(
            lint("RewriteEngine On\nRewriteRule ^ua$ /x?ua=%{HTTP_USER_AGENT} [L]\n"),
            "a raw UA in a substitution cannot be classified"
        );
        assert!(
            lint(
                "RewriteEngine On\nRewriteCond %{HTTP_REFERER} !^$\nRewriteRule ^ua$ /x?ua=%{HTTP_USER_AGENT} [L]\n"
            ),
            "also when the ruleset is not path-cacheable (no cache_key_vars)"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn integrity_required_flag_refuses_boot_without_key() {
        let error = std::io::Error::new(std::io::ErrorKind::PermissionDenied, "mode 0644");
        assert!(super::integrity_boot_decision(&error, true).is_err());
        assert!(super::integrity_boot_decision(&error, false).is_ok());
    }

    #[test]
    fn php_pool_signature_covers_every_retained_registry_input() {
        let mut base = hj_core::config::ServerConfig {
            user: "nobody".into(),
            group: "nobody".into(),
            php_config: Some(hj_core::config::PhpConfig::default()),
            ..Default::default()
        };
        let assert_hard = |changed: hj_core::config::ServerConfig| {
            assert_eq!(
                hard_config_change(&base, &changed),
                Some("lsphp pool config changed")
            );
        };

        let mut changed = base.clone();
        changed.tuning.max_req_body_size += 1;
        assert_hard(changed);
        let mut changed = base.clone();
        changed.user = "www-data".into();
        assert_hard(changed);
        let mut changed = base.clone();
        changed.group = "www-data".into();
        assert_hard(changed);
        let mut changed = base.clone();
        changed.php_config.as_mut().unwrap().retry_timeout = Duration::from_secs(3);
        assert_hard(changed);
        let mut changed = base.clone();
        changed.php_config.as_mut().unwrap().min_restart_interval = Duration::from_secs(11);
        assert_hard(changed);
        let mut changed = base.clone();
        changed.php_config.as_mut().unwrap().max_restart_backoff = Duration::from_secs(31);
        assert_hard(changed);

        base.php_config.as_mut().unwrap().suffixes = vec!["php".into()];
        let mut routing_only = base.clone();
        routing_only.php_config.as_mut().unwrap().suffixes = vec!["html".into()];
        assert_eq!(hard_config_change(&base, &routing_only), None);
    }

    #[test]
    fn apply_php_bin_overrides_command_and_stays_stable_across_reload() {
        let mut boot = hj_core::config::ServerConfig {
            user: "nobody".into(),
            group: "nobody".into(),
            php_config: Some(hj_core::config::PhpConfig::default()),
            ..Default::default()
        };
        let pgo = std::path::Path::new("/var/tmp/lsphp-8.6.0-pgo");
        apply_php_bin(&mut boot, Some(pgo));
        assert_eq!(boot.php_config.as_ref().unwrap().command, pgo);

        let mut reloaded = hj_core::config::ServerConfig {
            user: "nobody".into(),
            group: "nobody".into(),
            php_config: Some(hj_core::config::PhpConfig::default()),
            ..Default::default()
        };
        assert_eq!(
            hard_config_change(&boot, &reloaded),
            Some("lsphp pool config changed")
        );
        apply_php_bin(&mut reloaded, Some(pgo));
        assert_eq!(hard_config_change(&boot, &reloaded), None);
    }

    /// #1037: the live `<CGIRLimit>` 300/600 s CPU caps reached every persistent
    /// lsphp worker, and RLIMIT_CPU accumulates over the worker's life (SIGXCPU,
    /// then SIGKILL mid-request). Like OLS local workers, the spawn plan leaves
    /// RLIMIT_CPU untouched and keeps the processor's own memory/process limits.
    #[test]
    fn lsphp_spawn_plan_leaves_rlimit_cpu_untouched() {
        let server_xml = "<httpServerConfig><security><CGIRLimit>\
             <CPUSoftLimit>300</CPUSoftLimit><CPUHardLimit>600</CPUHardLimit>\
             </CGIRLimit></security><phpConfig><phpHandler><id>php8</id>\
             <command>/usr/local/lsws/lsphp8/bin/lsphp</command></phpHandler>\
             <memSoftLimit>2047M</memSoftLimit><memHardLimit>2047M</memHardLimit>\
             <procSoftLimit>1000</procSoftLimit><procHardLimit>1000</procHardLimit>\
             </phpConfig></httpServerConfig>";
        let cfg = hj_config::parse_bundle(
            std::path::Path::new("/tmp"),
            server_xml,
            &Default::default(),
            "",
        )
        .unwrap();
        assert!(cfg.security.cgi_cpu_limit_secs.is_some());
        let php = cfg.php_config.as_ref().unwrap();
        let plan =
            hj_lsapi::SupervisorConfig::from_php_config(php, "/tmp/k1-unused.sock", "", "").limits;
        let mem = Some(2047 * 1024 * 1024);
        assert_eq!(
            plan,
            hj_lsapi::ResourceLimits {
                mem_soft: mem,
                mem_hard: mem,
                cpu_soft_secs: None,
                cpu_hard_secs: None,
                nproc_soft: Some(1000),
                nproc_hard: Some(1000),
            }
        );
    }

    /// #1409: a JWT rule without issuer or audience accepts tokens issued for any
    /// application of a shared identity provider; `check` says so (a warning, so
    /// `check --strict` before a packaged start still passes).
    #[test]
    fn lint_native_middleware_warns_on_unscoped_jwt() {
        let rule = |issuer: Option<&str>, audience: Option<&str>| hj_config::JwtAuthConfig {
            path_prefix: "/api/".into(),
            exclude_prefixes: Vec::new(),
            jwks_uri: Some("https://idp.example/jwks".into()),
            jwks_refresh_secs: 300,
            jwks_max_stale_secs: 3600,
            require_exp: true,
            static_keys: Vec::new(),
            issuer: issuer.map(str::to_string),
            audience: audience.map(str::to_string),
            leeway_secs: 60,
            header_name: None,
            cookie_name: None,
            claim_headers: Vec::new(),
        };
        for (jwt, expected) in [
            (rule(None, None), true),
            (rule(None, Some("app")), false),
            (rule(Some("https://idp.example/"), None), false),
        ] {
            let vh = hj_config::VHostConfig {
                jwt_auth: vec![jwt],
                ..Default::default()
            };
            let mut cfg = hj_config::ServerConfig::default();
            cfg.vhost_order.push("v".into());
            cfg.vhosts.insert(
                "v".into(),
                hj_config::VHostDecl {
                    name: "v".into(),
                    vh_root: std::path::PathBuf::new(),
                    config_file: std::path::PathBuf::new(),
                    allow_symbol_link: None,
                    restrained: false,
                    enable_script: false,
                    config: Some(Arc::new(vh)),
                },
            );
            let findings = lint_native_middleware(&cfg);
            let found = findings
                .iter()
                .any(|f| f.code == "jwt_auth_unscoped" && f.severity == "warning");
            assert_eq!(found, expected);
        }
    }

    #[test]
    fn lint_native_middleware_flags_bad_htpasswd_plaintext_and_inert_cors() {
        let dir = std::env::temp_dir().join(format!("hj-lint-mw-{}", hj_core::reqid::next()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut vh = hj_config::VHostConfig {
            doc_root: dir.clone(),
            spa_fallback: Some("/missing-spa.html".into()),
            error_pages: std::collections::BTreeMap::from([(404, "/missing-404.html".into())]),
            cors: vec![hj_config::CorsConfig {
                path_prefix: "/api/".into(),
                allow_origins: vec![],
                allow_methods: vec!["GET".into()],
                allow_headers: vec![],
                expose_headers: vec![],
                allow_credentials: false,
                max_age_secs: 600,
            }],
            basic_auth: vec![hj_config::BasicAuthConfig {
                path_prefix: "/admin/".into(),
                exclude_prefixes: vec![],
                realm: "Admin".into(),
                users: vec![("alice".into(), "plaintext-not-bcrypt".into())],
                htpasswd_file: Some(dir.join("nonexistent.htpasswd")),
            }],
            ..Default::default()
        };
        let mut cfg = hj_config::ServerConfig::default();
        cfg.vhost_order.push("app".into());
        cfg.vhosts.insert(
            "app".into(),
            hj_config::VHostDecl {
                name: "app".into(),
                vh_root: dir.clone(),
                config_file: dir.join("httpjet.toml"),
                allow_symbol_link: None,
                restrained: false,
                enable_script: true,
                config: Some(Arc::new(vh.clone())),
            },
        );
        let findings = lint_native_middleware(&cfg);
        assert!(
            findings
                .iter()
                .any(|f| f.severity == "error" && f.code == "basic_auth_htpasswd_unreadable")
        );
        assert!(
            findings
                .iter()
                .any(|f| f.severity == "warning" && f.code == "basic_auth_non_bcrypt_hash")
        );
        assert!(
            findings
                .iter()
                .any(|f| f.severity == "warning" && f.code == "cors_empty_origins")
        );
        assert_eq!(
            findings
                .iter()
                .filter(|f| f.code == "native_mw_missing_page")
                .count(),
            2
        );
        assert!(describe_native_middleware(&vh).unwrap().contains("cors=1"));

        // Now fix all issues and verify clean lint.
        let ht = dir.join("ok.htpasswd");
        std::fs::write(
            &ht,
            "alice:$2y$04$abcdefghijklmnopqrstuv\nbob:$apr1$salt$0123456789012345678901\n",
        )
        .unwrap();
        std::fs::write(dir.join("index.html"), "<html></html>").unwrap();
        std::fs::write(dir.join("404.html"), "<html>404</html>").unwrap();
        vh.spa_fallback = Some("/index.html".into());
        vh.error_pages = std::collections::BTreeMap::from([(404, "/404.html".into())]);
        vh.cors[0].allow_origins = vec!["https://app.example.com".into()];
        vh.basic_auth[0].users = vec![("alice".into(), "$2y$04$abcdefghijklmnopqrstuv".into())];
        vh.basic_auth[0].htpasswd_file = Some(ht.clone());
        cfg.vhosts.get_mut("app").unwrap().config = Some(Arc::new(vh));
        let refused = lint_native_middleware(&cfg);
        assert_eq!(refused.len(), 1);
        assert!(
            refused[0].message.contains("1 of 2 users"),
            "{}",
            refused[0].message
        );
        std::fs::write(&ht, "alice:$2y$04$abcdefghijklmnopqrstuv\n").unwrap();
        assert!(lint_native_middleware(&cfg).is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }
}

mod migration;
