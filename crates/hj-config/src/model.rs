//! The clean, normalized configuration object model that the rest of httpjet
//! consumes. Produced from the raw LiteSpeed XML by [`crate::parse`] after
//! `$VAR` substitution and include/template resolution.
//!
//! This module is the *frozen contract*: other crates (hj-core, hj-tls,
//! hj-static, hj-lsapi, hj-rewrite, hj-proxy, ...) program against these types.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

/// Top-level server configuration (from `httpd_config.xml`).
#[derive(Debug, Clone, Default)]
pub struct ServerConfig {
    /// `$SERVER_ROOT` — the install root (e.g. `/usr/local/lsws`).
    pub server_root: PathBuf,
    /// Resolved server name (`$HOSTNAME` expanded).
    pub server_name: String,
    pub user: String,
    pub group: String,
    pub index_files: Vec<String>,
    pub tuning: Tuning,
    pub quic_enable: bool,
    /// `useIpInProxyHeader` (LiteSpeed range 0..=4, default 2):
    /// - 0 = never trust X-Forwarded-For / proxy headers.
    /// - 1 = always trust X-Forwarded-For (any peer).
    /// - 2 = trust X-Forwarded-For (and CF-Connecting-IP / CF real-ip) only
    ///   when the peer is in a `T`-flagged trusted network. **Default.**
    /// - 3 = like 2 (trusted-peer-only, Cloudflare real-ip aware); differs
    ///   only in TLS-handshake handling downstream, not in IP extraction.
    /// - 4 = like 1 (always trust), without the Cloudflare real-ip path.
    ///
    /// httpjet stores the raw level; hj-core decides whether to honor the
    /// header for a given client using [`AccessRule::trusted`].
    pub use_ip_in_proxy_header: u8,
    pub expires: ExpiresConfig,
    /// Server-level `<cache>` block (origin full-page cache defaults).
    pub cache: CacheConfig,
    pub security: Security,
    /// Server-wide suEXEC / privilege-drop policy for local (lsphp) workers.
    /// **Default OFF** — see [`SuExecPolicy`]. When disabled (or when httpjet is
    /// not running as root) workers run as the server user/group with no chroot,
    /// exactly as today.
    pub suexec: SuExecPolicy,
    pub ext_processors: Vec<ExtProcessor>,
    pub php_config: Option<PhpConfig>,
    pub listeners: Vec<Listener>,
    /// Virtual hosts declared in the server file, keyed by name (insertion order kept in `vhost_order`).
    pub vhosts: BTreeMap<String, VHostDecl>,
    pub vhost_order: Vec<String>,
    /// MIME map parsed from `mime.properties`.
    pub mime: MimeMap,
    /// Optional built-in readiness/liveness endpoint path (e.g. `"/healthz"`).
    /// When set, `GET`/`HEAD` requests to this exact path answer `200 OK`
    /// `{"status":"ok"}` immediately before routing/auth/rate-limiting.
    pub health_path: Option<String>,
    /// Optional declarative access log format override from `httpjet.toml`
    /// (`Some(true)` = JSON lines, `Some(false)` = CLF, `None` = CLI/env default).
    pub access_log_json: Option<bool>,
}

/// Performance/limits block (`<tuning>` + a few top-level knobs).
#[derive(Debug, Clone)]
pub struct Tuning {
    pub max_connections: u32,
    pub conn_timeout: Duration,
    pub keep_alive_timeout: Duration,
    pub max_keep_alive_req: u32,
    pub max_req_url_len: usize,
    pub max_req_header_size: usize,
    pub max_req_body_size: u64,
    pub max_cached_file_size: u64,
    pub total_in_mem_cache_size: u64,
    pub max_mmap_file_size: u64,
    pub total_mmap_cache_size: u64,
    /// LiteSpeed `fileETag` bitmask (range 0..=28, default 28). Bits:
    /// INODE=4, MTIME=8, SIZE=16; ALL = 4|8|16 = 28 (the default). A 0 value
    /// emits no ETag. See OLS httpcontext.h ETAG_* and staticfilecachedata.cpp.
    pub file_etag: u32,
    pub enable_gzip: bool,
    pub enable_dyn_gzip: bool,
    pub enable_zstd: bool,
    pub enable_dyn_zstd: bool,
    pub enable_brotli: bool,
    pub enable_dyn_brotli: bool,
    /// gzip compression level (`gzipCompressLevel`, 1-9; default 6).
    pub gzip_level: u32,
    /// `compressibleTypes` entries in order (`default`, `type/sub`, `type/*`,
    /// `!type` exclusions); an absent element reads as `default`.
    pub compressible_types: Vec<String>,
    /// zstd compression level (1-22; default 3).
    pub zstd_level: u32,
    /// httpjet-native per-client-IP request throttle (Tier 1.1): max requests per
    /// client IP within `per_ip_rate_window`. 0 (default) = disabled — a shared
    /// NAT egress aggregates real visitors, so limits are strictly opt-in.
    pub per_ip_rate: u32,
    pub per_ip_rate_window: Duration,
    /// (Tier 2) Per-connection bandwidth limit (bytes/sec). 0 = unlimited.
    pub bandwidth_limit: u64,
    /// brotli quality: `brCompressLevel` (0-11), else a non-zero LiteSpeed
    /// `enableBrCompress` level (1-6), else 5.
    pub brotli_quality: u32,
}

impl Default for Tuning {
    fn default() -> Self {
        Tuning {
            max_connections: 65000,
            conn_timeout: Duration::from_secs(60),
            keep_alive_timeout: Duration::from_secs(5),
            max_keep_alive_req: 1000,
            max_req_url_len: 8192,
            max_req_header_size: 16380,
            max_req_body_size: 100 * 1024 * 1024,
            max_cached_file_size: 4 * 1024 * 1024,
            total_in_mem_cache_size: 4096 * 1024 * 1024,
            max_mmap_file_size: 256 * 1024,
            total_mmap_cache_size: 2048 * 1024 * 1024,
            file_etag: 28,
            enable_gzip: true,
            enable_dyn_gzip: true,
            enable_zstd: true,
            enable_dyn_zstd: true,
            enable_brotli: true,
            enable_dyn_brotli: true,
            gzip_level: 6,
            compressible_types: vec!["default".to_string()],
            zstd_level: 3,
            brotli_quality: 5,
            per_ip_rate: 0,
            per_ip_rate_window: std::time::Duration::from_secs(1),
            bandwidth_limit: 0,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct ExpiresConfig {
    pub enabled: bool,
    /// `<enableExpires>` was present. A vhost block without it inherits the
    /// server's enabled state (OLS `ExpiresCtrl::config`).
    pub enable_declared: bool,
    /// (type-glob, header-value) pairs, e.g. ("image/*", "A604800").
    pub by_type: Vec<(String, String)>,
}

/// Server-level `<cache>` block — drives the LSCache-equivalent origin
/// full-page cache (see `hj-pagecache`). All fields carry LiteSpeed defaults.
///
/// `enabled` here only reflects that the config configures caching; the runtime
/// `--page-cache` flag is the master switch and per-vhost
/// [`VhostCachePolicy::enable_cache`] gates each vhost.
#[derive(Debug, Clone)]
pub struct CacheConfig {
    /// `cacheStorePath` (live: `/dev/shm/lscache`) — parsed for completeness but
    /// NOT used by httpjet's page cache. The file tier lives at its own CLI root
    /// (`--page-cache-store-path`, default `/dev/shm/jetcache`) so it never shares a
    /// directory with LiteSpeed.
    pub store_path: PathBuf,
    /// `expireInSeconds` — default public TTL (live: 900).
    pub default_ttl_secs: u32,
    /// `privateExpireInSeconds` — default private TTL (live: 0 = disabled).
    pub default_private_ttl_secs: u32,
    /// `cacheStatusCode` — cacheable response statuses (live: `200,301`).
    pub cacheable_status: Vec<u16>,
    /// `enablePostCache` — cache POST responses (live: 0).
    pub enable_post_cache: bool,
}

impl Default for CacheConfig {
    fn default() -> Self {
        CacheConfig {
            store_path: PathBuf::from("/dev/shm/lscache"),
            default_ttl_secs: 900,
            default_private_ttl_secs: 0,
            cacheable_status: vec![200, 301],
            enable_post_cache: false,
        }
    }
}

/// Per-vhost `<cache>` + `<cachePolicy>` — whether (and how) this vhost may use
/// the origin page cache.
#[derive(Debug, Clone, Default)]
pub struct VhostCachePolicy {
    /// `<cache><enableCache>` — vhost master enable.
    pub enable_cache: bool,
    /// `<cachePolicy><enablePublicCache>` (defaults true when caching enabled).
    pub enable_public: bool,
    /// `<cachePolicy><enablePrivateCache>`.
    pub enable_private: bool,
}

/// A POSIX resource limit's independently-configured soft and hard values.
/// `None` for either side means that side was not configured and should retain
/// the process's inherited value.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RlimitPair {
    pub soft: Option<u64>,
    pub hard: Option<u64>,
}

impl RlimitPair {
    pub fn is_empty(self) -> bool {
        self.soft.is_none() && self.hard.is_none()
    }
}

#[derive(Debug, Clone, Default)]
pub struct Security {
    /// Server-wide `<fileAccessControl><followSymbolLink>`: when set, symlinks
    /// are followed for ALL vhosts regardless of per-vhost `allowSymbolLink`.
    pub follow_symlink: bool,
    /// Globs of filesystem paths that must never be served.
    pub access_deny_dir: Vec<String>,
    /// IP allow rules; `ALL` plus CIDRs. Entries ending in `T` are "trusted"
    /// (eligible to set proxy headers) — see [`AccessRule::trusted`].
    pub access_control: Vec<AccessRule>,
    /// Server-wide `<security><CGIRLimit>` CPU soft/hard limits, in seconds.
    /// `None` = neither side configured. Like OLS, lsphp workers do not get it.
    pub cgi_cpu_limit_secs: Option<RlimitPair>,
    /// (Tier 2) GeoIP/ASN ACL source: a CidrList text file mapping country
    /// labels and ASNs to prefixes (httpjet-native; absent = geo ACL inert).
    pub geo_db_file: Option<PathBuf>,
    /// Country labels (ISO-3166 alpha-2) to ALLOW/require. Empty = no allow list.
    pub geo_allow: Vec<String>,
    /// Country labels to DENY (checked first).
    pub geo_deny: Vec<String>,
    /// ASNs to ALLOW/require.
    pub asn_allow: Vec<u32>,
    /// ASNs to DENY (checked first).
    pub asn_deny: Vec<u32>,
}

#[derive(Debug, Clone)]
pub struct AccessRule {
    /// `"ALL"` (or `"*"`) or a CIDR/IP string like `"173.245.48.0/20"`. Any
    /// trailing `T`/`t` trust flag has already been stripped.
    pub spec: String,
    /// LiteSpeed `T` suffix: this network is a trusted reverse proxy
    /// (OLS `AC_TRUST`). Per OLS `checkTrust`, the flag only takes effect on
    /// **allow** rules — a `T` on a deny rule is ignored, so `trusted` is
    /// never `true` when `allow` is `false`.
    pub trusted: bool,
    pub allow: bool,
}

/// Server-wide suEXEC / privilege-drop policy (LiteSpeed `<extprocessor>`-level
/// suEXEC + `uidMin`/`gidMin` floors). This is the **master gate** for the
/// per-vhost isolation feature.
///
/// # Fail-safe defaults
/// `enable` defaults to `false`: with the feature off, lsphp workers run as the
/// server user/group with no chroot — byte-for-byte today's behavior. When
/// enabled, [`uid_min`](Self::uid_min)/[`gid_min`](Self::gid_min) are the hard
/// floors below which a resolved worker credential is rejected (mirrors OLS
/// `ServerProcessConfig::getUidMin`/`getGidMin`, default 100 — see
/// localworker.cpp:447-456). A resolved uid/gid of 0 (root) is **always**
/// rejected regardless of the floor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SuExecPolicy {
    /// Master enable. **Default `false`** (feature OFF).
    pub enable: bool,
    /// Minimum acceptable worker uid (LiteSpeed `uidMin`, default 100).
    pub uid_min: u32,
    /// Minimum acceptable worker gid (LiteSpeed `gidMin`, default 100).
    pub gid_min: u32,
    /// Linux-namespace isolation policy (Phase 5a). **Default OFF** — when
    /// `namespaces.enable` is false the worker shares the server's namespaces
    /// exactly as today. Honored only when [`enable`](Self::enable) is set,
    /// httpjet runs as root, and the relevant per-namespace flag is on (see
    /// `JailConfig::resolve` in hj-lsapi).
    pub namespaces: NamespacePolicy,
}

impl Default for SuExecPolicy {
    fn default() -> Self {
        SuExecPolicy {
            enable: false,
            uid_min: 100,
            gid_min: 100,
            namespaces: NamespacePolicy::default(),
        }
    }
}

/// Linux-namespace isolation policy (Phase 5a). **Default OFF** — every field
/// defaults to `false`, so an absent `<namespace>` block leaves workers sharing
/// the server's namespaces (today's behavior).
///
/// `enable` is the master gate; the per-namespace flags select which namespaces
/// the worker is `unshare(2)`d into when the feature is active. The flags are
/// only meaningful while `enable` is set (a flag with `enable=false` is ignored
/// — see `JailConfig::resolve` in hj-lsapi, which collapses a disabled policy to
/// an empty [`NamespaceFlags`]).
///
/// # Per-namespace semantics
/// - [`mount`](Self::mount) (`CLONE_NEWNS`): a private mount namespace. With
///   chroot already giving the worker a path view, 5a does **no** mount
///   choreography (no remount/pivot) — this just detaches the worker's mount
///   propagation.
/// - [`pid`](Self::pid) (`CLONE_NEWPID`): a new PID namespace. **Currently not
///   honored.** Per `unshare(2)`, the process that execs lsphp stays in the old
///   PID namespace and only its children enter the new one — so the lsphp
///   master's FIRST forked worker becomes PID 1, and that worker's routine
///   recycling (LSAPI_MAX_REQS / idle pruning) would SIGKILL the whole pool when
///   it exits. Honoring this safely needs a fork-based PID-1 reaper, so the flag
///   is accepted in config but stripped fail-safe before any `unshare(2)` (see
///   `NamespaceFlags::pid` in hj-lsapi). It still participates in jail keying.
/// - [`net`](Self::net) (`CLONE_NEWNET`): a fresh network namespace with only a
///   (down) loopback. **This breaks outbound networking from PHP** (no DB/HTTP
///   egress), so it is the most opt-in flag.
/// - [`uts`](Self::uts) (`CLONE_NEWUTS`): a private hostname/NIS domain.
/// - [`ipc`](Self::ipc) (`CLONE_NEWIPC`): a private System V IPC / POSIX MQ
///   namespace.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NamespacePolicy {
    /// Master enable for namespace isolation. **Default `false`**.
    pub enable: bool,
    /// Unshare the mount namespace (`CLONE_NEWNS`). **Default `false`**.
    pub mount: bool,
    /// Unshare the PID namespace (`CLONE_NEWPID`). **Default `false`**. Note:
    /// currently accepted but not honored — stripped fail-safe before any
    /// `unshare(2)` (see the per-namespace semantics above and
    /// `NamespaceFlags::pid` in hj-lsapi).
    pub pid: bool,
    /// Unshare the network namespace (`CLONE_NEWNET`); loopback-only, breaks
    /// outbound PHP networking. **Default `false`**.
    pub net: bool,
    /// Unshare the UTS (hostname) namespace (`CLONE_NEWUTS`). **Default `false`**.
    pub uts: bool,
    /// Unshare the IPC namespace (`CLONE_NEWIPC`). **Default `false`**.
    pub ipc: bool,
}

/// An external processor: a proxy upstream or an application-protocol gateway.
#[derive(Debug, Clone)]
pub struct ExtProcessor {
    pub name: String,
    pub kind: ExtKind,
    pub address: ExtAddress,
    /// (Tier 1.2) Additional upstream addresses — failover peers tried in order
    /// when the primary's circuit breaker is open.
    pub extra_addresses: Vec<ExtAddress>,
    pub load_balance: LoadBalanceConfig,
    /// (Tier 2) Upstream mTLS: client certificate + key for TLS upstream connections.
    pub client_cert_file: Option<PathBuf>,
    pub client_key_file: Option<PathBuf>,
    pub max_conns: u32,
    pub init_timeout: Duration,
    pub retry_timeout: Duration,
    pub pc_keep_alive_timeout: Duration,
    /// `respBuffer`: 0 = stream (don't buffer).
    pub resp_buffer: bool,
    // lsapi-only
    pub env: Vec<(String, String)>,
    pub auto_start: u8,
    pub path: Option<PathBuf>,
    pub backlog: u32,
    pub instances: u32,
    pub run_on_startup: i32,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub enum LoadBalancePolicy {
    #[default]
    PrimaryFirst,
    WeightedRoundRobin,
    WeightedLeastActive,
    ConsistentHash(AffinityKey),
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum AffinityKey {
    ClientIp,
    Header(String),
    Cookie(String),
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct LoadBalanceConfig {
    pub health_check: Option<HealthCheckConfig>,
    /// Empty means unit weights for every address.
    pub weights: Vec<u16>,
    pub policy: LoadBalancePolicy,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct HealthCheckConfig {
    pub mode: String,
    pub interval: Duration,
    pub timeout: Duration,
    pub rise: u32,
    pub fall: u32,
    pub path: String,
    pub host: Option<String>,
    pub expected_status: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExtKind {
    Proxy,
    Lsapi,
    FastCgi,
}

/// Address of an external processor: a TCP socket or a Unix domain socket path.
#[derive(Debug, Clone)]
pub enum ExtAddress {
    Tcp(SocketAddr),
    /// Raw host:port that may not parse to a SocketAddr yet (resolved later).
    HostPort(String),
    Uds(PathBuf),
}

#[derive(Debug, Clone, Default)]
pub struct PhpConfig {
    pub handler_id: String,
    pub command: PathBuf,
    /// Suffixes handled by PHP — note this install maps both `php` AND `html`.
    pub suffixes: Vec<String>,
    pub env: Vec<(String, String)>,
    pub max_conns: u32,
    pub init_timeout: Duration,
    pub retry_timeout: Duration,
    pub pc_keep_alive_timeout: Duration,
    /// LiteSpeed `backlog`: pending LSAPI connections allowed on the listen
    /// socket before the kernel rejects or defers another dial.
    pub backlog: u32,
    pub run_on_startup: i32,
    pub mem_soft_limit: Option<u64>,
    pub mem_hard_limit: Option<u64>,
    pub detached_mode: bool,
    /// LiteSpeed `maxProcessTime` — wall-clock cap on a single request, which then gets
    /// a 504. The worker is not killed. `None` = no cap.
    pub max_process_time: Option<Duration>,
    /// RLIMIT_CPU seconds applied to the worker. `None` = inherit both, which
    /// the parser always yields: the server `<CGIRLimit>` (see
    /// [`Security::cgi_cpu_limit_secs`]) is not a local-worker limit (#1037).
    pub cpu_limit_secs: Option<RlimitPair>,
    /// LiteSpeed `procSoftLimit` — RLIMIT_NPROC soft value. `None` = inherit.
    pub proc_soft_limit: Option<u64>,
    /// LiteSpeed `procHardLimit` — RLIMIT_NPROC hard value. `None` = inherit.
    pub proc_hard_limit: Option<u64>,
    /// LiteSpeed `extMaxIdleTime` — idle time before an idle worker is recycled.
    /// `None` = never idle-recycle (today's behavior).
    pub max_idle_time: Option<Duration>,
    /// Minimum interval between debounced restarts (LiteSpeed's hard-coded 10s
    /// `tryRestart` window). Default 10s.
    pub min_restart_interval: Duration,
    /// Upper bound on exponential restart backoff after repeated failures.
    /// Default 30s.
    pub max_restart_backoff: Duration,
}

#[derive(Debug, Clone)]
pub struct Listener {
    pub name: String,
    pub address: String,
    pub secure: bool,
    pub vhost_map: Vec<VhostMap>,
    pub tls: Option<ListenerTls>,
    /// (Tier 2) Serve HTTP over this unix domain socket instead of TCP — set by an
    /// `<address>unix:/path/sock</address>` (or `uds:`) listener address. `None`
    /// for ordinary TCP listeners. TLS-over-UDS is unsupported (hard error).
    pub uds_path: Option<std::path::PathBuf>,
    /// (Tier 2) PROXY protocol v2/v1 on THIS listener: every connection to it must
    /// send a PROXY header before any other data; the header's source address
    /// supplies client identity for client-IP resolution and ACLs only after the
    /// real TCP sender passes proxy_protocol_peers. The per-listener trust policy
    /// is httpjet-native; firewall restriction remains useful defense in depth.
    pub proxy_protocol: bool,
    /// Exact direct TCP sender IPs/CIDRs permitted to assert PROXY identity.
    pub proxy_protocol_peers: Vec<String>,
}

impl Listener {
    pub fn validate_proxy_protocol(&self) -> Result<(), String> {
        if self.proxy_protocol && (self.proxy_protocol_peers.is_empty() || self.uds_path.is_some())
        {
            return Err(
                "PROXY protocol requires a TCP listener and explicit proxyProtocolPeers".into(),
            );
        }
        if self
            .proxy_protocol_peers
            .iter()
            .any(|peer| proxy_sender_net(peer).is_none())
        {
            return Err("invalid proxyProtocolPeers address or CIDR".into());
        }
        Ok(())
    }
    /// Freeze the validated sender ranges for this listener's routing generation.
    pub fn compile_proxy_senders(&self) -> ProxySenders {
        if !self.proxy_protocol {
            return ProxySenders::default();
        }
        ProxySenders(
            self.proxy_protocol_peers
                .iter()
                .filter_map(|s| proxy_sender_net(s))
                .collect(),
        )
    }

    pub fn proxy_sender_allowed(&self, peer: std::net::IpAddr) -> bool {
        self.proxy_protocol
            && self
                .proxy_protocol_peers
                .iter()
                .filter_map(|s| proxy_sender_net(s))
                .any(|net| net.contains(&peer.to_canonical()))
    }
}
/// Empty for disabled listeners. No address parsing is required at accept time.
#[derive(Default)]
pub struct ProxySenders(Box<[ipnet::IpNet]>);

impl ProxySenders {
    pub fn contains(&self, peer: std::net::IpAddr) -> bool {
        let peer = peer.to_canonical();
        self.0.iter().any(|net| net.contains(&peer))
    }
}

fn proxy_sender_net(text: &str) -> Option<ipnet::IpNet> {
    let net = text.parse::<ipnet::IpNet>().ok().or_else(|| {
        text.parse::<std::net::IpAddr>()
            .ok()
            .map(ipnet::IpNet::from)
    })?;
    if let ipnet::IpNet::V6(net6) = net
        && let Some(ip) = net6.addr().to_ipv4_mapped()
    {
        return net6
            .prefix_len()
            .checked_sub(96)
            .and_then(|prefix| ipnet::Ipv4Net::new(ip, prefix).ok())
            .map(ipnet::IpNet::V4);
    }
    Some(net)
}

#[derive(Debug, Clone)]
pub struct VhostMap {
    pub vhost: String,
    /// Domains this maps; `*` means catch-all/default.
    pub domains: Vec<String>,
}

/// TLS material on a listener. The `ca_cert_file` here is the **client-cert
/// verification root** (Cloudflare authenticated origin pull CA) — NOT a
/// server chain. Keep distinct from [`VhSsl::ca_cert_file`].
#[derive(Debug, Clone)]
pub struct ListenerTls {
    pub key_file: PathBuf,
    pub cert_file: PathBuf,
    pub cert_chain: bool,
    pub ca_cert_file: Option<PathBuf>,
    /// LiteSpeed `clientVerify`: 0=none, 1=optional, 2=require, 3=optional_no_ca.
    pub client_verify: u8,
    pub verify_depth: u32,
    pub enable_stapling: bool,
    /// (Tier 1.5) Optional PEM certificate-revocation list (CRL) checked during
    /// client-cert verification. Empty/absent = no revocation checking.
    pub crl_file: Option<std::path::PathBuf>,
}

/// A virtual host as declared in the server config (before its file is loaded).
#[derive(Debug, Clone)]
pub struct VHostDecl {
    pub name: String,
    pub vh_root: PathBuf,
    pub config_file: PathBuf,
    /// LSWS tri-state `<allowSymbolLink>` on the DECLARATION: `Some(v)` = explicit
    /// override, `None` = inherit the server-wide `followSymbolLink`.
    pub allow_symbol_link: Option<bool>,
    /// (#249 drift class) LSWS `restrained`: confine this vhost's file access to
    /// vhRoot. httpjet enforces it by refusing symlink-following (the follow arm
    /// cannot confine targets), i.e. restrained ⇒ allow_symbol_link=false.
    pub restrained: bool,
    pub enable_script: bool,
    /// The loaded per-vhost configuration (filled by `parse::load`).
    pub config: Option<Arc<VHostConfig>>,
}

/// A declared vhost whose per-vhost file did not load. Its `config` stays `None`,
/// so the router answers 503 for the hosts mapped to it.
#[derive(Debug)]
pub struct SkippedVhost {
    pub name: String,
    pub error: crate::ConfigError,
}

/// Derived page-cache namespace for a configured vhost's canonical name.
#[derive(Debug, Clone)]
pub struct CanonicalPageCacheNamespace {
    pub vhost_name: String,
    pub host: String,
    pub vhost_id: u32,
    /// Prepared FNV state after the vhost ID and scheme, without the host.
    pub vhost_hash_prefix: [u64; 2],
    /// Prepared FNV state including the canonical host.
    pub canonical_hash_prefix: [u64; 2],
}

#[derive(Clone, Default)]
pub struct PageCacheNamespaceMemo(OnceLock<CanonicalPageCacheNamespace>);

impl PageCacheNamespaceMemo {
    #[inline]
    pub fn get_or_init(
        &self,
        init: impl FnOnce() -> CanonicalPageCacheNamespace,
    ) -> &CanonicalPageCacheNamespace {
        self.0.get_or_init(init)
    }
}

impl std::fmt::Debug for PageCacheNamespaceMemo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Configuration fingerprints use Debug and omit this runtime state.
        f.write_str("PageCacheNamespaceMemo")
    }
}

/// The per-vhost configuration loaded from `conf/vhosts/<name>.xml`.
#[derive(Debug, Clone, Default)]
pub struct VHostConfig {
    pub doc_root: PathBuf,
    pub index_files: Vec<String>,
    pub allow_symbol_link: bool,
    /// The vhost FILE's explicit `<allowSymbolLink>` (tri-state), collapsed into the
    /// effective `allow_symbol_link` by `load_vhost_files`: file override → decl
    /// override → server `followSymbolLink`.
    pub allow_symbol_link_override: Option<bool>,
    /// The vhost's index `useServer` (OLS: 0 own list, 1 server list, 2 server list
    /// then the vhost's). Resolved into `index_files` by `load_vhost_files`; `None`
    /// keeps the vhost's own list (the flat `<indexFiles>` form).
    pub index_use_server: Option<u8>,
    pub rewrite: InlineRewrite,
    pub contexts: Vec<Context>,
    pub script_handlers: Vec<ScriptHandler>,
    pub websockets: Vec<WebSocketMap>,
    pub vhssl: Option<VhSsl>,
    pub expires: Option<ExpiresConfig>,
    /// Per-vhost `<cache>` policy (`None` = caching not enabled for this vhost).
    pub cache_policy: Option<VhostCachePolicy>,
    /// Lazily prepared by cache lookup after its eligibility gates.
    pub page_cache_namespace: PageCacheNamespaceMemo,
    pub extra_ext_processors: Vec<ExtProcessor>,
    /// Per-vhost suEXEC isolation (LiteSpeed `setUIDMode`/`chrootMode`/
    /// `chrootPath`). `None` = no per-vhost override: the worker uses the server
    /// user/group with no chroot. Only honored when [`SuExecPolicy::enable`] is
    /// set **and** httpjet runs as root (see `JailConfig::resolve` in hj-lsapi).
    pub isolation: Option<VHostIsolation>,
    /// `<htAccess><allowOverride>` bitmask. `0` = `.htaccess` processing disabled
    /// for this vhost; `31` ("all", the live install) = fully enabled. Default 0
    /// (off) so a vhost with no `<htAccess>` block never loads `.htaccess`.
    pub allow_override: u32,
    /// True when the vhost XML carried an EXPLICIT `<allowOverride>` value. An explicit
    /// `0` forbids ALL override processing outright — `autoLoadHtaccess` must not
    /// re-enable the chain behind an operator's hardening (audit).
    pub allow_override_explicit: bool,
    /// (#248) The vhost's OWN `<logging><accessLog>` file (`useServer=0` + a
    /// fileName). `None` ⇒ the vhost rides the unified access log.
    pub access_log_file: Option<VhostLogFile>,
    /// (#248) The vhost's OWN `<logging><log>` error file. Backend/handler errors
    /// for this vhost are mirrored here; `None` ⇒ unified error log only.
    pub error_log_file: Option<VhostLogFile>,
    /// `<htAccess><accessFileName>`. The per-directory override file name; the
    /// parser fills `.htaccess` when the element is absent/empty. Derived
    /// `Default` is `""` — consult [`VHostConfig::access_file_name_or_default`].
    pub access_file_name: String,
    /// LSWS "Disable": the declaration's or the vhost file's `<enabled>0</enabled>`,
    /// or the name listed in the server `<suspendedVhosts>`. Every request to the
    /// vhost answers 403 (OLS `HttpReq::processNewReqData`).
    pub disabled: bool,
    /// Native external forward-auth rules (nginx `auth_request` / Caddy `forward_auth`).
    /// Empty by default (zero overhead when unused).
    pub forward_auth: Vec<ForwardAuthConfig>,
    /// Native built-in JWT verification rules (HS256 / RS256 / ES256 / EdDSA).
    /// Empty by default (zero overhead when unused).
    pub jwt_auth: Vec<JwtAuthConfig>,
    /// Native per-route per-IP rate limiting rules (nginx `limit_req_zone` parity).
    /// Empty by default (zero overhead when unused).
    pub route_rate_limits: Vec<RouteRateLimit>,
    /// `(URI prefix, headers)` of `httpjet.toml` proxy and FastCGI routes, set on
    /// their successful responses. Static routes use [`Context::extra_headers`].
    pub route_headers: Vec<(String, Vec<(String, String)>)>,
    /// Redirect cleartext HTTP requests on this vhost to `https://<host><uri>` (308).
    pub force_https: bool,
    /// Optional SPA fallback path under `doc_root` (e.g. `"/index.html"`): when a
    /// static `GET`/`HEAD` request would otherwise 404, serve this file with `200 OK`.
    pub spa_fallback: Option<String>,
    /// Declarative redirect rules (`from` → `to` with status 301/302/307/308).
    pub redirects: Vec<RedirectRule>,
    /// URIs of the proxy contexts whose prefix should be stripped before
    /// forwarding to the upstream (e.g., `/api/v1/users` → `/users`).
    pub strip_prefix_routes: Vec<String>,
    /// Declarative CORS rules (including automatic `204` `OPTIONS` preflight).
    pub cors: Vec<CorsConfig>,
    /// Declarative HTTP Basic Auth rules (bcrypt hashes or htpasswd files).
    pub basic_auth: Vec<BasicAuthConfig>,
    /// Custom static error pages keyed by HTTP status code (e.g. `404 => "/404.html"`).
    pub error_pages: BTreeMap<u16, String>,
    /// Opt-in HTML directory listing when a directory has no index file (default `false`).
    pub autoindex: bool,
    /// XML static contexts that explicitly disable inherited listings.
    pub autoindex_off_contexts: Vec<String>,
    /// Pre-computed lowercase identity header names (including `_` spellings) from
    /// all `forward_auth.copy_headers` and `jwt_auth.claim_headers` on this vhost.
    /// Stripped unconditionally at the top of `forward_auth::enforce` before any rule matches.
    pub identity_headers: Vec<String>,
}

impl VHostConfig {
    /// Whether any route requires a login (forward auth, JWT or Basic).
    pub fn has_login_rules(&self) -> bool {
        !self.forward_auth.is_empty() || !self.jwt_auth.is_empty() || !self.basic_auth.is_empty()
    }

    /// Returns `true` when any declarative native middleware (auth, rate-limit,
    /// CORS, redirects, SPA fallback, strip_prefix, error_pages, autoindex) is
    /// configured on this vhost, signalling on-core fast paths to defer to `handle_inner`.
    #[inline]
    pub fn has_native_middleware(&self) -> bool {
        !self.forward_auth.is_empty()
            || !self.jwt_auth.is_empty()
            || !self.route_rate_limits.is_empty()
            || !self.route_headers.is_empty()
            || self.force_https
            || self.spa_fallback.is_some()
            || !self.redirects.is_empty()
            || !self.strip_prefix_routes.is_empty()
            || !self.cors.is_empty()
            || !self.basic_auth.is_empty()
            || !self.error_pages.is_empty()
            || self.autoindex
    }
}

/// Declarative HTTP redirect rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedirectRule {
    /// Exact path or prefix (when ending with `/*`, preserves the remainder).
    pub from: String,
    /// Target URL or path (supports `$uri` placeholder).
    pub to: String,
    /// HTTP status code (301, 302, 307, or 308; default 301).
    pub status: u16,
}

/// Declarative CORS middleware configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CorsConfig {
    pub path_prefix: String,
    pub allow_origins: Vec<String>,
    pub allow_methods: Vec<String>,
    pub allow_headers: Vec<String>,
    pub expose_headers: Vec<String>,
    pub allow_credentials: bool,
    pub max_age_secs: u32,
}

impl CorsConfig {
    pub fn matches_path(&self, path: &str) -> bool {
        path_matches_rule_prefix(path, &self.path_prefix)
    }
}

/// Declarative HTTP Basic Auth configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BasicAuthConfig {
    pub path_prefix: String,
    pub exclude_prefixes: Vec<String>,
    pub realm: String,
    /// `(username, bcrypt_hash)` pairs.
    pub users: Vec<(String, String)>,
    /// Optional Apache-style htpasswd file containing `user:$2y$...` lines.
    pub htpasswd_file: Option<PathBuf>,
}

impl BasicAuthConfig {
    pub fn matches_path(&self, path: &str) -> bool {
        path_matches_rule(path, &self.path_prefix, &self.exclude_prefixes)
    }

    /// Whether an internal rewrite from `requested` to `target` enters this rule's
    /// area. A requested path under the prefix was already judged, and an excluded
    /// one stays exempt: a front controller serves `/login` from `/index.php`.
    pub fn entered_by_rewrite(&self, requested: &str, target: &str) -> bool {
        self.matches_path(target) && !path_matches_rule_prefix(requested, &self.path_prefix)
    }
}

/// Per-route per-IP request rate limit rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteRateLimit {
    /// URI prefix this limit protects (e.g. `"/api/login"` or `"/api/"`).
    pub path_prefix: String,
    /// Maximum requests per client IP within `window_secs`.
    pub max_requests: u32,
    /// Sliding window duration in seconds (default 1).
    pub window_secs: u64,
}

impl RouteRateLimit {
    /// Returns true if `path` matches this route's `path_prefix`.
    pub fn matches_path(&self, path: &str) -> bool {
        path_matches_rule_prefix(path, &self.path_prefix)
    }

    /// Whether an internal rewrite from `requested` to `target` enters this rule's
    /// area; see [`BasicAuthConfig::entered_by_rewrite`].
    pub fn entered_by_rewrite(&self, requested: &str, target: &str) -> bool {
        self.matches_path(target) && !path_matches_rule_prefix(requested, &self.path_prefix)
    }
}

/// External forward-auth rule (`auth_request` / `forward_auth`).
///
/// Before serving a matching request, httpjet sends a bodyless `GET` subrequest
/// to `upstream` + `uri` carrying `X-Forwarded-Method`, `X-Forwarded-Uri`,
/// `X-Forwarded-Host`, `X-Forwarded-For`, `Cookie`, and `Authorization`.
/// - `2xx`: allow the request and copy any allowlisted `copy_headers` from the
///   auth response onto the downstream request.
/// - `401`/`403`/`3xx`: short-circuit and return the auth service's response.
/// - Any other status or upstream error/timeout: fail closed (`502`/`504`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForwardAuthConfig {
    /// URI prefix this rule protects (e.g. `"/admin/"` or `"/"` for the whole vhost).
    pub path_prefix: String,
    /// Optional URI prefixes excluded from this rule (e.g. `["/admin/login"]`).
    pub exclude_prefixes: Vec<String>,
    /// Upstream base URL (`http://127.0.0.1:9091`) or named proxy ext_processor.
    pub upstream: String,
    /// Auth verification endpoint path (e.g. `"/api/verify"`).
    pub uri: String,
    /// Response headers from the auth service to copy onto the allowed request
    /// (e.g. `["Remote-User", "Remote-Groups", "Remote-Email"]`).
    pub copy_headers: Vec<String>,
    /// Subrequest timeout in milliseconds (default 2000).
    pub timeout_ms: u64,
}

impl ForwardAuthConfig {
    /// Returns true if `path` is matched by `path_prefix` and not excluded.
    pub fn matches_path(&self, path: &str) -> bool {
        path_matches_rule(path, &self.path_prefix, &self.exclude_prefixes)
    }

    /// Whether an internal rewrite from `requested` to `target` enters this rule's
    /// area; see [`BasicAuthConfig::entered_by_rewrite`].
    pub fn entered_by_rewrite(&self, requested: &str, target: &str) -> bool {
        self.matches_path(target) && !path_matches_rule_prefix(requested, &self.path_prefix)
    }
}

/// Built-in JWT validation rule (no external auth hop required).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JwtAuthConfig {
    /// URI prefix this rule protects (e.g. `"/api/"` or `"/"`).
    pub path_prefix: String,
    /// Optional URI prefixes excluded from this rule.
    pub exclude_prefixes: Vec<String>,
    /// Optional JWKS JSON endpoint URL (e.g. `"https://auth.example.com/.well-known/jwks.json"`).
    pub jwks_uri: Option<String>,
    /// JWKS cache refresh interval in seconds (default 300).
    pub jwks_refresh_secs: u64,
    /// Maximum age in seconds that stale JWKS keys may be served on refresh failure (default 3600).
    pub jwks_max_stale_secs: u64,
    /// Require the `exp` claim on every JWT (default `true`).
    pub require_exp: bool,
    /// Optional inline/static keys (JWK JSON string, HMAC secret, or PEM public key)
    /// for offline verification and unit tests.
    pub static_keys: Vec<JwtStaticKey>,
    /// Expected `iss` claim (optional; verified if set).
    pub issuer: Option<String>,
    /// Expected `aud` claim (optional; verified if set).
    pub audience: Option<String>,
    /// Allowed clock skew in seconds for `exp`/`nbf` validation (default 60).
    pub leeway_secs: u64,
    /// Header name to extract the token from (default `"authorization"`, stripping `"Bearer "`).
    pub header_name: Option<String>,
    /// Optional cookie name fallback to extract the token from if header is absent.
    pub cookie_name: Option<String>,
    /// Map of `(jwt_claim_name, request_header_name)` to inject on valid tokens
    /// (e.g. `[("sub", "X-Auth-Sub"), ("email", "X-Auth-Email")]`).
    pub claim_headers: Vec<(String, String)>,
}

impl JwtAuthConfig {
    /// Returns true if `path` is matched by `path_prefix` and not excluded.
    pub fn matches_path(&self, path: &str) -> bool {
        path_matches_rule(path, &self.path_prefix, &self.exclude_prefixes)
    }

    /// Whether an internal rewrite from `requested` to `target` enters this rule's
    /// area; see [`BasicAuthConfig::entered_by_rewrite`].
    pub fn entered_by_rewrite(&self, requested: &str, target: &str) -> bool {
        self.matches_path(target) && !path_matches_rule_prefix(requested, &self.path_prefix)
    }
}

/// Static key material for built-in JWT verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JwtStaticKey {
    /// Optional key ID (`kid`) matched against the JWT header `kid`.
    pub kid: Option<String>,
    /// Algorithm: `"HS256"`, `"RS256"`, `"ES256"`, or `"EdDSA"`.
    pub alg: String,
    /// Key material: raw secret string for HS256, or SubjectPublicKeyInfo DER
    /// (base64/PEM) for asymmetric algorithms, or a single JWK JSON object.
    pub key: String,
}

fn path_matches_prefix(path: &str, prefix: &str) -> bool {
    if prefix.is_empty() || prefix == "/" {
        return true;
    }
    let norm = prefix.trim_end_matches('/');
    if norm.is_empty() {
        return true;
    }
    if let Some(rest) = path.strip_prefix(norm) {
        rest.is_empty() || rest.starts_with('/')
    } else {
        false
    }
}

/// Strip RFC 3986 / Servlet matrix parameters (`;...`) from each path segment and
/// collapse any resulting `.` / `..` segments (e.g. `/public/..;/admin/` -> `/admin/`).
/// Zero-allocation fast path when `path` contains no `;`.
fn strip_matrix_params(path: &str) -> std::borrow::Cow<'_, str> {
    if !path.contains(';') {
        return std::borrow::Cow::Borrowed(path);
    }
    let trailing_slash = path.ends_with('/') && path.len() > 1;
    let mut stack: Vec<&str> = Vec::new();
    for raw_seg in path.split('/') {
        let seg = raw_seg.split_once(';').map_or(raw_seg, |(head, _)| head);
        match seg {
            "" | "." => {}
            ".." => {
                stack.pop();
            }
            s => stack.push(s),
        }
    }
    let mut out = String::with_capacity(path.len());
    out.push('/');
    for (i, seg) in stack.iter().enumerate() {
        if i > 0 {
            out.push('/');
        }
        out.push_str(seg);
    }
    if trailing_slash && out.len() > 1 {
        out.push('/');
    }
    std::borrow::Cow::Owned(out)
}

fn path_matches_rule_prefix(path: &str, prefix: &str) -> bool {
    if path_matches_prefix(path, prefix) {
        return true;
    }
    let stripped = strip_matrix_params(path);
    matches!(stripped, std::borrow::Cow::Owned(_)) && path_matches_prefix(&stripped, prefix)
}

/// A rule applies if EITHER the raw path or the `;`-stripped normalized path matches
/// `path_prefix`; an exclusion applies ONLY if BOTH forms are excluded.
fn path_matches_rule(path: &str, prefix: &str, exclude_prefixes: &[String]) -> bool {
    let stripped = strip_matrix_params(path);
    let raw_in = path_matches_prefix(path, prefix);
    let stripped_in = match &stripped {
        std::borrow::Cow::Borrowed(_) => raw_in,
        std::borrow::Cow::Owned(s) => path_matches_prefix(s, prefix),
    };
    if !raw_in && !stripped_in {
        return false;
    }
    if exclude_prefixes.is_empty() {
        return true;
    }
    let raw_ex = exclude_prefixes
        .iter()
        .any(|ex| path_matches_prefix(path, ex));
    let stripped_ex = match &stripped {
        std::borrow::Cow::Borrowed(_) => raw_ex,
        std::borrow::Cow::Owned(s) => exclude_prefixes.iter().any(|ex| path_matches_prefix(s, ex)),
    };
    !(raw_ex && stripped_ex)
}

/// A per-vhost log file declared in `<logging>` (#248), with LiteSpeed rolling
/// parameters. `$VAR`s are already substituted at parse time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VhostLogFile {
    pub path: PathBuf,
    /// Roll the live file once it exceeds this many bytes (LSWS `rollingSize`;
    /// 50M default). `0` disables size rolling.
    pub rolling_bytes: u64,
    /// Prune rolled files older than this many days (LSWS `keepDays`; 0 disables).
    pub keep_days: u64,
    /// LSWS `logHeaders` bitmask (1 Referer, 2 User-Agent, 4 Host; default 3).
    pub log_headers: u8,
    /// Explicit response notes to include in this vhost's access log.
    pub log_notes: Vec<String>,
}

impl VHostConfig {
    /// The configured per-directory access file name, defaulting to `.htaccess`
    /// when unset/empty (guards the `..Default::default()` construction path).
    pub fn access_file_name_or_default(&self) -> &str {
        if self.access_file_name.is_empty() {
            ".htaccess"
        } else {
            self.access_file_name.as_str()
        }
    }

    /// Whether `.htaccess` (`allowOverride`) is enabled for this vhost.
    pub fn htaccess_allowed(&self) -> bool {
        self.allow_override != 0
    }

    /// Whether ANY per-directory override processing may run. An EXPLICIT
    /// `<allowOverride>0</allowOverride>` forbids it outright; a merely-absent
    /// block defers to `<rewrite><autoLoadHtaccess>`.
    pub fn overrides_enabled(&self, auto_load_htaccess: bool) -> bool {
        if self.allow_override == 0 && self.allow_override_explicit {
            return false;
        }
        self.htaccess_allowed() || auto_load_htaccess
    }
}

/// Inline `<rewrite>` block: enable flag + the raw Apache-style rules text.
#[derive(Debug, Clone, Default)]
pub struct InlineRewrite {
    pub enable: bool,
    pub auto_load_htaccess: bool,
    pub base: Option<String>,
    /// Raw rules text (a whole Apache mod_rewrite snippet); parsed by hj-rewrite.
    pub rules: String,
}

/// A context entry from `<contextList>`, tagged by its `<type>` child.
#[derive(Debug, Clone)]
pub struct Context {
    pub kind: ContextKind,
    pub uri: String,
    pub location: Option<PathBuf>,
    /// For proxy/lsapi contexts: the ext-processor handler name.
    pub handler: Option<String>,
    pub enabled: bool,
    /// `<allowBrowse>`: `false` makes every request resolved to this static
    /// context a 403 (OLS `processURIEx`). Always `true` for proxy contexts.
    pub allow_browse: bool,
    /// Raw `<extraHeaders>` text (newline-delimited header ops).
    pub extra_headers: Vec<(String, String)>,
    /// `false` for `<extraHeaders>NONE`: the enclosing contexts' extra headers do not
    /// apply under this one either (OLS `HttpContext::setHeaderOps`).
    pub inherit_extra_headers: bool,
    /// Per-context `addDefaultCharset` (on/1/true/yes = `Some(true)`, any other
    /// value = `Some(false)`). `None` = absent: the context inherits the enclosing
    /// context's setting, together with its `charset` (OLS `HttpContext::inherit`).
    pub add_default_charset: Option<bool>,
    /// `defaultCharsetCustomized` (OLS key; `addDefaultCharsetCustomized` accepted);
    /// `None` = server default (UTF-8).
    pub charset: Option<String>,
    /// (#249) Context-level `<cachePolicy>` (LSWS six-flag set). A context whose
    /// `enable_cache=0` or `check_public_cache=0` FORBIDS public page-cache
    /// entries under its URI prefix regardless of the vhost policy; the private
    /// pair gates the private tier the same way. `None` = block absent ⇒ inherit.
    pub cache_policy: Option<ContextCachePolicy>,
    /// (Tier 2) Per-context request-body limit override. `None` = the server-wide
    /// `<tuning><maxReqBodySize>` applies. Set via a `<maxReqBodySize>` child of
    /// the `<context>` block (httpjet-native extension, not an LSWS field).
    pub max_body_override: Option<u64>,
    /// (Tier 2) Per-vhost bandwidth limit in bytes/sec. 0 = unlimited.
    pub bandwidth_limit: u64,
    /// (Tier 2) Per-context response timeout override. `None` = the server-wide
    /// timeout applies. Set via a `<responseTimeout>` child of the `<context>`
    /// block (seconds). Limits how long the server waits for the backend's
    /// response — useful for long-polling or slow-report contexts.
    pub timeout_override: Option<u64>,
    /// (Tier 2) nginx-shaped literal response-body substitution for this context.
    /// `None` = inherit nothing (no filtering).
    pub sub_filter: Option<Box<SubFilterConfig>>,
}

/// (Tier 2) nginx `sub_filter` parity: literal search/replace over an eligible
/// response body (200, not already encoded, matching Content-Type), buffered
/// with a cap — a body beyond the cap passes through RAW, never half-filtered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubFilterConfig {
    /// (search, replace) pairs applied in order.
    pub rules: Vec<(String, String)>,
    /// Replace only the FIRST occurrence of each rule (nginx sub_filter_once).
    pub once: bool,
    /// Eligible Content-Type base values (default `["text/html"]`).
    pub types: Vec<String>,
    /// Keep `Last-Modified` when filtering (ETag is always dropped — the
    /// entity changed, and httpjet's ETag shape is file-identity-derived).
    pub keep_last_modified: bool,
    /// Largest body filtered, before and after substitution (bytes); a larger
    /// one is served unfiltered. Default 4 MiB, at most [`Self::MAX_BODY_CEILING`].
    pub max_body: u64,
}

impl Default for SubFilterConfig {
    fn default() -> Self {
        SubFilterConfig {
            rules: Vec::new(),
            once: false,
            types: vec!["text/html".to_string()],
            keep_last_modified: false,
            max_body: 4 * 1024 * 1024,
        }
    }
}

impl SubFilterConfig {
    /// Ceiling for `subFilterMaxBody`: a filtered body is held whole in memory,
    /// once for the input and once for the output, per request.
    pub const MAX_BODY_CEILING: u64 = 64 * 1024 * 1024;

    /// True when any rule is configured.
    pub fn is_active(&self) -> bool {
        !self.rules.is_empty()
    }

    /// Content-Type eligibility: the base type (before `; parameters`) must
    /// equal one of the configured entries.
    pub fn matches_type(&self, content_type: &str) -> bool {
        let base = content_type.split(';').next().unwrap_or("").trim();
        self.types.iter().any(|t| t.eq_ignore_ascii_case(base))
    }
}

/// The LSWS per-context cache flags. All six are modeled for fidelity; httpjet's
/// enforcement uses the public pair (`enable_cache` + `check_public_cache`) and
/// the private pair (`enable_private_cache` + `check_private_cache`);
/// `respect_cacheable`/`enable_post_cache` are recorded for parity/diagnostics.
#[derive(Debug, Clone, Copy)]
pub struct ContextCachePolicy {
    pub check_public_cache: bool,
    pub check_private_cache: bool,
    pub respect_cacheable: bool,
    pub enable_cache: bool,
    pub enable_private_cache: bool,
    pub enable_post_cache: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContextKind {
    Static,
    Proxy,
    Lsapi,
    Cgi,
    Rails,
    Redirect,
    AppServer,
    Other,
}

#[derive(Debug, Clone)]
pub struct ScriptHandler {
    /// File suffix, lowercased (e.g. `"php"`).
    pub suffix: String,
    /// `<type>` mapped via `context_kind` (e.g. `lsapi` => [`ContextKind::Lsapi`]).
    pub kind: ContextKind,
    /// The ext-processor handler name (e.g. `"php8"`).
    pub handler: String,
    /// The `httpjet.toml` FastCGI route it belongs to. Empty: the whole vhost.
    pub path_prefix: String,
}

#[derive(Debug, Clone)]
pub struct WebSocketMap {
    pub uri: String,
    pub address: String,
    /// Private trust bundle for this WSS upstream.
    pub upstream_ca_file: Option<PathBuf>,
}

/// Per-vhost suEXEC isolation, parsed from LiteSpeed's per-vhost
/// `setUIDMode`/`chrootMode`/`chrootPath`.
///
/// The `user`/`group` names are resolved to numeric uid/gid in the **parent**
/// (never in `pre_exec`); see `JailConfig::resolve` in hj-lsapi. When
/// [`from_docroot_owner`](Self::from_docroot_owner) is set (OLS `UID_DOCROOT`),
/// the worker credentials come from the document root's owner instead of the
/// `user`/`group` fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VHostIsolation {
    /// User name (or numeric uid) to drop the worker to. Ignored when
    /// [`from_docroot_owner`](Self::from_docroot_owner) is set.
    pub user: String,
    /// Group name (or numeric gid). Empty = the user's primary group. Ignored
    /// when [`from_docroot_owner`](Self::from_docroot_owner) is set.
    pub group: String,
    /// chroot policy for the worker (see [`ChrootMode`]).
    pub chroot: ChrootMode,
    /// LiteSpeed `setUIDMode == UID_DOCROOT`: take the worker's uid/gid from the
    /// document root's owner rather than the `user`/`group` fields. This mirrors
    /// OLS `LocalWorker::workerExec` (localworker.cpp:440-456).
    pub from_docroot_owner: bool,
    /// Per-vhost Linux-namespace override (Phase 5a). `None` = **inherit** the
    /// server policy ([`SuExecPolicy::namespaces`]); `Some` replaces it wholesale
    /// for this vhost. Like the server policy, it is only honored when the server
    /// suEXEC feature is enabled and httpjet runs as root.
    pub namespaces: Option<NamespacePolicy>,
}

/// Where to `chroot` a suEXEC worker (LiteSpeed `chrootMode`):
/// `CHROOT_NONE`/`CHROOT_VHROOT`/`CHROOT_PATH` (localworker.cpp:473-483).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum ChrootMode {
    /// No chroot (`CHROOT_NONE`). Today's behavior.
    #[default]
    None,
    /// chroot into the vhost root (`CHROOT_VHROOT`).
    VhRoot,
    /// chroot into an explicit path (`CHROOT_PATH`).
    Path(PathBuf),
}

/// Per-vhost SSL. `ca_cert_file` here is **server chain material** appended to
/// the leaf when `cert_chain` is set — NOT a client verifier.
#[derive(Debug, Clone)]
pub struct VhSsl {
    pub key_file: PathBuf,
    pub cert_file: PathBuf,
    pub cert_chain: bool,
    pub ca_cert_file: Option<PathBuf>,
}

/// MIME type map (suffix -> content-type), from `mime.properties`.
#[derive(Debug, Clone, Default)]
pub struct MimeMap {
    pub by_suffix: BTreeMap<String, String>,
    /// The `default = <type>` entry (OLS `HttpMime::m_pDefault`): the type for a
    /// file whose suffix is absent or unmapped. `None` ⇒ `application/octet-stream`.
    pub default_type: Option<String>,
}

impl MimeMap {
    pub fn content_type(&self, suffix: &str) -> Option<&str> {
        self.by_suffix
            .get(&suffix.to_ascii_lowercase())
            .map(|s| s.as_str())
    }

    /// The fallback type for an absent or unmapped suffix.
    pub fn default_type(&self) -> &str {
        self.default_type
            .as_deref()
            .unwrap_or("application/octet-stream")
    }
}

#[cfg(test)]
mod proxy_sender_tests {
    use super::*;
    #[test]
    fn proxy_senders_require_explicit_valid_authority() {
        let mut listener = Listener {
            name: "p".into(),
            address: "*:80".into(),
            secure: false,
            vhost_map: vec![],
            tls: None,
            uds_path: None,
            proxy_protocol: true,
            proxy_protocol_peers: vec![],
        };
        assert!(listener.validate_proxy_protocol().is_err());
        listener.proxy_protocol_peers = vec!["192.0.2.1".into(), "198.51.100.0/24".into()];
        assert!(listener.validate_proxy_protocol().is_ok());
        assert!(listener.proxy_sender_allowed("::ffff:192.0.2.1".parse().unwrap()));
        assert!(listener.proxy_sender_allowed("198.51.100.12".parse().unwrap()));
        assert!(!listener.proxy_sender_allowed("203.0.113.1".parse().unwrap()));
        listener.proxy_protocol_peers.push("bad/99".into());
        assert!(listener.validate_proxy_protocol().is_err());
    }
}
