//! Native declarative `httpjet.toml` configuration parser.
//!
//! Compiles a clean, human-editable TOML file directly into the exact same
//! [`crate::model::ServerConfig`] intermediate representation that LiteSpeed
//! XML produces, so every downstream crate (`hj-core`, `hj-tls`, `hj-proxy`,
//! `hj-pagecache`, `httpjet`) operates identically regardless of config format.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde::Deserialize;

use crate::error::{ConfigError, Result};
use crate::model::*;
use crate::units::parse_bytes;

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct TomlConfig {
    #[serde(default)]
    server: TomlServer,
    #[serde(default)]
    tuning: TomlTuning,
    #[serde(default)]
    cache: TomlCache,
    #[serde(default)]
    listeners: Vec<TomlListener>,
    #[serde(default)]
    vhosts: Vec<TomlVhost>,
    #[serde(default)]
    mime: BTreeMap<String, String>,
}

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct TomlServer {
    name: Option<String>,
    user: Option<String>,
    group: Option<String>,
    index_files: Option<Vec<String>>,
    quic_enable: Option<bool>,
    use_ip_in_proxy_header: Option<u8>,
    follow_symlink: Option<bool>,
    #[serde(default)]
    trusted_proxies: Vec<String>,
    #[serde(default)]
    allow_ips: Vec<String>,
    #[serde(default)]
    deny_ips: Vec<String>,
    #[serde(default)]
    access_deny_dir: Vec<String>,
    health_path: Option<String>,
    access_log_format: Option<String>,
}

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct TomlTuning {
    max_connections: Option<u32>,
    conn_timeout_secs: Option<u64>,
    keep_alive_timeout_secs: Option<u64>,
    max_keep_alive_req: Option<u32>,
    max_req_url_len: Option<usize>,
    max_req_header_size: Option<usize>,
    max_req_body_size: Option<String>,
    enable_gzip: Option<bool>,
    enable_dyn_gzip: Option<bool>,
    enable_brotli: Option<bool>,
    enable_dyn_brotli: Option<bool>,
    enable_zstd: Option<bool>,
    enable_dyn_zstd: Option<bool>,
    gzip_level: Option<u32>,
    brotli_quality: Option<u32>,
    zstd_level: Option<u32>,
    per_ip_rate: Option<u32>,
    per_ip_rate_window_secs: Option<u64>,
    bandwidth_limit: Option<u64>,
}

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct TomlCache {
    store_path: Option<PathBuf>,
    default_ttl_secs: Option<u32>,
    default_private_ttl_secs: Option<u32>,
    cacheable_status: Option<Vec<u16>>,
    enable_post_cache: Option<bool>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TomlListener {
    name: String,
    address: String,
    #[serde(default)]
    secure: bool,
    tls: Option<TomlListenerTls>,
    #[serde(default)]
    proxy_protocol: bool,
    #[serde(default)]
    proxy_protocol_peers: Vec<String>,
    #[serde(default)]
    vhosts: Vec<TomlVhostMap>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TomlVhostMap {
    name: String,
    domains: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TomlListenerTls {
    cert: PathBuf,
    key: PathBuf,
    #[serde(default = "default_true")]
    cert_chain: bool,
    ca_cert: Option<PathBuf>,
    #[serde(default)]
    client_verify: u8,
    #[serde(default = "default_verify_depth")]
    verify_depth: u32,
    #[serde(default)]
    enable_stapling: bool,
    crl_file: Option<PathBuf>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TomlVhTls {
    cert: PathBuf,
    key: PathBuf,
    #[serde(default = "default_true")]
    cert_chain: bool,
    ca_cert: Option<PathBuf>,
}

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct TomlVhostCache {
    #[serde(default)]
    enable: bool,
    #[serde(default = "default_true")]
    public: bool,
    #[serde(default)]
    private: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TomlVhost {
    name: String,
    #[serde(default)]
    domains: Vec<String>,
    root: PathBuf,
    doc_root: Option<PathBuf>,
    index_files: Option<Vec<String>>,
    allow_symlink: Option<bool>,
    #[serde(default)]
    restrained: bool,
    #[serde(default)]
    allow_override: u32,
    #[serde(default)]
    disabled: bool,
    #[serde(default)]
    force_https: bool,
    spa_fallback: Option<String>,
    #[serde(default)]
    autoindex: bool,
    #[serde(default)]
    error_pages: BTreeMap<String, String>,
    tls: Option<TomlVhTls>,
    cache: Option<TomlVhostCache>,
    #[serde(default)]
    routes: Vec<TomlRoute>,
    #[serde(default)]
    websockets: Vec<TomlWebSocket>,
    #[serde(default)]
    redirects: Vec<TomlRedirect>,
    #[serde(default)]
    cors: Vec<TomlCors>,
    #[serde(default)]
    basic_auth: Vec<TomlBasicAuth>,
    #[serde(default)]
    forward_auth: Vec<TomlForwardAuth>,
    #[serde(default)]
    jwt_auth: Vec<TomlJwtAuth>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TomlRedirect {
    from: String,
    to: String,
    #[serde(default = "default_redirect_status")]
    status: u16,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TomlCors {
    path_prefix: Option<String>,
    #[serde(default)]
    allow_origins: Vec<String>,
    #[serde(default = "default_cors_methods")]
    allow_methods: Vec<String>,
    #[serde(default)]
    allow_headers: Vec<String>,
    #[serde(default)]
    expose_headers: Vec<String>,
    #[serde(default)]
    allow_credentials: bool,
    #[serde(default = "default_cors_max_age")]
    max_age_secs: u32,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TomlBasicAuth {
    path_prefix: Option<String>,
    #[serde(default)]
    exclude_prefixes: Vec<String>,
    #[serde(default = "default_basic_realm")]
    realm: String,
    #[serde(default)]
    users: BTreeMap<String, String>,
    htpasswd_file: Option<PathBuf>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TomlWebSocket {
    uri: String,
    address: String,
    upstream_ca_file: Option<PathBuf>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TomlSubFilter {
    rules: Vec<[String; 2]>,
    #[serde(default)]
    once: bool,
    types: Option<Vec<String>>,
    #[serde(default)]
    keep_last_modified: bool,
    max_body: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum StringOrVec {
    One(String),
    Many(Vec<String>),
}

impl StringOrVec {
    fn into_vec(self) -> Vec<String> {
        match self {
            StringOrVec::One(s) => vec![s],
            StringOrVec::Many(v) => v,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TomlRoute {
    path: String,
    location: Option<PathBuf>,
    #[serde(default)]
    proxy: Option<StringOrVec>,
    #[serde(default)]
    strip_prefix: bool,
    fastcgi: Option<String>,
    #[serde(default)]
    fastcgi_suffixes: Vec<String>,
    #[serde(default = "default_true")]
    enabled: bool,
    #[serde(default = "default_true")]
    allow_browse: bool,
    load_balance: Option<String>,
    #[serde(default)]
    weights: Vec<u16>,
    health_check: Option<TomlHealthCheck>,
    max_conns: Option<u32>,
    timeout_secs: Option<u64>,
    max_body_size: Option<String>,
    #[serde(default)]
    bandwidth_limit: u64,
    rate_limit: Option<u32>,
    rate_limit_window_secs: Option<u64>,
    #[serde(default)]
    headers: BTreeMap<String, String>,
    sub_filter: Option<TomlSubFilter>,
    cors: Option<TomlCors>,
    basic_auth: Option<TomlBasicAuth>,
    forward_auth: Option<TomlForwardAuth>,
    jwt_auth: Option<TomlJwtAuth>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TomlHealthCheck {
    #[serde(default = "default_hc_mode")]
    mode: String,
    #[serde(default = "default_hc_interval")]
    interval_secs: u64,
    #[serde(default = "default_hc_timeout")]
    timeout_secs: u64,
    #[serde(default = "default_hc_rise")]
    rise: u32,
    #[serde(default = "default_hc_fall")]
    fall: u32,
    #[serde(default = "default_hc_path")]
    path: String,
    host: Option<String>,
    #[serde(default = "default_hc_status")]
    expected_status: u16,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TomlForwardAuth {
    path_prefix: Option<String>,
    #[serde(default)]
    exclude_prefixes: Vec<String>,
    upstream: String,
    #[serde(default = "default_auth_uri")]
    uri: String,
    #[serde(default)]
    copy_headers: Vec<String>,
    #[serde(default = "default_auth_timeout_ms")]
    timeout_ms: u64,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TomlJwtAuth {
    path_prefix: Option<String>,
    #[serde(default)]
    exclude_prefixes: Vec<String>,
    jwks_uri: Option<String>,
    #[serde(default = "default_jwks_refresh_secs")]
    jwks_refresh_secs: u64,
    #[serde(default = "default_jwks_max_stale_secs")]
    jwks_max_stale_secs: u64,
    #[serde(default = "default_true")]
    require_exp: bool,
    #[serde(default)]
    static_keys: Vec<TomlJwtStaticKey>,
    issuer: Option<String>,
    audience: Option<String>,
    #[serde(default = "default_jwt_leeway_secs")]
    leeway_secs: u64,
    header_name: Option<String>,
    cookie_name: Option<String>,
    #[serde(default)]
    claim_headers: BTreeMap<String, String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TomlJwtStaticKey {
    kid: Option<String>,
    alg: String,
    key: String,
}

fn default_true() -> bool {
    true
}
fn default_jwks_max_stale_secs() -> u64 {
    3600
}
fn default_verify_depth() -> u32 {
    1
}
fn default_hc_mode() -> String {
    "http".to_string()
}
fn default_hc_interval() -> u64 {
    5
}
fn default_hc_timeout() -> u64 {
    2
}
fn default_hc_rise() -> u32 {
    2
}
fn default_hc_fall() -> u32 {
    3
}
fn default_hc_path() -> String {
    "/".to_string()
}
fn default_hc_status() -> u16 {
    200
}
fn default_auth_uri() -> String {
    "/".to_string()
}
fn default_auth_timeout_ms() -> u64 {
    2000
}
fn default_jwks_refresh_secs() -> u64 {
    300
}
fn default_jwt_leeway_secs() -> u64 {
    60
}
fn default_redirect_status() -> u16 {
    301
}
fn default_cors_methods() -> Vec<String> {
    vec![
        "GET".into(),
        "POST".into(),
        "PUT".into(),
        "PATCH".into(),
        "DELETE".into(),
        "OPTIONS".into(),
    ]
}
fn default_cors_max_age() -> u32 {
    86400
}
fn default_basic_realm() -> String {
    "Restricted".into()
}

fn parse_ext_address(raw: &str) -> ExtAddress {
    let trimmed = raw.trim();
    if let Some(uds) = trimmed
        .strip_prefix("uds://")
        .or_else(|| trimmed.strip_prefix("unix:"))
    {
        return ExtAddress::Uds(PathBuf::from(uds));
    }
    let plain_tcp = trimmed
        .strip_prefix("http://")
        .unwrap_or(trimmed)
        .trim_end_matches('/');
    if let Ok(sock) = plain_tcp.parse::<SocketAddr>() {
        return ExtAddress::Tcp(sock);
    }
    ExtAddress::HostPort(trimmed.to_string())
}

fn parse_lb_policy(path: &Path, raw: &str) -> Result<LoadBalancePolicy> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "" | "primary_first" | "failover" => Ok(LoadBalancePolicy::PrimaryFirst),
        "weighted_round_robin" | "round_robin" | "wrr" => Ok(LoadBalancePolicy::WeightedRoundRobin),
        "weighted_least_active" | "least_active" | "least_conn" => {
            Ok(LoadBalancePolicy::WeightedLeastActive)
        }
        "client_ip" | "ip_hash" => Ok(LoadBalancePolicy::ConsistentHash(AffinityKey::ClientIp)),
        other => {
            if let Some(h) = other.strip_prefix("header:") {
                return Ok(LoadBalancePolicy::ConsistentHash(AffinityKey::Header(
                    h.to_string(),
                )));
            }
            if let Some(c) = other.strip_prefix("cookie:") {
                return Ok(LoadBalancePolicy::ConsistentHash(AffinityKey::Cookie(
                    c.to_string(),
                )));
            }
            Err(ConfigError::InvalidValue {
                path: path.to_path_buf(),
                directive: "load_balance",
                value: raw.to_string(),
                reason: "expected primary_first, round_robin, least_active, client_ip, header:<name>, or cookie:<name>".into(),
            })
        }
    }
}

fn validate_path_prefix(config_path: &Path, directive: &'static str, prefix: &str) -> Result<()> {
    if !prefix.starts_with('/') {
        return Err(ConfigError::InvalidValue {
            path: config_path.to_path_buf(),
            directive,
            value: prefix.to_string(),
            reason: "path prefix must start with '/'".into(),
        });
    }
    Ok(())
}

fn validate_header_name(config_path: &Path, directive: &'static str, name: &str) -> Result<()> {
    if name.is_empty()
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(ConfigError::InvalidValue {
            path: config_path.to_path_buf(),
            directive,
            value: name.to_string(),
            reason: "invalid HTTP header name".into(),
        });
    }
    Ok(())
}

fn validate_jwks_uri(config_path: &Path, uri: &str) -> Result<()> {
    let u = uri.trim();
    if u.starts_with("https://") || u.starts_with("unix:") {
        return Ok(());
    }
    if let Some(rest) = u.strip_prefix("http://") {
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        if !authority.contains('@') {
            let valid_host_port = |host: &str| {
                authority == host
                    || authority
                        .strip_prefix(host)
                        .and_then(|s| s.strip_prefix(':'))
                        .is_some_and(|port| port.parse::<u16>().is_ok())
            };
            if valid_host_port("localhost")
                || valid_host_port("127.0.0.1")
                || valid_host_port("[::1]")
            {
                return Ok(());
            }
        }
    }
    Err(ConfigError::InvalidValue {
        path: config_path.to_path_buf(),
        directive: "jwt_auth.jwks_uri",
        value: uri.to_string(),
        reason: "jwks_uri must use https:// (except loopback http:// or unix: sockets)".into(),
    })
}

fn collect_identity_headers(
    forward_auth: &[ForwardAuthConfig],
    jwt_auth: &[JwtAuthConfig],
) -> Vec<String> {
    let mut set = std::collections::BTreeSet::new();
    let mut add = |name: &str| {
        let lower = name.to_ascii_lowercase();
        if !lower.is_empty() {
            let underscored = lower.replace('-', "_");
            let hyphenated = lower.replace('_', "-");
            set.insert(lower);
            set.insert(underscored);
            set.insert(hyphenated);
        }
    };
    for fa in forward_auth {
        for hdr in &fa.copy_headers {
            add(hdr);
        }
    }
    for ja in jwt_auth {
        for (_, hdr) in &ja.claim_headers {
            add(hdr);
        }
    }
    set.into_iter().collect()
}

fn convert_cors(config_path: &Path, c: TomlCors, default_prefix: &str) -> Result<CorsConfig> {
    if c.allow_credentials && c.allow_origins.iter().any(|o| o.trim() == "*") {
        return Err(ConfigError::InvalidValue {
            path: config_path.to_path_buf(),
            directive: "cors.allow_origins",
            value: "*".into(),
            reason: "allow_origins = [\"*\"] cannot be combined with allow_credentials = true; list explicit origins".into(),
        });
    }
    let path_prefix = c.path_prefix.unwrap_or_else(|| default_prefix.to_string());
    validate_path_prefix(config_path, "cors.path_prefix", &path_prefix)?;
    Ok(CorsConfig {
        path_prefix,
        allow_origins: c.allow_origins,
        allow_methods: c.allow_methods,
        allow_headers: c.allow_headers,
        expose_headers: c.expose_headers,
        allow_credentials: c.allow_credentials,
        max_age_secs: c.max_age_secs,
    })
}

fn convert_forward_auth(
    path: &Path,
    raw: TomlForwardAuth,
    default_prefix: &str,
) -> Result<ForwardAuthConfig> {
    if raw.upstream.trim().is_empty() {
        return Err(ConfigError::InvalidValue {
            path: path.to_path_buf(),
            directive: "forward_auth.upstream",
            value: raw.upstream,
            reason: "upstream must not be empty".into(),
        });
    }
    let path_prefix = raw
        .path_prefix
        .unwrap_or_else(|| default_prefix.to_string());
    validate_path_prefix(path, "forward_auth.path_prefix", &path_prefix)?;
    for ex in &raw.exclude_prefixes {
        validate_path_prefix(path, "forward_auth.exclude_prefixes", ex)?;
    }
    for hdr in &raw.copy_headers {
        validate_header_name(path, "forward_auth.copy_headers", hdr)?;
    }
    Ok(ForwardAuthConfig {
        path_prefix,
        exclude_prefixes: raw.exclude_prefixes,
        upstream: raw.upstream.trim().to_string(),
        uri: if raw.uri.starts_with('/') {
            raw.uri
        } else {
            format!("/{}", raw.uri)
        },
        copy_headers: raw.copy_headers,
        timeout_ms: raw.timeout_ms.max(100),
    })
}

fn convert_jwt_auth(path: &Path, raw: TomlJwtAuth, default_prefix: &str) -> Result<JwtAuthConfig> {
    if raw.jwks_uri.is_none() && raw.static_keys.is_empty() {
        return Err(ConfigError::InvalidValue {
            path: path.to_path_buf(),
            directive: "jwt_auth",
            value: String::new(),
            reason: "jwt_auth requires either jwks_uri or at least one static_keys entry".into(),
        });
    }
    let path_prefix = raw
        .path_prefix
        .unwrap_or_else(|| default_prefix.to_string());
    validate_path_prefix(path, "jwt_auth.path_prefix", &path_prefix)?;
    for ex in &raw.exclude_prefixes {
        validate_path_prefix(path, "jwt_auth.exclude_prefixes", ex)?;
    }
    if let Some(ref uri) = raw.jwks_uri {
        validate_jwks_uri(path, uri)?;
    }
    if let Some(ref h) = raw.header_name {
        validate_header_name(path, "jwt_auth.header_name", h)?;
    }
    for (_, hdr) in &raw.claim_headers {
        validate_header_name(path, "jwt_auth.claim_headers", hdr)?;
    }
    let mut static_keys = Vec::with_capacity(raw.static_keys.len());
    for k in raw.static_keys {
        if !matches!(
            k.alg.as_str(),
            "HS256"
                | "HS384"
                | "HS512"
                | "RS256"
                | "RS384"
                | "RS512"
                | "PS256"
                | "ES256"
                | "ES384"
                | "EdDSA"
        ) {
            return Err(ConfigError::InvalidValue {
                path: path.to_path_buf(),
                directive: "jwt_auth.static_keys.alg",
                value: k.alg,
                reason: "unsupported JWT algorithm (expected HS256/384/512, RS256/384/512, PS256, ES256/384, or EdDSA)".into(),
            });
        }
        if k.key.trim().is_empty() {
            return Err(ConfigError::InvalidValue {
                path: path.to_path_buf(),
                directive: "jwt_auth.static_keys.key",
                value: String::new(),
                reason: "JWT static key must not be empty".into(),
            });
        }
        static_keys.push(JwtStaticKey {
            kid: k.kid,
            alg: k.alg,
            key: k.key,
        });
    }
    Ok(JwtAuthConfig {
        path_prefix,
        exclude_prefixes: raw.exclude_prefixes,
        jwks_uri: raw.jwks_uri,
        jwks_refresh_secs: raw.jwks_refresh_secs.max(10),
        jwks_max_stale_secs: raw.jwks_max_stale_secs,
        require_exp: raw.require_exp,
        static_keys,
        issuer: raw.issuer,
        audience: raw.audience,
        leeway_secs: raw.leeway_secs,
        header_name: raw.header_name,
        cookie_name: raw.cookie_name,
        claim_headers: raw.claim_headers.into_iter().collect(),
    })
}

/// Parse a `httpjet.toml` document into the normalized [`ServerConfig`].
pub(crate) fn parse_toml_config(
    server_root: &Path,
    config_path: &Path,
    text: &str,
) -> Result<ServerConfig> {
    let raw: TomlConfig = toml::from_str(text).map_err(|e| ConfigError::Toml {
        path: config_path.to_path_buf(),
        msg: e.to_string(),
    })?;

    let mut tuning = Tuning::default();
    if let Some(v) = raw.tuning.max_connections {
        tuning.max_connections = v;
    }
    if let Some(v) = raw.tuning.conn_timeout_secs {
        tuning.conn_timeout = Duration::from_secs(v);
    }
    if let Some(v) = raw.tuning.keep_alive_timeout_secs {
        tuning.keep_alive_timeout = Duration::from_secs(v);
    }
    if let Some(v) = raw.tuning.max_keep_alive_req {
        tuning.max_keep_alive_req = v;
    }
    if let Some(v) = raw.tuning.max_req_url_len {
        tuning.max_req_url_len = v;
    }
    if let Some(v) = raw.tuning.max_req_header_size {
        tuning.max_req_header_size = v;
    }
    if let Some(ref s) = raw.tuning.max_req_body_size {
        tuning.max_req_body_size = parse_bytes(s).ok_or_else(|| ConfigError::InvalidValue {
            path: config_path.to_path_buf(),
            directive: "tuning.max_req_body_size",
            value: s.clone(),
            reason: "invalid byte size".into(),
        })?;
    }
    if let Some(v) = raw.tuning.enable_gzip {
        tuning.enable_gzip = v;
    }
    if let Some(v) = raw.tuning.enable_dyn_gzip {
        tuning.enable_dyn_gzip = v;
    }
    if let Some(v) = raw.tuning.enable_brotli {
        tuning.enable_brotli = v;
    }
    if let Some(v) = raw.tuning.enable_dyn_brotli {
        tuning.enable_dyn_brotli = v;
    }
    if let Some(v) = raw.tuning.enable_zstd {
        tuning.enable_zstd = v;
    }
    if let Some(v) = raw.tuning.enable_dyn_zstd {
        tuning.enable_dyn_zstd = v;
    }
    if let Some(v) = raw.tuning.gzip_level {
        tuning.gzip_level = v.clamp(1, 9);
    }
    if let Some(v) = raw.tuning.brotli_quality {
        tuning.brotli_quality = v.min(11);
    }
    if let Some(v) = raw.tuning.zstd_level {
        tuning.zstd_level = v.clamp(1, 22);
    }
    if let Some(v) = raw.tuning.per_ip_rate {
        tuning.per_ip_rate = v;
    }
    if let Some(v) = raw.tuning.per_ip_rate_window_secs {
        tuning.per_ip_rate_window = Duration::from_secs(v.max(1));
    }
    if let Some(v) = raw.tuning.bandwidth_limit {
        tuning.bandwidth_limit = v;
    }

    let mut cache = CacheConfig::default();
    if let Some(p) = raw.cache.store_path {
        cache.store_path = p;
    }
    if let Some(v) = raw.cache.default_ttl_secs {
        cache.default_ttl_secs = v;
    }
    if let Some(v) = raw.cache.default_private_ttl_secs {
        cache.default_private_ttl_secs = v;
    }
    if let Some(v) = raw.cache.cacheable_status {
        cache.cacheable_status = v;
    }
    if let Some(v) = raw.cache.enable_post_cache {
        cache.enable_post_cache = v;
    }

    let mut access_control = Vec::new();
    for cidr in raw.server.trusted_proxies {
        access_control.push(AccessRule {
            spec: cidr,
            trusted: true,
            allow: true,
        });
    }
    for cidr in raw.server.deny_ips {
        access_control.push(AccessRule {
            spec: cidr,
            trusted: false,
            allow: false,
        });
    }
    if raw.server.allow_ips.is_empty() {
        access_control.push(AccessRule {
            spec: "ALL".to_string(),
            trusted: false,
            allow: true,
        });
    } else {
        for cidr in raw.server.allow_ips {
            access_control.push(AccessRule {
                spec: cidr,
                trusted: false,
                allow: true,
            });
        }
    }

    let security = Security {
        follow_symlink: raw.server.follow_symlink.unwrap_or(false),
        access_deny_dir: raw.server.access_deny_dir,
        access_control,
        ..Default::default()
    };

    let server_index_files = raw
        .server
        .index_files
        .unwrap_or_else(|| vec!["index.html".to_string(), "index.htm".to_string()]);

    let mut ext_processors = Vec::new();
    let mut vhosts = BTreeMap::new();
    let mut vhost_order = Vec::new();
    let mut auto_vhost_maps = Vec::new();

    for vh in raw.vhosts {
        let domains = if vh.domains.is_empty() {
            vec!["*".to_string()]
        } else {
            vh.domains
        };
        for d in &domains {
            if crate::is_unsupported_wildcard_domain(d) {
                return Err(ConfigError::InvalidValue {
                    path: config_path.to_path_buf(),
                    directive: "vhosts.domains",
                    value: d.clone(),
                    reason: "unsupported wildcard domain pattern".into(),
                });
            }
        }
        auto_vhost_maps.push(VhostMap {
            vhost: vh.name.clone(),
            domains,
        });

        let doc_root = vh.doc_root.unwrap_or_else(|| vh.root.clone());
        let effective_symlink = if vh.restrained {
            false
        } else {
            vh.allow_symlink.unwrap_or(security.follow_symlink)
        };

        let mut contexts = Vec::new();
        let mut script_handlers = Vec::new();
        let mut forward_auth = Vec::new();
        let mut jwt_auth = Vec::new();
        let mut route_rate_limits = Vec::new();
        let mut strip_prefix_routes = Vec::new();
        let mut cors = Vec::new();
        let mut basic_auth = Vec::new();
        let mut redirects = Vec::new();
        for r in vh.redirects {
            if !matches!(r.status, 301 | 302 | 303 | 307 | 308) {
                return Err(ConfigError::InvalidValue {
                    path: config_path.to_path_buf(),
                    directive: "vhosts.redirects.status",
                    value: r.status.to_string(),
                    reason: "redirect status must be 301, 302, 303, 307, or 308".into(),
                });
            }
            redirects.push(RedirectRule {
                from: r.from,
                to: r.to,
                status: r.status,
            });
        }
        for c in vh.cors {
            cors.push(convert_cors(config_path, c, "/")?);
        }
        for ba in vh.basic_auth {
            if ba.users.is_empty() && ba.htpasswd_file.is_none() {
                return Err(ConfigError::InvalidValue {
                    path: config_path.to_path_buf(),
                    directive: "vhosts.basic_auth",
                    value: String::new(),
                    reason: "basic_auth requires users or htpasswd_file".into(),
                });
            }
            let path_prefix = ba.path_prefix.unwrap_or_else(|| "/".into());
            validate_path_prefix(config_path, "vhosts.basic_auth.path_prefix", &path_prefix)?;
            for ex in &ba.exclude_prefixes {
                validate_path_prefix(config_path, "vhosts.basic_auth.exclude_prefixes", ex)?;
            }
            basic_auth.push(BasicAuthConfig {
                path_prefix,
                exclude_prefixes: ba.exclude_prefixes,
                realm: ba.realm,
                users: ba.users.into_iter().collect(),
                htpasswd_file: ba.htpasswd_file,
            });
        }
        let mut error_pages = BTreeMap::new();
        for (code_str, target) in vh.error_pages {
            let code = code_str
                .parse::<u16>()
                .map_err(|_| ConfigError::InvalidValue {
                    path: config_path.to_path_buf(),
                    directive: "vhosts.error_pages",
                    value: code_str.clone(),
                    reason: "error_pages key must be an HTTP status code (400..=599)".into(),
                })?;
            if !(400..=599).contains(&code) {
                return Err(ConfigError::InvalidValue {
                    path: config_path.to_path_buf(),
                    directive: "vhosts.error_pages",
                    value: code_str,
                    reason: "error_pages status code must be 400..=599".into(),
                });
            }
            error_pages.insert(code, target);
        }
        let websockets: Vec<WebSocketMap> = vh
            .websockets
            .into_iter()
            .map(|ws| WebSocketMap {
                uri: ws.uri,
                address: ws.address,
                upstream_ca_file: ws.upstream_ca_file,
            })
            .collect();

        for fa in vh.forward_auth {
            forward_auth.push(convert_forward_auth(config_path, fa, "/")?);
        }
        for ja in vh.jwt_auth {
            jwt_auth.push(convert_jwt_auth(config_path, ja, "/")?);
        }

        for (route_idx, route) in vh.routes.into_iter().enumerate() {
            validate_path_prefix(config_path, "routes.path", &route.path)?;
            if route.strip_prefix {
                strip_prefix_routes.push(route.path.clone());
            }
            if let Some(c) = route.cors {
                cors.push(convert_cors(config_path, c, &route.path)?);
            }
            if let Some(ba) = route.basic_auth {
                if ba.users.is_empty() && ba.htpasswd_file.is_none() {
                    return Err(ConfigError::InvalidValue {
                        path: config_path.to_path_buf(),
                        directive: "routes.basic_auth",
                        value: String::new(),
                        reason: "basic_auth requires users or htpasswd_file".into(),
                    });
                }
                let path_prefix = ba.path_prefix.unwrap_or_else(|| route.path.clone());
                validate_path_prefix(config_path, "routes.basic_auth.path_prefix", &path_prefix)?;
                for ex in &ba.exclude_prefixes {
                    validate_path_prefix(config_path, "routes.basic_auth.exclude_prefixes", ex)?;
                }
                basic_auth.push(BasicAuthConfig {
                    path_prefix,
                    exclude_prefixes: ba.exclude_prefixes,
                    realm: ba.realm,
                    users: ba.users.into_iter().collect(),
                    htpasswd_file: ba.htpasswd_file,
                });
            }
            if let Some(max_requests) = route.rate_limit
                && max_requests > 0
            {
                route_rate_limits.push(RouteRateLimit {
                    path_prefix: route.path.clone(),
                    max_requests,
                    window_secs: route.rate_limit_window_secs.unwrap_or(1).max(1),
                });
            }
            if let Some(fa) = route.forward_auth {
                forward_auth.push(convert_forward_auth(config_path, fa, &route.path)?);
            }
            if let Some(ja) = route.jwt_auth {
                jwt_auth.push(convert_jwt_auth(config_path, ja, &route.path)?);
            }
            let max_body_override = match route.max_body_size {
                Some(ref s) => Some(parse_bytes(s).ok_or_else(|| ConfigError::InvalidValue {
                    path: config_path.to_path_buf(),
                    directive: "routes.max_body_size",
                    value: s.clone(),
                    reason: "invalid byte size".into(),
                })?),
                None => None,
            };
            let extra_headers: Vec<(String, String)> = route
                .headers
                .into_iter()
                .map(|(k, v)| ("set".to_string(), format!("{k} {v}")))
                .collect();
            let sub_filter = match route.sub_filter {
                Some(sf) => {
                    let mut cfg = SubFilterConfig::default();
                    cfg.rules = sf.rules.into_iter().map(|[a, b]| (a, b)).collect();
                    cfg.once = sf.once;
                    if let Some(types) = sf.types {
                        cfg.types = types;
                    }
                    cfg.keep_last_modified = sf.keep_last_modified;
                    if let Some(ref mb) = sf.max_body {
                        let parsed = parse_bytes(mb).ok_or_else(|| ConfigError::InvalidValue {
                            path: config_path.to_path_buf(),
                            directive: "routes.sub_filter.max_body",
                            value: mb.clone(),
                            reason: "invalid byte size".into(),
                        })?;
                        cfg.max_body = parsed.min(SubFilterConfig::MAX_BODY_CEILING);
                    }
                    Some(Box::new(cfg))
                }
                None => None,
            };

            if let Some(fcgi_addr) = route.fastcgi {
                let proc_name = format!("toml_fcgi_{}_{}", vh.name, route_idx);
                ext_processors.push(ExtProcessor {
                    name: proc_name.clone(),
                    kind: ExtKind::FastCgi,
                    address: parse_ext_address(&fcgi_addr),
                    extra_addresses: Vec::new(),
                    load_balance: LoadBalanceConfig::default(),
                    client_cert_file: None,
                    client_key_file: None,
                    max_conns: route.max_conns.unwrap_or(100),
                    init_timeout: Duration::from_secs(route.timeout_secs.unwrap_or(60)),
                    retry_timeout: Duration::from_secs(0),
                    pc_keep_alive_timeout: Duration::from_secs(60),
                    resp_buffer: false,
                    env: Vec::new(),
                    auto_start: 0,
                    path: None,
                    backlog: 0,
                    instances: 1,
                    run_on_startup: 0,
                });
                let suffixes = if route.fastcgi_suffixes.is_empty() {
                    vec!["php".to_string()]
                } else {
                    route.fastcgi_suffixes
                };
                for suffix in suffixes {
                    script_handlers.push(ScriptHandler {
                        suffix: suffix.trim_start_matches('.').to_ascii_lowercase(),
                        kind: ContextKind::Cgi,
                        handler: proc_name.clone(),
                    });
                }
                // Preserve route-level headers/limits/sub_filter/location on FastCGI routes.
                if !extra_headers.is_empty()
                    || max_body_override.is_some()
                    || route.bandwidth_limit > 0
                    || route.timeout_secs.is_some()
                    || sub_filter.is_some()
                    || route.location.is_some()
                {
                    contexts.push(Context {
                        kind: ContextKind::Static,
                        uri: route.path,
                        location: route.location,
                        handler: None,
                        enabled: route.enabled,
                        allow_browse: route.allow_browse,
                        extra_headers,
                        inherit_extra_headers: true,
                        add_default_charset: None,
                        charset: None,
                        cache_policy: None,
                        max_body_override,
                        bandwidth_limit: route.bandwidth_limit,
                        timeout_override: route.timeout_secs,
                        sub_filter,
                    });
                }
            } else if let Some(proxy_spec) = route.proxy {
                let mut targets = proxy_spec.into_vec();
                if targets.is_empty() {
                    return Err(ConfigError::InvalidValue {
                        path: config_path.to_path_buf(),
                        directive: "routes.proxy",
                        value: String::new(),
                        reason: "proxy target list must not be empty".into(),
                    });
                }
                if !route.weights.is_empty() && route.weights.len() != targets.len() {
                    return Err(ConfigError::InvalidValue {
                        path: config_path.to_path_buf(),
                        directive: "routes.weights",
                        value: format!("{:?}", route.weights),
                        reason: format!(
                            "weights length ({}) must match proxy target count ({})",
                            route.weights.len(),
                            targets.len()
                        ),
                    });
                }
                let primary = parse_ext_address(&targets.remove(0));
                let extra_addresses = targets.iter().map(|s| parse_ext_address(s)).collect();
                let policy = match route.load_balance.as_deref() {
                    Some(lb) => parse_lb_policy(config_path, lb)?,
                    None if !route.weights.is_empty() => LoadBalancePolicy::WeightedRoundRobin,
                    None => LoadBalancePolicy::PrimaryFirst,
                };
                let health_check = route.health_check.map(|hc| HealthCheckConfig {
                    mode: hc.mode,
                    interval: Duration::from_secs(hc.interval_secs.max(1)),
                    timeout: Duration::from_secs(hc.timeout_secs.max(1)),
                    rise: hc.rise.max(1),
                    fall: hc.fall.max(1),
                    path: hc.path,
                    host: hc.host,
                    expected_status: hc.expected_status,
                });
                let proc_name = format!("toml_proxy_{}_{}", vh.name, route_idx);
                ext_processors.push(ExtProcessor {
                    name: proc_name.clone(),
                    kind: ExtKind::Proxy,
                    address: primary,
                    extra_addresses,
                    load_balance: LoadBalanceConfig {
                        health_check,
                        weights: route.weights,
                        policy,
                    },
                    client_cert_file: None,
                    client_key_file: None,
                    max_conns: route.max_conns.unwrap_or(100),
                    init_timeout: Duration::from_secs(route.timeout_secs.unwrap_or(60)),
                    retry_timeout: Duration::from_secs(0),
                    pc_keep_alive_timeout: Duration::from_secs(60),
                    resp_buffer: false,
                    env: Vec::new(),
                    auto_start: 0,
                    path: None,
                    backlog: 0,
                    instances: 1,
                    run_on_startup: 0,
                });
                contexts.push(Context {
                    kind: ContextKind::Proxy,
                    uri: route.path,
                    location: None,
                    handler: Some(proc_name),
                    enabled: route.enabled,
                    allow_browse: true,
                    extra_headers,
                    inherit_extra_headers: true,
                    add_default_charset: None,
                    charset: None,
                    cache_policy: None,
                    max_body_override,
                    bandwidth_limit: route.bandwidth_limit,
                    timeout_override: route.timeout_secs,
                    sub_filter,
                });
            } else {
                contexts.push(Context {
                    kind: ContextKind::Static,
                    uri: route.path,
                    location: route.location,
                    handler: None,
                    enabled: route.enabled,
                    allow_browse: route.allow_browse,
                    extra_headers,
                    inherit_extra_headers: true,
                    add_default_charset: None,
                    charset: None,
                    cache_policy: None,
                    max_body_override,
                    bandwidth_limit: route.bandwidth_limit,
                    timeout_override: route.timeout_secs,
                    sub_filter,
                });
            }
        }

        let vh_cfg = VHostConfig {
            doc_root,
            index_files: vh.index_files.unwrap_or_else(|| server_index_files.clone()),
            allow_symbol_link: effective_symlink,
            allow_symbol_link_override: vh.allow_symlink,
            contexts,
            script_handlers,
            websockets,
            vhssl: vh.tls.map(|t| VhSsl {
                key_file: t.key,
                cert_file: t.cert,
                cert_chain: t.cert_chain,
                ca_cert_file: t.ca_cert,
            }),
            cache_policy: vh.cache.map(|c| VhostCachePolicy {
                enable_cache: c.enable,
                enable_public: c.public,
                enable_private: c.private,
            }),
            allow_override: vh.allow_override,
            allow_override_explicit: true,
            access_file_name: ".htaccess".to_string(),
            disabled: vh.disabled,
            identity_headers: collect_identity_headers(&forward_auth, &jwt_auth),
            forward_auth,
            jwt_auth,
            route_rate_limits,
            force_https: vh.force_https,
            spa_fallback: vh.spa_fallback,
            redirects,
            strip_prefix_routes,
            cors,
            basic_auth,
            error_pages,
            autoindex: vh.autoindex,
            autoindex_off_contexts: Vec::new(),
            ..Default::default()
        };

        vhost_order.push(vh.name.clone());
        vhosts.insert(
            vh.name.clone(),
            VHostDecl {
                name: vh.name,
                vh_root: vh.root,
                config_file: config_path.to_path_buf(),
                allow_symbol_link: vh.allow_symlink,
                restrained: vh.restrained,
                enable_script: true,
                config: Some(Arc::new(vh_cfg)),
            },
        );
    }

    let mut listeners = Vec::with_capacity(raw.listeners.len());
    for l in raw.listeners {
        let uds_path = l
            .address
            .strip_prefix("unix:")
            .or_else(|| l.address.strip_prefix("uds:"))
            .map(PathBuf::from);
        if uds_path.is_some() && (l.secure || l.tls.is_some()) {
            return Err(ConfigError::InvalidValue {
                path: config_path.to_path_buf(),
                directive: "listeners.address",
                value: l.address,
                reason: "TLS over Unix domain socket is unsupported".into(),
            });
        }
        let vhost_map = if l.vhosts.is_empty() {
            auto_vhost_maps.clone()
        } else {
            let mut maps = Vec::with_capacity(l.vhosts.len());
            for vm in l.vhosts {
                for d in &vm.domains {
                    if crate::is_unsupported_wildcard_domain(d) {
                        return Err(ConfigError::InvalidValue {
                            path: config_path.to_path_buf(),
                            directive: "listeners.vhosts.domains",
                            value: d.clone(),
                            reason: "unsupported wildcard domain pattern".into(),
                        });
                    }
                }
                maps.push(VhostMap {
                    vhost: vm.name,
                    domains: vm.domains,
                });
            }
            maps
        };
        let tls = l.tls.map(|t| ListenerTls {
            key_file: t.key,
            cert_file: t.cert,
            cert_chain: t.cert_chain,
            ca_cert_file: t.ca_cert,
            client_verify: t.client_verify,
            verify_depth: t.verify_depth,
            enable_stapling: t.enable_stapling,
            crl_file: t.crl_file,
        });
        let listener = Listener {
            name: l.name,
            address: l.address,
            secure: l.secure || tls.is_some(),
            vhost_map,
            tls,
            uds_path,
            proxy_protocol: l.proxy_protocol,
            proxy_protocol_peers: l.proxy_protocol_peers,
        };
        if let Err(reason) = listener.validate_proxy_protocol() {
            return Err(ConfigError::InvalidValue {
                path: config_path.to_path_buf(),
                directive: "listeners.proxy_protocol",
                value: listener.name,
                reason,
            });
        }
        listeners.push(listener);
    }

    let mut mime = MimeMap::default();
    for (k, v) in raw.mime {
        if k.eq_ignore_ascii_case("default") {
            mime.default_type = Some(v);
        } else {
            mime.by_suffix.insert(k.to_ascii_lowercase(), v);
        }
    }

    let access_log_json = match raw.server.access_log_format.as_deref() {
        None => None,
        Some(v) if v.eq_ignore_ascii_case("json") => Some(true),
        Some(v) if v.eq_ignore_ascii_case("clf") => Some(false),
        Some(other) => {
            return Err(ConfigError::InvalidValue {
                path: config_path.to_path_buf(),
                directive: "server.access_log_format",
                value: other.to_string(),
                reason: "expected \"clf\" or \"json\"".into(),
            });
        }
    };

    Ok(ServerConfig {
        server_root: server_root.to_path_buf(),
        server_name: raw.server.name.unwrap_or_else(|| "httpjet".to_string()),
        user: raw.server.user.unwrap_or_else(|| "httpjet".to_string()),
        group: raw.server.group.unwrap_or_else(|| "httpjet".to_string()),
        index_files: server_index_files,
        tuning,
        quic_enable: raw.server.quic_enable.unwrap_or(true),
        use_ip_in_proxy_header: raw.server.use_ip_in_proxy_header.unwrap_or(2),
        expires: ExpiresConfig::default(),
        cache,
        security,
        suexec: SuExecPolicy::default(),
        ext_processors,
        php_config: None,
        listeners,
        vhosts,
        vhost_order,
        mime,
        health_path: raw.server.health_path,
        access_log_json,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_full_declarative_toml_config() {
        let doc = r#"
[server]
name = "edge-toml"
user = "httpjet"
group = "httpjet"
quic_enable = true
trusted_proxies = ["127.0.0.1/32", "10.0.0.0/8"]

[tuning]
max_connections = 50000
max_req_body_size = "32M"
enable_zstd = true

[cache]
default_ttl_secs = 600
cacheable_status = [200, 301, 302]

[[listeners]]
name = "http"
address = "*:8080"

[[listeners]]
name = "https"
address = "*:8443"
secure = true
[listeners.tls]
cert = "/etc/httpjet/tls/default.crt"
key = "/etc/httpjet/tls/default.key"

[[vhosts]]
name = "app"
domains = ["example.com", "*.example.com"]
root = "/var/www/app"
doc_root = "/var/www/app/public"

[vhosts.cache]
enable = true
public = true
private = false

[[vhosts.routes]]
path = "/api/"
proxy = ["http://127.0.0.1:9001", "http://127.0.0.1:9002"]
load_balance = "round_robin"
weights = [3, 1]
timeout_secs = 15
max_body_size = "4M"
[vhosts.routes.headers]
X-Frame-Options = "DENY"
[vhosts.routes.health_check]
path = "/healthz"
interval_secs = 5
expected_status = 200

[[vhosts.forward_auth]]
path_prefix = "/admin/"
exclude_prefixes = ["/admin/login"]
upstream = "http://127.0.0.1:9091"
uri = "/api/verify"
copy_headers = ["Remote-User", "Remote-Groups"]
timeout_ms = 1500

[[vhosts.jwt_auth]]
path_prefix = "/api/"
issuer = "https://auth.example.com/"
audience = "api-v1"
[vhosts.jwt_auth.claim_headers]
sub = "X-Auth-Sub"
[[vhosts.jwt_auth.static_keys]]
kid = "k1"
alg = "HS256"
key = "secret-key"
"#;
        let cfg = parse_toml_config(
            Path::new("/etc/httpjet"),
            Path::new("/etc/httpjet/httpjet.toml"),
            doc,
        )
        .expect("parse valid toml");

        assert_eq!(cfg.server_name, "edge-toml");
        assert_eq!(cfg.tuning.max_connections, 50000);
        assert_eq!(cfg.tuning.max_req_body_size, 32 * 1024 * 1024);
        assert_eq!(cfg.cache.default_ttl_secs, 600);
        assert_eq!(cfg.listeners.len(), 2);
        assert!(!cfg.listeners[0].secure);
        assert!(cfg.listeners[1].secure);
        assert_eq!(cfg.listeners[0].vhost_map.len(), 1);
        assert_eq!(cfg.listeners[0].vhost_map[0].vhost, "app");
        assert_eq!(cfg.ext_processors.len(), 1);
        assert_eq!(cfg.ext_processors[0].extra_addresses.len(), 1);
        assert_eq!(
            cfg.ext_processors[0].load_balance.policy,
            LoadBalancePolicy::WeightedRoundRobin
        );

        let vh = cfg
            .vhosts
            .get("app")
            .expect("vhost app")
            .config
            .as_ref()
            .expect("vh config");
        assert_eq!(vh.doc_root, PathBuf::from("/var/www/app/public"));
        assert_eq!(vh.contexts.len(), 1);
        assert_eq!(vh.contexts[0].kind, ContextKind::Proxy);
        assert_eq!(vh.contexts[0].max_body_override, Some(4 * 1024 * 1024));
        assert_eq!(vh.forward_auth.len(), 1);
        assert_eq!(vh.forward_auth[0].uri, "/api/verify");
        assert!(vh.forward_auth[0].matches_path("/admin/panel"));
        assert!(!vh.forward_auth[0].matches_path("/admin/login"));
        assert_eq!(vh.jwt_auth.len(), 1);
        assert_eq!(vh.jwt_auth[0].static_keys.len(), 1);
        assert!(vh.jwt_auth[0].matches_path("/api/v1/users"));
        assert!(!vh.jwt_auth[0].matches_path("/public/index.html"));
    }

    #[test]
    fn rejects_invalid_jwt_without_keys_or_jwks() {
        let doc = r#"
[[vhosts]]
name = "bad"
root = "/var/www"
[[vhosts.jwt_auth]]
path_prefix = "/api/"
"#;
        let err = parse_toml_config(Path::new("/etc/httpjet"), Path::new("httpjet.toml"), doc)
            .expect_err("must reject empty jwt_auth");
        assert!(matches!(
            err,
            ConfigError::InvalidValue {
                directive: "jwt_auth",
                ..
            }
        ));
    }

    #[test]
    fn rejects_unknown_fields() {
        let doc = r#"
[server]
nonexistent_knob = true
"#;
        let err = parse_toml_config(Path::new("/etc/httpjet"), Path::new("httpjet.toml"), doc)
            .expect_err("must reject unknown field");
        assert!(matches!(err, ConfigError::Toml { .. }));
    }

    #[test]
    fn parses_websockets_fastcgi_and_sub_filter() {
        let doc = r#"
[[listeners]]
name = "http"
address = "*:8080"

[[vhosts]]
name = "site"
domains = ["site.example.com"]
root = "/var/www/site"

[[vhosts.websockets]]
uri = "/ws/"
address = "127.0.0.1:9100"

[[vhosts.routes]]
path = "/"
fastcgi = "unix:/run/php-fpm.sock"
fastcgi_suffixes = ["php", "phtml"]

[[vhosts.routes]]
path = "/blog/"
proxy = "http://127.0.0.1:8088"
rate_limit = 20
rate_limit_window_secs = 60
[vhosts.routes.sub_filter]
rules = [["http://internal", "https://site.example.com"]]
once = true
max_body = "8M"
"#;
        let cfg = parse_toml_config(Path::new("/etc/httpjet"), Path::new("httpjet.toml"), doc)
            .expect("parse ws + fastcgi + sub_filter");
        assert_eq!(cfg.ext_processors.len(), 2);
        assert_eq!(cfg.ext_processors[0].kind, ExtKind::FastCgi);
        assert!(matches!(cfg.ext_processors[0].address, ExtAddress::Uds(_)));
        let vh = cfg.vhosts["site"].config.as_ref().unwrap();
        assert_eq!(vh.websockets.len(), 1);
        assert_eq!(vh.websockets[0].uri, "/ws/");
        assert_eq!(vh.script_handlers.len(), 2);
        assert_eq!(vh.script_handlers[0].suffix, "php");
        assert_eq!(vh.script_handlers[0].kind, ContextKind::Cgi);
        assert_eq!(vh.route_rate_limits.len(), 1);
        assert_eq!(vh.route_rate_limits[0].path_prefix, "/blog/");
        assert_eq!(vh.route_rate_limits[0].max_requests, 20);
        assert_eq!(vh.route_rate_limits[0].window_secs, 60);
        let sf = vh.contexts[0].sub_filter.as_ref().expect("sub_filter set");
        assert!(sf.once);
        assert_eq!(sf.max_body, 8 * 1024 * 1024);
        assert_eq!(
            sf.rules,
            vec![("http://internal".into(), "https://site.example.com".into())]
        );
    }

    #[test]
    fn parses_essential_day1_features() {
        let doc = r#"
[server]
health_path = "/healthz"

[[listeners]]
name = "http"
address = "*:8080"

[[vhosts]]
name = "spa"
domains = ["app.example.com"]
root = "/var/www/spa"
force_https = true
spa_fallback = "/index.html"
autoindex = true

[vhosts.error_pages]
404 = "/404.html"
500 = "/500.html"

[[vhosts.redirects]]
from = "/old/*"
to = "https://app.example.com/new/"
status = 301

[[vhosts.cors]]
path_prefix = "/api/"
allow_origins = ["https://app.example.com"]
allow_credentials = true

[[vhosts.basic_auth]]
path_prefix = "/admin/"
realm = "Admin"
[vhosts.basic_auth.users]
admin = "$2y$10$abcdefghijklmnopqrstuv"

[[vhosts.routes]]
path = "/api/v1/"
proxy = "http://127.0.0.1:9000"
strip_prefix = true
"#;
        let cfg = parse_toml_config(Path::new("/etc/httpjet"), Path::new("httpjet.toml"), doc)
            .expect("parse day-1 features");
        assert_eq!(cfg.health_path.as_deref(), Some("/healthz"));
        let vh = cfg.vhosts["spa"].config.as_ref().unwrap();
        assert!(vh.has_native_middleware());
        assert!(vh.force_https);
        assert_eq!(vh.spa_fallback.as_deref(), Some("/index.html"));
        assert!(vh.autoindex);
        assert_eq!(
            vh.error_pages.get(&404).map(String::as_str),
            Some("/404.html")
        );
        assert_eq!(vh.redirects.len(), 1);
        assert_eq!(vh.cors.len(), 1);
        assert!(vh.cors[0].allow_credentials);
        assert_eq!(vh.basic_auth.len(), 1);
        assert_eq!(vh.strip_prefix_routes, vec!["/api/v1/"]);
    }

    #[test]
    fn fastcgi_route_preserves_headers_and_limits() {
        let doc = r#"
[[listeners]]
name = "http"
address = "*:8080"

[[vhosts]]
name = "php"
domains = ["php.example.com"]
root = "/var/www/php"

[[vhosts.routes]]
path = "/app/"
fastcgi = "127.0.0.1:9000"
max_body_size = "16M"
bandwidth_limit = 500000
timeout_secs = 30
[vhosts.routes.headers]
X-Frame-Options = "DENY"
"#;
        let cfg = parse_toml_config(Path::new("/etc/httpjet"), Path::new("httpjet.toml"), doc)
            .expect("parse fastcgi route with metadata");
        let vh = cfg.vhosts["php"].config.as_ref().unwrap();
        assert_eq!(vh.script_handlers.len(), 1);
        assert_eq!(vh.contexts.len(), 1);
        assert_eq!(vh.contexts[0].uri, "/app/");
        assert_eq!(vh.contexts[0].max_body_override, Some(16 * 1024 * 1024));
        assert_eq!(vh.contexts[0].bandwidth_limit, 500000);
        assert_eq!(vh.contexts[0].timeout_override, Some(30));
        assert_eq!(vh.contexts[0].extra_headers.len(), 1);
    }

    #[test]
    fn proxy_weights_defaults_to_wrr_and_rejects_length_mismatch() {
        let ok_doc = r#"
[[listeners]]
name = "http"
address = "*:8080"

[[vhosts]]
name = "lb"
domains = ["lb.example.com"]
root = "/var/www/lb"

[[vhosts.routes]]
path = "/api/"
proxy = ["http://127.0.0.1:9001", "http://127.0.0.1:9002"]
weights = [3, 1]
"#;
        let cfg = parse_toml_config(Path::new("/etc/httpjet"), Path::new("httpjet.toml"), ok_doc)
            .expect("parse weighted proxy");
        assert_eq!(cfg.ext_processors.len(), 1);
        assert_eq!(
            cfg.ext_processors[0].load_balance.policy,
            LoadBalancePolicy::WeightedRoundRobin
        );
        assert_eq!(cfg.ext_processors[0].load_balance.weights, vec![3, 1]);

        let bad_doc = r#"
[[listeners]]
name = "http"
address = "*:8080"

[[vhosts]]
name = "lb"
domains = ["lb.example.com"]
root = "/var/www/lb"

[[vhosts.routes]]
path = "/api/"
proxy = ["http://127.0.0.1:9001", "http://127.0.0.1:9002"]
weights = [3]
"#;
        assert!(
            parse_toml_config(
                Path::new("/etc/httpjet"),
                Path::new("httpjet.toml"),
                bad_doc
            )
            .is_err(),
            "mismatched weights length must fail closed"
        );
    }

    #[test]
    fn cors_rejects_wildcard_with_credentials() {
        let doc = r#"
[[listeners]]
name = "http"
address = "*:8080"

[[vhosts]]
name = "api"
domains = ["api.example.com"]
root = "/var/www/api"

[[vhosts.cors]]
path_prefix = "/"
allow_origins = ["*"]
allow_credentials = true
"#;
        assert!(
            parse_toml_config(Path::new("/etc/httpjet"), Path::new("httpjet.toml"), doc).is_err(),
            "wildcard allow_origins with allow_credentials = true must be rejected"
        );
    }
}
