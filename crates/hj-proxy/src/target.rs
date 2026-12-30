//! Proxy target resolution.
//!
//! A [`ProxyTarget`] names where a request should be forwarded. It can be built
//! from a configured `ExtProcessor{kind:Proxy}`, from a vhost `WebSocketMap`, or
//! parsed from an ad-hoc URL produced by a rewrite `[P]` rule
//! (e.g. `http://127.0.0.1:8002/$1`, `http://localhost:2812/tools.json`).
//!
//! The substituted path that follows the authority (already `$1`-expanded by
//! hj-rewrite) is carried in [`ProxyTarget::path_and_query`]; if empty the
//! original request path is used unchanged.

use std::fmt;
use std::time::Duration;

use hj_core::config::{ExtAddress, ExtProcessor, WebSocketMap};

/// Transport used to reach an upstream.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) enum TargetTransport {
    /// `host:port` reached over TCP (`HostPort` or already-resolved `Tcp`).
    Tcp(String),
    /// Unix domain socket at this path.
    Uds(String),
}

/// A resolved reverse-proxy destination.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyTarget {
    /// Configured scope distinguishes equally named vhost processors.
    pub scope: Option<String>,
    pub load_balance: hj_core::config::LoadBalanceConfig,
    /// Scheme as written (`http` / `https` / `ws` / `wss` / `h2` / `h2s`).
    /// `https`/`wss`/`h2s` indicate the *upstream* leg is TLS (rare for LSWS
    /// backends, but parsed).
    pub scheme: String,
    /// The authority used both for the TCP connection and the upstream `Host`
    /// fallback, e.g. `127.0.0.1:8002`.
    pub authority: String,
    /// How to physically reach the upstream.
    pub(crate) transport: TargetTransport,
    /// (Tier 1.2) Failover peers, tried in order when the primary's circuit
    /// breaker is open. Empty = single peer (the historical behavior).
    pub(crate) failover: Vec<TargetTransport>,
    /// Path (+query) to send upstream. Empty means "use the request's own
    /// path-and-query unchanged".
    pub path_and_query: String,
    /// Optional ext-processor / logical name (included in the pool identity for
    /// observability, but never used without the physical endpoint).
    pub name: Option<String>,
    /// Optional LiteSpeed extProcessor pool limits. Ad-hoc rewrite targets and
    /// websocket maps use the process defaults.
    pub max_conns: Option<u32>,
    pub keep_alive: Option<Duration>,
    pub connect_timeout: Option<Duration>,
    /// LiteSpeed `retryTimeout`: bounds the ONE transparent retry of a bodyless
    /// idempotent request whose pooled connection died between checkout and send
    /// (audit: parsed for years, consumed nowhere). `None`/zero → a 5 s cap.
    pub retry_timeout: Option<Duration>,
    /// (Tier 2) Per-context response timeout override (seconds). When set, replaces
    /// the upstream's default response_timeout for requests routed through this target.
    pub response_timeout_override: Option<Duration>,
    /// (Tier 2) Upstream mTLS: client certificate + key for TLS upstream connections.
    pub client_cert_file: Option<std::path::PathBuf>,
    pub client_key_file: Option<std::path::PathBuf>,
    /// Explicit trust roots for a WSS mapping, scoped to its pool.
    pub(crate) upstream_ca_file: Option<std::path::PathBuf>,
    /// (Tier 2) Speak HTTP/2 prior-knowledge to this upstream (`h2://`/`h2s://`).
    pub http2: bool,
    /// OLS `[P,E=Proxy-Host:value]`: replaces the outbound `Host` (and h2
    /// `:authority`). Set through [`Self::override_host`], which also moves the TLS
    /// SNI / pool identity to it.
    pub host_override: Option<String>,
}

impl ProxyTarget {
    pub fn in_scope(mut self, scope: impl Into<String>) -> Self {
        self.scope = Some(scope.into());
        self
    }
    /// (Tier 1.2) Ordered peer list for pool selection: `self` (primary) first,
    /// then the failover transports as peer targets. Len 1 = single peer.
    pub(crate) fn peers(&self) -> Vec<ProxyTarget> {
        let mut out = Vec::with_capacity(1 + self.failover.len());
        out.push(self.clone());
        for t in &self.failover {
            let mut p = self.clone();
            p.transport = t.clone();
            p.authority = match t {
                TargetTransport::Tcp(hp) => hp.clone(),
                TargetTransport::Uds(_) => "localhost".to_string(),
            };
            out.push(p);
        }
        out
    }

    /// True if the upstream leg should itself be TLS.
    pub fn is_tls(&self) -> bool {
        self.scheme.eq_ignore_ascii_case("https")
            || self.scheme.eq_ignore_ascii_case("wss")
            || self.scheme.eq_ignore_ascii_case("h2s")
    }

    /// True if this is a WebSocket scheme (`ws`/`wss`).
    pub fn is_websocket(&self) -> bool {
        self.scheme.eq_ignore_ascii_case("ws") || self.scheme.eq_ignore_ascii_case("wss")
    }

    /// The key under which connections to this target are pooled.
    pub fn pool_key(&self) -> String {
        match (&self.name, &self.transport) {
            (Some(n), TargetTransport::Tcp(hp)) => {
                format!("ext:{n}:tcp:{}://{hp}", self.scheme)
            }
            (Some(n), TargetTransport::Uds(p)) => format!("ext:{n}:uds:{p}"),
            (None, TargetTransport::Tcp(hp)) => format!("tcp:{}://{hp}", self.scheme),
            (None, TargetTransport::Uds(p)) => format!("uds:{p}"),
        }
    }

    /// Parse an ad-hoc proxy URL from a rewrite `[P]` rule.
    ///
    /// Accepts `http://host:port/path`, `https://...`, `ws://...`, `wss://...`,
    /// `h2://...` (HTTP/2 prior knowledge) and `h2s://...` (h2 over TLS), plus a
    /// Unix-socket form `unix:/path/to.sock|/upstream/path` (LiteSpeed `uds://`
    /// style). A missing port defaults to 80 for http/ws/h2 and 443 for
    /// https/wss/h2s. The path (if any) becomes [`Self::path_and_query`].
    /// True when the physical transport is a unix-domain socket. Rewrite-driven
    /// `[P]` targets are request-influenceable, so callers screen them against
    /// local resources before dialing; config-declared targets are operator-trusted.
    pub fn is_unix_transport(&self) -> bool {
        matches!(self.transport, TargetTransport::Uds(_))
    }

    /// Dial exactly `addr` — an address the caller already screened — while keeping
    /// [`Self::authority`] for the upstream `Host` and TLS SNI. Without this the dial
    /// resolves the authority again, and a rebinding name can answer the screen with
    /// one address and the dial with another. A unix transport is left unchanged.
    pub fn pin_tcp_addr(&mut self, addr: std::net::SocketAddr) {
        if matches!(self.transport, TargetTransport::Tcp(_)) {
            self.transport = TargetTransport::Tcp(addr.to_string());
            self.failover.clear();
        }
    }

    /// Send `host` as the upstream `Host` (OLS `Proxy-Host`). Call after the dial
    /// address is pinned: for a TLS leg the authority — the SNI and certificate name —
    /// becomes `host` with this target's port, while the transport keeps dialing the
    /// pinned address. An invalid authority is refused.
    pub fn override_host(&mut self, host: &str) -> Result<(), TargetParseError> {
        let host = host.trim();
        let parsed: http::uri::Authority = host
            .parse()
            .map_err(|_| TargetParseError(format!("invalid Proxy-Host {host:?}")))?;
        if host.contains('@') || http::HeaderValue::from_str(host).is_err() {
            return Err(TargetParseError(format!("invalid Proxy-Host {host:?}")));
        }
        if self.is_tls() {
            let port = parsed
                .port_u16()
                .or_else(|| {
                    self.authority
                        .rsplit_once(':')
                        .and_then(|(_, p)| p.parse().ok())
                })
                .unwrap_or_else(|| default_port(&self.scheme));
            self.authority = format!("{}:{port}", parsed.host());
        }
        self.host_override = Some(host.to_string());
        Ok(())
    }

    pub fn parse_url(url: &str) -> Result<ProxyTarget, TargetParseError> {
        let url = url.trim();
        if url.is_empty() {
            return Err(TargetParseError("empty target".into()));
        }

        // Unix-domain forms: `unix:/path.sock|/req/path` or `uds:///path.sock`.
        if let Some(rest) = url
            .strip_prefix("unix:")
            .or_else(|| url.strip_prefix("uds:"))
        {
            let rest = rest.trim_start_matches('/');
            let (sock, path) = match rest.split_once('|') {
                Some((s, p)) => (s.to_string(), normalize_path(p)),
                None => (rest.to_string(), String::new()),
            };
            if sock.is_empty() {
                return Err(TargetParseError("empty unix socket path".into()));
            }
            let sock = format!("/{}", sock.trim_start_matches('/'));
            return Ok(ProxyTarget {
                scope: None,
                load_balance: Default::default(),
                scheme: "http".into(),
                authority: "localhost".into(),
                transport: TargetTransport::Uds(sock),
                failover: Vec::new(),
                client_cert_file: None,
                client_key_file: None,
                upstream_ca_file: None,
                http2: false,
                path_and_query: path,
                name: None,
                max_conns: None,
                keep_alive: None,
                connect_timeout: None,
                retry_timeout: None,
                response_timeout_override: None,
                host_override: None,
            });
        }

        let (scheme, rest) = url
            .split_once("://")
            .ok_or_else(|| TargetParseError(format!("missing scheme in {url:?}")))?;
        let scheme = scheme.to_ascii_lowercase();
        if !matches!(
            scheme.as_str(),
            "http" | "https" | "ws" | "wss" | "h2" | "h2s"
        ) {
            return Err(TargetParseError(format!("unsupported scheme {scheme:?}")));
        }
        let http2 = matches!(scheme.as_str(), "h2" | "h2s");

        // Split authority from path/query. A query-only absolute URI (`http://h?x=1`)
        // is equivalent to path `/` plus that query.
        let path_start = rest.find('/').into_iter().chain(rest.find('?')).min();
        let (authority_raw, path) = match path_start {
            Some(i) if rest.as_bytes()[i] == b'?' => (&rest[..i], format!("/{}", &rest[i..])),
            Some(i) => (&rest[..i], normalize_path(&rest[i..])),
            None => (rest, String::new()),
        };
        if authority_raw.is_empty() {
            return Err(TargetParseError(format!("missing authority in {url:?}")));
        }
        // Strip any userinfo@ (we do not forward credentials in the authority).
        let authority_raw = authority_raw.rsplit('@').next().unwrap_or(authority_raw);

        let authority = authority_raw_with_port(authority_raw, &scheme);

        Ok(ProxyTarget {
            scope: None,
            load_balance: Default::default(),
            transport: TargetTransport::Tcp(authority.clone()),
            failover: Vec::new(),
            client_cert_file: None,
            client_key_file: None,
            upstream_ca_file: None,
            http2,
            scheme,
            authority,
            path_and_query: path,
            name: None,
            max_conns: None,
            keep_alive: None,
            connect_timeout: None,
            retry_timeout: None,
            response_timeout_override: None,
            host_override: None,
        })
    }

    /// Build a target from an `ExtProcessor` of kind `Proxy`.
    pub fn from_ext_processor(ep: &ExtProcessor) -> ProxyTarget {
        // Primary, fallback and health-check peers all use the same endpoint.
        let endpoint = |address: &ExtAddress| -> (String, bool, String, TargetTransport) {
            let (authority, transport) = match address {
                ExtAddress::Tcp(sa) => (sa.to_string(), TargetTransport::Tcp(sa.to_string())),
                ExtAddress::HostPort(hp) => {
                    if hp.contains("://")
                        && let Ok(parsed) = Self::parse_url(hp)
                    {
                        return (
                            parsed.scheme,
                            parsed.http2,
                            parsed.authority,
                            parsed.transport,
                        );
                    }
                    let authority =
                        authority_raw_with_port(hp.trim_start_matches("UDS://"), "http");
                    (authority.clone(), TargetTransport::Tcp(authority))
                }
                ExtAddress::Uds(p) => (
                    "localhost".to_owned(),
                    TargetTransport::Uds(p.to_string_lossy().into_owned()),
                ),
            };
            ("http".into(), false, authority, transport)
        };
        let (scheme, http2, authority, transport) = endpoint(&ep.address);
        let failover = ep.extra_addresses.iter().map(|a| endpoint(a).3).collect();
        ProxyTarget {
            scheme,
            scope: Some("server".into()),
            load_balance: ep.load_balance.clone(),
            http2,
            authority,
            transport,
            failover,
            path_and_query: String::new(),
            name: Some(ep.name.clone()),
            max_conns: Some(ep.max_conns),
            keep_alive: Some(ep.pc_keep_alive_timeout),
            connect_timeout: Some(ep.init_timeout),
            retry_timeout: Some(ep.retry_timeout),
            response_timeout_override: None,
            host_override: None,
            client_cert_file: ep.client_cert_file.clone(),
            client_key_file: ep.client_key_file.clone(),
            upstream_ca_file: None,
        }
    }

    /// Build a target from a vhost `WebSocketMap`. The map's `address` is a bare
    /// `host:port` (LiteSpeed form); scheme is set to `ws`.
    pub fn from_websocket_map(ws: &WebSocketMap) -> ProxyTarget {
        let addr = ws.address.trim();
        // Allow an explicit ws://… address too.
        if addr.contains("://") || addr.starts_with("unix:") || addr.starts_with("uds:") {
            if let Ok(mut t) = Self::parse_url(addr) {
                if t.scheme == "http" {
                    t.scheme = "ws".into();
                }
                t.upstream_ca_file = ws.upstream_ca_file.clone();
                t.name = Some(format!("websocket:{}", ws.uri));
                return t;
            }
        }
        let authority = authority_raw_with_port(addr, "ws");
        ProxyTarget {
            scheme: "ws".into(),
            scope: None,
            load_balance: Default::default(),
            http2: false,
            authority: authority.clone(),
            transport: TargetTransport::Tcp(authority),
            failover: Vec::new(),
            client_cert_file: None,
            client_key_file: None,
            upstream_ca_file: ws.upstream_ca_file.clone(),
            path_and_query: String::new(),
            name: Some(format!("websocket:{}", ws.uri)),
            max_conns: None,
            keep_alive: None,
            connect_timeout: None,
            retry_timeout: None,
            response_timeout_override: None,
            host_override: None,
        }
    }
}

impl fmt::Display for ProxyTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}://{}{}",
            self.scheme, self.authority, self.path_and_query
        )
    }
}

/// Default the port if the authority lacks one, returning `host:port`.
fn authority_raw_with_port(authority: &str, scheme: &str) -> String {
    // IPv6 literal `[::1]:port` or `[::1]`.
    if authority.starts_with('[') {
        if authority.contains("]:") {
            return authority.to_string();
        }
        let port = default_port(scheme);
        return format!("{authority}:{port}");
    }
    if authority.contains(':') {
        authority.to_string()
    } else {
        format!("{authority}:{}", default_port(scheme))
    }
}

fn default_port(scheme: &str) -> u16 {
    match scheme {
        "https" | "wss" | "h2s" => 443,
        _ => 80,
    }
}

/// Ensure the upstream path starts with `/` (the `find('/')` split already
/// guarantees this for parsed URLs, but rewrite output may omit it).
fn normalize_path(p: &str) -> String {
    if p.is_empty() {
        String::new()
    } else if p.starts_with('/') {
        p.to_string()
    } else {
        format!("/{p}")
    }
}

#[derive(Debug, Clone, thiserror::Error)]
#[error("invalid proxy target: {0}")]
pub struct TargetParseError(pub String);

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;

    use hj_core::config::{ExtKind, WebSocketMap};
    use std::time::Duration;

    #[test]
    fn parse_basic_http_with_path() {
        let t = ProxyTarget::parse_url("http://127.0.0.1:8002/tools.json").unwrap();
        assert_eq!(t.scheme, "http");
        assert_eq!(t.authority, "127.0.0.1:8002");
        assert_eq!(t.transport, TargetTransport::Tcp("127.0.0.1:8002".into()));
        assert_eq!(t.path_and_query, "/tools.json");
        assert!(!t.is_tls());
        assert!(!t.is_websocket());
    }

    #[test]
    fn pinned_target_dials_the_screened_address_but_keeps_the_authority() {
        let mut t = ProxyTarget::parse_url("https://rebind.example/x").unwrap();
        let addr: SocketAddr = "203.0.113.9:443".parse().unwrap();
        t.pin_tcp_addr(addr);
        assert_eq!(t.transport, TargetTransport::Tcp("203.0.113.9:443".into()));
        assert_eq!(t.authority, "rebind.example:443");
        assert_eq!(t.pool_key(), "tcp:https://203.0.113.9:443");

        let mut uds = ProxyTarget::parse_url("unix:/run/app.sock|/x").unwrap();
        uds.pin_tcp_addr(addr);
        assert!(uds.is_unix_transport());
    }

    #[test]
    fn parse_localhost_default_port() {
        let t = ProxyTarget::parse_url("http://localhost/$1").unwrap();
        assert_eq!(t.authority, "localhost:80");
        assert_eq!(t.path_and_query, "/$1");
    }

    #[test]
    fn parse_https_default_port() {
        let t = ProxyTarget::parse_url("https://backend.internal/api/v1").unwrap();
        assert_eq!(t.authority, "backend.internal:443");
        assert!(t.is_tls());
    }

    #[test]
    fn parse_no_path() {
        let t = ProxyTarget::parse_url("http://127.0.0.1:2812").unwrap();
        assert_eq!(t.authority, "127.0.0.1:2812");
        assert_eq!(t.path_and_query, "");
    }

    #[test]
    fn parse_query_only_absolute_target() {
        let t = ProxyTarget::parse_url("http://backend.internal?health=1").unwrap();
        assert_eq!(t.authority, "backend.internal:80");
        assert_eq!(t.path_and_query, "/?health=1");
    }

    #[test]
    fn parse_ws_scheme() {
        let t = ProxyTarget::parse_url("ws://127.0.0.1:8080/ws").unwrap();
        assert!(t.is_websocket());
        assert_eq!(t.authority, "127.0.0.1:8080");
    }

    #[test]
    fn parse_ipv6() {
        let t = ProxyTarget::parse_url("http://[::1]:9000/x").unwrap();
        assert_eq!(t.authority, "[::1]:9000");
        let t2 = ProxyTarget::parse_url("http://[::1]/x").unwrap();
        assert_eq!(t2.authority, "[::1]:80");
    }

    #[test]
    fn parse_unix_socket() {
        let t = ProxyTarget::parse_url("unix:/var/run/app.sock|/upstream/path").unwrap();
        assert_eq!(
            t.transport,
            TargetTransport::Uds("/var/run/app.sock".into())
        );
        assert_eq!(t.path_and_query, "/upstream/path");
    }

    #[test]
    fn parse_rejects_unknown_scheme() {
        assert!(ProxyTarget::parse_url("ftp://x/y").is_err());
        assert!(ProxyTarget::parse_url("").is_err());
        assert!(ProxyTarget::parse_url("noscheme").is_err());
    }

    #[test]
    fn from_ext_processor_tcp() {
        let ep = ExtProcessor {
            load_balance: Default::default(),
            name: "mcp-api".into(),
            kind: ExtKind::Proxy,
            address: ExtAddress::Tcp("127.0.0.1:8002".parse::<SocketAddr>().unwrap()),
            extra_addresses: vec![ExtAddress::Tcp(
                "127.0.0.1:8003".parse::<SocketAddr>().unwrap(),
            )],
            max_conns: 100,
            init_timeout: Duration::from_secs(60),
            retry_timeout: Duration::from_secs(0),
            pc_keep_alive_timeout: Duration::from_secs(60),
            resp_buffer: false,
            env: vec![],
            auto_start: 0,
            path: None,
            backlog: 0,
            client_cert_file: None,
            client_key_file: None,
            instances: 1,
            run_on_startup: 0,
        };
        let t = ProxyTarget::from_ext_processor(&ep);
        assert_eq!(t.authority, "127.0.0.1:8002");
        assert_eq!(t.name.as_deref(), Some("mcp-api"));
        assert_eq!(t.pool_key(), "ext:mcp-api:tcp:http://127.0.0.1:8002");
        // (Tier 1.2) The extra address becomes an ordered failover peer.
        assert_eq!(t.failover.len(), 1);
        assert_eq!(t.failover[0], TargetTransport::Tcp("127.0.0.1:8003".into()));
        let peers = t.peers();
        assert_eq!(peers.len(), 2);
        assert_eq!(peers[1].authority, "127.0.0.1:8003");
        assert_eq!(t.max_conns, Some(100));
        assert_eq!(t.keep_alive, Some(Duration::from_secs(60)));
        assert_eq!(t.connect_timeout, Some(Duration::from_secs(60)));
        let mut group = ep;
        group.extra_addresses = vec![
            ExtAddress::HostPort("[::1]".into()),
            ExtAddress::HostPort("secondary.test:8080".into()),
            ExtAddress::HostPort("http://fallback.test".into()),
            ExtAddress::Uds("/tmp/backend.sock".into()),
        ];
        for (raw, expected) in [
            ("origin.test", "origin.test:80"),
            ("[::1]", "[::1]:80"),
            ("[::1]:9090", "[::1]:9090"),
            ("http://origin.test", "origin.test:80"),
        ] {
            group.address = ExtAddress::HostPort(raw.into());
            let target = ProxyTarget::from_ext_processor(&group);
            let peers = target.peers();
            for (peer, authority) in peers.iter().zip([
                expected,
                "[::1]:80",
                "secondary.test:8080",
                "fallback.test:80",
            ]) {
                assert_eq!(peer.authority, authority);
                assert_eq!(peer.transport, TargetTransport::Tcp(authority.into()));
                assert!(peer.pool_key().ends_with(authority));
            }
            assert_eq!(
                peers[4].transport,
                TargetTransport::Uds("/tmp/backend.sock".into())
            );
        }
        group.address = ExtAddress::HostPort("https://origin.test".into());
        group.extra_addresses = vec![ExtAddress::HostPort("https://[::1]".into())];
        let tls = ProxyTarget::from_ext_processor(&group);
        assert!(tls.is_tls());
        assert_eq!(tls.authority, "origin.test:443");
        assert_eq!(tls.failover[0], TargetTransport::Tcp("[::1]:443".into()));
    }

    #[test]
    fn from_websocket_map_bare_hostport() {
        let ws = WebSocketMap {
            uri: "/".into(),
            address: "127.0.0.1:8001".into(),
            upstream_ca_file: None,
        };
        let t = ProxyTarget::from_websocket_map(&ws);
        assert!(t.is_websocket());
        assert_eq!(t.authority, "127.0.0.1:8001");
        assert_eq!(t.name.as_deref(), Some("websocket:/"));
        let explicit = ProxyTarget::from_websocket_map(&WebSocketMap {
            uri: "/chat".into(),
            address: "ws://127.0.0.1:8001/socket".into(),
            upstream_ca_file: None,
        });
        assert_eq!(explicit.name.as_deref(), Some("websocket:/chat"));
    }

    #[test]
    fn pool_key_distinguishes_adhoc() {
        let a = ProxyTarget::parse_url("http://127.0.0.1:8002/a").unwrap();
        let b = ProxyTarget::parse_url("http://127.0.0.1:8003/b").unwrap();
        assert_ne!(a.pool_key(), b.pool_key());
        // Path does not affect the pool key.
        let c = ProxyTarget::parse_url("http://127.0.0.1:8002/different").unwrap();
        assert_eq!(a.pool_key(), c.pool_key());
    }
}
