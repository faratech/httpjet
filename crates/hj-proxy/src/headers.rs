//! Header rewriting for the reverse proxy hop.
//!
//! Implements the LiteSpeed-compatible forwarding semantics:
//! - hop-by-hop headers are stripped before the request leaves us and before
//!   the upstream response is handed back to the client;
//! - client-supplied forwarding aliases are removed and a canonical
//!   `X-Forwarded-For` is generated from the already-resolved client address;
//! - `X-Forwarded-Proto`, `X-Forwarded-Host` and `X-Real-IP` are set from the
//!   request context;
//! - the original `Host` header is preserved as seen by the client (we do not
//!   rewrite it to the upstream authority — LiteSpeed forwards the client Host
//!   so the backend can do name-based vhosting / generate correct absolute
//!   URLs).

use hj_core::ReqCtx;
use http::header::{CONNECTION, HOST, HeaderMap, HeaderName, HeaderValue};

/// Hop-by-hop headers that must never be forwarded across a proxy hop
/// (RFC 7230 §6.1). `Upgrade` is handled specially: it is stripped for ordinary
/// requests but preserved for WebSocket upgrades (see [`is_websocket_upgrade`]).
pub(crate) const HOP_BY_HOP: [HeaderName; 8] = [
    CONNECTION,
    HeaderName::from_static("keep-alive"),
    HeaderName::from_static("proxy-authenticate"),
    HeaderName::from_static("proxy-authorization"),
    HeaderName::from_static("te"),
    HeaderName::from_static("trailer"),
    HeaderName::from_static("transfer-encoding"),
    http::header::UPGRADE,
];

/// Remove all hop-by-hop headers from `headers`.
///
/// In addition to the well-known list, any header *named in* the `Connection`
/// header's comma list is also removed (per RFC 7230), then `Connection`
/// itself. When `keep_upgrade` is true the `Upgrade` header and a
/// `Connection: upgrade` token are left intact so a WebSocket/h2c upgrade can
/// be replayed to the upstream.
pub(crate) fn strip_hop_by_hop(headers: &mut HeaderMap, keep_upgrade: bool) {
    // Collect connection-token-named headers first (stack array for common <= 8 tokens).
    let mut stack: [Option<HeaderName>; 8] = [const { None }; 8];
    let mut stack_len = 0usize;
    let mut overflow: Vec<HeaderName> = Vec::new();
    for v in headers.get_all(CONNECTION).iter() {
        if let Ok(s) = v.to_str() {
            for tok in s.split(',') {
                let tok = tok.trim();
                if tok.is_empty() {
                    continue;
                }
                if keep_upgrade && tok.eq_ignore_ascii_case("upgrade") {
                    continue;
                }
                // RFC 9110 §7.6.1 forbids listing framing/routing headers such as
                // `Host` or `Content-Length` in `Connection`.
                if tok.eq_ignore_ascii_case("host") || tok.eq_ignore_ascii_case("content-length") {
                    continue;
                }
                if let Ok(name) = HeaderName::from_bytes(tok.as_bytes()) {
                    if stack_len < stack.len() {
                        stack[stack_len] = Some(name);
                        stack_len += 1;
                    } else {
                        overflow.push(name);
                    }
                }
            }
        }
    }
    for name in stack[..stack_len].iter_mut().filter_map(Option::take) {
        headers.remove(&name);
    }
    for name in overflow {
        headers.remove(&name);
    }

    for h in &HOP_BY_HOP {
        if keep_upgrade && *h == http::header::UPGRADE {
            continue;
        }
        headers.remove(h);
    }
    if keep_upgrade {
        headers.insert(CONNECTION, HeaderValue::from_static("upgrade"));
    }

    // Strip any Proxy-* headers (Proxy-Connection and friends are non-standard
    // hop-by-hop leftovers we never want to forward).
    let mut proxy_stack: [Option<HeaderName>; 8] = [const { None }; 8];
    let mut proxy_len = 0usize;
    let mut proxy_overflow: Vec<HeaderName> = Vec::new();
    for k in headers.keys() {
        let n = k.as_str();
        if n.len() >= 6 && n[..6].eq_ignore_ascii_case("proxy-") {
            if proxy_len < proxy_stack.len() {
                proxy_stack[proxy_len] = Some(k.clone());
                proxy_len += 1;
            } else {
                proxy_overflow.push(k.clone());
            }
        }
    }
    for name in proxy_stack[..proxy_len].iter_mut().filter_map(Option::take) {
        headers.remove(&name);
    }
    for name in proxy_overflow {
        headers.remove(&name);
    }
}

/// True if these request headers represent a WebSocket upgrade
/// (`Upgrade: websocket` + a `Connection` token containing `upgrade`).
pub fn is_websocket_upgrade(headers: &HeaderMap) -> bool {
    let upgrade_ws = headers.get_all(http::header::UPGRADE).iter().any(|v| {
        v.to_str().ok().is_some_and(|s| {
            s.split(',')
                .any(|t| t.trim().eq_ignore_ascii_case("websocket"))
        })
    });
    if !upgrade_ws {
        return false;
    }
    headers.get_all(CONNECTION).iter().any(|v| {
        v.to_str().ok().is_some_and(|s| {
            s.split(',')
                .any(|t| t.trim().eq_ignore_ascii_case("upgrade"))
        })
    })
}

/// Remove every client-controlled spelling commonly interpreted as forwarding
/// authority. The request pipeline has already authenticated the immediate
/// proxy and resolved `ReqCtx::client_ip`; downstream applications must see
/// only that canonical result, never an attacker-chosen alias.
fn strip_forwarding_authority(headers: &mut HeaderMap) {
    // Single pass over present keys (eliminates ~10 blind remove probes + a second key scan;
    // `is_forwarding_authority_header` already covers `FORWARDING_AUTHORITY_HEADERS`).
    let mut stack: [Option<HeaderName>; 8] = [const { None }; 8];
    let mut stack_len = 0usize;
    let mut overflow: Vec<HeaderName> = Vec::new();
    for name in headers.keys() {
        if hj_core::is_forwarding_authority_header(name.as_str()) {
            if stack_len < stack.len() {
                stack[stack_len] = Some(name.clone());
                stack_len += 1;
            } else {
                overflow.push(name.clone());
            }
        }
    }
    for name in stack[..stack_len].iter_mut().filter_map(Option::take) {
        headers.remove(name);
    }
    for name in overflow {
        headers.remove(name);
    }
}

/// Apply all forward-direction header rewrites to a request that is about to be
/// sent to the upstream. `keep_upgrade` preserves WebSocket upgrade headers.
///
/// Semantics:
/// - strip hop-by-hop headers,
/// - replace forwarding authority with the resolved `ctx.client_ip`,
/// - set `X-Forwarded-Proto` (`https` when `ctx.is_tls`, else `http`),
/// - set `X-Forwarded-Host` from the inbound `Host`,
/// - set `X-Real-IP` to `ctx.client_ip`,
/// - leave the original `Host` header untouched.
pub(crate) fn rewrite_request_headers(headers: &mut HeaderMap, ctx: &ReqCtx, keep_upgrade: bool) {
    // Capture the inbound Host before we touch anything, for X-Forwarded-Host
    // (shallow HeaderValue clone avoids String alloc + HeaderValue re-validation).
    let inbound_host = headers.get(HOST).filter(|v| v.to_str().is_ok()).cloned();

    strip_hop_by_hop(headers, keep_upgrade);
    strip_forwarding_authority(headers);

    // Format IP into a stack buffer (IPv6 max length is 45 bytes) to avoid a heap String.
    let mut ip_buf = [0u8; 48];
    let ip_len = {
        use std::io::Write;
        let mut cursor = std::io::Cursor::new(&mut ip_buf[..]);
        if write!(cursor, "{}", ctx.client_ip).is_ok() {
            cursor.position() as usize
        } else {
            0
        }
    };
    if let Some(ip_bytes) = ip_buf.get(..ip_len)
        && !ip_bytes.is_empty()
        && let Ok(val) = HeaderValue::from_bytes(ip_bytes)
    {
        headers.insert(HeaderName::from_static("x-forwarded-for"), val.clone());
        headers.insert(HeaderName::from_static("x-real-ip"), val);
    }

    headers.insert(
        HeaderName::from_static("x-forwarded-proto"),
        HeaderValue::from_static(if ctx.is_tls { "https" } else { "http" }),
    );

    if let Some(val) = inbound_host {
        headers.insert(HeaderName::from_static("x-forwarded-host"), val);
    }
}

/// Strip hop-by-hop headers from an upstream *response* before returning it to
/// the client. `keep_upgrade` is true only for a successful `101` switch.
pub(crate) fn sanitize_response_headers(headers: &mut HeaderMap, keep_upgrade: bool) {
    strip_hop_by_hop(headers, keep_upgrade);
    // Strip all internal cache/capsule/optimizer/ESI control headers so a
    // proxied upstream can never drive httpjet's page cache, purges, CDN
    // redirect-cache allow-list, or ESI assembly.
    for name in &hj_core::CONTROL_HEADER_NAMES {
        headers.remove(name);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;
    use std::sync::Arc;

    use hj_core::config::{ServerConfig, VHostConfig};
    use hj_core::{Proto, ReqCtx};

    fn dummy_ctx(client_ip: IpAddr, is_tls: bool) -> ReqCtx {
        // Build a minimal ServerConfig/VHostConfig via Default-ish construction.
        let server = ServerConfig {
            server_root: Default::default(),
            server_name: String::new(),
            user: String::new(),
            group: String::new(),
            index_files: vec![],
            tuning: Default::default(),
            quic_enable: false,
            use_ip_in_proxy_header: 0,
            expires: Default::default(),
            cache: Default::default(),
            security: Default::default(),
            suexec: Default::default(),
            ext_processors: vec![],
            php_config: None,
            listeners: vec![],
            vhosts: Default::default(),
            vhost_order: vec![],
            mime: Default::default(),
            ..ServerConfig::default()
        };
        ReqCtx {
            server: Arc::new(server),
            vhost_name: "test".into(),
            vhost: Arc::new(VHostConfig::default()),
            peer_ip: client_ip,
            client_ip,
            is_tls,
            protocol: Proto::Http1,
            trusted_proxy: false,
            forwarding_trusted: false,
            env: vec![],
            local_addr: "127.0.0.1:8080".parse().unwrap(),
            peer_port: 0,
            peer_unix: false,
            request_time: std::time::SystemTime::now(),
            request_id: Default::default(),
            tls: None,
            redirect_guard: None,
        }
    }

    #[test]
    fn xff_is_canonicalized_not_appended() {
        let mut h = HeaderMap::new();
        h.insert(
            HeaderName::from_static("x-forwarded-for"),
            HeaderValue::from_static("203.0.113.7, 70.0.0.1"),
        );
        let ctx = dummy_ctx("198.51.100.9".parse().unwrap(), false);
        rewrite_request_headers(&mut h, &ctx, false);
        let xff = h.get("x-forwarded-for").unwrap().to_str().unwrap();
        assert_eq!(xff, "198.51.100.9");
    }

    #[test]
    fn forwarding_aliases_are_removed_before_proxying() {
        let mut h = HeaderMap::new();
        for name in [
            "forwarded",
            "x-original-forwarded-for",
            "cf-connecting-ip",
            "true-client-ip",
            "x-forwarded-port",
        ] {
            h.insert(name, HeaderValue::from_static("for=203.0.113.66"));
        }
        let ctx = dummy_ctx("198.51.100.9".parse().unwrap(), true);
        rewrite_request_headers(&mut h, &ctx, false);
        for name in [
            "forwarded",
            "x-original-forwarded-for",
            "cf-connecting-ip",
            "true-client-ip",
            "x-forwarded-port",
        ] {
            assert!(!h.contains_key(name), "{name} survived canonicalization");
        }
        assert_eq!(h.get("x-forwarded-for").unwrap(), "198.51.100.9");
    }

    #[test]
    fn every_shared_forwarding_authority_name_is_canonicalized() {
        let mut h = HeaderMap::new();
        for name in hj_core::FORWARDING_AUTHORITY_HEADERS {
            h.insert(*name, HeaderValue::from_static("attacker-chosen"));
        }
        let ctx = dummy_ctx("198.51.100.9".parse().unwrap(), true);
        rewrite_request_headers(&mut h, &ctx, false);
        for name in hj_core::FORWARDING_AUTHORITY_HEADERS {
            assert_ne!(
                h.get(*name).map(|v| v.as_bytes()),
                Some(&b"attacker-chosen"[..]),
                "{name} survived canonicalization"
            );
        }
    }

    /// Regression (#601): synonyms outside the enumerated list are stripped at
    /// the upstream hop exactly as on the LSAPI feeds.
    #[test]
    fn forwarding_authority_synonyms_do_not_reach_upstreams() {
        let mut h = HeaderMap::new();
        let synonyms = [
            "x-client-ip",
            "proxy-client-ip",
            "wl-proxy-client-ip",
            "x-forwarded-scheme",
            "x-forwarded-protocol",
            "x-forwarded-ssl",
            "x_forwarded_for",
            "x-forwarded",
            "x-remote-addr",
            "cf-connecting-ipv6",
        ];
        for name in synonyms {
            h.insert(
                HeaderName::from_bytes(name.as_bytes()).unwrap(),
                HeaderValue::from_static("attacker-chosen"),
            );
        }
        h.insert(
            "x-requested-with",
            HeaderValue::from_static("XMLHttpRequest"),
        );
        h.insert("x-api-key", HeaderValue::from_static("k"));
        let ctx = dummy_ctx("198.51.100.9".parse().unwrap(), true);
        rewrite_request_headers(&mut h, &ctx, false);
        for name in synonyms {
            assert!(!h.contains_key(name), "{name} reached the upstream");
        }
        assert_eq!(h.get("x-forwarded-for").unwrap(), "198.51.100.9");
        assert_eq!(h.get("x-real-ip").unwrap(), "198.51.100.9");
        assert_eq!(h.get("x-forwarded-proto").unwrap(), "https");
        assert_eq!(h.get("x-requested-with").unwrap(), "XMLHttpRequest");
        assert_eq!(h.get("x-api-key").unwrap(), "k");
    }

    #[test]
    fn xff_sets_when_absent() {
        let mut h = HeaderMap::new();
        let ctx = dummy_ctx("198.51.100.9".parse().unwrap(), true);
        rewrite_request_headers(&mut h, &ctx, false);
        assert_eq!(h.get("x-forwarded-for").unwrap(), "198.51.100.9");
        assert_eq!(h.get("x-forwarded-proto").unwrap(), "https");
        assert_eq!(h.get("x-real-ip").unwrap(), "198.51.100.9");
    }

    #[test]
    fn host_preserved_and_forwarded_host_set() {
        let mut h = HeaderMap::new();
        h.insert(HOST, HeaderValue::from_static("example.com"));
        let ctx = dummy_ctx("10.0.0.1".parse().unwrap(), false);
        rewrite_request_headers(&mut h, &ctx, false);
        assert_eq!(h.get(HOST).unwrap(), "example.com");
        assert_eq!(h.get("x-forwarded-host").unwrap(), "example.com");
        assert_eq!(h.get("x-forwarded-proto").unwrap(), "http");
    }

    #[test]
    fn response_strips_untrusted_lscache_control_headers() {
        let mut headers = HeaderMap::new();
        for name in [
            "x-litespeed-purge",
            "x-litespeed-cache-control",
            "x-litespeed-tag",
            "x-litespeed-vary",
            "x-wf-capsule",
            "x-wf-capsule-tags",
        ] {
            headers.insert(name, HeaderValue::from_static("untrusted"));
        }

        sanitize_response_headers(&mut headers, false);

        for name in [
            "x-litespeed-purge",
            "x-litespeed-cache-control",
            "x-litespeed-tag",
            "x-litespeed-vary",
            "x-wf-capsule",
            "x-wf-capsule-tags",
        ] {
            assert!(!headers.contains_key(name), "{name} survived sanitization");
        }
    }

    #[test]
    fn hop_by_hop_stripped() {
        let mut h = HeaderMap::new();
        h.insert(
            CONNECTION,
            HeaderValue::from_static("keep-alive, X-Custom-Hop"),
        );
        h.insert("keep-alive", HeaderValue::from_static("timeout=5"));
        h.insert("x-custom-hop", HeaderValue::from_static("secret"));
        h.insert("transfer-encoding", HeaderValue::from_static("chunked"));
        h.insert("proxy-connection", HeaderValue::from_static("keep-alive"));
        h.insert("te", HeaderValue::from_static("trailers"));
        h.insert("x-keep", HeaderValue::from_static("yes"));
        let ctx = dummy_ctx("10.0.0.1".parse().unwrap(), false);
        rewrite_request_headers(&mut h, &ctx, false);
        assert!(!h.contains_key(CONNECTION));
        assert!(!h.contains_key("keep-alive"));
        assert!(
            !h.contains_key("x-custom-hop"),
            "connection-listed header not stripped"
        );
        assert!(!h.contains_key("transfer-encoding"));
        assert!(!h.contains_key("proxy-connection"));
        assert!(!h.contains_key("te"));
        assert!(h.contains_key("x-keep"), "ordinary header should survive");
    }

    #[test]
    fn websocket_upgrade_preserved_when_kept() {
        let mut h = HeaderMap::new();
        h.insert(CONNECTION, HeaderValue::from_static("Upgrade"));
        h.insert(http::header::UPGRADE, HeaderValue::from_static("websocket"));
        h.insert(
            "sec-websocket-key",
            HeaderValue::from_static("dGhlIHNhbXBsZSBub25jZQ=="),
        );
        assert!(is_websocket_upgrade(&h));
        let ctx = dummy_ctx("10.0.0.1".parse().unwrap(), false);
        rewrite_request_headers(&mut h, &ctx, true);
        assert_eq!(h.get(http::header::UPGRADE).unwrap(), "websocket");
        assert!(h.contains_key(CONNECTION));
        assert!(
            h.contains_key("sec-websocket-key"),
            "Sec-WebSocket-* preserved"
        );
    }

    #[test]
    fn websocket_upgrade_stripped_when_not_kept() {
        let mut h = HeaderMap::new();
        h.insert(CONNECTION, HeaderValue::from_static("Upgrade"));
        h.insert(http::header::UPGRADE, HeaderValue::from_static("websocket"));
        strip_hop_by_hop(&mut h, false);
        assert!(!h.contains_key(http::header::UPGRADE));
        assert!(!h.contains_key(CONNECTION));
    }

    #[test]
    fn websocket_upgrade_normalizes_connection_and_handles_split_headers() {
        let mut h = HeaderMap::new();
        h.append(CONNECTION, HeaderValue::from_static("keep-alive"));
        h.append(
            CONNECTION,
            HeaderValue::from_static("Upgrade, X-Forwarded-For, X-Real-IP"),
        );
        h.insert(http::header::UPGRADE, HeaderValue::from_static("websocket"));
        assert!(is_websocket_upgrade(&h));
        let ctx = dummy_ctx("10.0.0.1".parse().unwrap(), false);
        rewrite_request_headers(&mut h, &ctx, true);
        let conn_vals: Vec<_> = h
            .get_all(CONNECTION)
            .iter()
            .map(|v| v.to_str().unwrap())
            .collect();
        assert_eq!(conn_vals, vec!["upgrade"]);
        assert!(h.contains_key("x-forwarded-for"));
        assert!(h.contains_key("x-real-ip"));
    }

    #[test]
    fn connection_cannot_strip_content_length_or_host() {
        let mut h = HeaderMap::new();
        h.insert(
            CONNECTION,
            HeaderValue::from_static("Host, Content-Length, X-Hop"),
        );
        h.insert(HOST, HeaderValue::from_static("example.com"));
        h.insert(http::header::CONTENT_LENGTH, HeaderValue::from_static("42"));
        h.insert("x-hop", HeaderValue::from_static("remove-me"));
        strip_hop_by_hop(&mut h, false);
        assert_eq!(h.get(HOST).unwrap(), "example.com");
        assert_eq!(h.get(http::header::CONTENT_LENGTH).unwrap(), "42");
        assert!(!h.contains_key("x-hop"));
        assert!(!h.contains_key(CONNECTION));
    }
}
