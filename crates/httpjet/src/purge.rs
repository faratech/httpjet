//! (OPS3) The loopback-gated page-cache ops endpoints on the main listener.
//!
//! Serves two reserved request paths, intercepted at the very top of the
//! pipeline (before vhost routing / the mTLS gate) so there is no extra socket
//! and no firewall change:
//! * [`PURGE_PATH`] — apply an `X-LiteSpeed-Purge` directive (`tag=…` / `*`)
//!   to the local page cache (the documented local ops purge, used by
//!   `lscache_purge.php` and the deploy smoke).
//! * [`READY_PATH`] — page-cache boot warm-scan readiness probe.
//!
//! Double-gated: (1) the reserved request path, (2) the RAW TCP peer IP must be
//! loopback (`127.0.0.1`/`::1`). The raw peer is un-spoofable over TCP (it is
//! the immediate connection source, not the XFF / CF-resolved client IP). A
//! request arriving via Cloudflare has peer = the CF edge's PUBLIC IP, fails
//! the gate, and falls through to normal handling (a plain 404) — the
//! endpoints are invisible to anything off-box. There is no shared secret:
//! loopback IS the trust boundary. A unix-socket listener (`--http-uds`) reports
//! every peer as loopback, so there the socket file's mode is the boundary.
//!
//! Methods: the purge endpoint accepts only POST and the readiness probe only
//! GET/HEAD; a trusted source using another method gets 405 with `Allow`.
//!
//! History: this module used to also fan purges out to the active-active peer
//! node (`--cache-peer`) and pull cross-node cache fills. The peer node was
//! decommissioned 2026-07-13; the fan-out/fill machinery was removed with it
//! (see git history), leaving the loopback endpoints.

use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use http::StatusCode;

use hj_core::{Body, Request, Response};
use hj_pagecache::Purge;

use crate::state::ServerState;

/// Reserved request path for a local ops page-cache purge (POST from loopback).
pub const PURGE_PATH: &str = "/__hj_cache_purge";
/// Reserved request path for a page-cache readiness probe (loopback only): 200 once the boot
/// warm-scan has finished, 503 while still warming. Lets an ops check or the restart-persistence
/// gate wait for warm-up WITHOUT probing a real URL — a probe during the scan window misses,
/// re-primes the key, wins `load_scanned`'s tie-break, and UNLINKS the persisted entry under test.
pub const READY_PATH: &str = "/__hj_cache_ready";
/// Header carrying the raw `X-LiteSpeed-Purge` directive.
const PURGE_HEADER: &str = "x-litespeed-purge";

/// The purge/readiness endpoint handler, shared behind the `ServerState` `Arc`.
/// Built whenever `--page-cache` is on. Gating its construction on anything
/// narrower once silently killed the loopback purge on single-node setups: the
/// POST fell through to the backend as a normal request. `Clone` is trivial and
/// lets a SIGHUP reload carry it into the next config generation.
#[derive(Clone)]
pub struct PurgeEndpoint {}

impl PurgeEndpoint {
    pub(crate) fn new() -> Self {
        Self {}
    }

    /// Pipeline hook: if `req` is a loopback request for a reserved cache
    /// endpoint, handle it and return the ack response; otherwise `None` (the
    /// caller falls through to normal request handling). Called at the top of
    /// both entry paths, so the per-request cost for normal traffic is a single
    /// path comparison.
    ///
    /// `peer_ip` MUST be the raw TCP peer (not the XFF-resolved client IP) — it
    /// is the sole authenticator, so an attacker-controlled forwarded header
    /// must never reach it.
    pub fn handle_inbound(
        &self,
        req: &Request,
        peer_ip: IpAddr,
        state: &Arc<ServerState>,
    ) -> Option<Inbound> {
        let path = req.uri().path();
        // A browser on this host (DNS rebinding, a page fetching 127.0.0.1) sends
        // `Origin`; local ops tools do not. Such a request never reaches either
        // endpoint, like the admin and metrics listeners.
        if (path == READY_PATH || path == PURGE_PATH)
            && req.headers().contains_key(http::header::ORIGIN)
        {
            return None;
        }
        // Readiness probe: same loopback source gate as the purge endpoint, invisible to
        // anyone else. 200 once the boot warm-scan is done, 503 while warming.
        if path == READY_PATH {
            if !source_trusted(peer_ip) {
                return None; // untrusted source → normal handling (404), endpoint stays invisible
            }
            if !ready_method_allowed(req.method()) {
                return Some(Inbound::Respond(method_not_allowed("GET, HEAD")));
            }
            let (warm, loaded) = state
                .page_cache
                .as_ref()
                .map(|pc| (pc.is_warm(), pc.scan_loaded()))
                .unwrap_or((true, 0));
            return Some(Inbound::Respond(ready_ack(warm, loaded)));
        }
        // Honor every X-LiteSpeed-Purge line, not just the first (#589):
        // Each line is a command group of its own (joined with ';'),
        // matching the backend-response path's get_all handling.
        let directive = combined_purge_directive(req.headers());
        match classify(req.method(), path, peer_ip, directive.as_deref()) {
            Verdict::Passthrough => None,
            Verdict::MethodNotAllowed => Some(Inbound::Respond(method_not_allowed("POST"))),
            Verdict::BadRequest => Some(Inbound::Respond(ack(StatusCode::BAD_REQUEST))),
            // Under vhost purge isolation there is no server-wide purge to offer here:
            // the only credential is "a local process", which every tenant's PHP is,
            // and a Host header is the caller's to choose. The endpoint does not exist
            // then; each vhost purges through its own responses.
            Verdict::Apply(_)
                if state
                    .page_cache
                    .as_ref()
                    .is_some_and(|store| store.config().isolate_vhost_purges) =>
            {
                None
            }
            Verdict::Apply(purge) => Some(Inbound::Purge(purge)),
        }
    }
}

/// What [`PurgeEndpoint::handle_inbound`] decided for a reserved-path request.
pub enum Inbound {
    /// Answer with this response.
    Respond(Response),
    /// A valid purge, for [`apply`].
    Purge(Purge),
}

/// Run `purge` and answer it. A purge holds the store's commit lock and unlinks every
/// purged file (a `*` over ~100k entries takes about a second), so it runs on the
/// blocking pool: never on a serving core, whose other connections would stall with it.
pub async fn apply(purge: Purge, state: &Arc<ServerState>) -> Response {
    if let Some(store) = state.page_cache.clone() {
        // Only reached without isolation, where the vhost name is not read: tags are
        // server-wide.
        let _ = tokio::task::spawn_blocking(move || {
            crate::lscache::execute_vhost_purge(&store, "", purge);
        })
        .await;
        state
            .metrics
            .purges_received
            .fetch_add(1, Ordering::Relaxed);
    }
    ack(StatusCode::NO_CONTENT)
}

/// The pure authenticate-and-classify step — no I/O, no store, no `Request` —
/// the security-critical logic, fully unit-testable.
#[derive(Debug, PartialEq, Eq)]
enum Verdict {
    /// Not a (valid-source) purge: fall through to normal request handling.
    Passthrough,
    /// A trusted source used a method other than POST.
    MethodNotAllowed,
    /// Valid source (loopback), but no usable purge directive.
    BadRequest,
    /// Valid source + valid directive.
    Apply(Purge),
}

/// Source-IP gate shared by the purge and readiness endpoints: only loopback (a local ops
/// request) is trusted. `to_canonical` unwraps an IPv4-mapped IPv6 peer so a dual-stack
/// `::ffff:127.0.0.1` still matches. Any other source — a CF-relayed request (peer = the CF
/// edge's PUBLIC IP), a direct-to-origin attacker, or ANY LAN/VPC host — is untrusted and the
/// caller falls through to the normal 404 path, never learning the endpoint exists.
fn source_trusted(peer_ip: IpAddr) -> bool {
    peer_ip.to_canonical().is_loopback()
}

fn classify(
    method: &http::Method,
    path: &str,
    peer_ip: IpAddr,
    directive: Option<&str>,
) -> Verdict {
    if path != PURGE_PATH {
        return Verdict::Passthrough;
    }
    if !source_trusted(peer_ip) {
        return Verdict::Passthrough;
    }
    if method != http::Method::POST {
        return Verdict::MethodNotAllowed;
    }
    match directive {
        Some(d) if !d.trim().is_empty() => Verdict::Apply(endpoint_purge(d)),
        _ => Verdict::BadRequest,
    }
}

/// Combine all `X-LiteSpeed-Purge` header lines into one directive string
/// (non-UTF8 lines are skipped, as on the backend-response path).
fn combined_purge_directive(headers: &http::HeaderMap) -> Option<String> {
    let parts: Vec<&str> = headers
        .get_all(PURGE_HEADER)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .collect();
    // Each line is its own command group, so one line's scope never covers another's.
    (!parts.is_empty()).then(|| parts.join(";"))
}

/// The endpoint has no session to scope a `private` group to: an operator asking
/// for everything there gets everything.
fn endpoint_purge(directive: &str) -> Purge {
    let scoped = hj_pagecache::parse_purge_scoped(directive);
    if scoped.private_all {
        Purge::All
    } else {
        scoped.purge
    }
}

fn ready_method_allowed(method: &http::Method) -> bool {
    method == http::Method::GET || method == http::Method::HEAD
}

fn method_not_allowed(allow: &'static str) -> Response {
    http::Response::builder()
        .status(StatusCode::METHOD_NOT_ALLOWED)
        .header(http::header::ALLOW, allow)
        .body(Body::Empty)
        .unwrap()
}

fn ack(status: StatusCode) -> Response {
    http::Response::builder()
        .status(status)
        .body(Body::Empty)
        .unwrap()
}

/// Readiness response. Carries `x-hj-cache-ready: 1|0` (so a client can DISTINGUISH the real
/// endpoint from a normal app response at the same path on a binary that predates the endpoint —
/// which would route /__hj_cache_ready through the vhost and return a 200/301/404 page WITHOUT this
/// header) and `x-hj-cache-loaded: <n>` (entries the boot warm-scan restored from the file tier).
/// 200 + ready `1` = warm (boot scan done); 503 + `0` = still warming.
fn ready_ack(warm: bool, loaded: u64) -> Response {
    let (status, flag) = if warm {
        (StatusCode::OK, "1")
    } else {
        (StatusCode::SERVICE_UNAVAILABLE, "0")
    };
    http::Response::builder()
        .status(status)
        .header("x-hj-cache-ready", flag)
        .header("x-hj-cache-loaded", loaded.to_string())
        .body(Body::Empty)
        .unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;

    const OTHER_LAN: &str = "192.168.0.99"; // a private NON-loopback host (must be rejected)
    const PUBLIC: &str = "203.0.113.9"; // a public source (e.g. a CF edge / attacker)

    #[test]
    fn endpoint_lines_are_separate_groups_and_private_all_purges_all() {
        let mut headers = http::HeaderMap::new();
        headers.append(
            PURGE_HEADER,
            http::HeaderValue::from_static("private, tag=A"),
        );
        headers.append(PURGE_HEADER, http::HeaderValue::from_static("*"));
        let joined = combined_purge_directive(&headers).unwrap();
        assert_eq!(endpoint_purge(&joined), Purge::All);
        assert_eq!(endpoint_purge("private, *"), Purge::All);
        assert_eq!(endpoint_purge("tag=T1"), Purge::Tags(vec!["T1".into()]));
    }

    #[test]
    fn purge_requires_post_from_loopback() {
        for method in [http::Method::GET, http::Method::HEAD, http::Method::PUT] {
            assert_eq!(
                classify(&method, PURGE_PATH, "127.0.0.1".parse().unwrap(), Some("*")),
                Verdict::MethodNotAllowed,
                "{method}"
            );
        }
        assert_eq!(
            classify(
                &http::Method::POST,
                PURGE_PATH,
                "127.0.0.1".parse().unwrap(),
                Some("*")
            ),
            Verdict::Apply(Purge::All)
        );
    }

    #[test]
    fn untrusted_source_is_passthrough_for_every_method() {
        for method in [http::Method::GET, http::Method::POST, http::Method::DELETE] {
            assert_eq!(
                classify(&method, PURGE_PATH, PUBLIC.parse().unwrap(), Some("*")),
                Verdict::Passthrough,
                "{method}"
            );
        }
    }

    /// Regression (#589): multiple purge header lines must all take effect.
    #[test]
    fn multiple_purge_header_lines_combine() {
        let mut h = http::HeaderMap::new();
        h.append(PURGE_HEADER, "tag=T1".parse().unwrap());
        h.append(PURGE_HEADER, "tag=T2".parse().unwrap());
        let combined = combined_purge_directive(&h).expect("directive");
        assert_eq!(
            classify(
                &http::Method::POST,
                PURGE_PATH,
                "127.0.0.1".parse().unwrap(),
                Some(&combined)
            ),
            Verdict::Apply(Purge::Tags(vec!["T1".into(), "T2".into()]))
        );
        assert!(combined_purge_directive(&http::HeaderMap::new()).is_none());
    }

    #[test]
    fn ready_probe_allows_only_get_and_head() {
        assert!(ready_method_allowed(&http::Method::GET));
        assert!(ready_method_allowed(&http::Method::HEAD));
        assert!(!ready_method_allowed(&http::Method::POST));
        assert!(!ready_method_allowed(&http::Method::DELETE));
    }

    #[test]
    fn classify_allows_loopback() {
        for lo in ["127.0.0.1", "::1"] {
            assert_eq!(
                classify(
                    &http::Method::POST,
                    PURGE_PATH,
                    lo.parse().unwrap(),
                    Some("*")
                ),
                Verdict::Apply(Purge::All),
                "loopback {lo} should purge"
            );
        }
    }

    #[test]
    fn classify_applies_tags_from_loopback() {
        assert_eq!(
            classify(
                &http::Method::POST,
                PURGE_PATH,
                "127.0.0.1".parse().unwrap(),
                Some("tag=t1,t2")
            ),
            Verdict::Apply(Purge::Tags(vec!["t1".into(), "t2".into()]))
        );
    }

    #[test]
    fn classify_rejects_private_lan_source() {
        // Loopback-only: a private host on the LAN/VPC must NOT be able to purge.
        assert_eq!(
            classify(
                &http::Method::POST,
                PURGE_PATH,
                OTHER_LAN.parse().unwrap(),
                Some("*")
            ),
            Verdict::Passthrough
        );
    }

    #[test]
    fn classify_passes_through_public_source() {
        // A request via Cloudflare (peer = CF edge PUBLIC IP) or any direct attacker must
        // look like a normal 404, never revealing the endpoint.
        assert_eq!(
            classify(
                &http::Method::POST,
                PURGE_PATH,
                PUBLIC.parse().unwrap(),
                Some("*")
            ),
            Verdict::Passthrough
        );
    }

    #[test]
    fn classify_matches_ipv4_mapped_loopback_but_not_mapped_public() {
        // A dual-stack listener may report the v4 peer as ::ffff:127.0.0.1 — still loopback.
        assert_eq!(
            classify(
                &http::Method::POST,
                PURGE_PATH,
                "::ffff:127.0.0.1".parse().unwrap(),
                Some("*")
            ),
            Verdict::Apply(Purge::All)
        );
        // ...but a mapped PUBLIC v4 is still rejected.
        assert_eq!(
            classify(
                &http::Method::POST,
                PURGE_PATH,
                "::ffff:203.0.113.9".parse().unwrap(),
                Some("*")
            ),
            Verdict::Passthrough
        );
    }

    #[test]
    fn source_trusted_gate_matches_purge_semantics() {
        // The readiness endpoint reuses this gate: loopback trusted; a private host, a
        // public source, and an IPv4-mapped public are NOT.
        assert!(source_trusted("127.0.0.1".parse().unwrap()));
        assert!(source_trusted("::1".parse().unwrap()));
        assert!(source_trusted("::ffff:127.0.0.1".parse().unwrap()));
        assert!(!source_trusted(OTHER_LAN.parse().unwrap()));
        assert!(!source_trusted(PUBLIC.parse().unwrap()));
        assert!(!source_trusted("::ffff:203.0.113.9".parse().unwrap()));
    }

    #[test]
    fn classify_passes_through_non_purge_path() {
        assert_eq!(
            classify(
                &http::Method::POST,
                "/whats-new/",
                "127.0.0.1".parse().unwrap(),
                Some("*")
            ),
            Verdict::Passthrough
        );
    }

    #[test]
    fn classify_bad_request_when_no_directive() {
        assert_eq!(
            classify(
                &http::Method::POST,
                PURGE_PATH,
                "127.0.0.1".parse().unwrap(),
                None
            ),
            Verdict::BadRequest
        );
        assert_eq!(
            classify(
                &http::Method::POST,
                PURGE_PATH,
                "127.0.0.1".parse().unwrap(),
                Some("  ")
            ),
            Verdict::BadRequest
        );
    }

    #[test]
    fn peerless_endpoint_is_loopback_only_not_dead() {
        // Regression (kept from the peer era): the loopback ops purge must exist on a
        // single-node setup — gating the endpoint's construction on having a peer once
        // made the documented loopback purge fall through to the backend.
        let _pf = PurgeEndpoint::new();
        assert_eq!(
            classify(
                &http::Method::POST,
                PURGE_PATH,
                "127.0.0.1".parse().unwrap(),
                Some("*")
            ),
            Verdict::Apply(Purge::All),
            "loopback purge must work with no peers configured"
        );
        assert_eq!(
            classify(
                &http::Method::POST,
                PURGE_PATH,
                OTHER_LAN.parse().unwrap(),
                Some("*")
            ),
            Verdict::Passthrough,
            "non-loopback stays rejected"
        );
    }
}
