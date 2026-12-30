//! External forward-auth (`auth_request` / `forward_auth`) and built-in JWT
//! authentication middleware (Tier 1 G3 + Audit B3/B4/B6/E1/E2).
//!
//! Zero hot-path overhead when disabled: callers only enter [`enforce`] when
//! `!ctx.vhost.forward_auth.is_empty() || !ctx.vhost.jwt_auth.is_empty()`, and
//! on-core fast paths decline vhosts with auth rules configured.

use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aws_lc_rs::signature::{self, UnparsedPublicKey};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL};
use bytes::Bytes;
use dashmap::DashMap;
use hj_core::config::{ForwardAuthConfig, JwtAuthConfig, JwtStaticKey};
use hj_core::{Body, ReqCtx, Request, Response};
use hmac::{Hmac, KeyInit, Mac};
use http::StatusCode;
use http::header::{self, HeaderName, HeaderValue};
use http_body_util::{BodyExt, Empty};
use hyper::client::conn::http1::SendRequest;
use hyper_util::rt::TokioIo;
use serde::Deserialize;
use sha2::{Sha256, Sha384, Sha512};
use subtle::ConstantTimeEq;
use tokio::net::{TcpStream, UnixStream};

use crate::state::ServerState;

type HmacSha256 = Hmac<Sha256>;
type HmacSha384 = Hmac<Sha384>;
type HmacSha512 = Hmac<Sha512>;

const MAX_AUTH_RESP_BYTES: usize = 256 * 1024;
const MAX_JWKS_BYTES: usize = 512 * 1024;
const MAX_JWT_BYTES: usize = 16 * 1024;
const MAX_IDLE_CONNS_PER_UPSTREAM: usize = 16;
const POOL_IDLE_TTL: Duration = Duration::from_secs(30);
const JWKS_FORCE_REFRESH_COOLDOWN: Duration = Duration::from_secs(10);
const JWKS_ERROR_BACKOFF: Duration = Duration::from_secs(15);

/// Enforce any matching `forward_auth` or `jwt_auth` rules on `ctx.vhost`.
///
/// Returns `None` if all matching rules allow the request (after mutating `req`
/// headers with any propagated auth/claim headers), or `Some(Response)` to
/// short-circuit the request immediately.
pub(crate) async fn enforce(
    state: &ServerState,
    ctx: &ReqCtx,
    req: &mut Request,
    canonical_path: &str,
    host_foreign: bool,
) -> Option<Response> {
    // Strip every identity header declared by ANY forward_auth / jwt_auth rule
    // on this vhost (including `_` spellings) BEFORE matching rules or exclusions,
    // so an excluded or unprotected path cannot receive spoofed identity headers
    // or smuggled request trailers. Credentials stay until the rules have read them.
    let mut unset = Vec::new();
    if !ctx.vhost.identity_headers.is_empty() {
        strip_identity_headers(&ctx.vhost.identity_headers, req);
        unset.extend(CREDENTIAL_FIELDS.into_iter().filter(|field| {
            ctx.vhost
                .identity_headers
                .iter()
                .any(|id| id.eq_ignore_ascii_case(field.as_str()))
        }));
    }

    let refusal = enforce_rules(
        state,
        ctx,
        req,
        host_foreign,
        &mut unset,
        |rule| rule.matches_path(canonical_path),
        |rule| rule.matches_path(canonical_path).then_some(canonical_path),
    )
    .await;
    hold_credentials(req, unset);
    refusal
}

/// The rules guarding `targets`, where a request for `requested` was led.
/// Identity headers the rules of `requested` set stay in place. The fields in `unset`
/// hold what the client sent; those a rule here answers for are taken off the list.
pub(crate) async fn enforce_rewrite_target(
    state: &ServerState,
    ctx: &ReqCtx,
    req: &mut Request,
    requested: &str,
    targets: &[&str],
    host_foreign: bool,
    unset: &mut Vec<HeaderName>,
) -> Option<Response> {
    enforce_rules(
        state,
        ctx,
        req,
        host_foreign,
        unset,
        |rule| {
            targets
                .iter()
                .any(|target| rule.entered_by_rewrite(requested, target))
        },
        |rule| {
            targets
                .iter()
                .copied()
                .find(|target| rule.entered_by_rewrite(requested, target))
        },
    )
    .await
}

/// `forward_applies` gives the path to show the auth service.
async fn enforce_rules<'a>(
    state: &ServerState,
    ctx: &ReqCtx,
    req: &mut Request,
    host_foreign: bool,
    unset: &mut Vec<HeaderName>,
    jwt_applies: impl Fn(&JwtAuthConfig) -> bool,
    forward_applies: impl Fn(&ForwardAuthConfig) -> Option<&'a str>,
) -> Option<Response> {
    let na = &state.metrics.native_auth;
    for rule in &ctx.vhost.jwt_auth {
        if jwt_applies(rule) {
            match check_jwt_auth(req, rule).await {
                Ok(()) => {
                    na.jwt_auth_allow
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    unset.retain(|field| {
                        !rule
                            .claim_headers
                            .iter()
                            .any(|(_, set)| set.eq_ignore_ascii_case(field.as_str()))
                    });
                }
                Err(resp) => {
                    na.jwt_auth_deny
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    return Some(resp);
                }
            }
        }
    }

    for rule in &ctx.vhost.forward_auth {
        if let Some(path) = forward_applies(rule) {
            match check_forward_auth(ctx, req, rule, path, host_foreign).await {
                Ok(()) => {
                    na.forward_auth_allow
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    unset.retain(|field| {
                        !rule
                            .copy_headers
                            .iter()
                            .any(|set| set.eq_ignore_ascii_case(field.as_str()))
                    });
                }
                Err(resp) => {
                    match resp.status() {
                        StatusCode::GATEWAY_TIMEOUT => {
                            na.forward_auth_timeout
                                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        }
                        StatusCode::BAD_GATEWAY => {
                            na.forward_auth_error
                                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        }
                        _ => {
                            na.forward_auth_deny
                                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        }
                    }
                    return Some(resp);
                }
            }
        }
    }

    None
}

// ---------------------------------------------------------------------------
// External Forward-Auth (`auth_request`) with Keep-Alive Connection Pool
// ---------------------------------------------------------------------------

async fn check_forward_auth(
    ctx: &ReqCtx,
    req: &mut Request,
    cfg: &ForwardAuthConfig,
    canonical_path: &str,
    host_foreign: bool,
) -> Result<(), Response> {
    // Strip any copy_headers from the incoming request up front so a client
    // cannot spoof identity headers if the auth service omits one. Credentials go
    // to the auth service first.
    for hdr in &cfg.copy_headers {
        if let Ok(name) = HeaderName::from_bytes(hdr.as_bytes())
            && !is_client_credential(&name)
        {
            req.headers_mut().remove(&name);
        }
    }

    // The auth service is shown one `Authorization`; the backend must not see another.
    if super::native_mw::repeated_field(req, header::AUTHORIZATION.as_str()) {
        return Err(plain_error(StatusCode::BAD_REQUEST, "Bad Request"));
    }

    let timeout = Duration::from_millis(cfg.timeout_ms.max(100));
    let fut = send_forward_auth_subrequest(ctx, req, cfg, canonical_path, host_foreign);
    let auth_resp = match tokio::time::timeout(timeout, fut).await {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => {
            tracing::warn!(
                request_id = %ctx.request_id,
                vhost = %ctx.vhost_name,
                upstream = %cfg.upstream,
                error = %e,
                "forward_auth subrequest failed (fail-closed 502)"
            );
            return Err(plain_error(StatusCode::BAD_GATEWAY, "Bad Gateway"));
        }
        Err(_) => {
            tracing::warn!(
                request_id = %ctx.request_id,
                vhost = %ctx.vhost_name,
                upstream = %cfg.upstream,
                timeout_ms = cfg.timeout_ms,
                "forward_auth subrequest timed out (fail-closed 504)"
            );
            return Err(plain_error(StatusCode::GATEWAY_TIMEOUT, "Gateway Timeout"));
        }
    };

    let status = auth_resp.status();
    if status.is_success() {
        for hdr in &cfg.copy_headers {
            if let Ok(name) = HeaderName::from_bytes(hdr.as_bytes()) {
                req.headers_mut().remove(&name);
                for val in auth_resp.headers().get_all(&name) {
                    req.headers_mut().append(name.clone(), val.clone());
                }
            }
        }
        return Ok(());
    }

    if status == StatusCode::UNAUTHORIZED
        || status == StatusCode::FORBIDDEN
        || status.is_redirection()
    {
        return Err(forward_auth_denial_response(auth_resp));
    }

    tracing::warn!(
        request_id = %ctx.request_id,
        vhost = %ctx.vhost_name,
        upstream = %cfg.upstream,
        status = status.as_u16(),
        "forward_auth upstream returned unexpected status (fail-closed 502)"
    );
    Err(plain_error(StatusCode::BAD_GATEWAY, "Bad Gateway"))
}

fn forward_auth_denial_response(auth_resp: http::Response<Bytes>) -> Response {
    let status = auth_resp.status();
    let mut builder = http::Response::builder().status(status);
    for hdr in [
        header::LOCATION,
        header::WWW_AUTHENTICATE,
        header::SET_COOKIE,
        header::CONTENT_TYPE,
    ] {
        for val in auth_resp.headers().get_all(&hdr) {
            builder = builder.header(hdr.clone(), val.clone());
        }
    }
    builder = builder.header(header::CACHE_CONTROL, "no-store");
    let body = auth_resp.into_body();
    builder
        .body(Body::Full(body))
        .unwrap_or_else(|_| plain_error(status, ""))
}

fn build_subrequest(
    parsed: &ParsedUpstream,
    ctx: &ReqCtx,
    req: &Request,
    cfg: &ForwardAuthConfig,
    canonical_path: &str,
    host_foreign: bool,
) -> Result<http::Request<Empty<Bytes>>, String> {
    let orig_host = if host_foreign {
        ctx.vhost_name.as_str()
    } else {
        req.headers()
            .get(header::HOST)
            .and_then(|v| v.to_str().ok())
            .unwrap_or(&ctx.vhost_name)
    };
    let encoded_canonical = super::rewrite_glue::percent_encode_path(canonical_path);
    let orig_uri = match req.uri().query() {
        Some(q) if !q.is_empty() => format!("{encoded_canonical}?{q}"),
        _ => encoded_canonical,
    };
    let proto = if ctx.is_tls { "https" } else { "http" };
    let target_uri = join_base_and_uri(&parsed.base_path, &cfg.uri);

    let mut sub_builder = http::Request::builder()
        .method(http::Method::GET)
        .uri(&target_uri)
        .header(header::HOST, &parsed.host_header)
        .header("x-forwarded-method", req.method().as_str())
        .header("x-forwarded-uri", orig_uri)
        .header("x-forwarded-host", orig_host)
        .header("x-forwarded-for", ctx.client_ip.to_string())
        .header("x-forwarded-proto", proto);

    // Join all Cookie header fields with "; " (RFC 9113 §8.2.3: HTTP/2 and HTTP/3
    // clients commonly split cookies across multiple `cookie:` header fields).
    let mut cookies = req.headers().get_all(header::COOKIE).iter();
    if let Some(first) = cookies.next() {
        if let Some(second) = cookies.next() {
            let mut joined = Vec::with_capacity(first.len() + second.len() + 2);
            joined.extend_from_slice(first.as_bytes());
            joined.extend_from_slice(b"; ");
            joined.extend_from_slice(second.as_bytes());
            for extra in cookies {
                joined.extend_from_slice(b"; ");
                joined.extend_from_slice(extra.as_bytes());
            }
            if let Ok(hv) = HeaderValue::from_bytes(&joined) {
                sub_builder = sub_builder.header(header::COOKIE, hv);
            }
        } else {
            sub_builder = sub_builder.header(header::COOKIE, first.clone());
        }
    }
    if let Some(auth) = req.headers().get(header::AUTHORIZATION) {
        sub_builder = sub_builder.header(header::AUTHORIZATION, auth.clone());
    }

    sub_builder
        .body(Empty::<Bytes>::new())
        .map_err(|e| format!("build subrequest: {e}"))
}

fn join_base_and_uri(base_path: &str, uri: &str) -> String {
    if base_path.is_empty() {
        if uri.starts_with('/') {
            uri.to_string()
        } else {
            format!("/{uri}")
        }
    } else if uri == "/" {
        base_path.to_string()
    } else if uri.starts_with('/') {
        format!("{base_path}{uri}")
    } else {
        format!("{base_path}/{uri}")
    }
}

async fn send_forward_auth_subrequest(
    ctx: &ReqCtx,
    req: &Request,
    cfg: &ForwardAuthConfig,
    canonical_path: &str,
    host_foreign: bool,
) -> Result<http::Response<Bytes>, String> {
    let parsed = parse_http_base(&cfg.upstream)?;
    execute_http1_pooled(
        &parsed,
        || build_subrequest(&parsed, ctx, req, cfg, canonical_path, host_foreign),
        MAX_AUTH_RESP_BYTES,
    )
    .await
}

struct ParsedUpstream {
    is_https: bool,
    host: String,
    port: u16,
    host_header: String,
    /// Optional base path from the upstream URL, without trailing `/` (e.g. `"/auth"` or `""`).
    base_path: String,
    /// Optional Unix domain socket path (`unix:/run/auth.sock` or `uds:///run/auth.sock`).
    uds_path: Option<PathBuf>,
}

fn parse_http_base(raw: &str) -> Result<ParsedUpstream, String> {
    let trimmed = raw.trim();
    if let Some(uds) = trimmed
        .strip_prefix("unix:")
        .or_else(|| trimmed.strip_prefix("uds://"))
    {
        if uds.is_empty() {
            return Err(format!("empty unix socket path in {raw:?}"));
        }
        return Ok(ParsedUpstream {
            is_https: false,
            host: "localhost".to_string(),
            port: 0,
            host_header: "localhost".to_string(),
            base_path: String::new(),
            uds_path: Some(PathBuf::from(uds)),
        });
    }
    let (is_https, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        (false, r)
    } else {
        (false, trimmed)
    };
    let (authority, raw_path) = match rest.find('/') {
        Some(idx) => rest.split_at_checked(idx).unwrap_or((rest, "")),
        None => (rest, ""),
    };
    if authority.is_empty() {
        return Err(format!("empty upstream host in {raw:?}"));
    }
    let default_port = if is_https { 443 } else { 80 };
    let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
        let (h, tail) = stripped
            .split_once(']')
            .ok_or_else(|| format!("malformed IPv6 authority {authority:?}"))?;
        let p = if let Some(p_str) = tail.strip_prefix(':') {
            p_str
                .parse::<u16>()
                .map_err(|_| format!("invalid port in {authority:?}"))?
        } else {
            default_port
        };
        (h.to_string(), p)
    } else if let Some((h, p_str)) = authority.rsplit_once(':') {
        let p = p_str
            .parse::<u16>()
            .map_err(|_| format!("invalid port in {authority:?}"))?;
        (h.to_string(), p)
    } else {
        (authority.to_string(), default_port)
    };
    let base_path = raw_path
        .split('?')
        .next()
        .unwrap_or("")
        .trim_end_matches('/')
        .to_string();
    Ok(ParsedUpstream {
        is_https,
        host,
        port,
        host_header: authority.to_string(),
        base_path,
        uds_path: None,
    })
}

fn jwks_tls_connector() -> Result<&'static tokio_rustls::TlsConnector, String> {
    static CONNECTOR: OnceLock<Result<tokio_rustls::TlsConnector, String>> = OnceLock::new();
    CONNECTOR
        .get_or_init(|| {
            let mut root_store = rustls::RootCertStore::empty();
            root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            let cfg = hj_proxy::client_config_builder()?
                .with_root_certificates(root_store)
                .with_no_client_auth();
            Ok(tokio_rustls::TlsConnector::from(Arc::new(cfg)))
        })
        .as_ref()
        .map_err(Clone::clone)
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum PoolKey {
    Tcp(bool, String, u16),
    Uds(PathBuf),
}
type IdleSender = (SendRequest<Empty<Bytes>>, Instant);

fn auth_conn_pool() -> &'static DashMap<PoolKey, Mutex<Vec<IdleSender>>> {
    static POOL: OnceLock<DashMap<PoolKey, Mutex<Vec<IdleSender>>>> = OnceLock::new();
    POOL.get_or_init(DashMap::new)
}

fn checkout_pooled_sender(key: &PoolKey) -> Option<SendRequest<Empty<Bytes>>> {
    let entry = auth_conn_pool().get(key)?;
    let mut guard = entry.lock().ok()?;
    let now = Instant::now();
    while let Some((sender, idle_since)) = guard.pop() {
        if now.duration_since(idle_since) <= POOL_IDLE_TTL && sender.is_ready() {
            return Some(sender);
        }
    }
    None
}

fn checkin_pooled_sender(key: PoolKey, sender: SendRequest<Empty<Bytes>>) {
    if !sender.is_ready() {
        return;
    }
    let entry = auth_conn_pool()
        .entry(key)
        .or_insert_with(|| Mutex::new(Vec::new()));
    if let Ok(mut guard) = entry.lock() {
        let now = Instant::now();
        guard.retain(|(s, ts)| now.duration_since(*ts) <= POOL_IDLE_TTL && s.is_ready());
        if guard.len() < MAX_IDLE_CONNS_PER_UPSTREAM {
            guard.push((sender, now));
        }
    }
}

async fn dial_http1_sender(target: &ParsedUpstream) -> Result<SendRequest<Empty<Bytes>>, String> {
    if let Some(ref uds_path) = target.uds_path {
        let uds = UnixStream::connect(uds_path)
            .await
            .map_err(|e| format!("connect unix:{}: {e}", uds_path.display()))?;
        let (sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(uds))
            .await
            .map_err(|e| format!("http1 uds handshake: {e}"))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        return Ok(sender);
    }

    let tcp = TcpStream::connect((target.host.as_str(), target.port))
        .await
        .map_err(|e| format!("connect {}:{}: {e}", target.host, target.port))?;
    let _ = tcp.set_nodelay(true);

    if target.is_https {
        let server_name = rustls::pki_types::ServerName::try_from(target.host.clone())
            .map_err(|e| format!("invalid TLS server name {:?}: {e}", target.host))?;
        let tls_stream = jwks_tls_connector()?
            .connect(server_name, tcp)
            .await
            .map_err(|e| format!("TLS handshake {}: {e}", target.host))?;
        let (sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls_stream))
            .await
            .map_err(|e| format!("http1 handshake: {e}"))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        Ok(sender)
    } else {
        let (sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
            .await
            .map_err(|e| format!("http1 handshake: {e}"))?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        Ok(sender)
    }
}

/// Reads up to `max_body` bytes from an upstream response.
/// Returns `(response, truncated)`: when `truncated` is true, unread body bytes
/// remain on the wire so the caller MUST NOT return the connection to the
/// keep-alive pool (preventing HTTP/1.1 response desync).
async fn read_bounded_response(
    resp: http::Response<hyper::body::Incoming>,
    max_body: usize,
) -> Result<(http::Response<Bytes>, bool), String> {
    let (parts, mut incoming) = resp.into_parts();
    let mut buf = Vec::new();
    let mut truncated = false;
    while let Some(frame_res) = incoming.frame().await {
        let frame = frame_res.map_err(|e| format!("read body frame: {e}"))?;
        if let Ok(data) = frame.into_data() {
            if buf.len().saturating_add(data.len()) > max_body {
                let remaining = max_body.saturating_sub(buf.len());
                if let Some(head) = data.get(..remaining) {
                    buf.extend_from_slice(head);
                }
                truncated = true;
                break;
            }
            buf.extend_from_slice(&data);
        }
    }
    Ok((
        http::Response::from_parts(parts, Bytes::from(buf)),
        truncated,
    ))
}

async fn execute_http1_pooled<F>(
    target: &ParsedUpstream,
    make_req: F,
    max_body: usize,
) -> Result<http::Response<Bytes>, String>
where
    F: Fn() -> Result<http::Request<Empty<Bytes>>, String>,
{
    let pool_key = match target.uds_path {
        Some(ref p) => PoolKey::Uds(p.clone()),
        None => PoolKey::Tcp(target.is_https, target.host.clone(), target.port),
    };

    // Try a warm keep-alive connection first; on stale-socket error, fall through
    // and retry once on a fresh connection.
    if let Some(mut sender) = checkout_pooled_sender(&pool_key) {
        let req = make_req()?;
        if let Ok(resp) = sender.send_request(req).await
            && let Ok((out, truncated)) = read_bounded_response(resp, max_body).await
        {
            let keep_alive = !truncated
                && !out
                    .headers()
                    .get(header::CONNECTION)
                    .and_then(|v| v.to_str().ok())
                    .is_some_and(|v| v.eq_ignore_ascii_case("close"));
            if keep_alive {
                checkin_pooled_sender(pool_key, sender);
            }
            return Ok(out);
        }
    }

    let mut sender = dial_http1_sender(target).await?;
    let req = make_req()?;
    let resp = sender
        .send_request(req)
        .await
        .map_err(|e| format!("send request: {e}"))?;
    let (out, truncated) = read_bounded_response(resp, max_body).await?;
    let keep_alive = !truncated
        && !out
            .headers()
            .get(header::CONNECTION)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.eq_ignore_ascii_case("close"));
    if keep_alive {
        checkin_pooled_sender(pool_key, sender);
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Built-In JWT Validation (HS256/384/512, RS256/384/512, PS256, ES256/384, EdDSA)
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
struct JwtHeader {
    alg: String,
    #[serde(default)]
    kid: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct JwkSet {
    keys: Vec<JwkKey>,
}

#[derive(Debug, Clone, Deserialize)]
struct JwkKey {
    kty: String,
    #[serde(default, rename = "use")]
    key_use: Option<String>,
    #[serde(default)]
    kid: Option<String>,
    #[serde(default)]
    alg: Option<String>,
    // RSA
    #[serde(default)]
    n: Option<String>,
    #[serde(default)]
    e: Option<String>,
    // EC / OKP
    #[serde(default)]
    crv: Option<String>,
    #[serde(default)]
    x: Option<String>,
    #[serde(default)]
    y: Option<String>,
    // Symmetric (oct)
    #[serde(default)]
    k: Option<String>,
}

struct CachedJwks {
    keys: Vec<JwkKey>,
    fetched_at: Instant,
    last_forced_refresh: Option<Instant>,
    last_failed_at: Option<Instant>,
}

fn jwks_cache() -> &'static DashMap<String, CachedJwks> {
    static CACHE: OnceLock<DashMap<String, CachedJwks>> = OnceLock::new();
    CACHE.get_or_init(DashMap::new)
}

/// Last failed fetch per JWKS URL, kept whether or not keys are cached: without it,
/// a provider down at a cold start (or past `jwks_max_stale_secs`) had every waiter
/// on the single-flight lock make its own 5 s fetch in turn. Bounded by the
/// configured URLs.
fn jwks_failures() -> &'static DashMap<String, Instant> {
    static FAILURES: OnceLock<DashMap<String, Instant>> = OnceLock::new();
    FAILURES.get_or_init(DashMap::new)
}

fn jwks_failed_recently(url: &str) -> bool {
    jwks_failures()
        .get(url)
        .is_some_and(|failed| failed.elapsed() < JWKS_ERROR_BACKOFF)
}

fn jwks_inflight() -> &'static DashMap<String, Arc<tokio::sync::Mutex<()>>> {
    static LOCKS: OnceLock<DashMap<String, Arc<tokio::sync::Mutex<()>>>> = OnceLock::new();
    LOCKS.get_or_init(DashMap::new)
}

fn try_cached_jwks(
    url: &str,
    ttl: Duration,
    max_stale: Duration,
    force: bool,
) -> Option<Vec<JwkKey>> {
    let entry = jwks_cache().get(url)?;
    let age = entry.fetched_at.elapsed();
    if !force {
        if age < ttl {
            return Some(entry.keys.clone());
        }
        if age <= max_stale
            && entry
                .last_failed_at
                .is_some_and(|t| t.elapsed() < JWKS_ERROR_BACKOFF)
        {
            return Some(entry.keys.clone());
        }
    } else if age <= max_stale
        && entry
            .last_forced_refresh
            .is_some_and(|t| t.elapsed() < JWKS_FORCE_REFRESH_COOLDOWN)
    {
        return Some(entry.keys.clone());
    }
    None
}

async fn fetch_jwks(
    url: &str,
    refresh_secs: u64,
    max_stale_secs: u64,
    force: bool,
) -> Result<Vec<JwkKey>, String> {
    let ttl = Duration::from_secs(refresh_secs.max(10));
    let max_stale = Duration::from_secs(max_stale_secs).max(ttl);
    if let Some(keys) = try_cached_jwks(url, ttl, max_stale, force) {
        return Ok(keys);
    }
    if jwks_failed_recently(url) {
        return Err("jwks endpoint failed recently; not retried yet".to_string());
    }

    // Single-flight coalescing per JWKS URL so concurrent TTL expirations
    // issue only one upstream fetch instead of a thundering herd.
    let lock = jwks_inflight()
        .entry(url.to_string())
        .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(())))
        .clone();
    let _guard = lock.lock_owned().await;

    // Re-check cache after acquiring the single-flight lock.
    if let Some(keys) = try_cached_jwks(url, ttl, max_stale, force) {
        return Ok(keys);
    }
    if jwks_failed_recently(url) {
        return Err("jwks endpoint failed recently; not retried yet".to_string());
    }

    let fetch_res: Result<Vec<JwkKey>, String> = async {
        let parsed = parse_http_base(url)?;
        let path_and_query = url
            .split_once("://")
            .and_then(|(_, rest)| rest.find('/').and_then(|j| rest.get(j..)))
            .unwrap_or("/");

        let resp = tokio::time::timeout(
            Duration::from_secs(5),
            execute_http1_pooled(
                &parsed,
                || {
                    http::Request::builder()
                        .method(http::Method::GET)
                        .uri(path_and_query)
                        .header(header::HOST, &parsed.host_header)
                        .header(header::ACCEPT, "application/json")
                        .body(Empty::<Bytes>::new())
                        .map_err(|e| format!("build jwks request: {e}"))
                },
                MAX_JWKS_BYTES,
            ),
        )
        .await
        .map_err(|_| "jwks fetch timed out".to_string())??;

        if !resp.status().is_success() {
            return Err(format!("jwks endpoint returned HTTP {}", resp.status()));
        }
        let set: JwkSet =
            serde_json::from_slice(resp.body()).map_err(|e| format!("invalid jwks json: {e}"))?;
        Ok(set.keys)
    }
    .await;

    let now = Instant::now();
    match fetch_res {
        Ok(keys) => {
            jwks_failures().remove(url);
            jwks_cache().insert(
                url.to_string(),
                CachedJwks {
                    keys: keys.clone(),
                    fetched_at: now,
                    last_forced_refresh: if force { Some(now) } else { None },
                    last_failed_at: None,
                },
            );
            Ok(keys)
        }
        Err(err) => {
            jwks_failures().insert(url.to_string(), now);
            // Stale-while-error fallback: preserve last-known-good keys during
            // transient IdP outages up to `max_stale`, then fail closed.
            if let Some(mut entry) = jwks_cache().get_mut(url) {
                entry.last_failed_at = Some(now);
                if force {
                    entry.last_forced_refresh = Some(now);
                }
                if entry.fetched_at.elapsed() <= max_stale {
                    tracing::warn!(
                        jwks_uri = url,
                        error = %err,
                        "JWKS refresh failed; serving stale cached keys"
                    );
                    return Ok(entry.keys.clone());
                }
            }
            Err(err)
        }
    }
}

/// Strip an HTTP authentication scheme prefix case-insensitively per RFC 9110 §11.1
/// (e.g., `"Bearer "`, `"BEARER "`, `"bearer "`).
fn strip_auth_scheme<'a>(header_val: &'a str, scheme: &str) -> Option<&'a str> {
    let bytes = header_val.as_bytes();
    let slen = scheme.len();
    if bytes.len() <= slen {
        return None;
    }
    let prefix = header_val.get(..slen)?;
    if !prefix.eq_ignore_ascii_case(scheme) {
        return None;
    }
    let rest = header_val.get(slen..)?;
    if !rest.starts_with(|c: char| c.is_ascii_whitespace()) {
        return None;
    }
    let tok = rest.trim();
    if tok.is_empty() { None } else { Some(tok) }
}

fn extract_jwt_token<'a>(req: &'a Request, cfg: &JwtAuthConfig) -> Option<&'a str> {
    let hdr_name = cfg.header_name.as_deref().unwrap_or("authorization");
    if let Some(val) = req.headers().get(hdr_name).and_then(|v| v.to_str().ok()) {
        let trimmed = val.trim();
        if hdr_name.eq_ignore_ascii_case("authorization") {
            if let Some(tok) = strip_auth_scheme(trimmed, "bearer") {
                return Some(tok);
            }
        } else if !trimmed.is_empty() {
            return Some(trimmed);
        }
    }
    if let Some(cookie_name) = cfg.cookie_name.as_deref() {
        for cookie_hdr in req.headers().get_all(header::COOKIE) {
            if let Ok(raw) = cookie_hdr.to_str() {
                for pair in raw.split(';') {
                    if let Some((k, v)) = pair.trim().split_once('=')
                        && k.trim() == cookie_name
                    {
                        let tok = v.trim();
                        if !tok.is_empty() {
                            return Some(tok);
                        }
                    }
                }
            }
        }
    }
    None
}

/// The fields a client logs in with, which say who it is only once they are checked.
const CREDENTIAL_FIELDS: [HeaderName; 2] = [header::AUTHORIZATION, header::COOKIE];

fn is_client_credential(name: &HeaderName) -> bool {
    CREDENTIAL_FIELDS.contains(name)
}

/// What the client sent in credential fields that only a rule may set for this site.
/// The login checks read it here. Left among the request's headers it would reach a
/// backend, a rewrite rule or a variable as if a rule had set it.
#[derive(Clone)]
struct HeldCredentials {
    fields: Vec<HeaderName>,
    /// The request's headers, these fields included.
    headers: http::HeaderMap,
}

/// The headers in which a login check finds the client's credentials.
pub(crate) fn login_headers(req: &Request) -> &http::HeaderMap {
    req.extensions()
        .get::<HeldCredentials>()
        .map_or_else(|| req.headers(), |held| &held.headers)
}

pub(crate) fn hold_credentials(req: &mut Request, mut fields: Vec<HeaderName>) {
    fields.retain(|field| req.headers().contains_key(field));
    if fields.is_empty() {
        return;
    }
    let headers = req.headers().clone();
    for field in &fields {
        req.headers_mut().remove(field);
    }
    req.extensions_mut()
        .insert(HeldCredentials { fields, headers });
}

/// Put held credentials back for further rules to read, and name their fields.
pub(crate) fn release_credentials(req: &mut Request) -> Vec<HeaderName> {
    let Some(held) = req.extensions_mut().remove::<HeldCredentials>() else {
        return Vec::new();
    };
    for field in &held.fields {
        for value in held.headers.get_all(field) {
            req.headers_mut().append(field.clone(), value.clone());
        }
    }
    held.fields
}

/// Remove client-supplied copies of the vhost's identity headers, in any
/// `-`/`_` spelling and from trailers, before rules run. Credentials are removed from
/// the trailers only.
fn strip_identity_headers(identity_headers: &[String], req: &mut Request) {
    // A client may nominate an identity field in `Connection`; the proxy hop
    // would then drop the value set below. Settle that before injecting.
    hj_core::drop_connection_nominated(req.headers_mut());
    let mut strip_names = Vec::with_capacity(identity_headers.len());
    for hdr in identity_headers {
        if let Ok(name) = HeaderName::from_bytes(hdr.as_bytes()) {
            if !is_client_credential(&name) {
                req.headers_mut().remove(&name);
            }
            strip_names.push(name);
        }
    }
    // Mixed spellings (`x-auth_sub` for `X-Auth-Sub`) reach an HTTP backend
    // that folds `_` and `-` into one variable.
    let mixed: Vec<HeaderName> = req
        .headers()
        .keys()
        .filter(|k| {
            !is_client_credential(k)
                && identity_headers
                    .iter()
                    .any(|id| hj_core::header_names_equivalent(k.as_str(), id))
        })
        .cloned()
        .collect();
    for name in mixed {
        req.headers_mut().remove(&name);
    }
    if !strip_names.is_empty() {
        let had_trailers = if let Some(rt) = req
            .extensions_mut()
            .get_mut::<hj_core::body::RequestTrailers>()
        {
            rt.0.retain(|n| {
                !strip_names
                    .iter()
                    .any(|s| hj_core::header_names_equivalent(n.as_str(), s.as_str()))
            });
            true
        } else {
            false
        };
        if had_trailers || http_body::Body::size_hint(req.body()).upper() != Some(0) {
            let orig = std::mem::replace(req.body_mut(), hj_core::empty_incoming());
            *req.body_mut() = hj_core::body::strip_incoming_trailers(orig, strip_names);
        }
    }
}

async fn check_jwt_auth(req: &mut Request, cfg: &JwtAuthConfig) -> Result<(), Response> {
    let token_field = cfg.header_name.as_deref().unwrap_or("authorization");
    if super::native_mw::repeated_field(req, token_field) {
        return Err(plain_error(StatusCode::BAD_REQUEST, "Bad Request"));
    }
    let token = extract_jwt_token(req, cfg)
        .ok_or_else(|| jwt_unauthorized("missing bearer token"))?
        .to_string();
    // A client must not set a claim header itself. The token may have been in one.
    for (_, hdr_name) in &cfg.claim_headers {
        if let Ok(name) = HeaderName::from_bytes(hdr_name.as_bytes()) {
            req.headers_mut().remove(&name);
        }
    }
    if token.len() > MAX_JWT_BYTES {
        return Err(jwt_unauthorized("token too large"));
    }

    let mut parts = token.split('.');
    let header_b64 = parts
        .next()
        .ok_or_else(|| jwt_unauthorized("malformed token"))?;
    let payload_b64 = parts
        .next()
        .ok_or_else(|| jwt_unauthorized("malformed token"))?;
    let sig_b64 = parts
        .next()
        .ok_or_else(|| jwt_unauthorized("malformed token"))?;
    if parts.next().is_some() {
        return Err(jwt_unauthorized("malformed token"));
    }

    let header_bytes = B64_URL
        .decode(header_b64)
        .map_err(|_| jwt_unauthorized("invalid header encoding"))?;
    let jwt_hdr: JwtHeader = serde_json::from_slice(&header_bytes)
        .map_err(|_| jwt_unauthorized("invalid header json"))?;

    if jwt_hdr.alg.eq_ignore_ascii_case("none") || jwt_hdr.alg.is_empty() {
        return Err(jwt_unauthorized("disallowed algorithm"));
    }

    let signing_input = format!("{header_b64}.{payload_b64}");
    let sig_bytes = B64_URL
        .decode(sig_b64)
        .map_err(|_| jwt_unauthorized("invalid signature encoding"))?;

    let mut verified = verify_against_static_keys(
        &cfg.static_keys,
        &jwt_hdr,
        signing_input.as_bytes(),
        &sig_bytes,
    );

    if !verified && let Some(jwks_uri) = cfg.jwks_uri.as_deref() {
        match fetch_jwks(
            jwks_uri,
            cfg.jwks_refresh_secs,
            cfg.jwks_max_stale_secs,
            false,
        )
        .await
        {
            Ok(keys) => {
                verified =
                    verify_against_jwks(&keys, &jwt_hdr, signing_input.as_bytes(), &sig_bytes);
                // Key-rotation resilience (B6): if verification failed and the token
                // presents a `kid` not in the cached keyset, trigger a single
                // rate-limited force-refresh and retry once.
                if !verified
                    && let Some(req_kid) = jwt_hdr.kid.as_deref()
                    && !keys.iter().any(|k| k.kid.as_deref() == Some(req_kid))
                    && let Ok(fresh_keys) = fetch_jwks(
                        jwks_uri,
                        cfg.jwks_refresh_secs,
                        cfg.jwks_max_stale_secs,
                        true,
                    )
                    .await
                {
                    verified = verify_against_jwks(
                        &fresh_keys,
                        &jwt_hdr,
                        signing_input.as_bytes(),
                        &sig_bytes,
                    );
                }
            }
            Err(e) => {
                tracing::warn!(jwks_uri, error = %e, "JWKS fetch failed");
            }
        }
    }

    if !verified {
        return Err(jwt_unauthorized("invalid token signature"));
    }

    let payload_bytes = B64_URL
        .decode(payload_b64)
        .map_err(|_| jwt_unauthorized("invalid payload encoding"))?;
    let claims: serde_json::Value = serde_json::from_slice(&payload_bytes)
        .map_err(|_| jwt_unauthorized("invalid payload json"))?;

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();

    if let Some(exp_val) = claims.get("exp") {
        let Some(exp) = json_timestamp_secs(exp_val) else {
            return Err(jwt_unauthorized("invalid exp claim"));
        };
        if now > exp.saturating_add(cfg.leeway_secs) {
            return Err(jwt_unauthorized("token expired"));
        }
    } else if cfg.require_exp {
        return Err(jwt_unauthorized("missing exp claim"));
    }
    if let Some(nbf_val) = claims.get("nbf") {
        let Some(nbf) = json_timestamp_secs(nbf_val) else {
            return Err(jwt_unauthorized("invalid nbf claim"));
        };
        if now.saturating_add(cfg.leeway_secs) < nbf {
            return Err(jwt_unauthorized("token not yet valid"));
        }
    }
    if let Some(expected_iss) = cfg.issuer.as_deref() {
        let actual = claims.get("iss").and_then(|v| v.as_str()).unwrap_or("");
        if actual != expected_iss {
            return Err(jwt_unauthorized("issuer mismatch"));
        }
    }
    if let Some(expected_aud) = cfg.audience.as_deref() {
        let matched = match claims.get("aud") {
            Some(serde_json::Value::String(s)) => s == expected_aud,
            Some(serde_json::Value::Array(arr)) => arr
                .iter()
                .any(|v| v.as_str().is_some_and(|s| s == expected_aud)),
            _ => false,
        };
        if !matched {
            return Err(jwt_unauthorized("audience mismatch"));
        }
    }

    // Inject mapped claim headers onto the request.
    for (claim_name, hdr_name) in &cfg.claim_headers {
        if let Some(val) = claims.get(claim_name)
            && let Ok(name) = HeaderName::from_bytes(hdr_name.as_bytes())
        {
            let str_val = match val {
                serde_json::Value::String(s) => Some(s.clone()),
                serde_json::Value::Number(n) => Some(n.to_string()),
                serde_json::Value::Bool(b) => Some(b.to_string()),
                _ => None,
            };
            if let Some(s) = str_val
                && let Ok(hv) = HeaderValue::from_str(&s)
            {
                req.headers_mut().insert(name, hv);
            }
        }
    }

    Ok(())
}

fn verify_asymmetric_key(
    alg: &'static dyn signature::VerificationAlgorithm,
    raw_or_spki: &[u8],
    input: &[u8],
    sig: &[u8],
) -> bool {
    if let Some(inner) = unwrap_spki_bit_string(raw_or_spki)
        && UnparsedPublicKey::new(alg, inner)
            .verify(input, sig)
            .is_ok()
    {
        return true;
    }
    UnparsedPublicKey::new(alg, raw_or_spki)
        .verify(input, sig)
        .is_ok()
}

fn verify_against_static_keys(
    keys: &[JwtStaticKey],
    hdr: &JwtHeader,
    input: &[u8],
    sig: &[u8],
) -> bool {
    for k in keys {
        if let (Some(req_kid), Some(key_kid)) = (hdr.kid.as_deref(), k.kid.as_deref())
            && req_kid != key_kid
        {
            continue;
        }
        if !k.alg.eq_ignore_ascii_case(&hdr.alg) {
            continue;
        }
        // If key looks like a JWK JSON object, delegate to JWK verifier.
        if k.key.trim_start().starts_with('{')
            && let Ok(jwk) = serde_json::from_str::<JwkKey>(&k.key)
            && verify_jwk_signature(&jwk, &hdr.alg, input, sig)
        {
            return true;
        }
        match hdr.alg.as_str() {
            "HS256" => {
                if verify_hs256(k.key.as_bytes(), input, sig) {
                    return true;
                }
            }
            "HS384" => {
                if verify_hs384(k.key.as_bytes(), input, sig) {
                    return true;
                }
            }
            "HS512" => {
                if verify_hs512(k.key.as_bytes(), input, sig) {
                    return true;
                }
            }
            "RS256" => {
                if let Some(der) = decode_pem_or_b64(&k.key)
                    && verify_asymmetric_key(
                        &signature::RSA_PKCS1_2048_8192_SHA256,
                        &der,
                        input,
                        sig,
                    )
                {
                    return true;
                }
            }
            "RS384" => {
                if let Some(der) = decode_pem_or_b64(&k.key)
                    && verify_asymmetric_key(
                        &signature::RSA_PKCS1_2048_8192_SHA384,
                        &der,
                        input,
                        sig,
                    )
                {
                    return true;
                }
            }
            "RS512" => {
                if let Some(der) = decode_pem_or_b64(&k.key)
                    && verify_asymmetric_key(
                        &signature::RSA_PKCS1_2048_8192_SHA512,
                        &der,
                        input,
                        sig,
                    )
                {
                    return true;
                }
            }
            "PS256" => {
                if let Some(der) = decode_pem_or_b64(&k.key)
                    && verify_asymmetric_key(&signature::RSA_PSS_2048_8192_SHA256, &der, input, sig)
                {
                    return true;
                }
            }
            "ES256" => {
                if let Some(raw) = decode_pem_or_b64(&k.key)
                    && verify_asymmetric_key(&signature::ECDSA_P256_SHA256_FIXED, &raw, input, sig)
                {
                    return true;
                }
            }
            "ES384" => {
                if let Some(raw) = decode_pem_or_b64(&k.key)
                    && verify_asymmetric_key(&signature::ECDSA_P384_SHA384_FIXED, &raw, input, sig)
                {
                    return true;
                }
            }
            "EdDSA" => {
                if let Some(raw) = decode_pem_or_b64(&k.key)
                    && verify_asymmetric_key(&signature::ED25519, &raw, input, sig)
                {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

fn verify_against_jwks(keys: &[JwkKey], hdr: &JwtHeader, input: &[u8], sig: &[u8]) -> bool {
    for jwk in keys {
        // RFC 7517 §4.2: skip non-signing keys (e.g. "enc") when `use` is specified.
        if jwk.key_use.as_deref().is_some_and(|u| u != "sig") {
            continue;
        }
        if let (Some(req_kid), Some(key_kid)) = (hdr.kid.as_deref(), jwk.kid.as_deref())
            && req_kid != key_kid
        {
            continue;
        }
        if let Some(key_alg) = jwk.alg.as_deref()
            && !key_alg.eq_ignore_ascii_case(&hdr.alg)
        {
            continue;
        }
        if verify_jwk_signature(jwk, &hdr.alg, input, sig) {
            return true;
        }
    }
    false
}

fn verify_jwk_signature(jwk: &JwkKey, alg: &str, input: &[u8], sig: &[u8]) -> bool {
    match (alg, jwk.kty.as_str()) {
        ("HS256", "oct") => jwk
            .k
            .as_deref()
            .and_then(|b| B64_URL.decode(b).ok())
            .is_some_and(|secret| verify_hs256(&secret, input, sig)),
        ("HS384", "oct") => jwk
            .k
            .as_deref()
            .and_then(|b| B64_URL.decode(b).ok())
            .is_some_and(|secret| verify_hs384(&secret, input, sig)),
        ("HS512", "oct") => jwk
            .k
            .as_deref()
            .and_then(|b| B64_URL.decode(b).ok())
            .is_some_and(|secret| verify_hs512(&secret, input, sig)),
        ("RS256" | "RS384" | "RS512" | "PS256", "RSA") => {
            if let (Some(n_b64), Some(e_b64)) = (jwk.n.as_deref(), jwk.e.as_deref())
                && let (Ok(n), Ok(e)) = (B64_URL.decode(n_b64), B64_URL.decode(e_b64))
            {
                let der = encode_rsa_pkcs1_public_key_der(&n, &e);
                let verifier: &dyn signature::VerificationAlgorithm = match alg {
                    "RS256" => &signature::RSA_PKCS1_2048_8192_SHA256,
                    "RS384" => &signature::RSA_PKCS1_2048_8192_SHA384,
                    "RS512" => &signature::RSA_PKCS1_2048_8192_SHA512,
                    _ => &signature::RSA_PSS_2048_8192_SHA256,
                };
                return UnparsedPublicKey::new(verifier, &der)
                    .verify(input, sig)
                    .is_ok();
            }
            false
        }
        ("ES256", "EC") => {
            if jwk.crv.as_deref() == Some("P-256")
                && let (Some(x_b64), Some(y_b64)) = (jwk.x.as_deref(), jwk.y.as_deref())
                && let (Ok(x), Ok(y)) = (B64_URL.decode(x_b64), B64_URL.decode(y_b64))
                && x.len() == 32
                && y.len() == 32
            {
                let mut uncompressed = Vec::with_capacity(65);
                uncompressed.push(0x04);
                uncompressed.extend_from_slice(&x);
                uncompressed.extend_from_slice(&y);
                return UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_FIXED, &uncompressed)
                    .verify(input, sig)
                    .is_ok();
            }
            false
        }
        ("ES384", "EC") => {
            if jwk.crv.as_deref() == Some("P-384")
                && let (Some(x_b64), Some(y_b64)) = (jwk.x.as_deref(), jwk.y.as_deref())
                && let (Ok(x), Ok(y)) = (B64_URL.decode(x_b64), B64_URL.decode(y_b64))
                && x.len() == 48
                && y.len() == 48
            {
                let mut uncompressed = Vec::with_capacity(97);
                uncompressed.push(0x04);
                uncompressed.extend_from_slice(&x);
                uncompressed.extend_from_slice(&y);
                return UnparsedPublicKey::new(&signature::ECDSA_P384_SHA384_FIXED, &uncompressed)
                    .verify(input, sig)
                    .is_ok();
            }
            false
        }
        ("EdDSA", "OKP") => {
            if jwk.crv.as_deref() == Some("Ed25519")
                && let Some(x_b64) = jwk.x.as_deref()
                && let Ok(x) = B64_URL.decode(x_b64)
            {
                return UnparsedPublicKey::new(&signature::ED25519, &x)
                    .verify(input, sig)
                    .is_ok();
            }
            false
        }
        _ => false,
    }
}

fn verify_hs256(secret: &[u8], input: &[u8], sig: &[u8]) -> bool {
    let Ok(mut mac) = HmacSha256::new_from_slice(secret) else {
        return false;
    };
    mac.update(input);
    let expected = mac.finalize().into_bytes();
    expected.as_slice().ct_eq(sig).into()
}

fn verify_hs384(secret: &[u8], input: &[u8], sig: &[u8]) -> bool {
    let Ok(mut mac) = HmacSha384::new_from_slice(secret) else {
        return false;
    };
    mac.update(input);
    let expected = mac.finalize().into_bytes();
    expected.as_slice().ct_eq(sig).into()
}

fn verify_hs512(secret: &[u8], input: &[u8], sig: &[u8]) -> bool {
    let Ok(mut mac) = HmacSha512::new_from_slice(secret) else {
        return false;
    };
    mac.update(input);
    let expected = mac.finalize().into_bytes();
    expected.as_slice().ct_eq(sig).into()
}

fn decode_pem_or_b64(raw: &str) -> Option<Vec<u8>> {
    let trimmed = raw.trim();
    if trimmed.contains("-----BEGIN") {
        let body: String = trimmed
            .lines()
            .filter(|l| !l.starts_with("-----"))
            .map(str::trim)
            .collect();
        B64_STD.decode(body).ok()
    } else {
        B64_URL
            .decode(trimmed)
            .or_else(|_| B64_STD.decode(trimmed))
            .ok()
    }
}

/// Parse an ASN.1 DER TLV `(tag, value_slice, rest_slice)` safely without panicking.
fn parse_der_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&first_len, rest) = rest.split_first()?;
    let (len, rest) = if first_len < 0x80 {
        (first_len as usize, rest)
    } else {
        let num_bytes = (first_len & 0x7f) as usize;
        if num_bytes == 0 || num_bytes > 4 {
            return None;
        }
        let (len_bytes, tail) = rest.split_at_checked(num_bytes)?;
        let mut len = 0usize;
        for &b in len_bytes {
            len = (len << 8) | (b as usize);
        }
        (len, tail)
    };
    let (val, tail) = rest.split_at_checked(len)?;
    Some((tag, val, tail))
}

/// Unwrap an X.509 `SubjectPublicKeyInfo` DER (`-----BEGIN PUBLIC KEY-----`):
/// `SEQUENCE { algorithm AlgorithmIdentifier (SEQUENCE), subjectPublicKey BIT STRING }`.
/// Returns the inner key bytes (after the `0x00` unused-bits byte).
fn unwrap_spki_bit_string(der: &[u8]) -> Option<&[u8]> {
    let (outer_tag, outer_val, outer_tail) = parse_der_tlv(der)?;
    if outer_tag != 0x30 || !outer_tail.is_empty() {
        return None;
    }
    let (alg_tag, _alg_val, after_alg) = parse_der_tlv(outer_val)?;
    if alg_tag != 0x30 {
        return None;
    }
    let (bs_tag, bs_val, after_bs) = parse_der_tlv(after_alg)?;
    if bs_tag != 0x03 || !after_bs.is_empty() {
        return None;
    }
    let (&unused_bits, key_bytes) = bs_val.split_first()?;
    if unused_bits != 0 {
        return None;
    }
    Some(key_bytes)
}

/// Minimal ASN.1 DER encoder for `RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }`.
fn encode_rsa_pkcs1_public_key_der(n: &[u8], e: &[u8]) -> Vec<u8> {
    fn der_int(bytes: &[u8]) -> Vec<u8> {
        let trimmed = bytes
            .iter()
            .position(|&b| b != 0)
            .and_then(|i| bytes.get(i..))
            .unwrap_or(&[0]);
        let needs_pad = trimmed.first().is_some_and(|&b| b & 0x80 != 0);
        let len = trimmed.len() + usize::from(needs_pad);
        let mut out = Vec::with_capacity(1 + 4 + len);
        out.push(0x02); // INTEGER
        push_der_len(&mut out, len);
        if needs_pad {
            out.push(0x00);
        }
        out.extend_from_slice(trimmed);
        out
    }
    fn push_der_len(out: &mut Vec<u8>, len: usize) {
        if len < 0x80 {
            out.push(len as u8);
        } else if len <= 0xff {
            out.push(0x81);
            out.push(len as u8);
        } else {
            out.push(0x82);
            out.push((len >> 8) as u8);
            out.push((len & 0xff) as u8);
        }
    }
    let n_der = der_int(n);
    let e_der = der_int(e);
    let seq_len = n_der.len() + e_der.len();
    let mut seq = Vec::with_capacity(1 + 4 + seq_len);
    seq.push(0x30); // SEQUENCE
    push_der_len(&mut seq, seq_len);
    seq.extend_from_slice(&n_der);
    seq.extend_from_slice(&e_der);
    seq
}

fn json_timestamp_secs(val: &serde_json::Value) -> Option<u64> {
    val.as_u64().or_else(|| {
        val.as_f64()
            .filter(|f| f.is_finite() && *f >= 0.0 && *f <= (u64::MAX as f64))
            .map(|f| f.floor() as u64)
    })
}

fn jwt_unauthorized(reason: &str) -> Response {
    http::Response::builder()
        .status(StatusCode::UNAUTHORIZED)
        .header(header::WWW_AUTHENTICATE, "Bearer")
        .header(header::CACHE_CONTROL, "no-store")
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(Body::Full(Bytes::from(format!("Unauthorized: {reason}\n"))))
        .unwrap_or_else(|_| plain_error(StatusCode::UNAUTHORIZED, "Unauthorized"))
}

fn plain_error(status: StatusCode, msg: &'static str) -> Response {
    let mut r = http::Response::new(Body::Full(Bytes::from_static(msg.as_bytes())));
    *r.status_mut() = status;
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    r
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_lc_rs::signature::{EcdsaKeyPair, Ed25519KeyPair, KeyPair};
    use hj_core::config::VHostConfig;
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn unix_jwks_endpoint_uses_the_socket_filename_and_root_path() {
        let socket = std::env::temp_dir().join(format!("hj-endpoint-{}.sock", std::process::id()));
        let url = format!("unix:{}", socket.display());
        assert_eq!(
            parse_http_base(&url).unwrap().uds_path.as_ref(),
            Some(&socket)
        );
        assert!(parse_http_base("unix:").is_err());
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                request.push(stream.read_u8().await.unwrap());
                assert!(request.len() < 4096);
            }
            stream.write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await.unwrap();
            request
        });
        assert!(fetch_jwks(&url, 60, 60, false).await.is_err());
        let request = tokio::time::timeout(Duration::from_secs(2), server)
            .await
            .unwrap()
            .unwrap();
        assert!(request.starts_with(b"GET / HTTP/1.1\r\n"));
        std::fs::remove_file(socket).unwrap();
    }

    fn make_hs256_jwt(secret: &str, payload: &serde_json::Value) -> String {
        let hdr = B64_URL.encode(r#"{"alg":"HS256","typ":"JWT","kid":"k1"}"#);
        let pay = B64_URL.encode(serde_json::to_vec(payload).unwrap());
        let input = format!("{hdr}.{pay}");
        let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).unwrap();
        mac.update(input.as_bytes());
        let sig = B64_URL.encode(mac.finalize().into_bytes());
        format!("{input}.{sig}")
    }

    fn base_jwt_cfg(secret: &str) -> JwtAuthConfig {
        JwtAuthConfig {
            path_prefix: "/api/".into(),
            exclude_prefixes: vec![],
            jwks_uri: None,
            jwks_refresh_secs: 300,
            jwks_max_stale_secs: 3600,
            require_exp: true,
            static_keys: vec![JwtStaticKey {
                kid: Some("k1".into()),
                alg: "HS256".into(),
                key: secret.into(),
            }],
            issuer: Some("https://auth.example.com/".into()),
            audience: Some("my-api".into()),
            leeway_secs: 30,
            header_name: None,
            cookie_name: Some("jwt".into()),
            claim_headers: vec![
                ("sub".into(), "x-auth-sub".into()),
                ("role".into(), "x-auth-role".into()),
            ],
        }
    }

    #[test]
    fn identity_strip_covers_mixed_spellings_and_connection_nomination() {
        let ids: Vec<String> = ["x-auth-sub", "x_auth_sub", "x-auth-role", "x_auth_role"]
            .map(String::from)
            .into();
        let mut req = http::Request::builder()
            .uri("/api/public/x")
            .header("x-auth_sub", "admin")
            .header("x_auth-role", "root")
            .header("x-auth-sub", "spoofed")
            .header("x-other_field", "kept")
            .header(header::CONNECTION, "close, X-Auth-Role, x-trace")
            .header("x-trace", "1")
            .body(hj_core::empty_incoming())
            .unwrap();
        strip_identity_headers(&ids, &mut req);
        let h = req.headers();
        assert!(h.get("x-auth_sub").is_none());
        assert!(h.get("x_auth-role").is_none());
        assert!(h.get("x-auth-sub").is_none());
        assert_eq!(h.get("x-other_field").unwrap(), "kept");
        assert!(h.get("x-trace").is_none(), "nominated hop-by-hop field");
        assert_eq!(h.get(header::CONNECTION).unwrap(), "close");
        // An identity value injected afterwards survives the proxy's hop-by-hop strip.
        req.headers_mut()
            .insert("x-auth-role", http::HeaderValue::from_static("admin"));
        assert!(
            !req.headers()
                .get(header::CONNECTION)
                .unwrap()
                .to_str()
                .unwrap()
                .to_ascii_lowercase()
                .contains("x-auth-role")
        );
    }

    #[tokio::test]
    async fn jwt_hs256_valid_token_allows_and_injects_claims() {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let tok = make_hs256_jwt(
            "super-secret",
            &serde_json::json!({
                "sub": "user-42",
                "role": "admin",
                "iss": "https://auth.example.com/",
                "aud": "my-api",
                "exp": now + 300
            }),
        );
        let mut req = http::Request::builder()
            .uri("/api/v1/items")
            .header(header::AUTHORIZATION, format!("Bearer {tok}"))
            .header("x-auth-sub", "spoofed")
            .body(hj_core::empty_incoming())
            .unwrap();
        let cfg = base_jwt_cfg("super-secret");
        assert!(check_jwt_auth(&mut req, &cfg).await.is_ok(), "valid jwt");
        assert_eq!(req.headers().get("x-auth-sub").unwrap(), "user-42");
        assert_eq!(req.headers().get("x-auth-role").unwrap(), "admin");
    }

    /// #1525: the token went with the client's own copy of the claim header, so every
    /// request was refused.
    #[tokio::test]
    async fn a_claim_may_replace_the_field_that_carried_the_token() {
        let secret = "0123456789abcdef0123456789abcdef";
        let token = |subject: serde_json::Value| {
            make_hs256_jwt(
                secret,
                &serde_json::json!({
                    "sub": subject,
                    "iss": "https://auth.example.com/",
                    "aud": "my-api",
                    "exp": 4_102_444_800_u64
                }),
            )
        };
        let named = token("user-42".into());
        let unnamed = token(serde_json::Value::Null);
        for (field, prefix) in [(header::AUTHORIZATION, "Bearer "), (header::COOKIE, "jwt=")] {
            let mut cfg = base_jwt_cfg(secret);
            cfg.claim_headers = vec![("sub".into(), field.to_string())];
            for (token, forwarded) in [(&named, Some("user-42")), (&unnamed, None)] {
                let mut req = http::Request::builder()
                    .uri("/api/x")
                    .header(&field, format!("{prefix}{token}"))
                    .body(hj_core::empty_incoming())
                    .unwrap();
                assert!(check_jwt_auth(&mut req, &cfg).await.is_ok(), "{field}");
                let seen = req.headers().get(&field).map(|v| v.to_str().unwrap());
                assert_eq!(seen, forwarded, "{field}");
            }
        }
    }

    /// #1489: the token is read from the first field, but a backend may read the last.
    #[tokio::test]
    async fn repeated_credential_fields_are_refused() {
        let secret = "0123456789abcdef0123456789abcdef";
        let cfg = base_jwt_cfg(secret);
        let token = make_hs256_jwt(
            secret,
            &serde_json::json!({
                "sub": "u",
                "iss": "https://auth.example.com/",
                "aud": "my-api",
                "exp": 4_102_444_800_u64
            }),
        );
        let bearer = format!("Bearer {token}");
        let request = |values: &[&str]| {
            let mut builder = http::Request::builder().uri("/api/x");
            for value in values {
                builder = builder.header(header::AUTHORIZATION, *value);
            }
            builder.body(hj_core::empty_incoming()).unwrap()
        };
        assert!(check_jwt_auth(&mut request(&[&bearer]), &cfg).await.is_ok());
        let refused = check_jwt_auth(&mut request(&[&bearer, "Basic YWRtaW46eA=="]), &cfg)
            .await
            .unwrap_err();
        assert_eq!(refused.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn jwt_hs384_and_hs512_verify() {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        // HS384
        let hdr384 = B64_URL.encode(r#"{"alg":"HS384","kid":"k384"}"#);
        let pay = B64_URL.encode(
            serde_json::to_vec(&serde_json::json!({"sub":"u384","exp":now + 300})).unwrap(),
        );
        let input384 = format!("{hdr384}.{pay}");
        let mut mac384 = HmacSha384::new_from_slice(b"sec384").unwrap();
        mac384.update(input384.as_bytes());
        let tok384 = format!(
            "{input384}.{}",
            B64_URL.encode(mac384.finalize().into_bytes())
        );

        let cfg384 = JwtAuthConfig {
            path_prefix: "/".into(),
            exclude_prefixes: vec![],
            jwks_uri: None,
            jwks_refresh_secs: 300,
            jwks_max_stale_secs: 3600,
            require_exp: true,
            static_keys: vec![JwtStaticKey {
                kid: Some("k384".into()),
                alg: "HS384".into(),
                key: "sec384".into(),
            }],
            issuer: None,
            audience: None,
            leeway_secs: 30,
            header_name: None,
            cookie_name: None,
            claim_headers: vec![("sub".into(), "x-sub".into())],
        };
        let mut req = http::Request::builder()
            .uri("/test")
            .header(header::AUTHORIZATION, format!("Bearer {tok384}"))
            .body(hj_core::empty_incoming())
            .unwrap();
        assert!(check_jwt_auth(&mut req, &cfg384).await.is_ok());
        assert_eq!(req.headers().get("x-sub").unwrap(), "u384");

        // HS512
        let hdr512 = B64_URL.encode(r#"{"alg":"HS512","kid":"k512"}"#);
        let input512 = format!("{hdr512}.{pay}");
        let mut mac512 = HmacSha512::new_from_slice(b"sec512").unwrap();
        mac512.update(input512.as_bytes());
        let tok512 = format!(
            "{input512}.{}",
            B64_URL.encode(mac512.finalize().into_bytes())
        );
        let cfg512 = JwtAuthConfig {
            static_keys: vec![JwtStaticKey {
                kid: Some("k512".into()),
                alg: "HS512".into(),
                key: "sec512".into(),
            }],
            ..cfg384
        };
        let mut req2 = http::Request::builder()
            .uri("/test")
            .header(header::AUTHORIZATION, format!("Bearer {tok512}"))
            .body(hj_core::empty_incoming())
            .unwrap();
        assert!(check_jwt_auth(&mut req2, &cfg512).await.is_ok());
    }

    #[tokio::test]
    async fn jwt_hs256_rejects_expired_and_bad_sig() {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let expired = make_hs256_jwt(
            "super-secret",
            &serde_json::json!({
                "sub": "user-42",
                "iss": "https://auth.example.com/",
                "aud": "my-api",
                "exp": now - 600
            }),
        );
        let mut req = http::Request::builder()
            .uri("/api/v1/items")
            .header(header::AUTHORIZATION, format!("Bearer {expired}"))
            .body(hj_core::empty_incoming())
            .unwrap();
        let cfg = base_jwt_cfg("super-secret");
        let resp = check_jwt_auth(&mut req, &cfg).await.unwrap_err();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

        let wrong_sig = make_hs256_jwt(
            "wrong-secret",
            &serde_json::json!({
                "sub": "user-42",
                "iss": "https://auth.example.com/",
                "aud": "my-api",
                "exp": now + 300
            }),
        );
        let mut req2 = http::Request::builder()
            .uri("/api/v1/items")
            .header(header::AUTHORIZATION, format!("Bearer {wrong_sig}"))
            .body(hj_core::empty_incoming())
            .unwrap();
        let resp2 = check_jwt_auth(&mut req2, &cfg).await.unwrap_err();
        assert_eq!(resp2.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn jwt_eddsa_and_es256_spki_pem_verify() {
        let rng = aws_lc_rs::rand::SystemRandom::new();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();

        // Ed25519 SPKI PEM (`-----BEGIN PUBLIC KEY-----`)
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        // Ed25519 SPKI prefix (12 bytes): 30 2a 30 05 06 03 2b 65 70 03 21 00 || 32-byte key
        let mut ed_spki = vec![
            0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
        ];
        ed_spki.extend_from_slice(kp.public_key().as_ref());
        let ed_pem = format!(
            "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----",
            B64_STD.encode(&ed_spki)
        );
        let hdr = B64_URL.encode(r#"{"alg":"EdDSA","kid":"ed-spki"}"#);
        let pay = B64_URL.encode(
            serde_json::to_vec(&serde_json::json!({"sub":"ed-pem-user","exp":now + 300})).unwrap(),
        );
        let input = format!("{hdr}.{pay}");
        let tok = format!(
            "{input}.{}",
            B64_URL.encode(kp.sign(input.as_bytes()).as_ref())
        );
        let cfg = JwtAuthConfig {
            path_prefix: "/".into(),
            exclude_prefixes: vec![],
            jwks_uri: None,
            jwks_refresh_secs: 300,
            jwks_max_stale_secs: 3600,
            require_exp: true,
            static_keys: vec![JwtStaticKey {
                kid: Some("ed-spki".into()),
                alg: "EdDSA".into(),
                key: ed_pem,
            }],
            issuer: None,
            audience: None,
            leeway_secs: 30,
            header_name: None,
            cookie_name: None,
            claim_headers: vec![("sub".into(), "x-user".into())],
        };
        let mut req = http::Request::builder()
            .uri("/secret")
            .header(header::AUTHORIZATION, format!("Bearer {tok}"))
            .body(hj_core::empty_incoming())
            .unwrap();
        assert!(
            check_jwt_auth(&mut req, &cfg).await.is_ok(),
            "eddsa spki pem"
        );
        assert_eq!(req.headers().get("x-user").unwrap(), "ed-pem-user");

        // ES256 (P-256) SPKI PEM
        let ec_pkcs8 =
            EcdsaKeyPair::generate_pkcs8(&signature::ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
                .unwrap();
        let ec_kp = EcdsaKeyPair::from_pkcs8(
            &signature::ECDSA_P256_SHA256_FIXED_SIGNING,
            ec_pkcs8.as_ref(),
        )
        .unwrap();
        // P-256 SPKI prefix (26 bytes) || 65-byte uncompressed point
        let mut ec_spki = vec![
            0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06,
            0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
        ];
        ec_spki.extend_from_slice(ec_kp.public_key().as_ref());
        let ec_pem = format!(
            "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----",
            B64_STD.encode(&ec_spki)
        );
        let ec_hdr = B64_URL.encode(r#"{"alg":"ES256","kid":"ec-spki"}"#);
        let ec_input = format!("{ec_hdr}.{pay}");
        let ec_sig = ec_kp.sign(&rng, ec_input.as_bytes()).unwrap();
        let ec_tok = format!("{ec_input}.{}", B64_URL.encode(ec_sig.as_ref()));
        let ec_cfg = JwtAuthConfig {
            static_keys: vec![JwtStaticKey {
                kid: Some("ec-spki".into()),
                alg: "ES256".into(),
                key: ec_pem,
            }],
            ..cfg
        };
        let mut req2 = http::Request::builder()
            .uri("/secret")
            .header(header::AUTHORIZATION, format!("Bearer {ec_tok}"))
            .body(hj_core::empty_incoming())
            .unwrap();
        assert!(
            check_jwt_auth(&mut req2, &ec_cfg).await.is_ok(),
            "es256 spki pem"
        );
    }

    #[tokio::test]
    async fn jwt_jwks_key_rotation_forces_refresh_on_unknown_kid() {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let k1_b64 = B64_URL.encode(b"rot-secret-1");
        let k2_b64 = B64_URL.encode(b"rot-secret-2");
        let jwks_v1 = serde_json::json!({
            "keys": [{"kty":"oct","kid":"rot1","alg":"HS256","k":k1_b64}]
        })
        .to_string();
        let jwks_v2 = serde_json::json!({
            "keys": [{"kty":"oct","kid":"rot2","alg":"HS256","k":k2_b64}]
        })
        .to_string();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let fetches = Arc::new(AtomicUsize::new(0));
        let fetches_bg = fetches.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let n = fetches_bg.fetch_add(1, Ordering::SeqCst);
                let body = if n == 0 {
                    jwks_v1.clone()
                } else {
                    jwks_v2.clone()
                };
                tokio::spawn(async move {
                    let mut buf = [0u8; 1024];
                    let _ = sock.read(&mut buf).await;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let jwks_uri = format!("http://{addr}/.well-known/jwks.json");
        let cfg = JwtAuthConfig {
            path_prefix: "/".into(),
            exclude_prefixes: vec![],
            jwks_uri: Some(jwks_uri),
            jwks_refresh_secs: 300,
            jwks_max_stale_secs: 3600,
            require_exp: true,
            static_keys: vec![],
            issuer: None,
            audience: None,
            leeway_secs: 30,
            header_name: None,
            cookie_name: None,
            claim_headers: vec![("sub".into(), "x-sub".into())],
        };

        // Request 1 uses rot1 (populates cache with v1).
        let hdr1 = B64_URL.encode(r#"{"alg":"HS256","kid":"rot1"}"#);
        let pay1 = B64_URL
            .encode(serde_json::to_vec(&serde_json::json!({"sub":"u1","exp":now + 300})).unwrap());
        let in1 = format!("{hdr1}.{pay1}");
        let mut m1 = HmacSha256::new_from_slice(b"rot-secret-1").unwrap();
        m1.update(in1.as_bytes());
        let tok1 = format!("{in1}.{}", B64_URL.encode(m1.finalize().into_bytes()));
        let mut req1 = http::Request::builder()
            .uri("/a")
            .header(header::AUTHORIZATION, format!("Bearer {tok1}"))
            .body(hj_core::empty_incoming())
            .unwrap();
        assert!(check_jwt_auth(&mut req1, &cfg).await.is_ok());

        // Request 2 uses rotated key rot2 (unknown in cached v1 -> forces refresh -> succeeds!).
        let hdr2 = B64_URL.encode(r#"{"alg":"HS256","kid":"rot2"}"#);
        let in2 = format!("{hdr2}.{pay1}");
        let mut m2 = HmacSha256::new_from_slice(b"rot-secret-2").unwrap();
        m2.update(in2.as_bytes());
        let tok2 = format!("{in2}.{}", B64_URL.encode(m2.finalize().into_bytes()));
        let mut req2 = http::Request::builder()
            .uri("/b")
            .header(header::AUTHORIZATION, format!("Bearer {tok2}"))
            .body(hj_core::empty_incoming())
            .unwrap();
        assert!(check_jwt_auth(&mut req2, &cfg).await.is_ok());
        assert_eq!(fetches.load(Ordering::SeqCst), 2);
    }

    async fn spawn_mock_auth_server(response_raw: &'static str, delay_ms: u64) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 2048];
                let _ = sock.read(&mut buf).await;
                if delay_ms > 0 {
                    tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                }
                let _ = sock.write_all(response_raw.as_bytes()).await;
            }
        });
        format!("http://{addr}")
    }

    fn dummy_ctx() -> ReqCtx {
        ReqCtx {
            server: Arc::new(hj_core::config::ServerConfig::default()),
            vhost_name: "test-vhost".into(),
            vhost: Arc::new(VHostConfig::default()),
            peer_ip: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
            client_ip: IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)),
            is_tls: true,
            protocol: hj_core::Proto::Http1,
            trusted_proxy: false,
            forwarding_trusted: false,
            env: Vec::new(),
            local_addr: std::net::SocketAddr::from(([127, 0, 0, 1], 443)),
            peer_port: 12345,
            request_time: SystemTime::now(),
            request_id: hj_core::reqid::next(),
            tls: None,
            peer_unix: false,
            redirect_guard: None,
        }
    }

    async fn check_fa(
        ctx: &ReqCtx,
        req: &mut Request,
        cfg: &ForwardAuthConfig,
    ) -> Result<(), Response> {
        let p = req.uri().path().to_string();
        check_forward_auth(ctx, req, cfg, &p, false).await
    }

    #[tokio::test]
    async fn forward_auth_200_propagates_headers_and_strips_spoof() {
        let upstream = spawn_mock_auth_server(
            "HTTP/1.1 200 OK\r\nRemote-User: alice\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            0,
        )
        .await;
        let cfg = ForwardAuthConfig {
            path_prefix: "/admin/".into(),
            exclude_prefixes: vec![],
            upstream,
            uri: "/api/verify".into(),
            copy_headers: vec!["Remote-User".into(), "Remote-Groups".into()],
            timeout_ms: 1000,
        };
        let ctx = dummy_ctx();
        let mut req = http::Request::builder()
            .uri("/admin/dashboard")
            .header(header::HOST, "example.com")
            .header("Remote-User", "spoofed-root")
            .header("Remote-Groups", "spoofed-wheel")
            .body(hj_core::empty_incoming())
            .unwrap();
        assert!(check_fa(&ctx, &mut req, &cfg).await.is_ok(), "200 allows");
        assert_eq!(req.headers().get("Remote-User").unwrap(), "alice");
        assert!(
            req.headers().get("Remote-Groups").is_none(),
            "spoofed header omitted by auth service must be stripped"
        );
    }

    #[tokio::test]
    async fn forward_auth_base_path_and_keep_alive_pool_reuse() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepts = Arc::new(AtomicUsize::new(0));
        let accepts_bg = accepts.clone();
        let seen_uri = Arc::new(Mutex::new(String::new()));
        let seen_uri_bg = seen_uri.clone();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                accepts_bg.fetch_add(1, Ordering::SeqCst);
                let seen_uri_bg = seen_uri_bg.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    loop {
                        let Ok(n) = sock.read(&mut buf).await else {
                            break;
                        };
                        if n == 0 {
                            break;
                        }
                        if let Some(first_line) = std::str::from_utf8(&buf[..n])
                            .ok()
                            .and_then(|s| s.lines().next())
                        {
                            *seen_uri_bg.lock().unwrap() = first_line.to_string();
                        }
                        let resp =
                            b"HTTP/1.1 200 OK\r\nRemote-User: pooled\r\nContent-Length: 0\r\n\r\n";
                        if sock.write_all(resp).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });

        let cfg = ForwardAuthConfig {
            path_prefix: "/admin/".into(),
            exclude_prefixes: vec![],
            upstream: format!("http://{addr}/auth"),
            uri: "/verify".into(),
            copy_headers: vec!["Remote-User".into()],
            timeout_ms: 1000,
        };
        let ctx = dummy_ctx();
        for _ in 0..2 {
            let mut req = http::Request::builder()
                .uri("/admin/dashboard")
                .body(hj_core::empty_incoming())
                .unwrap();
            assert!(check_fa(&ctx, &mut req, &cfg).await.is_ok());
            assert_eq!(req.headers().get("Remote-User").unwrap(), "pooled");
        }
        assert!(
            seen_uri.lock().unwrap().starts_with("GET /auth/verify "),
            "expected base path /auth joined with /verify, got: {}",
            seen_uri.lock().unwrap()
        );
        assert_eq!(
            accepts.load(Ordering::SeqCst),
            1,
            "second forward_auth call should reuse keep-alive TCP connection"
        );
    }

    #[tokio::test]
    async fn forward_auth_302_and_timeout_fail_closed() {
        let upstream = spawn_mock_auth_server(
            "HTTP/1.1 302 Found\r\nLocation: https://login.example.com/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            0,
        )
        .await;
        let cfg = ForwardAuthConfig {
            path_prefix: "/admin/".into(),
            exclude_prefixes: vec![],
            upstream,
            uri: "/api/verify".into(),
            copy_headers: vec![],
            timeout_ms: 1000,
        };
        let ctx = dummy_ctx();
        let mut req = http::Request::builder()
            .uri("/admin/dashboard")
            .body(hj_core::empty_incoming())
            .unwrap();
        let resp = check_fa(&ctx, &mut req, &cfg).await.unwrap_err();
        assert_eq!(resp.status(), StatusCode::FOUND);
        assert_eq!(
            resp.headers().get(header::LOCATION).unwrap(),
            "https://login.example.com/"
        );

        let slow_upstream = spawn_mock_auth_server(
            "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            500,
        )
        .await;
        let slow_cfg = ForwardAuthConfig {
            timeout_ms: 100,
            upstream: slow_upstream,
            ..cfg
        };
        let mut req2 = http::Request::builder()
            .uri("/admin/dashboard")
            .body(hj_core::empty_incoming())
            .unwrap();
        let resp2 = check_fa(&ctx, &mut req2, &slow_cfg).await.unwrap_err();
        assert_eq!(resp2.status(), StatusCode::GATEWAY_TIMEOUT);
    }

    #[tokio::test]
    async fn forward_auth_joins_multiple_h2_cookie_headers() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen_cookie = Arc::new(Mutex::new(String::new()));
        let seen_bg = seen_cookie.clone();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 2048];
                let n = sock.read(&mut buf).await.unwrap_or(0);
                let text = String::from_utf8_lossy(&buf[..n]);
                for line in text.lines() {
                    if let Some((k, v)) = line.split_once(':')
                        && k.eq_ignore_ascii_case("cookie")
                    {
                        *seen_bg.lock().unwrap() = v.trim().to_string();
                    }
                }
                let _ = sock
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
            }
        });
        let cfg = ForwardAuthConfig {
            path_prefix: "/".into(),
            exclude_prefixes: vec![],
            upstream: format!("http://{addr}"),
            uri: "/verify".into(),
            copy_headers: vec![],
            timeout_ms: 1000,
        };
        let ctx = dummy_ctx();
        let mut req = http::Request::builder()
            .uri("/dashboard")
            .header(header::COOKIE, "a=1")
            .header(header::COOKIE, "b=2")
            .header(header::COOKIE, "session=xyz")
            .body(hj_core::empty_incoming())
            .unwrap();
        assert!(check_fa(&ctx, &mut req, &cfg).await.is_ok());
        assert_eq!(*seen_cookie.lock().unwrap(), "a=1; b=2; session=xyz");
    }

    #[tokio::test]
    async fn forward_auth_truncated_body_does_not_poison_pool() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accepts = Arc::new(AtomicUsize::new(0));
        let accepts_bg = accepts.clone();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let n = accepts_bg.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let _ = sock.read(&mut buf).await;
                    if n == 0 {
                        // First response exceeds MAX_AUTH_RESP_BYTES (256 KiB) with keep-alive.
                        let big = vec![b'X'; MAX_AUTH_RESP_BYTES + 4096];
                        let hdr = format!(
                            "HTTP/1.1 401 Unauthorized\r\nContent-Length: {}\r\n\r\n",
                            big.len()
                        );
                        let _ = sock.write_all(hdr.as_bytes()).await;
                        let _ = sock.write_all(&big).await;
                    } else {
                        let _ = sock
                            .write_all(
                                b"HTTP/1.1 200 OK\r\nRemote-User: clean\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            )
                            .await;
                    }
                });
            }
        });
        let cfg = ForwardAuthConfig {
            path_prefix: "/".into(),
            exclude_prefixes: vec![],
            upstream: format!("http://{addr}"),
            uri: "/verify".into(),
            copy_headers: vec!["Remote-User".into()],
            timeout_ms: 2000,
        };
        let ctx = dummy_ctx();
        let mut req1 = http::Request::builder()
            .uri("/a")
            .body(hj_core::empty_incoming())
            .unwrap();
        let err1 = check_fa(&ctx, &mut req1, &cfg).await.unwrap_err();
        assert_eq!(err1.status(), StatusCode::UNAUTHORIZED);

        let mut req2 = http::Request::builder()
            .uri("/b")
            .body(hj_core::empty_incoming())
            .unwrap();
        assert!(check_fa(&ctx, &mut req2, &cfg).await.is_ok());
        assert_eq!(req2.headers().get("Remote-User").unwrap(), "clean");
        assert_eq!(
            accepts.load(Ordering::SeqCst),
            2,
            "truncated keep-alive connection must be dropped, not reused"
        );
    }

    #[tokio::test]
    async fn jwt_rejects_expired_float_timestamp() {
        let tok = make_hs256_jwt(
            "super-secret",
            &serde_json::json!({
                "sub": "float-user",
                "iss": "https://auth.example.com/",
                "aud": "my-api",
                "exp": 1000000.0
            }),
        );
        let mut req = http::Request::builder()
            .uri("/api/v1/items")
            .header(header::AUTHORIZATION, format!("Bearer {tok}"))
            .body(hj_core::empty_incoming())
            .unwrap();
        let cfg = base_jwt_cfg("super-secret");
        let resp = check_jwt_auth(&mut req, &cfg).await.unwrap_err();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn forward_auth_over_unix_domain_socket() {
        let sock_path = std::env::temp_dir().join(format!(
            "hj-fa-uds-{}-{}.sock",
            std::process::id(),
            hj_core::reqid::next()
        ));
        let _ = std::fs::remove_file(&sock_path);
        let listener = tokio::net::UnixListener::bind(&sock_path).unwrap();
        let bg_path = sock_path.clone();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 2048];
                let _ = sock.read(&mut buf).await;
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nRemote-User: uds-bob\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .await;
            }
            let _ = std::fs::remove_file(&bg_path);
        });
        let cfg = ForwardAuthConfig {
            path_prefix: "/".into(),
            exclude_prefixes: vec![],
            upstream: format!("unix:{}", sock_path.display()),
            uri: "/verify".into(),
            copy_headers: vec!["Remote-User".into()],
            timeout_ms: 1000,
        };
        let ctx = dummy_ctx();
        let mut req = http::Request::builder()
            .uri("/admin")
            .body(hj_core::empty_incoming())
            .unwrap();
        assert!(check_fa(&ctx, &mut req, &cfg).await.is_ok());
        assert_eq!(req.headers().get("Remote-User").unwrap(), "uds-bob");
        let _ = std::fs::remove_file(&sock_path);
    }

    #[tokio::test]
    async fn jwks_skips_enc_keys_and_accepts_case_insensitive_bearer() {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let secret = "case-secret";
        let tok = make_hs256_jwt(
            secret,
            &serde_json::json!({
                "sub": "rfc-user",
                "iss": "https://auth.example.com/",
                "aud": "my-api",
                "exp": now + 300
            }),
        );
        // RFC 9110 §11.1: case-insensitive "BEARER" / "BeArEr".
        let mut req = http::Request::builder()
            .uri("/api/v1/items")
            .header(header::AUTHORIZATION, format!("BeArEr {tok}"))
            .body(hj_core::empty_incoming())
            .unwrap();
        let cfg = base_jwt_cfg(secret);
        assert!(check_jwt_auth(&mut req, &cfg).await.is_ok());

        // RFC 7517 §4.2: JWK with use="enc" must be skipped; use="sig" accepted.
        let k_b64 = B64_URL.encode(secret.as_bytes());
        let enc_key: JwkKey = serde_json::from_value(serde_json::json!({
            "kty": "oct",
            "use": "enc",
            "k": k_b64,
        }))
        .unwrap();
        let sig_key: JwkKey = serde_json::from_value(serde_json::json!({
            "kty": "oct",
            "use": "sig",
            "k": k_b64,
        }))
        .unwrap();
        let parts: Vec<&str> = tok.split('.').collect();
        let input = format!("{}.{}", parts[0], parts[1]);
        let sig = B64_URL.decode(parts[2]).unwrap();
        let hdr = JwtHeader {
            alg: "HS256".into(),
            kid: None,
        };
        assert!(!verify_against_jwks(
            &[enc_key],
            &hdr,
            input.as_bytes(),
            &sig
        ));
        assert!(verify_against_jwks(
            &[sig_key],
            &hdr,
            input.as_bytes(),
            &sig
        ));
    }

    #[tokio::test]
    async fn jwks_stale_fallback_and_singleflight_coalescing() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let fail_mode = Arc::new(AtomicBool::new(false));
        let hits_bg = Arc::clone(&hits);
        let fail_bg = Arc::clone(&fail_mode);

        let body = serde_json::json!({
            "keys": [{"kty": "oct", "kid": "k1", "use": "sig", "k": B64_URL.encode(b"secret1")}]
        })
        .to_string();

        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let hits = Arc::clone(&hits_bg);
                let fail = Arc::clone(&fail_bg);
                let body = body.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let _ = sock.read(&mut buf).await;
                    hits.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(40)).await;
                    let resp = if fail.load(Ordering::SeqCst) {
                        "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            .to_string()
                    } else {
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        )
                    };
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let url = format!("http://{addr}/jwks.json");
        // 4 concurrent cold fetches must coalesce into 1 upstream request.
        let (r1, r2, r3, r4) = tokio::join!(
            fetch_jwks(&url, 10, 3600, false),
            fetch_jwks(&url, 10, 3600, false),
            fetch_jwks(&url, 10, 3600, false),
            fetch_jwks(&url, 10, 3600, false),
        );
        assert_eq!(r1.unwrap().len(), 1);
        assert_eq!(r2.unwrap().len(), 1);
        assert_eq!(r3.unwrap().len(), 1);
        assert_eq!(r4.unwrap().len(), 1);
        assert_eq!(
            hits.load(Ordering::SeqCst),
            1,
            "concurrent JWKS fetches must single-flight coalesce"
        );

        // Expire the cache entry and put the mock IdP into 503 outage mode.
        fail_mode.store(true, Ordering::SeqCst);
        if let Some(mut entry) = jwks_cache().get_mut(&url) {
            entry.fetched_at = Instant::now() - Duration::from_secs(120);
        }
        let stale = fetch_jwks(&url, 10, 3600, false).await.unwrap();
        assert_eq!(stale.len(), 1, "must fall back to stale cached keys on 503");
        assert_eq!(stale[0].kid.as_deref(), Some("k1"));
        assert_eq!(hits.load(Ordering::SeqCst), 2);

        // Immediate follow-up stays within JWKS_ERROR_BACKOFF and doesn't hammer IdP.
        let backed_off = fetch_jwks(&url, 10, 3600, false).await.unwrap();
        assert_eq!(backed_off.len(), 1);
        assert_eq!(hits.load(Ordering::SeqCst), 2);
    }

    /// #1410: with no usable cached keys, a failed fetch must hold off the requests
    /// queued behind it instead of each making its own fetch in turn.
    #[tokio::test]
    async fn jwks_failure_without_cached_keys_is_not_refetched_by_every_waiter() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_bg = Arc::clone(&hits);
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                hits_bg.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let _ = sock.read(&mut buf).await;
                    tokio::time::sleep(Duration::from_millis(40)).await;
                    let _ = sock
                        .write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        .await;
                });
            }
        });
        let url = format!("http://{addr}/cold-jwks.json");
        let (r1, r2, r3, r4) = tokio::join!(
            fetch_jwks(&url, 10, 3600, false),
            fetch_jwks(&url, 10, 3600, false),
            fetch_jwks(&url, 10, 3600, true),
            fetch_jwks(&url, 10, 3600, false),
        );
        assert!(r1.is_err() && r2.is_err() && r3.is_err() && r4.is_err());
        assert_eq!(
            hits.load(Ordering::SeqCst),
            1,
            "one fetch for the whole queue"
        );
        assert!(fetch_jwks(&url, 10, 3600, false).await.is_err());
        assert_eq!(hits.load(Ordering::SeqCst), 1, "still inside the backoff");
    }

    #[tokio::test]
    async fn jwt_rejects_malformed_exp_nbf_and_oversized_token() {
        let secret = "sec-v4";
        let cfg = base_jwt_cfg(secret);

        // V4a: malformed string `exp` must fail closed (not treated as non-expiring).
        let bad_exp_str = make_hs256_jwt(
            secret,
            &serde_json::json!({
                "sub": "u1",
                "iss": "https://auth.example.com/",
                "aud": "my-api",
                "exp": "not-a-timestamp"
            }),
        );
        let mut req = http::Request::builder()
            .uri("/api/v1/x")
            .header(header::AUTHORIZATION, format!("Bearer {bad_exp_str}"))
            .body(hj_core::empty_incoming())
            .unwrap();
        assert_eq!(
            check_jwt_auth(&mut req, &cfg).await.unwrap_err().status(),
            StatusCode::UNAUTHORIZED
        );

        // V4b: negative `exp` must fail closed.
        let neg_exp = make_hs256_jwt(
            secret,
            &serde_json::json!({
                "sub": "u1",
                "iss": "https://auth.example.com/",
                "aud": "my-api",
                "exp": -100
            }),
        );
        let mut req2 = http::Request::builder()
            .uri("/api/v1/x")
            .header(header::AUTHORIZATION, format!("Bearer {neg_exp}"))
            .body(hj_core::empty_incoming())
            .unwrap();
        assert_eq!(
            check_jwt_auth(&mut req2, &cfg).await.unwrap_err().status(),
            StatusCode::UNAUTHORIZED
        );

        // V4c: malformed `nbf` must fail closed.
        let bad_nbf = make_hs256_jwt(
            secret,
            &serde_json::json!({
                "sub": "u1",
                "iss": "https://auth.example.com/",
                "aud": "my-api",
                "nbf": "tomorrow"
            }),
        );
        let mut req3 = http::Request::builder()
            .uri("/api/v1/x")
            .header(header::AUTHORIZATION, format!("Bearer {bad_nbf}"))
            .body(hj_core::empty_incoming())
            .unwrap();
        assert_eq!(
            check_jwt_auth(&mut req3, &cfg).await.unwrap_err().status(),
            StatusCode::UNAUTHORIZED
        );

        // V4d: oversized token (> MAX_JWT_BYTES) rejected before decoding.
        let huge = format!("Bearer {}", "a".repeat(MAX_JWT_BYTES + 64));
        let mut req4 = http::Request::builder()
            .uri("/api/v1/x")
            .header(header::AUTHORIZATION, huge)
            .body(hj_core::empty_incoming())
            .unwrap();
        assert_eq!(
            check_jwt_auth(&mut req4, &cfg).await.unwrap_err().status(),
            StatusCode::UNAUTHORIZED
        );
    }
}
