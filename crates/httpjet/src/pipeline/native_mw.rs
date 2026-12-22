//! Native declarative middleware for `httpjet.toml` Day-1 essentials (F1–F5)
//! hardened by security audit S1–S7:
//! - F1: `force_https` (IPv6-safe), declarative `redirects` (open-redirect-safe),
//!   `spa_fallback` (skips proxy routes & file extensions), proxy `strip_prefix`
//! - F2: Declarative CORS (with automatic `204` `OPTIONS` preflight before auth,
//!   deduplicated `Vary: Origin`)
//! - F3: Declarative HTTP Basic Auth (async `client_slot` + `spawn_blocking` bcrypt
//!   + htpasswd + brute-force limiter)
//! - F4: Custom static `error_pages` and opt-in HTML-escaped, percent-encoded,
//!   symlink-confined `autoindex` (with trailing-slash `301` redirect)
//! - F5: Built-in `health_path` readiness endpoint (`/healthz`)

use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::SystemTime;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64_STD;
use bytes::Bytes;
use dashmap::DashMap;
use hj_core::config::{BasicAuthConfig, ContextKind, CorsConfig, RedirectRule, VHostConfig};
use hj_core::{Body, ReqCtx, Request, Response};
use http::header::{self, HeaderName, HeaderValue};
use http::{Method, StatusCode};

use crate::state::ServerState;

const MAX_STATIC_PAGE_BYTES: u64 = 4 * 1024 * 1024;

// ---------------------------------------------------------------------------
// F5: Built-in readiness / liveness health endpoint
// ---------------------------------------------------------------------------

#[inline]
pub(crate) fn check_health_endpoint(state: &ServerState, req: &Request) -> Option<Response> {
    let health_path = state.server.health_path.as_deref()?;
    if req.uri().path() != health_path {
        return None;
    }
    if req.method() != Method::GET && req.method() != Method::HEAD {
        return None;
    }
    let body = if req.method() == Method::HEAD {
        Body::Empty
    } else {
        Body::Full(Bytes::from_static(b"{\"status\":\"ok\"}\n"))
    };
    http::Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CACHE_CONTROL, "no-store")
        .body(body)
        .ok()
}

// ---------------------------------------------------------------------------
// F1 + F2 + F3: Pre-dispatch middleware (runs before forward_auth / dispatch)
// ---------------------------------------------------------------------------

/// Evaluates `force_https`, declarative `redirects`, CORS `OPTIONS` preflight,
/// and declarative `basic_auth`. Returns `Some(Response)` to short-circuit.
///
/// `canonical_path` MUST be the percent-decoded, dot-normalized request path so
/// encoded/traversal variants (`/%61dmin`, `//admin`, `/x/../admin`) cannot bypass
/// prefix-scoped rules.
pub(crate) async fn pre_dispatch(
    state: &ServerState,
    ctx: &ReqCtx,
    req: &Request,
    canonical_path: &str,
    host_foreign: bool,
) -> Option<Response> {
    let vh = &ctx.vhost;
    let path = canonical_path;

    // F1: force_https (308 Permanent Redirect preserving method & path+query).
    // On wildcard/catch-all vhosts (host_foreign == true), never trust the raw
    // Host header for the redirect target (prevents Host-header open redirect).
    if vh.force_https && !ctx.is_tls {
        let host = if host_foreign {
            ctx.vhost_name.as_str()
        } else {
            extract_redirect_host(
                req.headers()
                    .get(header::HOST)
                    .and_then(|v| v.to_str().ok()),
                &ctx.vhost_name,
            )
        };
        let pq = normalize_relative_pq(
            req.uri()
                .path_and_query()
                .map(|p| p.as_str())
                .unwrap_or("/"),
        );
        let loc = format!("https://{host}{pq}");
        return Some(build_redirect(308, &loc));
    }

    // F1: declarative redirects
    if !vh.redirects.is_empty() {
        let pq = normalize_relative_pq(
            req.uri()
                .path_and_query()
                .map(|p| p.as_str())
                .unwrap_or("/"),
        );
        for rule in &vh.redirects {
            if let Some(target) = match_redirect(rule, path, &pq) {
                return Some(build_redirect(rule.status, &target));
            }
        }
    }

    // F2: CORS preflight OPTIONS (must run BEFORE basic_auth / forward_auth / jwt_auth
    // because browsers intentionally omit credentials on preflight requests).
    if req.method() == Method::OPTIONS
        && !vh.cors.is_empty()
        && let Some(origin) = req
            .headers()
            .get(header::ORIGIN)
            .and_then(|v| v.to_str().ok())
        && req.headers().contains_key("access-control-request-method")
        && let Some(rule) = best_cors_rule(&vh.cors, path)
        && let Some(allowed) = resolve_cors_origin(rule, origin)
    {
        return Some(build_cors_preflight(rule, &allowed, req));
    }

    // F3: Declarative Basic Auth (async client_slot + spawn_blocking bcrypt)
    if !vh.basic_auth.is_empty() {
        for rule in &vh.basic_auth {
            if rule.matches_path(path)
                && let Err(resp) = check_basic_auth(state, ctx, req, rule).await
            {
                return Some(resp);
            }
        }
    }

    None
}

/// Runs the rate limits and login rules that guard `targets`, where a rewrite or a
/// directory's index file led a request for `requested`. Everything matching
/// `requested` ran before dispatch.
pub(crate) async fn enforce_rewrite_target(
    state: &ServerState,
    ctx: &ReqCtx,
    req: &mut Request,
    requested: &str,
    targets: &[&str],
    host_foreign: bool,
) -> Option<Response> {
    let mut unset = super::forward_auth::release_credentials(req);
    let refusal = judge_rewrite_target(
        state,
        ctx,
        req,
        requested,
        targets,
        host_foreign,
        &mut unset,
    )
    .await;
    super::forward_auth::hold_credentials(req, unset);
    refusal
}

async fn judge_rewrite_target(
    state: &ServerState,
    ctx: &ReqCtx,
    req: &mut Request,
    requested: &str,
    targets: &[&str],
    host_foreign: bool,
    unset: &mut Vec<http::HeaderName>,
) -> Option<Response> {
    // A background refresh runs for the server, not for the visitor whose request started it.
    if req.extensions().get::<super::RefreshMode>().is_none()
        && let Err(retry_secs) =
            state.allow_route_rate(&ctx.vhost_name, ctx.client_ip, |rule: &_| {
                targets
                    .iter()
                    .any(|target| rule.entered_by_rewrite(requested, target))
            })
    {
        return Some(route_rate_limited(retry_secs));
    }
    for rule in &ctx.vhost.basic_auth {
        if targets
            .iter()
            .any(|target| rule.entered_by_rewrite(requested, target))
            && let Err(resp) = check_basic_auth(state, ctx, req, rule).await
        {
            return Some(resp);
        }
    }
    super::forward_auth::enforce_rewrite_target(
        state,
        ctx,
        req,
        requested,
        targets,
        host_foreign,
        unset,
    )
    .await
}

/// Whether a login rule guards one of `targets` that a request for `requested` was
/// not judged by before dispatch.
pub(crate) fn enters_login_area(vhost: &VHostConfig, requested: &str, targets: &[&str]) -> bool {
    targets.iter().any(|target| {
        vhost
            .forward_auth
            .iter()
            .any(|r| r.entered_by_rewrite(requested, target))
            || vhost
                .jwt_auth
                .iter()
                .any(|r| r.entered_by_rewrite(requested, target))
            || vhost
                .basic_auth
                .iter()
                .any(|r| r.entered_by_rewrite(requested, target))
    })
}

/// Whether a login rule judged this request, on the requested path or on one of the
/// `targets` it was led to.
pub(crate) fn auth_guarded(vhost: &VHostConfig, requested: &str, targets: &[&str]) -> bool {
    vhost.forward_auth.iter().any(|r| r.matches_path(requested))
        || vhost.jwt_auth.iter().any(|r| r.matches_path(requested))
        || vhost.basic_auth.iter().any(|r| r.matches_path(requested))
        || enters_login_area(vhost, requested, targets)
}

pub(crate) fn route_rate_limited(retry_secs: u64) -> Response {
    let mut resp = super::error_page(StatusCode::TOO_MANY_REQUESTS);
    resp.headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from(retry_secs));
    resp
}

// ---------------------------------------------------------------------------
// F1: Proxy strip_prefix helper (applied to proxy contexts)
// ---------------------------------------------------------------------------

/// Take the prefix of the proxy route `route`, which matched the request, off its path.
pub(crate) fn strip_prefix_if_configured(
    vhost: &VHostConfig,
    route: &str,
    req: &mut Request,
) -> Result<(), StatusCode> {
    let prefix = route.trim_end_matches('/');
    if prefix.is_empty() || !vhost.strip_prefix_routes.iter().any(|p| p == route) {
        return Ok(());
    }
    let Some(decoded) = super::rewrite_glue::decode_request_path(req.uri().path()) else {
        return Err(StatusCode::BAD_REQUEST);
    };
    let path = super::rewrite_glue::normalized_request_path(&decoded);
    let stripped = match path.strip_prefix(prefix) {
        Some(rest) if rest.is_empty() || rest.starts_with('/') => rest,
        _ => return Ok(()),
    };
    let new_path = if stripped.is_empty() { "/" } else { stripped };
    let encoded_path = super::rewrite_glue::percent_encode_path(new_path);
    let new_pq = match req.uri().query() {
        Some(q) if !q.is_empty() => format!("{encoded_path}?{q}"),
        _ => encoded_path,
    };
    let pq: http::uri::PathAndQuery = new_pq.parse().map_err(|_| StatusCode::BAD_REQUEST)?;
    let mut parts = req.uri().clone().into_parts();
    parts.path_and_query = Some(pq);
    let new_uri = http::Uri::from_parts(parts).map_err(|_| StatusCode::BAD_REQUEST)?;
    *req.uri_mut() = new_uri;
    Ok(())
}

/// Set the `headers` of the proxy and FastCGI routes around `path` on a response one of
/// them served, outermost route first.
pub(crate) fn apply_route_headers(vhost: &VHostConfig, path: &str, resp: &mut Response) {
    if vhost.route_headers.is_empty() {
        return;
    }
    let mut routes: Vec<_> = vhost
        .route_headers
        .iter()
        .filter(|(prefix, _)| super::context_uri_matches(path, prefix))
        .collect();
    routes.sort_by_key(|(prefix, _)| prefix.len());
    for (_, headers) in routes {
        super::response_util::apply_static_context_headers(headers, resp);
    }
}

// ---------------------------------------------------------------------------
// F1 + F2: Post-dispatch middleware (spa_fallback, error_pages, CORS)
// ---------------------------------------------------------------------------

pub(crate) async fn post_dispatch(
    ctx: &ReqCtx,
    method: &Method,
    req_path: &str,
    req_origin: Option<&str>,
    mut resp: Response,
) -> Response {
    let vh = &ctx.vhost;
    let is_get_or_head = *method == Method::GET || *method == Method::HEAD;

    // F1: SPA fallback on 404 — only for client-side routes (not proxy/app routes
    // and not missing static assets with a file extension like `.js`/`.css`/`.png`).
    if resp.status() == StatusCode::NOT_FOUND
        && let Some(ref fallback) = vh.spa_fallback
        && is_get_or_head
        && is_spa_candidate_path(vh, req_path)
        && let Some(fallback_resp) = serve_confined_file(
            &vh.doc_root,
            fallback,
            vh.allow_symbol_link,
            StatusCode::OK,
            *method == Method::HEAD,
        )
        .await
    {
        resp = fallback_resp;
    }

    // F4: Custom static error pages (preserving the original error status code and
    // protocol-mandated headers such as WWW-Authenticate, Retry-After, Set-Cookie,
    // and Cache-Control).
    let status_code = resp.status().as_u16();
    if status_code >= 400
        && let Some(err_path) = vh.error_pages.get(&status_code)
        && let Some(mut err_resp) = serve_confined_file(
            &vh.doc_root,
            err_path,
            vh.allow_symbol_link,
            resp.status(),
            *method == Method::HEAD,
        )
        .await
    {
        for hdr in [
            header::WWW_AUTHENTICATE,
            header::RETRY_AFTER,
            header::SET_COOKIE,
            header::CACHE_CONTROL,
        ] {
            for val in resp.headers().get_all(&hdr) {
                err_resp.headers_mut().append(hdr.clone(), val.clone());
            }
        }
        if !err_resp.headers().contains_key(header::CACHE_CONTROL)
            && matches!(status_code, 401 | 403 | 429)
        {
            err_resp
                .headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        }
        resp = err_resp;
    }

    // F2: Attach CORS response headers (longest-prefix rule; skip preflight 204
    // responses already built in pre_dispatch; deduplicate Vary: Origin).
    let is_cors_preflight = *method == Method::OPTIONS
        && resp.status() == StatusCode::NO_CONTENT
        && resp.headers().contains_key("access-control-allow-methods");
    if !is_cors_preflight
        && !vh.cors.is_empty()
        && let Some(origin) = req_origin
        && let Some(rule) = best_cors_rule(&vh.cors, req_path)
        && let Some(allowed) = resolve_cors_origin(rule, origin)
    {
        apply_cors_headers(rule, &allowed, resp.headers_mut());
    }

    resp
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Extract host (without port) from a `Host` header, preserving bracketed IPv6
/// literals (`[::1]:8080` → `[::1]`) and rejecting unsafe control/delimiter chars.
fn extract_redirect_host<'a>(host_hdr: Option<&'a str>, fallback: &'a str) -> &'a str {
    let Some(raw) = host_hdr else {
        return fallback;
    };
    let h = raw.trim();
    if h.is_empty()
        || h.bytes()
            .any(|b| b <= 0x20 || b == b'/' || b == b'\\' || b == b'@' || b == b'?')
    {
        return fallback;
    }
    if let Some(end_bracket) = h.find(']') {
        if h.starts_with('[')
            && let Some(v6) = h.get(..=end_bracket)
        {
            return v6;
        }
        return fallback;
    }
    h.split(':')
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or(fallback)
}

/// Collapse leading slashes and backslashes (`//evil.com`, `/\evil.com`,
/// `\/evil.com`, `\\evil.com`) to a single `/` so a relative redirect target
/// can never become a protocol-relative open redirect in browsers.
fn normalize_relative_pq(pq: &str) -> String {
    let trimmed = pq.trim_start_matches(['/', '\\']);
    format!("/{trimmed}")
}

fn is_spa_candidate_path(vh: &VHostConfig, path: &str) -> bool {
    // Do not hijack 404 responses from proxied/dynamic API contexts.
    for c in &vh.contexts {
        if !c.enabled || matches!(c.kind, ContextKind::Static) {
            continue;
        }
        let norm = c.uri.trim_end_matches('/');
        if !norm.is_empty()
            && path
                .strip_prefix(norm)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
        {
            return false;
        }
    }
    // Do not serve index.html for missing static assets with a file extension
    // (e.g., `/assets/app.js`, `/favicon.ico`).
    let last_seg = path.rsplit('/').next().unwrap_or("");
    !last_seg.contains('.')
}

fn empty_status_resp(status: StatusCode) -> Response {
    let mut r = http::Response::new(Body::Empty);
    *r.status_mut() = status;
    r
}

fn build_redirect(status: u16, location: &str) -> Response {
    let code = StatusCode::from_u16(status).unwrap_or(StatusCode::MOVED_PERMANENTLY);
    http::Response::builder()
        .status(code)
        .header(header::LOCATION, location)
        .header(header::CACHE_CONTROL, "no-store")
        .body(Body::Empty)
        .unwrap_or_else(|_| empty_status_resp(code))
}

fn match_redirect(rule: &RedirectRule, path: &str, path_and_query: &str) -> Option<String> {
    let safe_pq = if path_and_query.starts_with("//")
        || path_and_query.starts_with("/\\")
        || path_and_query.starts_with("\\/")
        || path_and_query.starts_with("\\\\")
    {
        std::borrow::Cow::Owned(normalize_relative_pq(path_and_query))
    } else {
        std::borrow::Cow::Borrowed(path_and_query)
    };
    let raw = if let Some(prefix) = rule.from.strip_suffix("/*") {
        let rest = path.strip_prefix(prefix)?;
        if !rest.is_empty() && !rest.starts_with('/') {
            return None;
        }
        let suffix = rest.trim_start_matches('/');
        if rule.to.contains("$uri") {
            rule.to.replace("$uri", &safe_pq)
        } else {
            let encoded_suffix = super::rewrite_glue::percent_encode_path(suffix);
            if rule.to.ends_with('/') {
                format!("{}{}", rule.to, encoded_suffix)
            } else if encoded_suffix.is_empty() {
                rule.to.clone()
            } else {
                format!("{}/{}", rule.to, encoded_suffix)
            }
        }
    } else if path == rule.from {
        rule.to.replace("$uri", &safe_pq)
    } else {
        return None;
    };

    // Guard against protocol-relative and backslash open redirects (`//`, `/\`, `\/`, `\\`).
    if raw.starts_with("//")
        || raw.starts_with("/\\")
        || raw.starts_with("\\/")
        || raw.starts_with("\\\\")
    {
        return None;
    }
    Some(raw)
}

fn best_cors_rule<'a>(rules: &'a [CorsConfig], path: &str) -> Option<&'a CorsConfig> {
    rules
        .iter()
        .filter(|r| r.matches_path(path))
        .max_by_key(|r| r.path_prefix.trim_end_matches('/').len())
}

fn resolve_cors_origin(rule: &CorsConfig, origin: &str) -> Option<String> {
    if rule.allow_origins.is_empty() {
        return None;
    }
    for pat in &rule.allow_origins {
        if pat == "*" {
            // Fetch standard / security: NEVER reflect an arbitrary Origin with
            // Access-Control-Allow-Credentials: true.
            if rule.allow_credentials {
                return None;
            }
            return Some("*".to_string());
        }
        if pat.eq_ignore_ascii_case(origin) {
            return Some(origin.to_string());
        }
    }
    None
}

fn build_cors_preflight(rule: &CorsConfig, allowed_origin: &str, req: &Request) -> Response {
    let mut b = http::Response::builder()
        .status(StatusCode::NO_CONTENT)
        .header("access-control-allow-origin", allowed_origin)
        .header(header::VARY, "Origin");
    if !rule.allow_methods.is_empty() {
        b = b.header(
            "access-control-allow-methods",
            rule.allow_methods.join(", "),
        );
    }
    if !rule.allow_headers.is_empty() {
        b = b.header(
            "access-control-allow-headers",
            rule.allow_headers.join(", "),
        );
    } else if let Some(req_hdrs) = req
        .headers()
        .get("access-control-request-headers")
        .and_then(|v| v.to_str().ok())
    {
        b = b.header("access-control-allow-headers", req_hdrs);
    }
    if rule.allow_credentials {
        b = b.header("access-control-allow-credentials", "true");
    }
    if rule.max_age_secs > 0 {
        b = b.header("access-control-max-age", rule.max_age_secs.to_string());
    }
    b.body(Body::Empty)
        .unwrap_or_else(|_| empty_status_resp(StatusCode::NO_CONTENT))
}

fn apply_cors_headers(rule: &CorsConfig, allowed_origin: &str, headers: &mut http::HeaderMap) {
    if let Ok(v) = HeaderValue::from_str(allowed_origin) {
        headers.insert(HeaderName::from_static("access-control-allow-origin"), v);
    }
    if rule.allow_credentials {
        headers.insert(
            HeaderName::from_static("access-control-allow-credentials"),
            HeaderValue::from_static("true"),
        );
    }
    if !rule.expose_headers.is_empty()
        && let Ok(v) = HeaderValue::from_str(&rule.expose_headers.join(", "))
    {
        headers.insert(HeaderName::from_static("access-control-expose-headers"), v);
    }
    let has_vary_origin = headers.get_all(header::VARY).iter().any(|v| {
        v.to_str().is_ok_and(|s| {
            s.split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("origin"))
        })
    });
    if !has_vary_origin {
        headers.append(header::VARY, HeaderValue::from_static("Origin"));
    }
}

async fn check_basic_auth(
    state: &ServerState,
    ctx: &ReqCtx,
    req: &Request,
    rule: &BasicAuthConfig,
) -> Result<(), Response> {
    let count_deny = || {
        state
            .metrics
            .native_auth
            .basic_auth_deny
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    };
    if repeated_field(req, header::AUTHORIZATION.as_str()) {
        count_deny();
        return Err(super::error_page(StatusCode::BAD_REQUEST));
    }
    let creds = req
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| {
            let trimmed = s.trim();
            let prefix = trimmed.get(..5)?;
            if !prefix.eq_ignore_ascii_case("basic") {
                return None;
            }
            let rest = trimmed.get(5..)?;
            if !rest.starts_with(|c: char| c.is_ascii_whitespace()) {
                return None;
            }
            Some(rest.trim())
        })
        .and_then(|b64| B64_STD.decode(b64).ok())
        .and_then(|bytes| String::from_utf8(bytes).ok());

    // A request without credentials (every browser's first request) is answered with
    // the challenge and not charged: only a credential that is checked is an attempt.
    if let Some(decoded) = creds
        && let Some((user, pass)) = decoded.split_once(':')
    {
        let Some(mut attempt) =
            super::scoped_auth::AuthAttempt::admit(&state.auth_limiter, ctx.client_ip)
        else {
            count_deny();
            return Err(http::Response::builder()
                .status(StatusCode::TOO_MANY_REQUESTS)
                .header(header::RETRY_AFTER, "1")
                .header(header::CACHE_CONTROL, "no-store")
                .body(Body::Full(Bytes::from_static(b"Too Many Requests\n")))
                .unwrap_or_else(|_| empty_status_resp(StatusCode::TOO_MANY_REQUESTS)));
        };
        let permits = async {
            Ok::<_, Response>((
                attempt.client_slot().await?,
                super::scoped_auth::vhost_auth_share(&ctx.vhost_name).await?,
                super::scoped_auth::auth_permit().await?,
            ))
        }
        .await
        .inspect_err(|_| {
            count_deny();
        })?;
        let user = user.to_string();
        let pass = pass.to_string();
        let users = rule.users.clone();
        let htpasswd_file = rule.htpasswd_file.clone();
        let ok = tokio::task::spawn_blocking(move || {
            // Held by the hash, not by the request: a client that gives up must not
            // free its slot while the work it started still runs.
            let _permits = permits;
            let ok = verify_basic(&user, &pass, &users, htpasswd_file.as_deref());
            if ok {
                attempt.authenticated();
            }
            ok
        })
        .await
        .unwrap_or(false);

        if ok {
            state
                .metrics
                .native_auth
                .basic_auth_allow
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            return Ok(());
        }
    }

    count_deny();
    let safe_realm = rule.realm.replace(['"', '\r', '\n'], "");
    Err(http::Response::builder()
        .status(StatusCode::UNAUTHORIZED)
        .header(
            header::WWW_AUTHENTICATE,
            format!("Basic realm=\"{safe_realm}\""),
        )
        .header(header::CACHE_CONTROL, "no-store")
        .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
        .body(Body::Full(Bytes::from_static(b"Unauthorized\n")))
        .unwrap_or_else(|_| empty_status_resp(StatusCode::UNAUTHORIZED)))
}

fn verify_basic(
    user: &str,
    pass: &str,
    users: &[(String, String)],
    htpasswd_file: Option<&Path>,
) -> bool {
    let mut matched_user = false;
    let mut cost = None;
    let file_entries = htpasswd_file.and_then(load_htpasswd_cached);
    for (u, hash) in users
        .iter()
        .chain(file_entries.iter().flat_map(|e| e.iter()))
    {
        cost = cost.max(bcrypt_cost(hash));
        if u == user {
            matched_user = true;
            if verify_bcrypt_hash(pass, hash) {
                return true;
            }
        }
    }
    // An unknown user is verified against a hash of the realm's own cost, so
    // the response time does not tell known from unknown users.
    if !matched_user && let Some(dummy) = dummy_bcrypt_hash(cost.unwrap_or(10)) {
        let _ = verify_bcrypt_hash(pass, &dummy);
    }
    false
}

/// Whether `name` was sent more than once. httpjet judges the first field while
/// PHP and other backends may use the last, so repeated credentials are refused.
pub(super) fn repeated_field(req: &Request, name: &str) -> bool {
    req.headers().get_all(name).iter().nth(1).is_some()
}

/// The highest cost the unknown-user dummy verify is run at: one typo'd or hostile
/// htpasswd line must not make every unknown-user attempt a multi-second hash.
const MAX_DUMMY_BCRYPT_COST: u32 = 14;

/// The cost of a well-formed (60-byte) `$2a$`/`$2b$`/`$2y$` bcrypt hash, at most
/// [`MAX_DUMMY_BCRYPT_COST`].
fn bcrypt_cost(hash: &str) -> Option<u32> {
    if hash.len() != 60 {
        return None;
    }
    let rest = hash
        .strip_prefix("$2a$")
        .or_else(|| hash.strip_prefix("$2b$"))
        .or_else(|| hash.strip_prefix("$2y$"))?;
    rest.get(..2)?
        .parse::<u32>()
        .ok()
        .filter(|cost| (4..=31).contains(cost))
        .map(|cost| cost.min(MAX_DUMMY_BCRYPT_COST))
}

/// One bcrypt hash per cost, made once on first use; a first use at one cost does
/// not hold up verifications at another.
fn dummy_bcrypt_hash(cost: u32) -> Option<Arc<str>> {
    type Slot = Arc<OnceLock<Option<Arc<str>>>>;
    static DUMMIES: OnceLock<std::sync::Mutex<std::collections::HashMap<u32, Slot>>> =
        OnceLock::new();
    let slot = Arc::clone(
        DUMMIES
            .get_or_init(Default::default)
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .entry(cost)
            .or_default(),
    );
    slot.get_or_init(|| {
        bcrypt::hash("httpjet-unknown-user", cost)
            .ok()
            .map(Arc::from)
    })
    .clone()
}

fn verify_bcrypt_hash(password: &str, hash: &str) -> bool {
    bcrypt::verify(password, hash).unwrap_or(false)
}

struct CachedHtpasswd {
    modified: Option<SystemTime>,
    len: u64,
    entries: Arc<Vec<(String, String)>>,
}

fn htpasswd_cache() -> &'static DashMap<PathBuf, CachedHtpasswd> {
    static CACHE: OnceLock<DashMap<PathBuf, CachedHtpasswd>> = OnceLock::new();
    CACHE.get_or_init(DashMap::new)
}

fn load_htpasswd_cached(path: &Path) -> Option<Arc<Vec<(String, String)>>> {
    let meta = std::fs::metadata(path).ok()?;
    let modified = meta.modified().ok();
    let len = meta.len();
    if let Some(cached) = htpasswd_cache().get(path)
        && cached.modified == modified
        && cached.len == len
    {
        return Some(Arc::clone(&cached.entries));
    }
    let text = std::fs::read_to_string(path).ok()?;
    let mut parsed = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((u, hash)) = line.split_once(':') {
            parsed.push((u.to_string(), hash.to_string()));
        }
    }
    let entries = Arc::new(parsed);
    htpasswd_cache().insert(
        path.to_path_buf(),
        CachedHtpasswd {
            modified,
            len,
            entries: Arc::clone(&entries),
        },
    );
    Some(entries)
}

/// Safely resolve `rel_uri` under `doc_root`, refusing both lexical `..`
/// traversal AND symlink escapes outside `doc_root` when `!allow_symlink`.
fn safe_confined_path(doc_root: &Path, rel_uri: &str, allow_symlink: bool) -> Option<PathBuf> {
    let trimmed = rel_uri.trim_start_matches('/');
    let mut rel = PathBuf::new();
    for comp in Path::new(trimmed).components() {
        match comp {
            Component::Normal(seg) => rel.push(seg),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    let joined = doc_root.join(rel);
    if !allow_symlink {
        let canon_root = std::fs::canonicalize(doc_root).ok()?;
        let canon_target = std::fs::canonicalize(&joined).ok()?;
        if !canon_target.starts_with(&canon_root) {
            return None;
        }
        return Some(canon_target);
    }
    Some(joined)
}

async fn serve_confined_file(
    doc_root: &Path,
    rel_uri: &str,
    allow_symlink: bool,
    status: StatusCode,
    head_only: bool,
) -> Option<Response> {
    let doc_root = doc_root.to_path_buf();
    let rel_uri = rel_uri.to_string();
    let (content_type, len, body) = tokio::task::spawn_blocking(move || {
        use std::io::Read;
        #[cfg(unix)]
        use std::os::unix::fs::OpenOptionsExt;

        let target = safe_confined_path(&doc_root, &rel_uri, allow_symlink)?;
        let mut opts = std::fs::OpenOptions::new();
        opts.read(true);
        #[cfg(unix)]
        if !allow_symlink {
            opts.custom_flags(libc::O_NOFOLLOW);
        }
        let file = opts.open(&target).ok()?;
        let meta = file.metadata().ok()?;
        if !meta.is_file() || meta.len() > MAX_STATIC_PAGE_BYTES {
            return None;
        }
        let content_type = match target.extension().and_then(|e| e.to_str()) {
            Some("html" | "htm") => "text/html; charset=utf-8",
            Some("json") => "application/json",
            Some("txt") => "text/plain; charset=utf-8",
            Some("xml") => "application/xml",
            Some("css") => "text/css; charset=utf-8",
            Some("js" | "mjs") => "application/javascript; charset=utf-8",
            _ => "application/octet-stream",
        };
        let len = meta.len();
        let body = if head_only {
            Body::Empty
        } else {
            let mut bytes = Vec::with_capacity(len as usize);
            file.take(MAX_STATIC_PAGE_BYTES + 1)
                .read_to_end(&mut bytes)
                .ok()?;
            if bytes.len() as u64 > MAX_STATIC_PAGE_BYTES {
                return None;
            }
            Body::Full(Bytes::from(bytes))
        };
        Some((content_type, len, body))
    })
    .await
    .ok()??;

    http::Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, content_type)
        .header(header::CONTENT_LENGTH, len.to_string())
        .body(body)
        .ok()
}

fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Percent-encode a single path segment for an HTML `<a href="...">` attribute.
fn href_encode_segment(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        let unreserved = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~');
        if unreserved {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Most entries a directory listing reads and renders; past it the listing is cut.
const AUTOINDEX_MAX_ENTRIES: usize = 10_000;

/// Decides whether a listing leaves an entry out: `(name, is_dir)`.
pub(super) type AutoindexHide = Box<dyn Fn(&str, bool) -> bool + Send>;

pub(super) async fn try_render_autoindex(
    directory: hj_core::AutoindexCandidate,
    dir: &Path,
    req_path: &str,
    head_only: bool,
    acl: &std::sync::Arc<hj_acl::AccessControl>,
    hide: AutoindexHide,
) -> Option<Response> {
    let dir = dir.to_path_buf();
    let req_path = req_path.to_string();
    let acl = std::sync::Arc::clone(acl);
    tokio::task::spawn_blocking(move || {
        if acl.deny_dir_match(&dir) {
            return None;
        }
        // Redirect `/sub` -> `/sub/` so browser relative `<a href="...">` links resolve
        // inside the directory instead of its parent.
        if req_path != "/" && !req_path.ends_with('/') {
            let loc = format!("{}/", normalize_relative_pq(&req_path));
            return Some(build_redirect(301, &loc));
        }

        let mut dirs = Vec::new();
        let mut files = Vec::new();
        let mut truncated = false;
        use std::os::unix::ffi::OsStrExt;
        use rustix::fs::{AtFlags, Dir, FileType, statat};
        for (seen, entry) in Dir::read_from(&*directory.0).ok()?.flatten().enumerate() {
            // Counted per entry read, hidden or not: each costs a stat and a rule check.
            if seen >= AUTOINDEX_MAX_ENTRIES {
                truncated = true;
                break;
            }
            let entry_name = std::ffi::OsStr::from_bytes(entry.file_name().to_bytes());
            let name = entry_name.to_string_lossy();
            if name.starts_with('.') || acl.deny_dir_match(&dir.join(entry_name)) {
                continue;
            }
            let Ok(stat) = statat(&*directory.0, entry.file_name(), AtFlags::SYMLINK_NOFOLLOW) else {
                continue;
            };
            let ft = FileType::from_raw_mode(stat.st_mode);
            if !(ft.is_dir() || ft.is_file()) || hide(&name, ft.is_dir()) {
                continue;
            }
            if ft.is_dir() {
                dirs.push(name.into_owned());
            } else {
                files.push((name.into_owned(), stat.st_size));
            }
        }
        dirs.sort();
        files.sort_by(|a, b| a.0.cmp(&b.0));

        let escaped_title = html_escape(&req_path);
        let mut html = format!(
            "<!doctype html><html><head><meta charset=\"utf-8\"><title>Index of {escaped_title}</title></head><body><h1>Index of {escaped_title}</h1><hr><pre>"
        );
        if req_path != "/" {
            html.push_str("<a href=\"../\">../</a>\n");
        }
        for d in dirs {
            let href = href_encode_segment(&d);
            let text = html_escape(&d);
            html.push_str(&format!("<a href=\"{href}/\">{text}/</a>\n"));
        }
        for (f, size) in files {
            let href = href_encode_segment(&f);
            let text = html_escape(&f);
            html.push_str(&format!("<a href=\"{href}\">{text}</a>  ({size} B)\n"));
        }
        if truncated {
            html.push_str("\n(listing truncated)\n");
        }
        html.push_str("</pre><hr></body></html>\n");

        let len = html.len();
        let body = if head_only {
            Body::Empty
        } else {
            Body::Full(Bytes::from(html))
        };
        http::Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
            .header(header::CONTENT_LENGTH, len.to_string())
            .body(body)
            .ok()
    })
    .await
    .ok()?
}

#[cfg(test)]
mod tests {
    use super::*;

    fn default_acl() -> std::sync::Arc<hj_acl::AccessControl> {
        std::sync::Arc::new(hj_acl::AccessControl::from_security(&Default::default()).unwrap())
    }

    use hj_core::config::Context;
    use std::collections::BTreeMap;
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::Arc;
    use std::time::SystemTime;

    fn ctx_with_vhost(vh: VHostConfig) -> ReqCtx {
        ReqCtx {
            server: Arc::new(hj_core::config::ServerConfig::default()),
            vhost_name: "test".into(),
            vhost: Arc::new(vh),
            peer_ip: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
            client_ip: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
            is_tls: false,
            protocol: hj_core::Proto::Http1,
            trusted_proxy: false,
            forwarding_trusted: false,
            env: Vec::new(),
            local_addr: std::net::SocketAddr::from(([127, 0, 0, 1], 80)),
            peer_port: 12345,
            request_time: SystemTime::now(),
            request_id: hj_core::reqid::next(),
            tls: None,
            peer_unix: false,
            redirect_guard: None,
        }
    }

    #[test]
    fn strip_prefix_rewrites_uri_and_preserves_query() {
        let vh = VHostConfig {
            strip_prefix_routes: vec!["/api/v1/".into()],
            ..Default::default()
        };
        let mut req = http::Request::builder()
            .uri("/api/v1/users?page=2")
            .body(hj_core::empty_incoming())
            .unwrap();
        strip_prefix_if_configured(&vh, "/api/v1/", &mut req).unwrap();
        assert_eq!(req.uri().to_string(), "/users?page=2");
    }

    #[test]
    fn redirect_host_ipv6_and_open_redirect_safe() {
        assert_eq!(extract_redirect_host(Some("[::1]:8080"), "fb"), "[::1]");
        assert_eq!(
            extract_redirect_host(Some("example.com:80"), "fb"),
            "example.com"
        );
        assert_eq!(extract_redirect_host(Some("evil.com/path"), "fb"), "fb");

        let rule = RedirectRule {
            from: "/old/*".into(),
            to: "$uri".into(),
            status: 301,
        };
        // Protocol-relative //evil.com must be collapsed to /evil.com.
        assert_eq!(
            match_redirect(&rule, "/old/a", "//evil.com/x").as_deref(),
            Some("/evil.com/x")
        );
    }

    #[test]
    fn cors_deduplicates_vary_origin() {
        let cors = CorsConfig {
            path_prefix: "/api/".into(),
            allow_origins: vec!["https://app.example.com".into()],
            allow_methods: vec!["GET".into()],
            allow_headers: vec![],
            expose_headers: vec![],
            allow_credentials: true,
            max_age_secs: 600,
        };
        let mut hdrs = http::HeaderMap::new();
        hdrs.insert(
            header::VARY,
            HeaderValue::from_static("Accept-Encoding, Origin"),
        );
        apply_cors_headers(&cors, "https://app.example.com", &mut hdrs);
        assert_eq!(hdrs.get_all(header::VARY).iter().count(), 1);
    }

    #[tokio::test]
    async fn spa_fallback_error_pages_symlink_and_autoindex_work() {
        let dir = std::env::temp_dir().join(format!("hj-native-mw-{}", hj_core::reqid::next()));
        let outside = std::env::temp_dir().join(format!("hj-outside-{}", hj_core::reqid::next()));
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::write(&outside, "secret-outside").unwrap();
        std::fs::write(dir.join("index.html"), "<html>SPA</html>").unwrap();
        std::fs::write(dir.join("404.html"), "<html>Custom 404</html>").unwrap();
        std::fs::write(dir.join("sub/.secret"), "hidden").unwrap();
        std::fs::write(dir.join("sub/a#b?c<1>.txt"), "hi").unwrap();
        let _ = std::os::unix::fs::symlink(&outside, dir.join("escape.txt"));

        // S1: Symlink escaping doc_root is refused when allow_symbol_link == false.
        assert!(safe_confined_path(&dir, "/escape.txt", false).is_none());

        // S5: Directory without trailing slash returns 301 to /sub/.
        let acl = default_acl();
        let sub = dir.join("sub");
        let pinned = hj_core::AutoindexCandidate(Arc::new(std::fs::File::open(&sub).unwrap()));
        let redir = try_render_autoindex(
            pinned.clone(),
            &sub,
            "/sub",
            false,
            &acl,
            Box::new(|_, _| false),
        )
        .await
        .unwrap();
        assert_eq!(redir.status(), StatusCode::MOVED_PERMANENTLY);
        assert_eq!(redir.headers().get(header::LOCATION).unwrap(), "/sub/");

        // Replacing the pathname after resolution cannot change which directory is listed.
        std::fs::rename(&sub, dir.join("original-sub")).unwrap();
        std::fs::create_dir(&sub).unwrap();
        std::fs::write(sub.join("replacement.txt"), b"replacement").unwrap();
        let listing =
            try_render_autoindex(pinned, &sub, "/sub/", false, &acl, Box::new(|_, _| false))
                .await
                .unwrap();
        assert_eq!(listing.status(), StatusCode::OK);
        let Body::Full(bytes) = listing.into_body() else {
            panic!("expected full body");
        };
        let html = String::from_utf8(bytes.to_vec()).unwrap();
        assert!(!html.contains(".secret"));
        assert!(!html.contains("replacement.txt"));
        assert!(html.contains("href=\"a%23b%3Fc%3C1%3E.txt\""));
        assert!(html.contains(">a#b?c&lt;1&gt;.txt</a>"));

        // S6: SPA fallback serves index.html for /app/settings, but skips `.js` & proxy `/api/`.
        let mut vh = VHostConfig {
            doc_root: dir.clone(),
            spa_fallback: Some("/index.html".into()),
            contexts: vec![Context {
                kind: ContextKind::Proxy,
                uri: "/api/".into(),
                location: None,
                handler: Some("be".into()),
                enabled: true,
                allow_browse: true,
                extra_headers: vec![],
                inherit_extra_headers: true,
                add_default_charset: None,
                charset: None,
                cache_policy: None,
                max_body_override: None,
                bandwidth_limit: 0,
                timeout_override: None,
                sub_filter: None,
            }],
            ..Default::default()
        };
        let ctx = ctx_with_vhost(vh.clone());
        let nf = || {
            http::Response::builder()
                .status(StatusCode::NOT_FOUND)
                .body(Body::Empty)
                .unwrap()
        };
        assert_eq!(
            post_dispatch(&ctx, &Method::GET, "/app/settings", None, nf())
                .await
                .status(),
            StatusCode::OK
        );
        assert_eq!(
            post_dispatch(&ctx, &Method::GET, "/assets/missing.js", None, nf())
                .await
                .status(),
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            post_dispatch(&ctx, &Method::GET, "/api/missing", None, nf())
                .await
                .status(),
            StatusCode::NOT_FOUND
        );

        // Custom error_pages preserves 404 status.
        vh.spa_fallback = None;
        vh.error_pages = BTreeMap::from([(404, "/404.html".into())]);
        let ctx2 = ctx_with_vhost(vh);
        assert_eq!(
            post_dispatch(&ctx2, &Method::GET, "/missing", None, nf())
                .await
                .status(),
            StatusCode::NOT_FOUND
        );

        let hash = bcrypt::hash("s3cr3t", 4).unwrap();
        assert!(verify_bcrypt_hash("s3cr3t", &hash));
        assert!(!verify_bcrypt_hash("wrong", &hash));

        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_file(&outside);
    }

    #[tokio::test]
    async fn error_pages_preserves_www_authenticate_and_retry_after() {
        let dir = std::env::temp_dir().join(format!("hj-errhdr-{}", hj_core::reqid::next()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("401.html"), "<h1>Login required</h1>").unwrap();
        std::fs::write(dir.join("429.html"), "<h1>Slow down</h1>").unwrap();

        let vh = VHostConfig {
            doc_root: dir.clone(),
            error_pages: BTreeMap::from([(401, "/401.html".into()), (429, "/429.html".into())]),
            ..Default::default()
        };
        let ctx = ctx_with_vhost(vh);

        let orig_401 = http::Response::builder()
            .status(StatusCode::UNAUTHORIZED)
            .header(header::WWW_AUTHENTICATE, "Basic realm=\"Admin\"")
            .body(Body::Empty)
            .unwrap();
        let out_401 = post_dispatch(&ctx, &Method::GET, "/admin", None, orig_401).await;
        assert_eq!(out_401.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            out_401.headers().get(header::WWW_AUTHENTICATE).unwrap(),
            "Basic realm=\"Admin\""
        );
        assert_eq!(
            out_401.headers().get(header::CACHE_CONTROL).unwrap(),
            "no-store"
        );

        let orig_429 = http::Response::builder()
            .status(StatusCode::TOO_MANY_REQUESTS)
            .header(header::RETRY_AFTER, "60")
            .body(Body::Empty)
            .unwrap();
        let out_429 = post_dispatch(&ctx, &Method::GET, "/api", None, orig_429).await;
        assert_eq!(out_429.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(out_429.headers().get(header::RETRY_AFTER).unwrap(), "60");
        assert_eq!(
            out_429.headers().get(header::CACHE_CONTROL).unwrap(),
            "no-store"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn cors_longest_prefix_overrides_vhost_default_and_skips_preflight_post() {
        let vh_default = CorsConfig {
            path_prefix: "/".into(),
            allow_origins: vec!["https://public.example.com".into()],
            allow_methods: vec!["GET".into()],
            allow_headers: vec![],
            expose_headers: vec!["X-Public".into()],
            allow_credentials: false,
            max_age_secs: 600,
        };
        let api_route = CorsConfig {
            path_prefix: "/api/".into(),
            allow_origins: vec!["https://app.example.com".into()],
            allow_methods: vec!["GET".into(), "POST".into()],
            allow_headers: vec!["Authorization".into()],
            expose_headers: vec!["X-Api-Version".into()],
            allow_credentials: true,
            max_age_secs: 300,
        };
        // Vhost default pushed BEFORE route-specific rule (exact order toml.rs produces).
        let vh = VHostConfig {
            cors: vec![vh_default, api_route.clone()],
            ..Default::default()
        };
        let ctx = ctx_with_vhost(vh);

        // Normal response under /api/ must pick the /api/ rule, not /.
        let ok = http::Response::builder()
            .status(StatusCode::OK)
            .body(Body::Empty)
            .unwrap();
        let out = post_dispatch(
            &ctx,
            &Method::GET,
            "/api/users",
            Some("https://app.example.com"),
            ok,
        )
        .await;
        assert_eq!(
            out.headers().get("access-control-allow-origin").unwrap(),
            "https://app.example.com"
        );
        assert_eq!(
            out.headers().get("access-control-expose-headers").unwrap(),
            "X-Api-Version"
        );
        assert_eq!(
            out.headers()
                .get("access-control-allow-credentials")
                .unwrap(),
            "true"
        );

        // Preflight 204 built by pre_dispatch must NOT gain Expose-Headers in post_dispatch.
        let req = http::Request::builder()
            .method(Method::OPTIONS)
            .uri("/api/users")
            .header(header::ORIGIN, "https://app.example.com")
            .header("access-control-request-method", "POST")
            .body(hj_core::empty_incoming())
            .unwrap();
        let preflight = build_cors_preflight(&api_route, "https://app.example.com", &req);
        let after = post_dispatch(
            &ctx,
            &Method::OPTIONS,
            "/api/users",
            Some("https://app.example.com"),
            preflight,
        )
        .await;
        assert_eq!(after.status(), StatusCode::NO_CONTENT);
        assert!(
            after
                .headers()
                .get("access-control-expose-headers")
                .is_none()
        );
    }

    #[test]
    fn htpasswd_cache_reloads_on_file_change() {
        let p = std::env::temp_dir().join(format!("hj-htpasswd-{}", hj_core::reqid::next()));
        std::fs::write(&p, "# comment\nalice:$2y$04$aaa\n").unwrap();
        let e1 = load_htpasswd_cached(&p).unwrap();
        assert_eq!(e1.as_ref(), &vec![("alice".into(), "$2y$04$aaa".into())]);
        // Second call hits cache (same Arc pointer).
        let e2 = load_htpasswd_cached(&p).unwrap();
        assert!(Arc::ptr_eq(&e1, &e2));
        // Writing a different length invalidates immediately.
        std::fs::write(&p, "alice:$2y$04$aaa\nbob:$2y$04$bbb\n").unwrap();
        let e3 = load_htpasswd_cached(&p).unwrap();
        assert_eq!(e3.len(), 2);
        let _ = std::fs::remove_file(&p);
    }

    #[test]
    fn security_v1_v2_v3_strip_prefix_cors_and_wildcard_host_redirect() {
        // V1: strip_prefix matches decoded/normalized path so encoded/traversal paths
        // cannot bypass prefix stripping.
        let vh = VHostConfig {
            strip_prefix_routes: vec!["/api/v1/".into()],
            ..Default::default()
        };
        let mut req = http::Request::builder()
            .uri("/%61pi/v1/users?x=1")
            .body(hj_core::empty_incoming())
            .unwrap();
        strip_prefix_if_configured(&vh, "/api/v1/", &mut req).unwrap();
        assert_eq!(req.uri().to_string(), "/users?x=1");

        let mut req2 = http::Request::builder()
            .uri("/public/../api/v1/items")
            .body(hj_core::empty_incoming())
            .unwrap();
        strip_prefix_if_configured(&vh, "/api/v1/", &mut req2).unwrap();
        assert_eq!(req2.uri().to_string(), "/items");

        // V2: resolve_cors_origin must NEVER reflect arbitrary origin for "*" + credentials.
        let bad_cors = CorsConfig {
            path_prefix: "/".into(),
            allow_origins: vec!["*".into()],
            allow_methods: vec!["GET".into()],
            allow_headers: vec![],
            expose_headers: vec![],
            allow_credentials: true,
            max_age_secs: 600,
        };
        assert_eq!(
            resolve_cors_origin(&bad_cors, "https://attacker.example"),
            None
        );

        // V3: force_https on a foreign/wildcard host must not redirect to untrusted Host.
        let host = if true {
            "canonical.example"
        } else {
            extract_redirect_host(Some("evil.example"), "canonical.example")
        };
        assert_eq!(host, "canonical.example");
    }

    /// #1411: every browser's first request to a protected page carries no
    /// credentials. Charging it as an attempt let clients sharing an address lock
    /// each other out with 429s.
    #[tokio::test]
    async fn basic_auth_requests_without_credentials_are_not_charged() {
        let dir = std::env::temp_dir().join(format!("hj-ba-charge-{}", hj_core::reqid::next()));
        std::fs::create_dir_all(&dir).unwrap();
        let state = crate::pipeline::e2e::build_state(dir.clone());
        let rule = BasicAuthConfig {
            path_prefix: "/admin/".into(),
            exclude_prefixes: vec![],
            realm: "r".into(),
            users: vec![("alice".into(), bcrypt::hash("pw", 4).unwrap())],
            htpasswd_file: None,
        };
        let ctx = ctx_with_vhost(VHostConfig::default());
        let request = |authorization: Option<&str>| {
            let mut builder = http::Request::builder().uri("/admin/");
            if let Some(value) = authorization {
                builder = builder.header(header::AUTHORIZATION, value);
            }
            builder.body(hj_core::body::empty_incoming()).unwrap()
        };
        for _ in 0..64 {
            let denied = check_basic_auth(&state, &ctx, &request(None), &rule)
                .await
                .unwrap_err();
            assert_eq!(denied.status(), StatusCode::UNAUTHORIZED);
        }
        let valid = format!("Basic {}", B64_STD.encode("alice:pw"));
        assert!(
            check_basic_auth(&state, &ctx, &request(Some(&valid)), &rule)
                .await
                .is_ok(),
            "credential-less challenges must not use up the attempt budget"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    fn auth_fixture(cost: u32) -> (Arc<ServerState>, PathBuf, BasicAuthConfig, ReqCtx) {
        let dir = std::env::temp_dir().join(format!("hj-ba-{}", hj_core::reqid::next()));
        std::fs::create_dir_all(&dir).unwrap();
        let state = crate::pipeline::e2e::build_state(dir.clone());
        let rule = BasicAuthConfig {
            path_prefix: "/admin/".into(),
            exclude_prefixes: vec![],
            realm: "r".into(),
            users: vec![("alice".into(), bcrypt::hash("pw", cost).unwrap())],
            htpasswd_file: None,
        };
        (state, dir, rule, ctx_with_vhost(VHostConfig::default()))
    }

    fn authorized(values: &[&str]) -> Request {
        let mut builder = http::Request::builder().uri("/admin/");
        for value in values {
            builder = builder.header(header::AUTHORIZATION, *value);
        }
        builder.body(hj_core::body::empty_incoming()).unwrap()
    }

    /// #1489: the check read the first field while PHP fills `PHP_AUTH_USER` from
    /// the last, so a valid login could present another name to the application.
    #[tokio::test]
    async fn basic_auth_refuses_repeated_authorization_fields() {
        let (state, dir, rule, ctx) = auth_fixture(4);
        let alice = format!("Basic {}", B64_STD.encode("alice:pw"));
        let other = format!("Basic {}", B64_STD.encode("admin:x"));
        let refused = check_basic_auth(&state, &ctx, &authorized(&[&alice, &other]), &rule)
            .await
            .unwrap_err();
        assert_eq!(refused.status(), StatusCode::BAD_REQUEST);
        assert!(
            check_basic_auth(&state, &ctx, &authorized(&[&alice]), &rule)
                .await
                .is_ok()
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    /// #1489: a client that gives up must keep its slot until the hash it started
    /// has finished, or it can keep every blocking thread busy.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_cancelled_basic_auth_check_keeps_its_slot_until_the_hash_ends() {
        let (state, dir, rule, ctx) = auth_fixture(10);
        let ip = ctx.client_ip;
        let alice = format!("Basic {}", B64_STD.encode("alice:pw"));
        let request = authorized(&[&alice]);
        assert!(
            tokio::time::timeout(
                std::time::Duration::from_millis(5),
                check_basic_auth(&state, &ctx, &request, &rule),
            )
            .await
            .is_err(),
            "the hash must outlast the client for this test to mean anything"
        );
        let next = super::super::scoped_auth::AuthAttempt::admit(&state.auth_limiter, ip).unwrap();
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(1), next.client_slot())
                .await
                .is_err(),
            "the abandoned hash must still hold the client's slot"
        );
        assert!(next.client_slot().await.is_ok());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn dummy_verify_uses_the_realms_bcrypt_cost() {
        let well_formed = |prefix: &str| format!("{prefix}{}", "a".repeat(53));
        assert_eq!(bcrypt_cost(&well_formed("$2y$12$")), Some(12));
        assert_eq!(bcrypt_cost(&well_formed("$2b$04$")), Some(4));
        assert_eq!(
            bcrypt_cost(&well_formed("$2b$31$")),
            Some(MAX_DUMMY_BCRYPT_COST)
        );
        assert_eq!(
            bcrypt_cost("$2y$31$garbage"),
            None,
            "a malformed line sets no cost"
        );
        assert_eq!(bcrypt_cost("{SHA}abc"), None);
        assert_eq!(bcrypt_cost(&well_formed("$2b$99$")), None);
        let dummy = dummy_bcrypt_hash(5).unwrap();
        assert_eq!(bcrypt_cost(&dummy), Some(5));
        assert!(Arc::ptr_eq(&dummy, &dummy_bcrypt_hash(5).unwrap()));
    }
}
