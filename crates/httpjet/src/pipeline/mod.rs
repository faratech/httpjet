//! The request pipeline: resolve the vhost, apply OLS-derived rewrite/access
//! rules, optionally short-circuit through the LSCache-equivalent page cache, then
//! dispatch to the terminal handler (proxy / LSAPI / static).
//!
//! Order (per the OLS dispatch algorithm):
//! 1. vhost resolution + `ReqCtx`.
//! 2. `.htaccess` load, server env, SetEnvIf, and pre-rewrite access checks.
//! 3. rewrite: inline `<rewrite>` rules then `.htaccess` chain. `[P]` is deferred
//!    so proxied responses can participate in page-cache store; `[R]` redirects;
//!    `[F]`/`[G]` forbid/gone; a rewrite updates the path.
//! 4. post-rewrite access checks, PATH_INFO script deny, and page-cache lookup.
//! 5. WebSocket upgrade → proxy via the vhost `websocketList`.
//! 6. proxy `<context>` (enabled) → reverse proxy to the named ext processor.
//! 7. suffix routing: `php`/`html` → LSAPI, else static files.

use std::borrow::Cow;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use hj_compress::ExpiresHeaders;
use hj_core::{Body, Handler, Proto, ReqCtx, Request, Response, ResponseTransform};
use hj_fastcgi::FastCgiScript;
use hj_lsapi::{JailConfig, LsapiScript, SpecialEnvType};
use hj_proxy::{ProxyTarget, is_websocket_upgrade};
use hj_rewrite::Htaccess;
use http::header::{CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE, COOKIE, ETAG, LAST_MODIFIED};
use http::{HeaderValue, StatusCode};
use http_body::Body as _;

use crate::lscache;
use crate::state::ServerState;
use fast_bridge::FastBridge;

pub(crate) mod ack_first;
#[cfg(test)]
pub(crate) mod e2e;
pub(crate) mod early_bridge;
pub(crate) mod esi;
#[cfg(test)]
mod expires_tests;
pub(crate) mod fast_bridge;
pub(crate) mod fast_memo;
mod forward_auth;
mod htaccess_apply;
mod native_mw;
mod proxy_glue;
mod response_util;
mod rewrite_glue;
mod scoped_auth;
pub(crate) use scoped_auth::{AuthLimiter, set_auth_user_file_roots};
mod suffix_routing;

pub(crate) use rewrite_glue::{DEFAULT_REWRITE_OUTCOME_TTL, RewriteOutcomeCache, UaClassifyCache};
#[cfg(test)]
pub(crate) use rewrite_glue::{page_cache_header_vary, page_cache_ua_class};

use htaccess_apply::{
    access_denied, access_deny_dir, apply_response_headers_for_request,
    apply_set_env_iter_with_headers, apply_set_env_scoped, attach_directory_response_policy,
    seed_server_env,
};
pub(crate) use proxy_glue::UPGRADE_HALF_CLOSE_DRAIN;
use proxy_glue::{ProxyHandler, matching_proxy_context, proxy_websocket, resolve_proxy_target};
use response_util::{
    apply_error_document, apply_static_context_headers, apply_static_context_request,
    cache_identity_for, context_refusal, context_slash_redirect, error_doc_or_page,
    matching_static_context, matching_static_context_vhost, redirect, static_context_charset,
    static_context_extra_headers, static_location_override, status_response,
};
use rewrite_glue::{
    RewriteTrace, RwResult, build_uri, decode_request_path, normalized_request_path,
    percent_encode_path, resolved_rel_path, run_rewrite_traced, url_parent_dir,
};
use suffix_routing::split_script_path;

/// Whether a `<context>` / WebSocket mount `uri` matches request `path`, with a
/// SEGMENT boundary: `/extended` matches `/extended` and `/extended/foo` but NOT
/// `/extendedness`. OLS resolves contexts segment-by-segment through its context
/// tree (`ContextNode::match`), so a raw `path.starts_with(uri)` over-matches any
/// shared prefix — a parity gap and a latent mis-route. The longest matching mount
/// still wins (callers keep their `max_by_key(uri.len())`); this only tightens the
/// per-candidate test.
pub(super) fn context_uri_matches(path: &str, uri: &str) -> bool {
    if uri == "/" {
        return true; // the root context matches every path
    }
    match path.strip_prefix(uri) {
        // Exact match, a `/`-delimited child, or a mount URI already ending in `/`.
        Some(rest) => rest.is_empty() || rest.starts_with('/') || uri.ends_with('/'),
        None => false,
    }
}

fn base_index_files<'a>(state: &'a ServerState, ctx: &'a ReqCtx) -> &'a [String] {
    if ctx.vhost.index_files.is_empty() {
        &state.server.index_files
    } else {
        &ctx.vhost.index_files
    }
}

/// The deepest `.htaccess` `DirectoryIndex` override. `Some(&[])` is
/// `DirectoryIndex disabled`: no index is searched, and neither a parent's list
/// nor the vhost's may stand in for it.
fn htaccess_index_files(chain: &[Arc<Htaccess>]) -> Option<&[String]> {
    chain
        .iter()
        .rev()
        .find_map(|ht| ht.directory_index_override())
}

fn effective_index_files<'a>(
    state: &'a ServerState,
    ctx: &'a ReqCtx,
    chain: &'a [Arc<Htaccess>],
) -> &'a [String] {
    htaccess_index_files(chain).unwrap_or_else(|| base_index_files(state, ctx))
}

/// (OPS2) RAII ±1 around the lifetime of one `handle()` call so graceful shutdown
/// can wait for in-flight requests to finish. Decrements on every exit path
/// (early returns, the cache-hit short-circuit, panics) via `Drop`.
struct RequestGuard<'a>(&'a crate::state::ActiveRequests);

impl<'a> RequestGuard<'a> {
    fn new(counter: &'a crate::state::ActiveRequests) -> Self {
        counter.enter();
        RequestGuard(counter)
    }
}

impl Drop for RequestGuard<'_> {
    fn drop(&mut self) {
        self.0.leave();
    }
}

/// Sync-prefix cache-hit fast path for the io_uring transport. Resolves the vhost,
/// builds the SAME `ReqCtx` + `CacheCtx` `handle()` builds, and calls the SAME
/// `lscache::cache_lookup` — on a public/private HIT it applies the response
/// transforms and returns the response WITHOUT crossing the tokio bridge. Returns
/// `None` for anything that needs the backend (miss / stale-refresh / dynamic / no
/// cache / ACL deny), which the caller then bridges to the full pipeline.
///
/// Correctness: this reuses `cache_lookup` verbatim against the SAME mtime-cached
/// `.htaccess` chain `dispatch()` would load, AFTER running the sync prefix
/// (`seed_server_env`/`apply_set_env` + the per-dir/accessDenyDir gates) AND the
/// rewrite engine with dispatch()'s post-rewrite gates (#358), so request-side
/// state cannot diverge from the tokio path: a `CacheDisable`, `CacheLookup off`,
/// `CacheKeyModify -qs:` strip or `[E=no-cache]` SetEnvIf/rewrite mark applies here
/// exactly as it does at store time / slow-path lookup, a `RewriteCond`-gated
/// `[F]`/`[G]`/`[R]` or a directory denied AFTER an entry was stored bridges to the
/// 403/410/3xx instead of serving the stale hit, and the query-normalized key
/// matches the store-side key byte-for-byte. The chain load costs only cached
/// per-dir stats on the hot hit path; the rewrite is outcome-cached. The cache key
/// embeds `is_tls`, so a cross-scheme request just misses. Net: the fast path can
/// only ever serve a byte-correct hit or fall through.
const X_REQUEST_ID: http::HeaderName = http::HeaderName::from_static("x-request-id");

/// Echo the correlation id as `X-Request-Id` when `--request-id-header` is set, so a
/// client/CDN can join a response to the server-side logs. Called at the served-response
/// funnels (covers cache hits, redirects, proxy, LSAPI, static) — narrower and earlier
/// than a `ResponseTransform` (which never sees the id). Off by default ⇒ zero cost.
fn apply_request_id_header(state: &ServerState, ctx: &ReqCtx, resp: &mut Response) {
    if !state.request_id_header {
        return;
    }
    if let Ok(v) = http::HeaderValue::from_str(&ctx.request_id.to_string()) {
        resp.headers_mut().insert(X_REQUEST_ID, v);
    }
}

/// The protocol a request is REPORTED as (SERVER_PROTOCOL, %{THE_REQUEST}, SetEnvIf
/// Request_Protocol): an HTTP/1.0 request on an H1 connection says HTTP/1.0.
fn effective_proto(proto: Proto, req: &Request) -> Proto {
    if proto == Proto::Http1 && req.extensions().get::<hj_core::Http10Request>().is_some() {
        Proto::Http10
    } else {
        proto
    }
}

/// (#343 Step 1) Cookie-census classes for the on-core fast path.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum FastCookieClass {
    None,
    MemberSession,
    BenignOnly,
}

/// True when the Cookie header's NAMES include a membership marker (the configured
/// private user/session cookies). Names only — cookie values are never read here.
pub(crate) fn has_member_session_cookie(cookie: &str, session: &str, user: &str) -> bool {
    cookie.split(';').any(|kv| {
        let raw = kv.split('=').next().unwrap_or("").trim();
        // #616/#656: compare PHP's `$_COOKIE` key (`xf.user`, `xf[user` → `xf_user`);
        // a mangled member cookie must not take the guest fast path.
        let Some(parsed) = hj_pagecache::php_cookie_name(raw) else {
            return false;
        };
        let mangled_eq = |want: &str| parsed.name().eq_ignore_ascii_case(want.trim());
        (!session.is_empty() && mangled_eq(session)) || (!user.is_empty() && mangled_eq(user))
    })
}

/// A front-controller route (`/threads/x.123/`, `/tags/x/page-2`): its last segment is
/// empty or has no `.`. Asset and script paths (`.css`, `.php`, …) skip the existence
/// test entirely, so a cookied request for a real file pays nothing for it.
fn looks_like_route(path: &str) -> bool {
    let last = path.rsplit('/').next().unwrap_or("");
    last.is_empty() || !last.contains('.')
}

/// `false` when `path` names nothing under `doc_root`. Read through the rewrite
/// engine's 1 s stat cache (front-controller chains `-f`-test the same path), so a
/// cookied request for an existing file pays no extra syscall. A stale answer only
/// moves where the request is served: a stale "missing" bridges, and dispatch()
/// consults the same cache.
fn docroot_target_may_exist(state: &ServerState, doc_root: &Path, path: &str) -> bool {
    thread_local! {
        static JOIN_SCRATCH: std::cell::RefCell<std::ffi::OsString> =
            const { std::cell::RefCell::new(std::ffi::OsString::new()) };
    }
    let rel = path.trim_start_matches('/');
    JOIN_SCRATCH.with(|cell| {
        let Ok(mut buf) = cell.try_borrow_mut() else {
            return state.stat_cache.tests(&doc_root.join(rel)).is_some();
        };
        buf.clear();
        buf.push(doc_root.as_os_str());
        if !rel.is_empty() {
            if !doc_root.as_os_str().as_encoded_bytes().ends_with(b"/") {
                buf.push("/");
            }
            buf.push(rel);
        }
        let hit = state.stat_cache.tests(Path::new(&*buf)).is_some();
        if buf.capacity() > 4096 {
            *buf = std::ffi::OsString::new();
        }
        hit
    })
}

/// Decline the on-core path (dispatch() serves the request) and count why.
fn bridge(state: &ServerState, why: FastBridge) -> Option<Response> {
    state.metrics.fast_bridge.bump(why);
    None
}

fn record_fast_memo_hit(
    state: &ServerState,
    vhost_name: &str,
    peer_ip: IpAddr,
    page_serve: Option<fast_memo::PageMemoServe>,
) -> usize {
    state.metrics.record_fast_memo_hit();
    let vhost_idx = state.telemetry.vhost_idx(vhost_name);
    if let Some(page) = page_serve {
        lscache::record_response_memo_hit_codec(state, page.key_hash, page.variant_codec);
        state
            .telemetry
            .record_cache_hit_idx(peer_ip.is_loopback(), vhost_idx);
    }
    vhost_idx
}

struct MemoRequestFacts<'a> {
    host_hdr: Option<&'a str>,
    seen_ae: bool,
    ae_bytes: &'a [u8],
    cookie_hdr: Option<&'a http::HeaderValue>,
    multi_cookie: bool,
    inm_only: Option<&'a str>,
    has_conditional_or_auth: bool,
    has_cc_or_pragma: bool,
    has_disqualifying_borrowed_hdr: bool,
}

fn memo_request_facts(headers: &http::HeaderMap) -> MemoRequestFacts<'_> {
    let mut seen_host = false;
    let mut host_hdr: Option<&str> = None;
    let mut seen_ae = false;
    let mut ae_bytes: &[u8] = b"";
    let mut cookie_hdr: Option<&http::HeaderValue> = None;
    let mut multi_cookie = false;
    let mut seen_inm = false;
    let mut inm_hdr: Option<&str> = None;
    let mut has_other_conditional_or_auth = false;
    let mut has_conditional_or_auth = false;
    let mut has_cc_or_pragma = false;
    let mut has_disqualifying_borrowed_hdr = false;
    for (name, val) in headers {
        if name == http::header::HOST {
            if !seen_host {
                seen_host = true;
                host_hdr = val.to_str().ok();
            }
        } else if name == http::header::ACCEPT_ENCODING {
            if !seen_ae {
                seen_ae = true;
                ae_bytes = val.as_bytes();
            }
        } else if name == http::header::COOKIE {
            if cookie_hdr.is_none() {
                cookie_hdr = Some(val);
            } else {
                multi_cookie = true;
            }
        } else if name == http::header::IF_NONE_MATCH {
            has_conditional_or_auth = true;
            if !seen_inm {
                seen_inm = true;
                inm_hdr = val.to_str().ok();
                if inm_hdr.is_none() {
                    has_other_conditional_or_auth = true;
                }
            } else {
                has_other_conditional_or_auth = true;
            }
        } else if name == http::header::IF_MODIFIED_SINCE
            || name == http::header::IF_MATCH
            || name == http::header::IF_RANGE
            || name == http::header::IF_UNMODIFIED_SINCE
            || name == http::header::AUTHORIZATION
        {
            has_conditional_or_auth = true;
            has_other_conditional_or_auth = true;
        } else if name == http::header::CACHE_CONTROL || name == http::header::PRAGMA {
            has_cc_or_pragma = true;
        } else if name == http::header::RANGE
            || name == http::header::CONTENT_LENGTH
            || name == http::header::CONTENT_ENCODING
            || name == http::header::PROXY_AUTHORIZATION
            || name == http::header::TRANSFER_ENCODING
        {
            has_disqualifying_borrowed_hdr = true;
        }
    }
    let inm_only = (!has_other_conditional_or_auth && !has_disqualifying_borrowed_hdr)
        .then_some(inm_hdr)
        .flatten();
    MemoRequestFacts {
        host_hdr,
        seen_ae,
        ae_bytes,
        cookie_hdr,
        multi_cookie,
        inm_only,
        has_conditional_or_auth,
        has_cc_or_pragma,
        has_disqualifying_borrowed_hdr,
    }
}

fn memo_request_eligible(
    state: &ServerState,
    method: &http::Method,
    has_cookie: bool,
    has_conditional_or_auth: bool,
) -> bool {
    fast_memo::enabled()
        && state.extensions.is_empty()
        && method == http::Method::GET
        && !has_cookie
        && !has_conditional_or_auth
}

#[cfg(test)]
#[test]
fn borrowed_h2_header_census_preserves_ae_presence_and_first_raw_value() {
    let mut headers = http::HeaderMap::new();
    let absent = memo_request_facts(&headers);
    assert!(!absent.seen_ae);
    assert!(absent.ae_bytes.is_empty());
    headers.insert(
        http::header::ACCEPT_ENCODING,
        http::HeaderValue::from_static(""),
    );
    let empty = memo_request_facts(&headers);
    assert!(empty.seen_ae);
    assert_eq!(std::str::from_utf8(empty.ae_bytes), Ok(""));
    headers.insert(
        http::header::ACCEPT_ENCODING,
        http::HeaderValue::from_bytes(b"\xffgzip").unwrap(),
    );
    headers.append(
        http::header::ACCEPT_ENCODING,
        http::HeaderValue::from_static("identity"),
    );
    let invalid = memo_request_facts(&headers);
    assert!(invalid.seen_ae);
    assert_eq!(invalid.ae_bytes, b"\xffgzip");
    assert!(std::str::from_utf8(invalid.ae_bytes).is_err());
}

/// Pre-render the invariant CLF access-log prefix (everything up to and
/// including `" reqid="`) for a repeated memoized request within a single
/// `date_sec`, so subsequent hits only append 16 hex digits + `'\n'`.
#[allow(clippy::too_many_arguments)]
fn build_memo_log_prefix(
    log: &hj_log::AccessLogger,
    client_ip: IpAddr,
    peer_unix: bool,
    proto: Proto,
    method: &http::Method,
    uri: &http::Uri,
    headers: &http::HeaderMap,
    date_sec: u64,
    status: u16,
    body_bytes: u64,
) -> Option<Box<[u8]>> {
    let format = log.format();
    if format == hj_log::LogFormat::Json {
        return None;
    }
    let mask = format.header_mask();
    let header = |name| headers.get(name).map(http::HeaderValue::as_bytes);
    let referer = if (mask & 1) != 0 {
        header(http::header::REFERER)
    } else {
        None
    };
    let user_agent = if (mask & 2) != 0 {
        header(http::header::USER_AGENT)
    } else {
        None
    };
    let host = if (mask & 4) != 0 {
        header(http::header::HOST)
    } else {
        None
    };
    let ts = std::time::UNIX_EPOCH + std::time::Duration::from_secs(date_sec);
    let mut rendered = Vec::with_capacity(256);
    hj_log::render_access_line_with_host_reqid_u64_into(
        &mut rendered,
        format,
        client_ip,
        ts,
        method.as_str(),
        uri.path(),
        uri.query(),
        proto.as_str(),
        status,
        body_bytes,
        referer,
        user_agent,
        host,
        None,
        0,
        peer_unix,
    );
    const SENTINEL: &[u8] = b" reqid=0000000000000000\n";
    if rendered.ends_with(SENTINEL) {
        rendered.truncate(rendered.len() - 17);
        Some(rendered.into_boxed_slice())
    } else {
        None
    }
}

#[inline]
fn hex_nibble(n: u8) -> u8 {
    n + b'0' + u8::from(n > 9) * (b'a' - b'0' - 10)
}

#[inline]
fn write_hex_u64_nl(dst: &mut [u8; 17], req_id: u64) {
    let b = req_id.to_be_bytes();
    *dst = [
        hex_nibble(b[0] >> 4),
        hex_nibble(b[0] & 0x0f),
        hex_nibble(b[1] >> 4),
        hex_nibble(b[1] & 0x0f),
        hex_nibble(b[2] >> 4),
        hex_nibble(b[2] & 0x0f),
        hex_nibble(b[3] >> 4),
        hex_nibble(b[3] & 0x0f),
        hex_nibble(b[4] >> 4),
        hex_nibble(b[4] & 0x0f),
        hex_nibble(b[5] >> 4),
        hex_nibble(b[5] & 0x0f),
        hex_nibble(b[6] >> 4),
        hex_nibble(b[6] & 0x0f),
        hex_nibble(b[7] >> 4),
        hex_nibble(b[7] & 0x0f),
        b'\n',
    ];
}

#[inline]
fn record_prefixed_access_line(
    log: &Arc<hj_log::AccessLogger>,
    log_chunk_slot: usize,
    now: std::time::Instant,
    prefix: &[u8],
    req_id: u64,
) {
    chunk_access_line_slotted(log, log_chunk_slot, now, |buf| {
        buf.extend_from_slice(prefix);
        let mut tail = [b'\n'; 17];
        write_hex_u64_nl(&mut tail, req_id);
        buf.extend_from_slice(&tail);
    });
}

/// Append `count` prefixed access-log lines in a single TLS `ACCESS_CHUNKS`
/// borrow, single `reserve`, and single flush/age check.
fn record_prefixed_access_lines_batch(
    log: &Arc<hj_log::AccessLogger>,
    log_chunk_slot: usize,
    now: std::time::Instant,
    prefix: &[u8],
    count: u64,
) {
    let key = Arc::as_ptr(log) as usize;
    let count_usize = count as usize;
    ACCESS_CHUNKS.with(|chunks| {
        let mut chunks = chunks.borrow_mut();
        let entry = match chunks.get_mut(log_chunk_slot) {
            Some((k, e)) if *k == key => e,
            _ => {
                if let Some((_, e)) = chunks.iter_mut().find(|(k, _)| *k == key) {
                    e
                } else {
                    chunks.push((
                        key,
                        PendingChunk {
                            logger: log.clone(),
                            buf: log.take_chunk_buf(ACCESS_CHUNK_CAPACITY),
                            lines: 0,
                            first: now,
                        },
                    ));
                    let Some((_, e)) = chunks.last_mut() else {
                        return;
                    };
                    e
                }
            }
        };
        let line_len = prefix.len().saturating_add(17);
        let needed = count_usize.saturating_mul(line_len);
        // Ship a nearly-full chunk before appending a multi-line batch rather than
        // doubling `entry.buf` on the serving core.
        if entry.lines > 0 && entry.buf.len().saturating_add(needed) > entry.buf.capacity() {
            entry.ship();
            entry.first = now;
        }
        let started = entry.lines == 0;
        if started {
            entry.first = now;
        }
        entry.buf.reserve(needed);
        let mut req_ids = hj_core::reqid::next_batch(count);
        // For multi-line batches (>= 4), assemble the full CLF line once in a stack
        // template and patch only the trailing 2 hex chars whenever sequential IDs
        // share their upper 56 bits; single/tiny counts avoid template setup.
        if count_usize >= 4 && line_len <= 256 {
            let mut tpl = [b'\n'; 256];
            if let Some(p_dst) = tpl.get_mut(..prefix.len()) {
                p_dst.copy_from_slice(prefix);
            }
            let hex_off = prefix.len();
            let mut prev_id = 0u64;
            for idx in 0..count_usize {
                let req_id = req_ids.next_u64();
                if idx != 0 && (req_id ^ prev_id) <= 0xff {
                    let lo = (req_id & 0xff) as u8;
                    if let Some(lo_dst) = tpl.get_mut(hex_off + 14..hex_off + 16) {
                        lo_dst.copy_from_slice(&[hex_nibble(lo >> 4), hex_nibble(lo & 0x0f)]);
                    }
                } else if let Some(tail_slice) = tpl.get_mut(hex_off..line_len)
                    && let Ok(tail_arr) = <&mut [u8; 17]>::try_from(tail_slice)
                {
                    write_hex_u64_nl(tail_arr, req_id);
                }
                prev_id = req_id;
                if let Some(line_slice) = tpl.get(..line_len) {
                    entry.buf.extend_from_slice(line_slice);
                }
            }
        } else {
            let mut tail = [b'\n'; 17];
            for _ in 0..count_usize {
                let req_id = req_ids.next_u64();
                entry.buf.extend_from_slice(prefix);
                write_hex_u64_nl(&mut tail, req_id);
                entry.buf.extend_from_slice(&tail);
            }
        }
        entry.lines = entry.lines.saturating_add(count as u32);
        if entry.buf.len() >= ACCESS_CHUNK_FLUSH_BYTES
            || now.saturating_duration_since(entry.first) >= ACCESS_CHUNK_MAX_AGE
        {
            entry.ship();
        } else if started {
            access_chunk_started();
        }
    });
}

/// Thread-local 64-slot direct-mapped H2 memo hint keyed by the monotonic
/// `RequestHeadTemplate::template_id` (unique per distinct repeated HPACK head
/// on an H2 connection). Covers both static and page-cached H2 responses while
/// keeping every security, purge, TTL, throttle, telemetry, and logging check
/// live, and avoiding cross-core `Arc<AccessLogger>` refcount bouncing.
struct H2MemoHint {
    template_id: u64,
    state_ptr: usize,
    generation: u64,
    peer_ip: IpAddr,
    is_tls: bool,
    client_auth_requested: bool,
    peer_unix: bool,
    purge_epoch: u64,
    response_epoch: Option<Arc<str>>,
    vhost_idx: usize,
    client_ip: IpAddr,
    date_sec: u64,
    expires_delta_secs: Option<u64>,
    expires: std::time::Instant,
    page: Option<fast_memo::PageMemoServe>,
    headers: Arc<http::HeaderMap>,
    body: bytes::Bytes,
    log: Option<Arc<hj_log::AccessLogger>>,
    log_chunk_slot: usize,
    log_prefix: Option<Box<[u8]>>,
}

const H2_MEMO_HINT_SLOTS: usize = 512;

thread_local! {
    static H2_MEMO_HINTS: std::cell::RefCell<[Option<H2MemoHint>; H2_MEMO_HINT_SLOTS]> =
        const { std::cell::RefCell::new([const { None }; H2_MEMO_HINT_SLOTS]) };
}

#[inline]
fn compute_expires_delta_secs(headers: &http::HeaderMap, date_sec: u64) -> Option<u64> {
    let raw = headers.get(http::header::EXPIRES)?.to_str().ok()?;
    let exp = httpdate::parse_http_date(raw).ok()?;
    let exp_sec = exp.duration_since(std::time::UNIX_EPOCH).ok()?.as_secs();
    exp_sec.checked_sub(date_sec)
}

#[inline]
fn refresh_date_and_expires_in_place(
    headers: &mut Arc<http::HeaderMap>,
    date_sec: u64,
    new_date: http::HeaderValue,
    expires_delta_secs: Option<u64>,
) -> bool {
    if headers.contains_key(http::header::EXPIRES) {
        let Some(delta) = expires_delta_secs else {
            return false;
        };
        let Some(exp_sec) = date_sec.checked_add(delta) else {
            return false;
        };
        let exp_str = httpdate::fmt_http_date(
            std::time::UNIX_EPOCH + std::time::Duration::from_secs(exp_sec),
        );
        let Ok(exp_val) = http::HeaderValue::from_str(&exp_str) else {
            return false;
        };
        let map = Arc::make_mut(headers);
        map.insert(http::header::DATE, new_date);
        map.insert(http::header::EXPIRES, exp_val);
        true
    } else {
        Arc::make_mut(headers).insert(http::header::DATE, new_date);
        true
    }
}

#[inline]
fn refresh_page_age_in_place(
    page: &mut fast_memo::PageMemoServe,
    headers: &mut Arc<http::HeaderMap>,
    now: std::time::Instant,
) {
    if page.stamp_age {
        let age_sec = now.saturating_duration_since(page.stored_at).as_secs();
        if age_sec != page.stamped_age_sec {
            Arc::make_mut(headers).insert(http::header::AGE, http::HeaderValue::from(age_sec));
            page.stamped_age_sec = age_sec;
        }
    }
}

/// Probe only a transport-validated, complete H2 GET head. Every application
/// guard remains live; returning `false` grants nothing and uses the ordinary
/// handler path. On a warm `H2_MEMO_HINTS` hit, invokes `visit` with borrowed
/// `&Arc<HeaderMap>` and `&Bytes` directly inside the TLS borrow — zero
/// `Arc`/`Bytes` atomic RMWs when the caller emits inline.
#[allow(clippy::too_many_arguments)]
pub(crate) fn probe_borrowed_h2_memo(
    state: &ServerState,
    listener: &str,
    peer_ip: IpAddr,
    is_tls: bool,
    client_auth_requested: bool,
    peer_unix: bool,
    proto: Proto,
    tls: Option<&hj_core::TlsParams>,
    template_id: u64,
    method: &http::Method,
    uri: &http::Uri,
    headers: &http::HeaderMap,
    batch_now: Option<std::time::Instant>,
    visit: &mut dyn FnMut(&Arc<http::HeaderMap>, &bytes::Bytes, bool) -> bool,
) -> bool {
    if proto != Proto::Http2 {
        return false;
    }
    if template_id != 0
        && !state.request_id_header
        && state.waf.is_none()
        && state.extensions.is_empty()
        && (is_tls || state.mtls_required_vhosts.is_empty())
    {
        #[cfg(feature = "otel")]
        let otel_on = crate::otel::enabled();
        #[cfg(not(feature = "otel"))]
        let otel_on = false;
        if !otel_on {
            let state_ptr = std::ptr::from_ref(state) as usize;
            let purge_epoch = state
                .page_cache
                .as_ref()
                .map_or(0, |store| store.memo_epoch());
            let slot_idx = (template_id as usize) & (H2_MEMO_HINT_SLOTS - 1);
            let fast_hit = H2_MEMO_HINTS.with(|cell| {
                let mut table = cell.borrow_mut();
                let Some(hint) = table.get_mut(slot_idx).and_then(Option::as_mut) else {
                    return false;
                };
                if hint.template_id != template_id
                    || hint.state_ptr != state_ptr
                    || hint.generation != state.generation
                    || hint.peer_ip != peer_ip
                    || hint.is_tls != is_tls
                    || hint.client_auth_requested != client_auth_requested
                    || hint.peer_unix != peer_unix
                    || hint.purge_epoch != purge_epoch
                    || hint.response_epoch.as_deref() != state.response_cache_epoch.as_deref()
                {
                    return false;
                }
                let now = batch_now.unwrap_or_else(std::time::Instant::now);
                if now >= hint.expires {
                    return false;
                }
                if let Some(page) = hint.page.as_mut() {
                    if now >= page.deadline || !page.lease.is_current() {
                        return false;
                    }
                    refresh_page_age_in_place(page, &mut hint.headers, now);
                }
                let (date_sec, changed) = hj_core::http_date_sec_if_changed(now, hint.date_sec);
                if let Some(new_date) = changed {
                    if !refresh_date_and_expires_in_place(
                        &mut hint.headers,
                        date_sec,
                        new_date,
                        hint.expires_delta_secs,
                    ) {
                        return false;
                    }
                    hint.date_sec = date_sec;
                }
                let throttle_disabled = state.client_throttle.is_disabled();
                if !throttle_disabled
                    && !state
                        .client_throttle
                        .allow_deferring_rejection_at(hint.client_ip, now)
                {
                    return false;
                }
                let batch_eligible =
                    throttle_disabled && (hint.log.is_none() || hint.log_prefix.is_some());
                let batch_seeded = visit(&hint.headers, &hint.body, batch_eligible);
                if !(batch_eligible && batch_seeded) {
                    state
                        .metrics
                        .fast_memo_hits
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    if let Some(page) = hint.page.as_ref() {
                        state
                            .telemetry
                            .record_cache_hit_idx(peer_ip.is_loopback(), hint.vhost_idx);
                        crate::lscache::record_response_memo_hit_codec(
                            state,
                            page.key_hash,
                            page.variant_codec,
                        );
                    }
                    state.telemetry.record_request(
                        Proto::Http2,
                        200,
                        std::time::Duration::ZERO,
                        hint.vhost_idx,
                    );
                    if let Some(log) = hint.log.as_ref() {
                        let req_id = hj_core::reqid::next().as_u64();
                        if let Some(prefix) = hint.log_prefix.as_deref() {
                            record_prefixed_access_line(
                                log,
                                hint.log_chunk_slot,
                                now,
                                prefix,
                                req_id,
                            );
                        } else {
                            record_fast_memo_log_only(
                                log,
                                hint.client_ip,
                                peer_unix,
                                Proto::Http2,
                                method,
                                uri,
                                headers,
                                now,
                                date_sec,
                                req_id,
                                200,
                                hint.body.len() as u64,
                            );
                        }
                    }
                }
                true
            });
            if fast_hit {
                return true;
            }
        }
    }
    if let Some((hdrs, body)) = probe_borrowed_memo_inner(
        state,
        listener,
        peer_ip,
        is_tls,
        client_auth_requested,
        peer_unix,
        proto,
        tls,
        template_id,
        method,
        uri,
        headers,
        None,
        None,
        None,
    ) {
        visit(&hdrs, &body, false);
        true
    } else {
        false
    }
}

/// Commit `count` additional byte-identical H2 borrowed-memo frames served
/// inside the same TCP read batch in one shot (1x metrics, 1x telemetry,
/// 1x pagecache counters, 1x `ACCESS_CHUNKS` append).
pub(crate) fn commit_borrowed_h2_memo_batch(
    state: &ServerState,
    peer_ip: IpAddr,
    template_id: u64,
    now: std::time::Instant,
    count: u64,
) {
    if count == 0 || template_id == 0 {
        return;
    }
    let slot_idx = (template_id as usize) & (H2_MEMO_HINT_SLOTS - 1);
    H2_MEMO_HINTS.with(|cell| {
        let table = cell.borrow();
        let Some(hint) = table.get(slot_idx).and_then(Option::as_ref) else {
            return;
        };
        if hint.template_id != template_id {
            return;
        }
        state
            .metrics
            .fast_memo_hits
            .fetch_add(count, std::sync::atomic::Ordering::Relaxed);
        if let Some(page) = hint.page.as_ref() {
            state.telemetry.record_cache_hits_batch_idx(
                peer_ip.is_loopback(),
                hint.vhost_idx,
                count,
            );
            crate::lscache::record_response_memo_hits_batch(
                state,
                page.key_hash,
                page.variant_codec,
                count,
            );
        }
        state
            .telemetry
            .record_requests_batch_200(Proto::Http2, hint.vhost_idx, count);
        if let Some(log) = hint.log.as_ref()
            && let Some(prefix) = hint.log_prefix.as_deref()
        {
            record_prefixed_access_lines_batch(log, hint.log_chunk_slot, now, prefix, count);
        }
    });
}

/// True when the `H2_MEMO_HINTS` slot for `template_id` is safe for intra-batch
/// replay (per-IP throttling disabled, and either access logging is off or uses
/// a precomputed `log_prefix`).
pub(crate) fn h2_memo_batch_eligible(state: &ServerState, template_id: u64) -> bool {
    if template_id == 0 || !state.client_throttle.is_disabled() {
        return false;
    }
    let slot_idx = (template_id as usize) & (H2_MEMO_HINT_SLOTS - 1);
    H2_MEMO_HINTS.with(|cell| {
        let table = cell.borrow();
        let Some(hint) = table.get(slot_idx).and_then(Option::as_ref) else {
            return false;
        };
        hint.template_id == template_id && (hint.log.is_none() || hint.log_prefix.is_some())
    })
}

/// Per-connection H1 keep-alive memo hint: when `H1RequestHeadCache` confirms
/// the incoming request wire bytes are byte-for-byte identical to the previous
/// request on the same TCP connection, reuse the resolved static memo entry
/// while still validating `generation`, `purge_epoch`, `response_epoch`,
/// `expires`, `date_sec`, `client_throttle`, telemetry, and access logging.
pub(crate) struct H1MemoHint {
    state_ptr: usize,
    generation: u64,
    purge_epoch: u64,
    response_epoch: Option<Arc<str>>,
    vhost_idx: usize,
    peer_is_loopback: bool,
    client_ip: IpAddr,
    date_sec: u64,
    date_override: Option<http::HeaderValue>,
    expires: std::time::Instant,
    page: Option<fast_memo::PageMemoServe>,
    headers: Arc<http::HeaderMap>,
    body: bytes::Bytes,
    log: Option<Arc<hj_log::AccessLogger>>,
    log_chunk_slot: usize,
    log_prefix: Option<Box<[u8]>>,
    pending_hits: u64,
    batch_started: Option<std::time::Instant>,
    last_now: Option<std::time::Instant>,
}

const H1_MEMO_BATCH_FLUSH: u64 = 64;
const H1_MEMO_BATCH_MAX_AGE: std::time::Duration = std::time::Duration::from_millis(250);

/// Flush any buffered H1 memo hits on `hint_slot` into metrics, telemetry, and
/// access logs in one batched shot. Called on hint invalidation, 250ms batch
/// age (#1291), and connection exit.
pub(crate) fn flush_h1_memo_hint(state: &ServerState, hint_slot: &mut Option<H1MemoHint>) {
    let Some(hint) = hint_slot.as_mut() else {
        return;
    };
    let count = std::mem::take(&mut hint.pending_hits);
    hint.batch_started = None;
    if count == 0 {
        return;
    }
    state
        .metrics
        .fast_memo_hits
        .fetch_add(count, std::sync::atomic::Ordering::Relaxed);
    if let Some(page) = hint.page.as_ref() {
        state
            .telemetry
            .record_cache_hits_batch_idx(hint.peer_is_loopback, hint.vhost_idx, count);
        crate::lscache::record_response_memo_hits_batch(
            state,
            page.key_hash,
            page.variant_codec,
            count,
        );
    }
    state
        .telemetry
        .record_requests_batch_200(Proto::Http1, hint.vhost_idx, count);
    if let Some(log) = hint.log.as_ref()
        && let Some(prefix) = hint.log_prefix.as_deref()
    {
        let now = hint.last_now.unwrap_or_else(std::time::Instant::now);
        record_prefixed_access_lines_batch(log, hint.log_chunk_slot, now, prefix, count);
    }
}

/// Thread-local 1-slot route/policy cache for `probe_borrowed_memo_inner`
/// (shared by H2 and H1 on the same monoio core). Skips 6 hash/CIDR lookups
/// (`router`, `acl`, `mtls`, `inline_rules`, `vhost_idx`, `access_logger`) on
/// repeated requests to the same `(generation, listener, host, peer_ip)`.
struct BorrowedRouteEntry {
    state_ptr: usize,
    generation: u64,
    listener: String,
    host: String,
    peer_ip: IpAddr,
    vhost_name: Arc<str>,
    vhost_idx: usize,
    trusted_proxy: bool,
    log: Option<Arc<hj_log::AccessLogger>>,
}

const BORROWED_ROUTE_CACHE_SLOTS: usize = 16;

#[inline]
fn borrowed_route_slot(host: &str) -> usize {
    use std::hash::{Hash, Hasher};
    let mut h = rustc_hash::FxHasher::default();
    host.hash(&mut h);
    (h.finish() as usize) & (BORROWED_ROUTE_CACHE_SLOTS - 1)
}

thread_local! {
    static BORROWED_ROUTE_CACHE: std::cell::RefCell<[Option<BorrowedRouteEntry>; BORROWED_ROUTE_CACHE_SLOTS]> =
        const { std::cell::RefCell::new([const { None }; BORROWED_ROUTE_CACHE_SLOTS]) };
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum BorrowedMemoOutcome {
    Hit,
    Missed,
    Bypassed,
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn probe_borrowed_h1_memo_with_hint(
    state: &ServerState,
    listener: &str,
    peer_ip: IpAddr,
    is_tls: bool,
    client_auth_requested: bool,
    peer_unix: bool,
    tls: Option<&hj_core::TlsParams>,
    method: &http::Method,
    uri: &http::Uri,
    headers: &http::HeaderMap,
    now: std::time::Instant,
    mut hint_slot: Option<&mut Option<H1MemoHint>>,
    visit: &mut dyn FnMut(&Arc<http::HeaderMap>, &bytes::Bytes, Option<&http::HeaderValue>),
) -> BorrowedMemoOutcome {
    let state_ptr = std::ptr::from_ref(state) as usize;
    if let Some(slot) = hint_slot.as_deref_mut()
        && let Some(hint) = slot.as_mut()
        && hint.state_ptr == state_ptr
        && hint.generation == state.generation
        && hint.purge_epoch
            == state
                .page_cache
                .as_ref()
                .map_or(0, |store| store.memo_epoch())
        && hint.response_epoch.as_deref() == state.response_cache_epoch.as_deref()
        && now < hint.expires
        && hint
            .page
            .as_ref()
            .is_none_or(|page| now < page.deadline && page.lease.is_current())
    {
        if let Some(page) = hint.page.as_mut() {
            refresh_page_age_in_place(page, &mut hint.headers, now);
        }
        let (date_sec, changed) = hj_core::http_date_sec_if_changed(now, hint.date_sec);
        let date_ok = if let Some(new_date) = changed {
            if hint.headers.contains_key(http::header::EXPIRES) {
                false
            } else {
                hint.date_sec = date_sec;
                hint.date_override = Some(new_date);
                true
            }
        } else {
            true
        };
        let throttle_disabled = state.client_throttle.is_disabled();
        if date_ok
            && (throttle_disabled
                || state
                    .client_throttle
                    .allow_deferring_rejection_at(hint.client_ip, now))
        {
            if throttle_disabled && (hint.log.is_none() || hint.log_prefix.is_some()) {
                if hint.pending_hits == 0 {
                    hint.batch_started = Some(now);
                }
                hint.pending_hits += 1;
                hint.last_now = Some(now);
                if hint.pending_hits >= H1_MEMO_BATCH_FLUSH
                    || hint
                        .batch_started
                        .is_some_and(|t| now.saturating_duration_since(t) >= H1_MEMO_BATCH_MAX_AGE)
                {
                    let count = std::mem::take(&mut hint.pending_hits);
                    hint.batch_started = None;
                    state
                        .metrics
                        .fast_memo_hits
                        .fetch_add(count, std::sync::atomic::Ordering::Relaxed);
                    if let Some(page) = hint.page.as_ref() {
                        state.telemetry.record_cache_hits_batch_idx(
                            hint.peer_is_loopback,
                            hint.vhost_idx,
                            count,
                        );
                        crate::lscache::record_response_memo_hits_batch(
                            state,
                            page.key_hash,
                            page.variant_codec,
                            count,
                        );
                    }
                    state
                        .telemetry
                        .record_requests_batch_200(Proto::Http1, hint.vhost_idx, count);
                    if let Some(log) = hint.log.as_ref()
                        && let Some(prefix) = hint.log_prefix.as_deref()
                    {
                        record_prefixed_access_lines_batch(
                            log,
                            hint.log_chunk_slot,
                            now,
                            prefix,
                            count,
                        );
                    }
                }
            } else {
                state
                    .metrics
                    .fast_memo_hits
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if let Some(page) = hint.page.as_ref() {
                    state
                        .telemetry
                        .record_cache_hit_idx(hint.peer_is_loopback, hint.vhost_idx);
                    crate::lscache::record_response_memo_hit_codec(
                        state,
                        page.key_hash,
                        page.variant_codec,
                    );
                }
                state.telemetry.record_request(
                    Proto::Http1,
                    200,
                    std::time::Duration::ZERO,
                    hint.vhost_idx,
                );
                if let Some(log) = hint.log.as_ref() {
                    let req_id = hj_core::reqid::next().as_u64();
                    if let Some(prefix) = hint.log_prefix.as_deref() {
                        record_prefixed_access_line(log, hint.log_chunk_slot, now, prefix, req_id);
                    } else {
                        record_fast_memo_log_only(
                            log,
                            hint.client_ip,
                            peer_unix,
                            Proto::Http1,
                            method,
                            uri,
                            headers,
                            now,
                            date_sec,
                            req_id,
                            200,
                            hint.body.len() as u64,
                        );
                    }
                }
            }
            visit(&hint.headers, &hint.body, hint.date_override.as_ref());
            return BorrowedMemoOutcome::Hit;
        }
    }
    if let Some(slot) = hint_slot.as_deref_mut()
        && slot.is_some()
    {
        flush_h1_memo_hint(state, slot);
        *slot = None;
    }
    let mut probed_miss = false;
    if let Some((hdrs, body)) = probe_borrowed_memo_inner(
        state,
        listener,
        peer_ip,
        is_tls,
        client_auth_requested,
        peer_unix,
        Proto::Http1,
        tls,
        0,
        method,
        uri,
        headers,
        hint_slot,
        None,
        Some(&mut probed_miss),
    ) {
        visit(&hdrs, &body, None);
        BorrowedMemoOutcome::Hit
    } else if probed_miss {
        BorrowedMemoOutcome::Missed
    } else {
        BorrowedMemoOutcome::Bypassed
    }
}

const H3_RAW_MEMO_SLOTS: usize = 256;
const H3_RAW_QPACK_MAX: usize = 512;

/// Thread-local 64-slot direct-mapped H3 memo hint keyed by exact validated raw
/// QPACK field-section bytes (`raw_qpack == field`). Populated only AFTER full
/// RFC 9114 QPACK decode + authorized `probe_borrowed_h3_memo` hit, allowing
/// `drive_one_conn` to serve repeated H3 static/page-cache GETs directly with
/// zero QPACK decode, zero `http::Request`/`HeaderMap` allocation, zero
/// `Recycled<F>` boxing, and zero `flume` completion-channel hops.
struct H3RawMemoHint {
    raw_hash: u64,
    raw_qpack: Vec<u8>,
    state_ptr: usize,
    generation: u64,
    listener: Box<str>,
    peer_ip: IpAddr,
    peer_is_loopback: bool,
    client_auth_requested: bool,
    has_client_cert: bool,
    purge_epoch: u64,
    response_epoch: Option<Arc<str>>,
    vhost_idx: usize,
    client_ip: IpAddr,
    date_sec: u64,
    expires_delta_secs: Option<u64>,
    expires: std::time::Instant,
    page: Option<fast_memo::PageMemoServe>,
    headers: Arc<http::HeaderMap>,
    body: bytes::Bytes,
    log: Option<Arc<hj_log::AccessLogger>>,
    log_chunk_slot: usize,
    log_prefix: Option<Box<[u8]>>,
    pending_hits: u64,
    batch_started: Option<std::time::Instant>,
    last_now: Option<std::time::Instant>,
}

fn flush_h3_raw_memo_hint(state: &ServerState, hint: &mut H3RawMemoHint) {
    let count = std::mem::take(&mut hint.pending_hits);
    hint.batch_started = None;
    if count == 0 {
        return;
    }
    state
        .metrics
        .fast_memo_hits
        .fetch_add(count, std::sync::atomic::Ordering::Relaxed);
    if let Some(page) = hint.page.as_ref() {
        state
            .telemetry
            .record_cache_hits_batch_idx(hint.peer_is_loopback, hint.vhost_idx, count);
        crate::lscache::record_response_memo_hits_batch(
            state,
            page.key_hash,
            page.variant_codec,
            count,
        );
    }
    state
        .telemetry
        .record_requests_batch_200(Proto::Http3, hint.vhost_idx, count);
    if let Some(log) = hint.log.as_ref()
        && let Some(prefix) = hint.log_prefix.as_deref()
    {
        let now = hint.last_now.unwrap_or_else(std::time::Instant::now);
        record_prefixed_access_lines_batch(log, hint.log_chunk_slot, now, prefix, count);
    }
}

thread_local! {
    static H3_RAW_MEMO_HINTS: std::cell::RefCell<[Option<H3RawMemoHint>; H3_RAW_MEMO_SLOTS]> =
        const { std::cell::RefCell::new([const { None }; H3_RAW_MEMO_SLOTS]) };
}

#[inline]
fn hash_raw_qpack(raw: &[u8]) -> u64 {
    use std::hash::Hasher;
    let mut h = rustc_hash::FxHasher::default();
    h.write(raw);
    h.finish()
}

/// Zero-allocation synchronous H3 fast-memo probe directly from raw QPACK bytes.
/// Invokes `visit` with borrowed `(&Arc<HeaderMap>, &Bytes)` inside the TLS
/// borrow; returning `true` confirms the response was written/queued and records
/// metrics, telemetry, and access logs. Any miss, expiry, or guard mismatch
/// returns `false` so the caller falls through to the full RFC 9114 path.
#[allow(clippy::too_many_arguments)]
pub(crate) fn probe_borrowed_h3_raw_memo(
    state: &ServerState,
    listener: &str,
    peer_ip: IpAddr,
    client_auth_requested: bool,
    has_client_cert: bool,
    raw_qpack: &[u8],
    now: std::time::Instant,
    visit: &mut dyn FnMut(&Arc<http::HeaderMap>, &bytes::Bytes) -> bool,
) -> bool {
    if raw_qpack.is_empty()
        || raw_qpack.len() > H3_RAW_QPACK_MAX
        || state.request_id_header
        || state.waf.is_some()
        || !state.extensions.is_empty()
    {
        return false;
    }
    #[cfg(feature = "otel")]
    if crate::otel::enabled() {
        return false;
    }
    let raw_hash = hash_raw_qpack(raw_qpack);
    let slot_idx = (raw_hash as usize) & (H3_RAW_MEMO_SLOTS - 1);
    let state_ptr = std::ptr::from_ref(state) as usize;
    let purge_epoch = state
        .page_cache
        .as_ref()
        .map_or(0, |store| store.memo_epoch());
    H3_RAW_MEMO_HINTS.with(|cell| {
        let mut table = cell.borrow_mut();
        let Some(hint) = table.get_mut(slot_idx).and_then(Option::as_mut) else {
            return false;
        };
        if hint.raw_hash != raw_hash
            || hint.state_ptr != state_ptr
            || hint.generation != state.generation
            || hint.peer_ip != peer_ip
            || hint.client_auth_requested != client_auth_requested
            || hint.has_client_cert != has_client_cert
            || hint.purge_epoch != purge_epoch
            || hint.listener.as_ref() != listener
            || hint.response_epoch.as_deref() != state.response_cache_epoch.as_deref()
            || hint.raw_qpack.as_slice() != raw_qpack
        {
            if hint.state_ptr == state_ptr && hint.pending_hits > 0 {
                flush_h3_raw_memo_hint(state, hint);
            }
            return false;
        }
        if now >= hint.expires {
            if hint.pending_hits > 0 {
                flush_h3_raw_memo_hint(state, hint);
            }
            return false;
        }
        if let Some(page) = hint.page.as_mut() {
            if now >= page.deadline || !page.lease.is_current() {
                if hint.pending_hits > 0 {
                    flush_h3_raw_memo_hint(state, hint);
                }
                return false;
            }
            refresh_page_age_in_place(page, &mut hint.headers, now);
        }
        let (date_sec, changed) = hj_core::http_date_sec_if_changed(now, hint.date_sec);
        if let Some(new_date) = changed {
            if !refresh_date_and_expires_in_place(
                &mut hint.headers,
                date_sec,
                new_date,
                hint.expires_delta_secs,
            ) {
                if hint.pending_hits > 0 {
                    flush_h3_raw_memo_hint(state, hint);
                }
                return false;
            }
            hint.date_sec = date_sec;
        }
        let throttle_disabled = state.client_throttle.is_disabled();
        if !throttle_disabled
            && !state
                .client_throttle
                .allow_deferring_rejection_at(hint.client_ip, now)
        {
            if hint.pending_hits > 0 {
                flush_h3_raw_memo_hint(state, hint);
            }
            return false;
        }
        if !visit(&hint.headers, &hint.body) {
            return false;
        }
        if throttle_disabled && (hint.log.is_none() || hint.log_prefix.is_some()) {
            if hint.pending_hits == 0 {
                hint.batch_started = Some(now);
            }
            hint.pending_hits += 1;
            hint.last_now = Some(now);
            if hint.pending_hits >= H1_MEMO_BATCH_FLUSH
                || hint
                    .batch_started
                    .is_some_and(|t| now.saturating_duration_since(t) >= H1_MEMO_BATCH_MAX_AGE)
            {
                flush_h3_raw_memo_hint(state, hint);
            }
        } else {
            state
                .metrics
                .fast_memo_hits
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            if let Some(page) = hint.page.as_ref() {
                state
                    .telemetry
                    .record_cache_hit_idx(hint.peer_is_loopback, hint.vhost_idx);
                crate::lscache::record_response_memo_hit_codec(
                    state,
                    page.key_hash,
                    page.variant_codec,
                );
            }
            state.telemetry.record_request(
                Proto::Http3,
                200,
                std::time::Duration::ZERO,
                hint.vhost_idx,
            );
            if let Some(log) = hint.log.as_ref()
                && let Some(prefix) = hint.log_prefix.as_deref()
            {
                let req_id = hj_core::reqid::next().as_u64();
                record_prefixed_access_line(log, hint.log_chunk_slot, now, prefix, req_id);
            }
        }
        true
    })
}

/// Synchronous borrowed fast-memo probe for HTTP/3 requests on-core.
/// Returns `(hit, probed_miss)` so the caller can skip a redundant second
/// memo probe inside `fast_serve_uring` when the table was already probed.
#[allow(clippy::too_many_arguments)]
pub(crate) fn probe_borrowed_h3_memo(
    state: &ServerState,
    listener: &str,
    peer_ip: IpAddr,
    is_tls: bool,
    client_auth_requested: bool,
    peer_unix: bool,
    tls: Option<&hj_core::TlsParams>,
    method: &http::Method,
    uri: &http::Uri,
    headers: &http::HeaderMap,
    raw_qpack: Option<&[u8]>,
) -> (Option<(Arc<http::HeaderMap>, bytes::Bytes)>, bool) {
    let mut probed_miss = false;
    let hit = probe_borrowed_memo_inner(
        state,
        listener,
        peer_ip,
        is_tls,
        client_auth_requested,
        peer_unix,
        Proto::Http3,
        tls,
        0,
        method,
        uri,
        headers,
        None,
        raw_qpack,
        Some(&mut probed_miss),
    );
    (hit, probed_miss)
}

#[allow(clippy::too_many_arguments)]
fn probe_borrowed_memo_inner(
    state: &ServerState,
    listener: &str,
    peer_ip: IpAddr,
    is_tls: bool,
    client_auth_requested: bool,
    peer_unix: bool,
    proto: Proto,
    tls: Option<&hj_core::TlsParams>,
    template_id: u64,
    method: &http::Method,
    uri: &http::Uri,
    headers: &http::HeaderMap,
    h1_hint_out: Option<&mut Option<H1MemoHint>>,
    raw_qpack: Option<&[u8]>,
    probed_miss: Option<&mut bool>,
) -> Option<(Arc<http::HeaderMap>, bytes::Bytes)> {
    #[cfg(feature = "otel")]
    if crate::otel::enabled() {
        return None;
    }
    if state.request_id_header
        || state.waf.is_some()
        || !state.extensions.is_empty()
        || uri.path().starts_with("/__hj_cache_")
    {
        return None;
    }
    #[cfg(feature = "acme")]
    if state.acme.as_ref().is_some_and(|acme| {
        uri.path().starts_with("/.well-known/acme-challenge/")
            || !is_tls && acme.may_redirect(listener, uri, headers)
    }) {
        return None;
    }
    if state.server.health_path.as_deref() == Some(uri.path()) {
        return None;
    }
    let query = uri.query().unwrap_or("");
    let url_len = uri.path().len() + if query.is_empty() { 0 } else { 1 + query.len() };
    if url_len > state.serve_config.max_req_url_len {
        return None;
    }
    let facts = memo_request_facts(headers);
    let guest_cookie_vary = if facts.multi_cookie {
        lscache::guest_cookie_vary_for_memo_headers(state, headers)
    } else {
        facts
            .cookie_hdr
            .and_then(|c| lscache::guest_cookie_vary_for_memo(state, c))
    };
    let has_cookie = facts.cookie_hdr.is_some();
    if facts.has_disqualifying_borrowed_hdr
        || !memo_request_eligible(
            state,
            method,
            has_cookie && guest_cookie_vary.is_none(),
            facts.has_conditional_or_auth,
        )
    {
        return None;
    }
    let req_start = std::time::Instant::now();
    let host = facts.host_hdr?;
    // Thread-local 16-slot route/ACL/logger cache: skips 6 hash/CIDR lookups on
    // repeated streams across up to 16 active vhosts on the same worker core.
    let state_ptr = std::ptr::from_ref(state) as usize;
    let route_slot = borrowed_route_slot(host);
    let cached_route = BORROWED_ROUTE_CACHE.with(|cell| {
        let borrow = cell.borrow();
        let entry = borrow.get(route_slot).and_then(Option::as_ref)?;
        if entry.state_ptr == state_ptr
            && entry.generation == state.generation
            && entry.peer_ip == peer_ip
            && entry.host == host
            && entry.listener == listener
        {
            Some((
                Arc::clone(&entry.vhost_name),
                entry.vhost_idx,
                entry.trusted_proxy,
                entry.log.clone(),
            ))
        } else {
            None
        }
    });
    let (vhost_name_owned, cached_vhost_idx, trusted_proxy, cached_log) =
        if let Some(hit) = cached_route {
            (hit.0, Some(hit.1), hit.2, Some(hit.3))
        } else {
            let (vhost_name, vhost_cfg, _) =
                state.router.resolve_ref_with_exact(listener, Some(host))?;
            if vhost_cfg.disabled || vhost_cfg.has_native_middleware() {
                return None;
            }
            let (peer_acl, trusted_proxy) = state.acl.classify_peer(peer_ip);
            if !peer_acl.is_allowed() {
                return None;
            }
            if state
                .inline_rules
                .get(vhost_name)
                .is_some_and(|rules| !rules.path_cacheable)
            {
                return None;
            }
            let vhost_idx = state.telemetry.vhost_idx(vhost_name);
            let log = state.access_logger_for(vhost_name).cloned();
            let vhost_arc: Arc<str> = Arc::from(vhost_name);
            BORROWED_ROUTE_CACHE.with(|cell| {
                if let Some(slot) = cell.borrow_mut().get_mut(route_slot) {
                    *slot = Some(BorrowedRouteEntry {
                        state_ptr,
                        generation: state.generation,
                        listener: listener.to_owned(),
                        host: host.to_owned(),
                        peer_ip,
                        vhost_name: Arc::clone(&vhost_arc),
                        vhost_idx,
                        trusted_proxy,
                        log: log.clone(),
                    });
                }
            });
            (vhost_arc, Some(vhost_idx), trusted_proxy, Some(log))
        };
    let vhost_name: &str = &vhost_name_owned;
    let https = effective_request_https(is_tls, trusted_proxy, headers);
    if !https
        && !state.mtls_required_vhosts.is_empty()
        && mtls_gate_redirects(
            https,
            state.mtls_required_vhosts.contains(vhost_name),
            peer_ip,
        )
    {
        return None;
    }
    let purge_epoch = state
        .page_cache
        .as_ref()
        .map_or(0, |store| store.memo_epoch());
    let key = fast_memo::MemoKey {
        generation: state.generation,
        allow_page_responses: state
            .page_cache
            .as_ref()
            .is_some_and(|store| store.config().response_memo)
            && !facts.has_cc_or_pragma,
        response_epoch: state.response_cache_epoch.as_deref(),
        purge_epoch,
        listener,
        https,
        h3: proto == Proto::Http3,
        trusted_proxy,
        vhost: vhost_name,
        host_src: fast_memo::HostSource::Header,
        host: host.as_bytes(),
        path: uri.path(),
        query,
        ae: facts.ae_bytes,
        has_cookie,
        cookie_vary: guest_cookie_vary.as_deref().unwrap_or(""),
    };
    let Some(probed) = fast_memo::probe_shared_serve(
        &key,
        headers,
        &state.ua_classify,
        req_start,
        || {
            let client_ip = state.acl.resolve_client_ip_with_trust(
                peer_ip,
                trusted_proxy,
                headers,
                state.server.use_ip_in_proxy_header,
                mtls_ok(client_auth_requested, is_tls, tls),
            );
            if !state
                .acl
                .check_client_after_peer(peer_ip, true, client_ip)
                .is_allowed()
                || !state.geo.allows(client_ip)
            {
                return Err(());
            }
            Ok(client_ip)
        },
        |epoch| {
            state
                .page_cache
                .as_ref()
                .is_none_or(|store| store.memo_epoch() == epoch)
        },
        (),
    ) else {
        if let Some(flag) = probed_miss {
            *flag = true;
        }
        return None;
    };
    let (hit, client_ip, page, date_sec) = probed.ok()?;
    // Keep context-paced responses on their existing path in this first
    // prototype; H2's connection-wide pacer remains the only egress limiter.
    if hit.status != StatusCode::OK
        || hit.bandwidth.is_some()
        || (proto == Proto::Http2 && hit.suppress_h2_hints)
    {
        return None;
    }
    if !state
        .client_throttle
        .allow_deferring_rejection_at(client_ip, req_start)
    {
        return None;
    }
    let vhost_idx = if let Some(idx) = cached_vhost_idx {
        state
            .metrics
            .fast_memo_hits
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if let Some(page) = page.as_ref() {
            state
                .telemetry
                .record_cache_hit_idx(peer_ip.is_loopback(), idx);
            crate::lscache::record_response_memo_hit_codec(
                state,
                page.key_hash,
                page.variant_codec,
            );
        }
        idx
    } else {
        record_fast_memo_hit(state, vhost_name, peer_ip, page.clone())
    };
    let log_owned = cached_log.flatten();
    let log = log_owned.as_ref();
    let req_id = if log.is_some() {
        hj_core::reqid::next().as_u64()
    } else {
        0
    };
    record_fast_memo_fields(
        state,
        vhost_idx,
        client_ip,
        peer_unix,
        proto,
        method,
        uri,
        headers,
        req_start,
        date_sec,
        req_id,
        log,
        200,
        Some(hit.body.len() as u64),
    );
    if let Some(slot) = h1_hint_out {
        let log_prefix = log_owned.as_deref().and_then(|logger| {
            build_memo_log_prefix(
                logger,
                client_ip,
                peer_unix,
                Proto::Http1,
                method,
                uri,
                headers,
                date_sec,
                200,
                hit.body.len() as u64,
            )
        });
        let log_chunk_slot = log_owned.as_ref().map_or(usize::MAX, |logger| {
            access_chunk_slot_for(logger, req_start)
        });
        *slot = Some(H1MemoHint {
            state_ptr: std::ptr::from_ref(state) as usize,
            generation: state.generation,
            purge_epoch,
            response_epoch: state.response_cache_epoch.clone(),
            vhost_idx,
            peer_is_loopback: peer_ip.is_loopback(),
            client_ip,
            date_sec,
            date_override: None,
            expires: hit.expires,
            page,
            headers: Arc::clone(&hit.headers),
            body: hit.body.clone(),
            log: log_owned,
            log_chunk_slot,
            log_prefix,
            pending_hits: 0,
            batch_started: None,
            last_now: None,
        });
    } else if proto == Proto::Http2 && template_id != 0 {
        let log_prefix = log_owned.as_deref().and_then(|logger| {
            build_memo_log_prefix(
                logger,
                client_ip,
                peer_unix,
                Proto::Http2,
                method,
                uri,
                headers,
                date_sec,
                200,
                hit.body.len() as u64,
            )
        });
        let log_chunk_slot = log_owned.as_ref().map_or(usize::MAX, |logger| {
            access_chunk_slot_for(logger, req_start)
        });
        let slot_idx = (template_id as usize) & (H2_MEMO_HINT_SLOTS - 1);
        H2_MEMO_HINTS.with(|cell| {
            let mut table = cell.borrow_mut();
            if let Some(slot) = table.get_mut(slot_idx) {
                *slot = Some(H2MemoHint {
                    template_id,
                    state_ptr,
                    generation: state.generation,
                    peer_ip,
                    is_tls,
                    client_auth_requested,
                    peer_unix,
                    purge_epoch,
                    response_epoch: state.response_cache_epoch.clone(),
                    vhost_idx,
                    client_ip,
                    date_sec,
                    expires_delta_secs: compute_expires_delta_secs(&hit.headers, date_sec),
                    expires: hit.expires,
                    page,
                    headers: Arc::clone(&hit.headers),
                    body: hit.body.clone(),
                    log: log_owned,
                    log_chunk_slot,
                    log_prefix,
                });
            }
        });
    } else if proto == Proto::Http3
        && method == http::Method::GET
        && let Some(raw) = raw_qpack
        && !raw.is_empty()
        && raw.len() <= H3_RAW_QPACK_MAX
        && (!client_auth_requested || tls.as_ref().is_some_and(|t| t.client_cert.is_some()))
    {
        let log_prefix = log_owned.as_deref().and_then(|logger| {
            build_memo_log_prefix(
                logger,
                client_ip,
                peer_unix,
                Proto::Http3,
                method,
                uri,
                headers,
                date_sec,
                200,
                hit.body.len() as u64,
            )
        });
        if log_owned.is_none() || log_prefix.is_some() {
            let log_chunk_slot = log_owned.as_ref().map_or(usize::MAX, |logger| {
                access_chunk_slot_for(logger, req_start)
            });
            let raw_hash = hash_raw_qpack(raw);
            let slot_idx = (raw_hash as usize) & (H3_RAW_MEMO_SLOTS - 1);
            let has_client_cert = tls.as_ref().is_some_and(|t| t.client_cert.is_some());
            H3_RAW_MEMO_HINTS.with(|cell| {
                let mut table = cell.borrow_mut();
                if let Some(slot) = table.get_mut(slot_idx) {
                    if let Some(prev) = slot.as_mut()
                        && prev.state_ptr == state_ptr
                        && prev.pending_hits > 0
                    {
                        flush_h3_raw_memo_hint(state, prev);
                    }
                    *slot = Some(H3RawMemoHint {
                        raw_hash,
                        raw_qpack: raw.to_vec(),
                        state_ptr,
                        generation: state.generation,
                        listener: listener.into(),
                        peer_ip,
                        peer_is_loopback: peer_ip.is_loopback(),
                        client_auth_requested,
                        has_client_cert,
                        purge_epoch,
                        response_epoch: state.response_cache_epoch.clone(),
                        vhost_idx,
                        client_ip,
                        date_sec,
                        expires_delta_secs: compute_expires_delta_secs(&hit.headers, date_sec),
                        expires: hit.expires,
                        page,
                        headers: Arc::clone(&hit.headers),
                        body: hit.body.clone(),
                        log: log_owned,
                        log_chunk_slot,
                        log_prefix,
                        pending_hits: 0,
                        batch_started: None,
                        last_now: None,
                    });
                }
            });
        }
    }
    Some((hit.headers, hit.body))
}

struct PreparedFastLsapi {
    target: Arc<hj_lsapi::MonoioPoolTarget>,
    ctx: ReqCtx,
    proto: Proto,
    req_start: std::time::Instant,
    chain: Arc<[Arc<Htaccess>]>,
    orig_path_override: Option<String>,
    vhost_idx: usize,
    script: Arc<LsapiScript>,
}

const VIRTUAL_PREFIX_CHAIN_SLOTS: usize = 32;
const REWRITE_TARGET_OK_SLOTS: usize = 32;

enum ChainWithDirs {
    Owned(Vec<(PathBuf, Arc<Htaccess>)>),
    Shared(Arc<[(PathBuf, Arc<Htaccess>)]>),
}

impl std::ops::Deref for ChainWithDirs {
    type Target = [(PathBuf, Arc<Htaccess>)];

    #[inline]
    fn deref(&self) -> &Self::Target {
        match self {
            Self::Owned(v) => v.as_slice(),
            Self::Shared(a) => a,
        }
    }
}

struct VirtualPrefixChainEntry {
    state_ptr: usize,
    generation: u64,
    expires: std::time::Instant,
    key_hash: u64,
    vhost_name: Box<str>,
    first_seg: Box<str>,
    chain_with_dirs: Arc<[(PathBuf, Arc<Htaccess>)]>,
    chain: Arc<[Arc<Htaccess>]>,
}

struct RewriteTargetOkEntry {
    state_ptr: usize,
    generation: u64,
    expires: std::time::Instant,
    key_hash: u64,
    vhost_name: Box<str>,
    method: http::Method,
    route_path: Box<str>,
    rewritten: bool,
    chain_sig: u64,
}

thread_local! {
    static VHOST_VIRTUAL_PREFIX_CHAIN: std::cell::RefCell<[Option<VirtualPrefixChainEntry>; VIRTUAL_PREFIX_CHAIN_SLOTS]> =
        const { std::cell::RefCell::new([const { None }; VIRTUAL_PREFIX_CHAIN_SLOTS]) };
    static VHOST_REWRITE_TARGET_OK: std::cell::RefCell<[Option<RewriteTargetOkEntry>; REWRITE_TARGET_OK_SLOTS]> =
        const { std::cell::RefCell::new([const { None }; REWRITE_TARGET_OK_SLOTS]) };
}

fn virtual_prefix_chain_hash(generation: u64, vhost_name: &str, first_seg: &str) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = rustc_hash::FxHasher::default();
    generation.hash(&mut h);
    vhost_name.hash(&mut h);
    first_seg.hash(&mut h);
    h.finish()
}

fn chain_ptr_signature(chain: &[Arc<Htaccess>]) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = rustc_hash::FxHasher::default();
    chain.len().hash(&mut h);
    for item in chain {
        (Arc::as_ptr(item) as usize).hash(&mut h);
    }
    h.finish()
}

fn rewrite_target_ok_hash(
    generation: u64,
    vhost_name: &str,
    method: &http::Method,
    route_path: &str,
    rewritten: bool,
    chain_sig: u64,
) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = rustc_hash::FxHasher::default();
    generation.hash(&mut h);
    vhost_name.hash(&mut h);
    method.as_str().hash(&mut h);
    route_path.hash(&mut h);
    rewritten.hash(&mut h);
    chain_sig.hash(&mut h);
    h.finish()
}

const FAST_SCRIPT_ROUTE_SLOTS: usize = 64;

struct FastScriptRouteEntry {
    state_ptr: usize,
    generation: u64,
    expires: std::time::Instant,
    key_hash: u64,
    https: bool,
    trusted_proxy: bool,
    listener: Box<str>,
    vhost_name: Arc<str>,
    vhost_cfg: Arc<hj_core::config::VHostConfig>,
    host_src: fast_memo::HostSource,
    host: Box<[u8]>,
    method: http::Method,
    raw_path: Box<str>,
    raw_query: Box<str>,
    orig_path: Box<str>,
    has_cache_policy: bool,
    vary: Vec<fast_memo::VaryItem>,
    extra_env: Arc<[(String, String)]>,
    target: Arc<hj_lsapi::MonoioPoolTarget>,
    chain: Arc<[Arc<Htaccess>]>,
    script: Arc<LsapiScript>,
    vhost_idx: usize,
}

thread_local! {
    static FAST_SCRIPT_ROUTE_MEMO: std::cell::RefCell<[Option<FastScriptRouteEntry>; FAST_SCRIPT_ROUTE_SLOTS]> =
        const { std::cell::RefCell::new([const { None }; FAST_SCRIPT_ROUTE_SLOTS]) };
}

#[allow(clippy::too_many_arguments)]
fn fast_script_route_hash(
    generation: u64,
    https: bool,
    trusted_proxy: bool,
    listener: &str,
    vhost_name: &str,
    host_src: fast_memo::HostSource,
    host: &[u8],
    method: &http::Method,
    raw_path: &str,
    raw_query: &str,
) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = rustc_hash::FxHasher::default();
    generation.hash(&mut h);
    https.hash(&mut h);
    trusted_proxy.hash(&mut h);
    listener.hash(&mut h);
    vhost_name.hash(&mut h);
    host_src.hash(&mut h);
    host.hash(&mut h);
    method.as_str().hash(&mut h);
    raw_path.hash(&mut h);
    raw_query.hash(&mut h);
    h.finish()
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) async fn fast_serve(
    state: &Arc<ServerState>,
    listener: &str,
    peer_ip: IpAddr,
    local_addr: std::net::SocketAddr,
    peer_port: u16,
    is_tls: bool,
    client_auth_requested: bool,
    peer_unix: bool,
    proto: Proto,
    tls: Option<hj_core::TlsParams>,
    req: &Request,
) -> Option<Response> {
    fast_serve_inner(
        state,
        listener,
        peer_ip,
        local_addr,
        peer_port,
        is_tls,
        client_auth_requested,
        peer_unix,
        proto,
        tls.as_ref(),
        req,
        false,
        false,
        None,
    )
    .await
}

/// Synchronous (zero-LSAPI-I/O) on-core fast path used by HTTP/3: serves
/// static files, page-cache hits, and fast-memo hits on-core, while declining
/// scripts immediately (`--fast-early-bridge`) so high-concurrency QUIC cores
/// do not contend with on-core `monoio_lsapi` tasks.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn fast_serve_uring(
    state: &Arc<ServerState>,
    listener: &str,
    peer_ip: IpAddr,
    local_addr: std::net::SocketAddr,
    peer_port: u16,
    is_tls: bool,
    client_auth_requested: bool,
    peer_unix: bool,
    proto: Proto,
    tls: Option<&hj_core::TlsParams>,
    req: &Request,
    skip_memo_probe: bool,
) -> Option<Response> {
    fast_serve_inner(
        state,
        listener,
        peer_ip,
        local_addr,
        peer_port,
        is_tls,
        client_auth_requested,
        peer_unix,
        proto,
        tls,
        req,
        !state.request_id_header,
        skip_memo_probe,
        None,
    )
    .await
}

/// Thread-local (`!Send`) on-core fast path for monoio H1/H2 connections:
/// includes direct `monoio::net::UnixStream` LSAPI dispatch for eligible
/// PHP requests. A script request this path sent is sent once: whatever it
/// does not finalize here leaves through `resume`, for the bridged dispatch
/// to finish.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn fast_serve_uring_local(
    state: &Arc<ServerState>,
    listener: &str,
    peer_ip: IpAddr,
    local_addr: std::net::SocketAddr,
    peer_port: u16,
    is_tls: bool,
    client_auth_requested: bool,
    peer_unix: bool,
    proto: Proto,
    tls: Option<&hj_core::TlsParams>,
    req: &mut Request,
    skip_memo_probe: bool,
    resume: &mut Option<hj_lsapi::LsapiResume>,
) -> Option<Response> {
    let mut lsapi_prep: Option<Box<PreparedFastLsapi>> = None;
    if let Some(resp) = fast_serve_inner(
        state,
        listener,
        peer_ip,
        local_addr,
        peer_port,
        is_tls,
        client_auth_requested,
        peer_unix,
        proto,
        tls,
        req,
        !state.request_id_header,
        skip_memo_probe,
        Some(&mut lsapi_prep),
    )
    .await
    {
        return Some(resp);
    }
    let Some(prep) = lsapi_prep else {
        return None;
    };
    let dispatched = if req.method() == http::Method::POST {
        // The transport buffered the body; it is taken out to be sent and put back,
        // so a request this path does not send still carries it into dispatch.
        let Some(body) = buffered_small_body(req).await else {
            return bridge(state, FastBridge::RequestBody);
        };
        if let Some(slot) = ack_first::try_slot(req.uri().path(), req.uri().query().unwrap_or("")) {
            return ack_first_dispatch(state, prep, req, body, slot, resume).await;
        }
        crate::uring::monoio_lsapi::dispatch_preread_post(
            &prep.target,
            req,
            &prep.ctx,
            &prep.script,
            &body,
        )
        .await
    } else {
        crate::uring::monoio_lsapi::dispatch_bodyless(&prep.target, req, &prep.ctx, &prep.script)
            .await
    };
    settle_inline_dispatch(state, prep, req, dispatched, resume)
}

/// What an on-core dispatch's result becomes: finalized here, or handed to the bridged
/// pipeline without sending the request again.
fn settle_inline_dispatch(
    state: &Arc<ServerState>,
    prep: Box<PreparedFastLsapi>,
    req: &Request,
    dispatched: crate::uring::monoio_lsapi::InlineDispatch,
    resume: &mut Option<hj_lsapi::LsapiResume>,
) -> Option<Response> {
    use crate::uring::monoio_lsapi::InlineDispatch;
    match dispatched {
        InlineDispatch::Response(resp, sent_at, acquire, ttfb) => {
            match finish_fast_lsapi(state, *prep, req, resp, sent_at, acquire, ttfb) {
                Ok(done) => Some(done),
                Err(response) => {
                    *resume = Some(hj_lsapi::LsapiResume::new(hj_lsapi::LsapiOutcome::Done {
                        response,
                        elapsed: sent_at.elapsed(),
                        acquire,
                    }));
                    bridge(state, FastBridge::ScriptExecuted)
                }
            }
        }
        InlineDispatch::Executed(executed) => {
            note_handback(req.method(), 8);
            *resume = Some(executed);
            bridge(state, FastBridge::ScriptExecuted)
        }
        InlineDispatch::NotSent => bridge(state, FastBridge::Script),
    }
}

/// The script's response to an acknowledged request: timing and the slow log as for any
/// on-core response, purge headers executed, the rest discarded. `.htaccess` header
/// directives do not run on it, and a cookie it sets is never seen by the client, so a
/// listed path must be one whose response nobody reads.
fn ack_first_finish(
    state: &Arc<ServerState>,
    prep: &PreparedFastLsapi,
    req: &Request,
    dispatched: crate::uring::monoio_lsapi::InlineDispatch,
) -> bool {
    use crate::uring::monoio_lsapi::InlineDispatch;
    match dispatched {
        InlineDispatch::Response(mut resp, sent_at, acquire, ttfb) => {
            record_oncore_lsapi(state, &prep.ctx, req, &resp, sent_at, acquire, ttfb);
            if lscache::has_purge_header(resp.headers()) {
                lscache::defer_purges(state, &prep.ctx.vhost_name, resp.headers_mut());
            }
            resp.status().as_u16() < 400
        }
        InlineDispatch::Executed(_) | InlineDispatch::NotSent => false,
    }
}

/// How long an acknowledged request PHP dropped unread keeps being sent again: the
/// on-core path's own limit for getting a worker.
const ACK_FIRST_RESEND_WINDOW: std::time::Duration = std::time::Duration::from_secs(5);

/// The dispatch of a listed beacon POST (`--ack-first-paths`). It runs in a task of its
/// own on this core, which reports when the whole request is on the wire to PHP; at
/// that point the client is answered `204`, and the task reads the script's response
/// afterwards (purge headers are still executed; a body or cookie is discarded). A
/// script that answers before that report, or a request PHP never received, ends as
/// it would without the feature: the client gets PHP's own response.
async fn ack_first_dispatch(
    state: &Arc<ServerState>,
    prep: Box<PreparedFastLsapi>,
    req: &Request,
    body: bytes::Bytes,
    slot: ack_first::Slot,
    resume: &mut Option<hj_lsapi::LsapiResume>,
) -> Option<Response> {
    use std::sync::atomic::Ordering::Relaxed;
    type Done = (
        crate::uring::monoio_lsapi::InlineDispatch,
        Box<PreparedFastLsapi>,
    );
    let Ok(mut head) = http::Request::builder()
        .method(req.method().clone())
        .uri(req.uri().clone())
        .version(req.version())
        .body(hj_core::empty_incoming())
    else {
        let dispatched = crate::uring::monoio_lsapi::dispatch_preread_post(
            &prep.target,
            req,
            &prep.ctx,
            &prep.script,
            &body,
        )
        .await;
        return settle_inline_dispatch(state, prep, req, dispatched, resume);
    };
    *head.headers_mut() = req.headers().clone();
    let (sent_tx, mut sent_rx) = tokio::sync::oneshot::channel::<()>();
    let (done_tx, mut done_rx) = tokio::sync::oneshot::channel::<Done>();
    let (ctx, proto, req_start, vhost_idx) =
        (prep.ctx.clone(), prep.proto, prep.req_start, prep.vhost_idx);
    let acked = std::rc::Rc::new(std::cell::Cell::new(false));
    let task_acked = acked.clone();
    let task_state = state.clone();
    monoio::spawn(async move {
        let _slot = slot;
        let dispatched = crate::uring::monoio_lsapi::dispatch_preread_post_reporting_sent(
            &prep.target,
            &head,
            &prep.ctx,
            &prep.script,
            &body,
            sent_tx,
        )
        .await;
        if !task_acked.get() {
            match done_tx.send((dispatched, prep)) {
                Ok(()) => return,
                // The client went away before anything was decided for it: the script's
                // purge headers still run, but nothing was acknowledged.
                Err((dispatched, prep)) => {
                    ack_first::COUNTERS
                        .unanswered
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    ack_first_finish(&task_state, &prep, &head, dispatched);
                }
            }
            return;
        }
        // Acknowledged, but PHP dropped the request unread (a retiring worker reset the
        // reused socket, then the fresh dial failed): the script never ran, so it is sent
        // again until PHP takes it, for as long as a request may wait for a worker.
        let dispatched = if matches!(
            dispatched,
            crate::uring::monoio_lsapi::InlineDispatch::NotSent
        ) {
            let (dispatched, resent) =
                crate::uring::monoio_lsapi::dispatch_preread_post_until_sent(
                    &prep.target,
                    &head,
                    &prep.ctx,
                    &prep.script,
                    &body,
                    ACK_FIRST_RESEND_WINDOW,
                    std::time::Duration::from_millis(50),
                )
                .await;
            ack_first::COUNTERS
                .resent
                .fetch_add(u64::from(resent) + 1, std::sync::atomic::Ordering::Relaxed);
            dispatched
        } else {
            dispatched
        };
        let ok = ack_first_finish(&task_state, &prep, &head, dispatched);
        let counter = if ok {
            &ack_first::COUNTERS.script_ok
        } else {
            &ack_first::COUNTERS.script_error
        };
        counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    });
    // PHP's own answer, when it is already here, always wins over the acknowledgement.
    let finished = |done: Done, req: &Request, resume: &mut Option<hj_lsapi::LsapiResume>| {
        ack_first::COUNTERS.not_acked.fetch_add(1, Relaxed);
        settle_inline_dispatch(state, done.1, req, done.0, resume)
    };
    // The task never ends without handing its result over or settling it; a lost one
    // (a panic) answers 502 rather than `None`, which would dispatch the request again.
    let lost = || {
        let mut resp = Response::new(Body::Empty);
        *resp.status_mut() = StatusCode::BAD_GATEWAY;
        Some(resp)
    };
    let sent = tokio::select! {
        biased;
        done = &mut done_rx => {
            return match done {
                Ok(done) => finished(done, req, resume),
                Err(_) => lost(),
            };
        }
        sent = &mut sent_rx => sent.is_ok(),
    };
    if let Ok(done) = done_rx.try_recv() {
        return finished(done, req, resume);
    }
    if !sent {
        return match done_rx.await {
            Ok(done) => finished(done, req, resume),
            Err(_) => lost(),
        };
    }
    // Sent, but the client is over its rate: no acknowledgement; PHP's response goes
    // to the pipeline, which answers the request as it would any other refused one.
    if !state
        .client_throttle
        .allow_deferring_rejection(ctx.client_ip)
    {
        return match done_rx.await {
            Ok(done) => {
                ack_first::COUNTERS.throttled.fetch_add(1, Relaxed);
                match done.0 {
                    crate::uring::monoio_lsapi::InlineDispatch::Response(
                        resp,
                        sent_at,
                        acquire,
                        _ttfb,
                    ) => {
                        note_handback(req.method(), 7);
                        *resume = Some(hj_lsapi::LsapiResume::new(hj_lsapi::LsapiOutcome::Done {
                            response: resp,
                            elapsed: sent_at.elapsed(),
                            acquire,
                        }));
                        bridge(state, FastBridge::ScriptExecuted)
                    }
                    other => settle_inline_dispatch(state, done.1, req, other, resume),
                }
            }
            Err(_) => lost(),
        };
    }
    acked.set(true);
    ack_first::COUNTERS.acked.fetch_add(1, Relaxed);
    let mut resp = Response::new(Body::Empty);
    *resp.status_mut() = StatusCode::NO_CONTENT;
    resp.headers_mut().insert(
        http::header::CACHE_CONTROL,
        HeaderValue::from_static("no-store"),
    );
    resp = hj_core::stamp_date_at(resp, ctx.request_time);
    apply_request_id_header(state, &ctx, &mut resp);
    Some(record_served_response_with_vhost_idx(
        state, &ctx, proto, req, req_start, vhost_idx, resp,
    ))
}

#[allow(clippy::too_many_arguments)]
async fn fast_serve_inner(
    state: &Arc<ServerState>,
    listener: &str,
    peer_ip: IpAddr,
    local_addr: std::net::SocketAddr,
    peer_port: u16,
    is_tls: bool,
    client_auth_requested: bool,
    peer_unix: bool,
    proto: Proto,
    tls: Option<&hj_core::TlsParams>,
    req: &Request,
    use_shared_headers: bool,
    skip_memo_probe: bool,
    mut lsapi_out: Option<&mut Option<Box<PreparedFastLsapi>>>,
) -> Option<Response> {
    let proto = effective_proto(proto, req);
    let req_start = std::time::Instant::now();
    let memo_purge_epoch = state
        .page_cache
        .as_ref()
        .map_or(0, |store| store.memo_epoch());

    // The on-core memo/static/page-cache path cannot perform asynchronous WAF
    // inspection. When a sidecar is configured, force every request through the
    // bridged full pipeline where inspection precedes every cache/backend path.
    if state.waf.is_some() {
        return bridge(state, FastBridge::Waf);
    }
    if state.extensions.has_pre_handlers() {
        return bridge(state, FastBridge::PreHandler);
    }
    if req.headers().contains_key(http::header::RANGE) {
        return bridge(state, FastBridge::Range);
    }
    if req
        .extensions()
        .get::<hj_core::body::StreamingRequest>()
        .is_some()
    {
        return bridge(state, FastBridge::StreamingRequest);
    }
    if req
        .extensions()
        .get::<hj_core::body::RequestTrailers>()
        .is_some()
    {
        return bridge(state, FastBridge::RequestTrailers);
    }
    #[cfg(feature = "acme")]
    if state.acme.as_ref().is_some_and(|acme| {
        req.uri().path().starts_with("/.well-known/acme-challenge/")
            || !is_tls && acme.may_redirect(listener, req.uri(), req.headers())
    }) {
        // Certificate publication can change the answer between requests.
        // The full funnel also intercepts challenges before URI normalization.
        return bridge(state, FastBridge::Acme);
    }
    // Reserved cache endpoints (`/__hj_cache_purge|_ready`) are intercepted
    // before vhost routing on BOTH entry points: `handle()` checks them below the
    // bridge, but this on-core fast path runs FIRST — without the same gate here,
    // any GET/HEAD probe could be answered by vhost content instead of the
    // endpoint contract (`classify()` accepts every method by design).
    if let Some(pp) = state.purge.as_ref() {
        match pp.handle_inbound(req, peer_ip, state) {
            Some(crate::purge::Inbound::Respond(resp)) => {
                return Some(record_unrouted(
                    state, proto, peer_ip, peer_unix, req, req_start, resp,
                ));
            }
            // A purge holds the store's commit lock and unlinks files: never on a
            // serving core. `handle()` runs it on the blocking pool.
            Some(crate::purge::Inbound::Purge(..)) => {
                return bridge(state, FastBridge::Method);
            }
            None => {}
        }
    }
    let method = req.method().clone();
    // A small POST may reach the on-core LSAPI path and nothing else here: it never
    // probes or stores a memo, never takes the page-cache branch and is never served a
    // file. `hj_lsapi` decides later whether its body is one that path may send.
    // A coded body is decoded by the bridge (H2) before dispatch sees it, so it stays
    // on that path.
    let post_oncore = method == http::Method::POST
        && lsapi_out.is_some()
        && oncore_lsapi_enabled()
        && !req.headers().contains_key(http::header::CONTENT_ENCODING)
        && exact_request_body_size(req)
            .is_some_and(|len| len != 0 && len <= hj_lsapi::ONCORE_POST_MAX as u64);
    if method != http::Method::GET && method != http::Method::HEAD && !post_oncore {
        return bridge(state, FastBridge::Method);
    }
    // Request bodies are outside the on-core memo/cache/static contract. The
    // final routed path may rewrite into a capped context, and body bytes are
    // not part of any fast-path cache key, so always bridge nonempty or inexact
    // bodies before probing a finished response.
    if !post_oncore && exact_request_body_size(req) != Some(0) {
        return bridge(state, FastBridge::RequestBody);
    }
    // (SEC1) request-target length cap — bridge the 414 to the full pipeline.
    let target_len = req.uri().path().len() + req.uri().query().map_or(0, |q| q.len() + 1);
    if target_len > state.serve_config.max_req_url_len {
        return bridge(state, FastBridge::UrlTooLong);
    }
    let MemoRequestFacts {
        host_hdr,
        seen_ae,
        ae_bytes,
        cookie_hdr,
        multi_cookie,
        inm_only,
        has_conditional_or_auth,
        has_cc_or_pragma,
        has_disqualifying_borrowed_hdr: _,
    } = memo_request_facts(req.headers());
    let has_cookie = cookie_hdr.is_some();
    let (route_key, host_src): (Option<&str>, fast_memo::HostSource) = match host_hdr {
        Some(h) => (Some(h), fast_memo::HostSource::Header),
        None => match req.uri().authority().map(|a| a.host()) {
            Some(a) => (Some(a), fast_memo::HostSource::Authority),
            // No Host and no authority (HTTP/1.0): `handle()` routes by the TLS SNI
            // next, which this path does not see; bridge so both agree on the vhost.
            None => return bridge(state, FastBridge::NoHost),
        },
    };
    let Some((vhost_name, vhost_cfg, route_exact)) = state
        .router
        .resolve_ref_with_match(listener, route_key)
        .map(|(name, config, kind)| (name, config, kind == hj_core::RouteMatch::Exact))
    else {
        return bridge(state, FastBridge::NoVhost);
    };
    if vhost_cfg.disabled
        || state.server.health_path.as_deref() == Some(req.uri().path())
        || vhost_cfg.has_native_middleware()
    {
        return bridge(state, FastBridge::VhostDisabled);
    }
    if esi::enabled(state, vhost_name) {
        return bridge(state, FastBridge::Esi);
    }
    let (peer_acl, trusted_proxy) = state.acl.classify_peer(peer_ip);
    if !peer_acl.is_allowed() {
        return bridge(state, FastBridge::Acl); // let the bridge render the 403 with the full pipeline
    }
    let effective_https = effective_request_https(is_tls, trusted_proxy, req.headers());
    // (SEC) mTLS trust-boundary parity with `handle()`: a plaintext request to an
    // mTLS-required vhost from a non-internal peer must be 301'd to HTTPS *before* any
    // content is served. The on-core fast path cannot issue that redirect itself, so
    // decline and let the full pipeline enforce the gate — otherwise a direct-to-:80
    // client would be served public cache/static content over cleartext that policy
    // says must be HTTPS.
    if !effective_https
        && mtls_gate_redirects(
            effective_https,
            state.mtls_required_vhosts.contains(vhost_name),
            peer_ip,
        )
    {
        return bridge(state, FastBridge::MtlsRedirect);
    }
    // (#349) Finished-response memo (default-on; `--no-fast-memo` / HJ_FAST_MEMO=0
    // kill switch). The request gates here are HALF the correctness contract;
    // the other half is the chain/inline eligibility enforced at the store site
    // below — see the `fast_memo` module doc. A hit replays a response the FULL
    // fast path built for this exact key + vary-set within the last second,
    // resolves the real client IP for the access log, and goes through the same
    // observability funnel as every other serve. Every conditional header the
    // static handler answers with 304/412/206 is excluded, not just the two
    // common ones — a replayed 200 would silently override that verdict.
    // A compile-time response transform sees the whole request context, which the
    // memo key does not cover, so its output is never memoized.
    let guest_cookie_vary = if multi_cookie {
        lscache::guest_cookie_vary_for_memo_headers(state, req.headers())
    } else {
        cookie_hdr.and_then(|c| lscache::guest_cookie_vary_for_memo(state, c))
    };
    let memo_eligible_req = memo_request_eligible(
        state,
        &method,
        has_cookie && guest_cookie_vary.is_none(),
        has_conditional_or_auth,
    );
    let memo_inm_probe_req = inm_only.filter(|_| {
        fast_memo::enabled()
            && state.extensions.is_empty()
            && method == http::Method::GET
            && !(has_cookie && guest_cookie_vary.is_none())
    });
    // A `path_cacheable: false` inline set means stores are impossible; skip
    // the probe entirely. Its keyable vars become vary items at the store site.
    let memo_inline = state.inline_rules.get(vhost_name);
    let memo_inline_ok = memo_inline.is_none_or(|rs| rs.path_cacheable);
    let allow_page_responses = state
        .page_cache
        .as_ref()
        .is_some_and(|store| store.config().response_memo)
        && !has_cc_or_pragma;
    if !skip_memo_probe
        && (memo_eligible_req || memo_inm_probe_req.is_some())
        && memo_inline_ok
        && (state.page_cache.is_some()
            || !suffix_routing::last_segment_is_script_vhost(state, vhost_cfg, req.uri().path()))
    {
        let mk = fast_memo::MemoKey {
            generation: state.generation,
            allow_page_responses,
            response_epoch: state.response_cache_epoch.as_deref(),
            purge_epoch: memo_purge_epoch,
            listener,
            https: effective_https,
            h3: proto == Proto::Http3,
            trusted_proxy,
            vhost: vhost_name,
            host_src,
            host: route_key.unwrap_or("").as_bytes(),
            path: req.uri().path(),
            query: req.uri().query().unwrap_or(""),
            ae: ae_bytes,
            has_cookie,
            cookie_vary: guest_cookie_vary.as_deref().unwrap_or(""),
        };
        if let Some(probed) = fast_memo::probe_serve_with_inm(
            &mk,
            req,
            memo_inm_probe_req,
            &state.ua_classify,
            req_start,
            use_shared_headers,
            || {
                let mtls_ok = mtls_ok(client_auth_requested, is_tls, tls);
                let client_ip = state.acl.resolve_client_ip_with_trust(
                    peer_ip,
                    trusted_proxy,
                    req.headers(),
                    state.server.use_ip_in_proxy_header,
                    mtls_ok,
                );
                if !state
                    .acl
                    .check_client_after_peer(peer_ip, true, client_ip)
                    .is_allowed()
                {
                    return Err(FastBridge::Acl);
                }
                if !state.geo.allows(client_ip) {
                    return Err(FastBridge::Acl);
                }
                Ok(client_ip)
            },
            |want_epoch| {
                state
                    .page_cache
                    .as_ref()
                    .is_none_or(|store| store.memo_epoch() == want_epoch)
            },
            FastBridge::MemoChanged,
        ) {
            let (resp, client_ip, page_serve, date_sec) = match probed {
                Ok(hit) => hit,
                Err(why) => return bridge(state, why),
            };
            if !state
                .client_throttle
                .allow_deferring_rejection_at(client_ip, req_start)
            {
                return bridge(state, FastBridge::Throttle); // over the per-IP rate: dispatch() renders the 429
            }
            // Counted only once admitted; refusals are counted by handle().
            let vhost_idx = record_fast_memo_hit(state, vhost_name, peer_ip, page_serve);
            return Some(record_fast_memo_serve(
                state, vhost_name, vhost_idx, client_ip, peer_unix, proto, req, req_start,
                date_sec, resp,
            ));
        }
    }
    // Pre-rewrite 1-second route/policy memo for bodyless GET/HEAD PHP scripts:
    // skips `.htaccess` chain cloning, `SetEnvIf`, and 806-line rewrite regex
    // evaluation on repeated hits to `memo.eligible` script endpoints (`php-h1`,
    // `php-h2`) while keeping ACL/geo, client-IP throttling, and `memo_script_get`
    // page-cache presence checks live on every request.
    if lsapi_out.is_some()
        && matches!(method, http::Method::GET | http::Method::HEAD)
        && !has_conditional_or_auth
        && memo_inline_ok
        && state.extensions.is_empty()
        && oncore_lsapi_enabled()
        && hj_core::body::is_empty_incoming(req.body())
        && !req.headers().contains_key(http::header::CONTENT_LENGTH)
        && !req.headers().contains_key(http::header::TRANSFER_ENCODING)
    {
        let raw_path = req.uri().path();
        let raw_query = req.uri().query().unwrap_or("");
        let host_bytes = route_key.unwrap_or("").as_bytes();
        let state_ptr = std::ptr::from_ref(&**state) as usize;
        let key_hash = fast_script_route_hash(
            state.generation,
            effective_https,
            trusted_proxy,
            listener,
            vhost_name,
            host_src,
            host_bytes,
            &method,
            raw_path,
            raw_query,
        );
        let slot_idx = (key_hash as usize) & (FAST_SCRIPT_ROUTE_SLOTS - 1);
        enum ScriptRouteProbe {
            Miss,
            AclBridge,
            Hit(Box<PreparedFastLsapi>),
        }
        let probed = FAST_SCRIPT_ROUTE_MEMO.with(|cell| {
            let table = cell.borrow();
            let Some(entry) = table.get(slot_idx).and_then(Option::as_ref) else {
                return ScriptRouteProbe::Miss;
            };
            if entry.state_ptr != state_ptr
                || entry.generation != state.generation
                || req_start >= entry.expires
                || entry.key_hash != key_hash
                || entry.https != effective_https
                || entry.trusted_proxy != trusted_proxy
                || entry.host_src != host_src
                || entry.method != method
                || entry.listener.as_ref() != listener
                || entry.vhost_name.as_ref() != vhost_name
                || entry.host.as_ref() != host_bytes
                || entry.raw_path.as_ref() != raw_path
                || entry.raw_query.as_ref() != raw_query
                || !entry
                    .vary
                    .iter()
                    .all(|v| v.matches_headers_cookieless(req.headers(), &state.ua_classify))
            {
                return ScriptRouteProbe::Miss;
            }
            if entry.has_cache_policy {
                let member = has_cookie
                    && state.page_cache.as_ref().is_some_and(|store| {
                        let cfg = store.config();
                        cookie_header_joined(req.headers()).is_some_and(|c| {
                            has_member_session_cookie(
                                &c,
                                &cfg.private_session_cookie,
                                &cfg.private_user_cookie,
                            )
                        })
                    });
                if !memo_script_get(state, vhost_name, &entry.orig_path, raw_query, member) {
                    return ScriptRouteProbe::Miss;
                }
            }
            let mtls_ok = mtls_ok(client_auth_requested, is_tls, tls);
            let client_ip = state.acl.resolve_client_ip_with_trust(
                peer_ip,
                trusted_proxy,
                req.headers(),
                state.server.use_ip_in_proxy_header,
                mtls_ok,
            );
            if !state
                .acl
                .check_client_after_peer(peer_ip, true, client_ip)
                .is_allowed()
                || !state.geo.allows(client_ip)
            {
                return ScriptRouteProbe::AclBridge;
            }
            if !state.client_throttle.would_allow(client_ip) {
                return ScriptRouteProbe::Miss;
            }
            let env_cap =
                usize::from(seen_ae) + usize::from(effective_https) + entry.extra_env.len();
            let mut env = if env_cap > 0 {
                Vec::with_capacity(env_cap)
            } else {
                Vec::new()
            };
            if seen_ae && let Ok(ae) = std::str::from_utf8(ae_bytes) {
                env.push(("HTTP_ACCEPT_ENCODING".to_string(), ae.to_string()));
            }
            let mut ctx = ReqCtx {
                server: state.server.clone(),
                vhost_name: entry.vhost_name.as_ref().to_owned(),
                vhost: Arc::clone(&entry.vhost_cfg),
                peer_ip,
                client_ip,
                is_tls: effective_https,
                peer_unix,
                protocol: proto,
                forwarding_trusted: forwarding_trusted(trusted_proxy, client_auth_requested, tls),
                trusted_proxy,
                env,
                local_addr,
                peer_port,
                tls: tls.cloned(),
                request_time: std::time::SystemTime::now(),
                request_id: hj_core::reqid::next(),
                redirect_guard: None,
            };
            seed_server_env(&mut ctx);
            for (k, v) in entry.extra_env.iter() {
                ctx.set_env(k.clone(), v.clone());
            }
            let orig_path_override =
                (entry.orig_path.as_ref() != raw_path).then(|| entry.orig_path.to_string());
            ScriptRouteProbe::Hit(Box::new(PreparedFastLsapi {
                target: Arc::clone(&entry.target),
                ctx,
                proto,
                req_start,
                chain: Arc::clone(&entry.chain),
                orig_path_override,
                vhost_idx: entry.vhost_idx,
                script: Arc::clone(&entry.script),
            }))
        });
        match probed {
            ScriptRouteProbe::Hit(prep) => {
                if let Some(slot) = lsapi_out {
                    *slot = Some(prep);
                    return None;
                }
            }
            ScriptRouteProbe::AclBridge => return bridge(state, FastBridge::Acl),
            ScriptRouteProbe::Miss => {}
        }
    }
    let orig_path_decoded = match decode_request_path(req.uri().path()) {
        Some(p) => p,
        None => return bridge(state, FastBridge::MalformedPath), // let the bridge render the error
    };
    let orig_path = rewrite_glue::normalized_request_path_cow(&orig_path_decoded);
    let orig_query = req.uri().query().unwrap_or("");
    // (#343 Step 1) Cookie census on every fast-path GET/HEAD that reaches the routed
    // prefix: names only, values never read — the benign-only share among cookied
    // requests decides whether extending the fast path past literally-cookieless guests
    // is worth building.
    // A request whose cookies name no member session can never take the private route,
    // so the public entries under its path are all the page cache could answer with: the
    // presence filter speaks for it exactly as for a cookieless request.
    let mut benign_cookie_only = false;
    let mut member_cookie = false;
    if let Some(store) = state.page_cache.as_ref() {
        let cfg = store.config();
        let class = match cookie_hdr.and_then(|v| v.to_str().ok()) {
            None => FastCookieClass::None,
            Some(c)
                if has_member_session_cookie(
                    c,
                    &cfg.private_session_cookie,
                    &cfg.private_user_cookie,
                ) =>
            {
                FastCookieClass::MemberSession
            }
            Some(_) => FastCookieClass::BenignOnly,
        };
        member_cookie = matches!(class, FastCookieClass::MemberSession);
        let counter = match class {
            FastCookieClass::None => &state.metrics.fast_cookie_none,
            FastCookieClass::MemberSession => &state.metrics.fast_cookie_member_session,
            FastCookieClass::BenignOnly => &state.metrics.fast_cookie_benign_only,
        };
        counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        benign_cookie_only = has_cookie && matches!(class, FastCookieClass::BenignOnly);
    }
    let mode = state.early_bridge.mode();
    let early_eligible = !has_cookie || benign_cookie_only;
    // A script URL the on-core LSAPI path could still take is not bridged early: a POST
    // on any vhost, a GET only where no page cache stands in front of the script.
    // Once per request: a page URL that names no script (most cache hits) skips the script
    // memo's hash and presence-filter probe entirely.
    let is_script = suffix_routing::last_segment_is_script_vhost(state, vhost_cfg, &orig_path);
    let oncore_script = is_script
        && lsapi_out.is_some()
        && oncore_lsapi_enabled()
        && (post_oncore
            || !vhost_has_cache_policy(state, vhost_name, vhost_cfg)
            || memo_script_get(state, vhost_name, &orig_path, orig_query, member_cookie));
    let early_script_cache_absent = early_eligible
        && !post_oncore
        && is_script
        && early_cache_decline(state, vhost_name, &orig_path, false).is_some();
    if mode == early_bridge::Mode::Scripts
        && lsapi_out.is_none()
        && early_eligible
        && is_script
        && let Some(why) = early_cache_decline(state, vhost_name, &orig_path, false)
    {
        // A script cannot use the static path, and the presence filter rules
        // out an on-core page-cache hit. The bridge applies the full policy.
        return bridge(state, why);
    }
    // A cookied request skips the page-cache branch, so only the static branch below can
    // serve it, and that needs a file at the unrewritten path. With no static `<context>`
    // remapping the path and nothing there (a front-controller URL), it is certain to
    // bridge — decide that before the prefix (chain, SetEnvIf, access, rewrite, target
    // policy), which dispatch() runs again in full.
    // A script never serves from the static branch either, so a cookied request whose
    // last segment carries a script suffix (`/index.php`, `/css.php`) bridges the same way:
    // its SetEnvIf, access, rewrite and target-policy work is all repeated by dispatch().
    let cookied_page_cache_active = state.page_cache.is_some();
    if has_cookie
        && !cookied_page_cache_active
        && suffix_routing::last_segment_is_script_vhost(state, vhost_cfg, &orig_path)
    {
        return bridge(state, FastBridge::CookiedScript);
    }
    if has_cookie
        && !cookied_page_cache_active
        && looks_like_route(&orig_path)
        && matching_static_context_vhost(vhost_cfg, &orig_path).is_none()
        && !docroot_target_may_exist(state, &vhost_cfg.doc_root, &orig_path)
    {
        return bridge(state, FastBridge::CookiedNoTarget);
    }
    let mut ctx = ReqCtx {
        server: state.server.clone(),
        vhost_name: vhost_name.to_owned(),
        vhost: vhost_cfg.clone(),
        peer_ip,
        client_ip: peer_ip,
        is_tls: effective_https,
        peer_unix,
        protocol: proto,
        forwarding_trusted: forwarding_trusted(trusted_proxy, client_auth_requested, tls),
        trusted_proxy,
        env: Vec::new(),
        local_addr,
        peer_port,
        tls: tls.cloned(),
        request_time: std::time::SystemTime::now(),
        request_id: hj_core::reqid::next(),
        redirect_guard: None,
    };
    let req_host = lscache::request_host(req, &ctx);
    let host_foreign = !route_exact && !req_host.eq_ignore_ascii_case(&ctx.vhost_name);
    // (--fast-early-bridge) The same certainty for a cookieless request, once the page cache
    // provably cannot answer it either.
    let mut early_predicted = false;
    if matches!(mode, early_bridge::Mode::On | early_bridge::Mode::Shadow)
        && early_eligible
        && !oncore_script
        && let Some(why) = early_bridge_reason(state, &ctx, &orig_path, host_foreign)
    {
        if mode == early_bridge::Mode::On {
            return bridge(state, why);
        }
        state.early_bridge.predict(why);
        early_predicted = true;
    }

    // ---- SYNC PREFIX (shared by both branches): reproduce dispatch()'s pre-backend
    // state with the SAME helpers in the SAME order — per-dir `.htaccess` chain
    // (mtime-cached), REAL client IP, server env + SetEnvIf (`[E=no-cache]` included),
    // then the per-dir deny + accessDenyDir gates — so neither on-core branch can serve
    // content the tokio path would refuse. A deny declines (None) and dispatch() renders.
    let htaccess_enabled = ctx
        .vhost
        .overrides_enabled(ctx.vhost.rewrite.auto_load_htaccess);
    let mut orig_virtual_prefix = false;
    let (chain_with_dirs, chain, mut policy_deadline) = if htaccess_enabled {
        let virtual_first_seg = orig_path
            .strip_prefix('/')
            .and_then(|s| s.split_once('/'))
            .map(|(seg, _)| seg)
            .filter(|seg| {
                !seg.is_empty()
                    && matching_static_context_vhost(&ctx.vhost, &orig_path).is_none()
                    && !docroot_target_may_exist(state, &ctx.vhost.doc_root, seg)
            });
        if let Some(first_seg) = virtual_first_seg {
            let state_ptr = std::ptr::from_ref(&**state) as usize;
            let key_hash = virtual_prefix_chain_hash(state.generation, &ctx.vhost_name, first_seg);
            let slot_idx = (key_hash as usize) & (VIRTUAL_PREFIX_CHAIN_SLOTS - 1);
            let cached = VHOST_VIRTUAL_PREFIX_CHAIN.with(|cell| {
                let table = cell.borrow();
                let entry = table.get(slot_idx).and_then(Option::as_ref)?;
                if entry.state_ptr == state_ptr
                    && entry.generation == state.generation
                    && req_start < entry.expires
                    && entry.key_hash == key_hash
                    && entry.vhost_name.as_ref() == ctx.vhost_name
                    && entry.first_seg.as_ref() == first_seg
                {
                    Some((
                        Arc::clone(&entry.chain_with_dirs),
                        Arc::clone(&entry.chain),
                        entry.expires,
                    ))
                } else {
                    None
                }
            });
            if let Some((cwd, ch, deadline)) = cached {
                orig_virtual_prefix = true;
                (ChainWithDirs::Shared(cwd), ch, deadline)
            } else {
                let (cwd_vec, deadline) = state.rewrite_cache.load_chain_with_dirs_and_deadline_at(
                    &ctx.vhost.doc_root,
                    &orig_path,
                    ctx.vhost.access_file_name_or_default(),
                    req_start,
                );
                let ch: Arc<[std::sync::Arc<Htaccess>]> =
                    cwd_vec.iter().map(|(_, h)| h.clone()).collect();
                if cwd_vec.len() <= 1 {
                    let cwd_arc: Arc<[(PathBuf, Arc<Htaccess>)]> = cwd_vec.into();
                    let expires = deadline.min(req_start + std::time::Duration::from_secs(1));
                    if expires > req_start {
                        VHOST_VIRTUAL_PREFIX_CHAIN.with(|cell| {
                            if let Some(slot) = cell.borrow_mut().get_mut(slot_idx) {
                                *slot = Some(VirtualPrefixChainEntry {
                                    state_ptr,
                                    generation: state.generation,
                                    expires,
                                    key_hash,
                                    vhost_name: ctx.vhost_name.as_str().into(),
                                    first_seg: first_seg.into(),
                                    chain_with_dirs: Arc::clone(&cwd_arc),
                                    chain: Arc::clone(&ch),
                                });
                            }
                        });
                    }
                    orig_virtual_prefix = true;
                    (ChainWithDirs::Shared(cwd_arc), ch, deadline)
                } else {
                    (ChainWithDirs::Owned(cwd_vec), ch, deadline)
                }
            }
        } else {
            let (cwd_vec, deadline) = state.rewrite_cache.load_chain_with_dirs_and_deadline_at(
                &ctx.vhost.doc_root,
                &orig_path,
                ctx.vhost.access_file_name_or_default(),
                req_start,
            );
            let ch: Arc<[std::sync::Arc<Htaccess>]> =
                cwd_vec.iter().map(|(_, h)| h.clone()).collect();
            (ChainWithDirs::Owned(cwd_vec), ch, deadline)
        }
    } else {
        (
            ChainWithDirs::Owned(Vec::new()),
            Arc::from([]),
            req_start + std::time::Duration::from_secs(1),
        )
    };
    // (Tier 1.3) An auth-protected tree never serves on-core: dispatch() enforces
    // the 401 challenge / credential verification before anything else.
    if chain.iter().any(|h| h.has_auth()) {
        return bridge(state, FastBridge::Auth);
    }
    if chain
        .iter()
        .any(|h| h.has_request_headers() || h.has_special_response_headers())
    {
        return bridge(state, FastBridge::SpecialHeaders);
    }
    // (#349) Memo store eligibility — the response must be a pure function of
    // the memo key plus the entry's vary-set. Each chain file's verdict is
    // parse-time (`MemoClass`, fail-closed): SetEnvIf on client/server address
    // or protocol, IP/env access rules, and any rewrite input outside the key +
    // keyable vars withdraw it; header reads become vary dimensions. The vhost
    // inline ruleset must be `path_cacheable`. `Header`/`extraHeaders`
    // conditionality is URI/env-modelled in this engine, so under these gates
    // it is key-deterministic too. A directory change that adds any such
    // directive is visible within the memo's 1 s TTL.
    let memo_chain_ok = memo_inline_ok
        && chain_with_dirs
            .iter()
            .all(|(_, ht)| ht.memo.eligible && ht.rules.path_cacheable);
    // The memo stores the FINAL post-transform response and replays it directly,
    // so deterministic sub_filter output is safe to memoize. Page-cache bypass
    // remains separate because page-cache hits do re-enter response transforms.
    let mut memo_store_ok = memo_eligible_req && memo_chain_ok;
    // (B5) Resolve the REAL client IP before any IP-sensitive access decision (a
    // `SetEnvIf Remote_Addr …` feeding a `Require`, or an `accessDenyDir`) so the on-core
    // path judges the SAME identity the tokio `handle()` path does — not the raw socket
    // peer (the Cloudflare edge IP). Mirrors `record_fast_serve` / `handle()`; honors
    // the mtls-ok-vs-real-IP invariant (no client cert required under a non-mTLS vhost).
    let mtls_ok = mtls_ok(client_auth_requested, is_tls, ctx.tls.as_ref());
    ctx.client_ip = state.acl.resolve_client_ip_with_trust(
        peer_ip,
        trusted_proxy,
        req.headers(),
        state.server.use_ip_in_proxy_header,
        mtls_ok,
    );
    if !state
        .acl
        .check_client_after_peer(peer_ip, true, ctx.client_ip)
        .is_allowed()
    {
        return bridge(state, FastBridge::Acl); // the full pipeline renders the identical ACL 403
    }
    if !state.geo.allows(ctx.client_ip) {
        // (Tier 2) Decline so the bridge renders the identical geo 403 the full
        // pipeline would (fast_serve cannot produce an error page itself).
        return bridge(state, FastBridge::Acl);
    }
    let env_cap = if !chain.is_empty() {
        8
    } else {
        usize::from(seen_ae) + usize::from(ctx.is_tls)
    };
    if env_cap > 0 {
        ctx.env.reserve(env_cap);
    }
    if seen_ae && let Ok(ae) = std::str::from_utf8(ae_bytes) {
        ctx.set_env("HTTP_ACCEPT_ENCODING", ae.to_string());
    }
    seed_server_env(&mut ctx);
    let orig_rel = rewrite_glue::rel_from_normalized(&orig_path);
    if !chain.is_empty() {
        let set_env_basename = set_env_scope_basename(state, &ctx, &orig_path, &chain);
        if apply_set_env_scoped(
            &mut ctx,
            &chain,
            req,
            &orig_path,
            orig_query,
            set_env_basename.as_deref(),
        )
        .is_err()
        {
            return bridge(state, FastBridge::SetEnv);
        }
        if access_denied(&chain, &orig_path, method.as_str(), &ctx) {
            return bridge(state, FastBridge::AccessDenied);
        }
    }
    if access_deny_dir(&state.acl, &ctx.vhost.doc_root, &orig_rel) {
        return bridge(state, FastBridge::AccessDenied);
    }
    // ---- REWRITE (shared by both branches): dispatch() runs the engine BEFORE its
    // cache lookup (step 3 → step 4c), as LSWS/OLS hook the cache at URI_MAP after
    // `processContextRewrite`. Serving a hit first let a `RewriteCond
    // %{REMOTE_ADDR}|%{HTTP_USER_AGENT}|…` + `[F]`/`[G]`/`[E=no-cache]` — inputs
    // outside the cache key — be skipped for a warm cookieless URL (#358). Redirect/
    // status/forbidden/gone outcomes bridge so dispatch() renders them; `[P]` merges
    // its env and keeps the original path exactly as dispatch() defers it; a
    // rewritten target carries dispatch()'s post-rewrite gates below.
    let rw = if chain_with_dirs.is_empty() && memo_inline.is_none() {
        RwResult::Unchanged { env: Vec::new() }
    } else {
        let mut rewrite_trace = RewriteTrace::default();
        let rw = rewrite_glue::run_rewrite_traced(
            state,
            &ctx,
            req,
            &chain_with_dirs,
            &orig_path,
            orig_query,
            &mut rewrite_trace,
        );
        // Rules outside the loaded chain ran (a cross-directory rewrite, #826): the memo
        // vary-set and page-cache key below see only this chain; or a hop's access phase
        // is not implied by the rewritten-target gates below (#836). Bridge to dispatch().
        if rewrite_trace.needs_dispatch(&chain_with_dirs, &rw) {
            return bridge(state, FastBridge::RewriteCrossDir);
        }
        rw
    };
    let cache_vary_env;
    let rewrite_env_empty;
    let mut rewritten_query = None;
    let proxy_rewrite = matches!(&rw, RwResult::Proxy { .. });
    let (route_path, route_rel): (Cow<'_, str>, Cow<'_, str>) = match rw {
        RwResult::Unchanged { env } => {
            rewrite_env_empty = env.is_empty();
            cache_vary_env = merge_rewrite_env(&mut ctx, env);
            if !rewrite_env_empty && has_rewrite_cookie(&ctx) {
                return bridge(state, FastBridge::Rewritten);
            }
            (Cow::Borrowed(&orig_path), Cow::Borrowed(&orig_rel))
        }
        RwResult::Proxy { env, .. } => {
            rewrite_env_empty = env.is_empty();
            cache_vary_env = merge_rewrite_env(&mut ctx, env);
            if !rewrite_env_empty && has_rewrite_cookie(&ctx) {
                return bridge(state, FastBridge::Rewritten);
            }
            (Cow::Borrowed(&orig_path), Cow::Borrowed(&orig_rel))
        }
        RwResult::Rewritten { path, query, env } => {
            rewrite_env_empty = env.is_empty();
            // The full pipeline judges the original aliases before rewrite
            // environment changes, then judges the rewritten resources separately.
            if !rewrite_env_empty {
                let source = scoped_auth::target_policy(
                    state,
                    &ctx,
                    ResourceRequest::new(req, orig_query),
                    &orig_path,
                    &chain,
                    true,
                );
                if source.protected {
                    return bridge(state, FastBridge::Auth);
                }
                memo_store_ok &= source.memo_ok;
                if let Some(deadline) = source.deadline {
                    policy_deadline = policy_deadline.min(deadline);
                }
            }
            cache_vary_env = merge_rewrite_env(&mut ctx, env);
            if has_rewrite_cookie(&ctx) {
                return bridge(state, FastBridge::Rewritten);
            }
            // A rewrite INTO a non-ancestor directory makes dispatch() reload the
            // destination chain (#8); the on-core path bridges instead of guessing.
            if !url_parent_dir(&orig_path).starts_with(url_parent_dir(&path)) {
                return bridge(state, FastBridge::RewriteNewDir);
            }
            rewritten_query = Some(query.unwrap_or_default());
            let rel = resolved_rel_path(&path);
            (Cow::Owned(path), Cow::Owned(rel))
        }
        RwResult::Redirect {
            code,
            location,
            env,
        } if !post_oncore
            && !early_predicted
            && !host_foreign
            && state.waf.is_none()
            && env.is_empty()
            && matches!(code, 301 | 302 | 303 | 307 | 308) =>
        {
            let source = scoped_auth::target_policy(
                state,
                &ctx,
                ResourceRequest::new(req, orig_query),
                &orig_path,
                &chain,
                true,
            );
            if source.protected {
                return bridge(state, FastBridge::Auth);
            }
            memo_store_ok &= source.memo_ok;
            if let Some(deadline) = source.deadline {
                policy_deadline = policy_deadline.min(deadline);
            }
            set_redirect_guard(&mut ctx, req.uri(), &req_host);
            let mut resp = response_util::redirect(code, &location);
            let rel = resolved_rel_path(&orig_path);
            htaccess_apply::apply_response_headers_for_request(
                &ctx,
                &chain,
                &rel,
                &orig_path,
                Some(req.headers()),
                &mut resp,
            );
            if lscache::has_control_header(resp.headers()) {
                if lscache::has_purge_header(resp.headers()) {
                    return bridge(state, FastBridge::PurgeHeader);
                }
                lscache::strip_static_control_headers(resp.headers_mut());
            }
            stamp_sub_filter(&ctx, &orig_path, &mut resp);
            mark_auth_sensitive(
                req.headers().contains_key(http::header::AUTHORIZATION),
                &ctx,
                &mut resp,
            );
            if method == http::Method::HEAD {
                resp.extensions_mut().insert(hj_compress::HeadResponse);
            }
            apply_response_transforms(state, &ctx, &mut resp, false).await;
            stamp_bandwidth(
                &ctx,
                &orig_path,
                state.serve_config.bandwidth_limit,
                &mut resp,
            );
            if memo_store_ok
                && !has_cookie
                && method == http::Method::GET
                && matches!(
                    resp.status(),
                    StatusCode::MOVED_PERMANENTLY
                        | StatusCode::FOUND
                        | StatusCode::TEMPORARY_REDIRECT
                        | StatusCode::PERMANENT_REDIRECT
                )
                && resp.headers().contains_key(http::header::LOCATION)
                && !resp.headers().contains_key(http::header::SET_COOKIE)
                && let Some(vary) = memo_vary_set(state, &ctx, req, memo_inline, &chain_with_dirs)
                && fast_memo::store_until_opts(
                    &fast_memo::MemoKey {
                        generation: state.generation,
                        allow_page_responses,
                        response_epoch: state.response_cache_epoch.as_deref(),
                        purge_epoch: memo_purge_epoch,
                        listener,
                        https: effective_https,
                        h3: proto == Proto::Http3,
                        trusted_proxy,
                        vhost: &ctx.vhost_name,
                        host_src,
                        host: route_key.as_deref().unwrap_or("").as_bytes(),
                        path: req.uri().path(),
                        query: req.uri().query().unwrap_or(""),
                        ae: ae_bytes,
                        has_cookie: false,
                        cookie_vary: "",
                    },
                    vary,
                    &resp,
                    req_start,
                    policy_deadline,
                    false,
                    false,
                )
            {
                state
                    .metrics
                    .fast_memo_stores
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            if !state
                .client_throttle
                .allow_deferring_rejection(ctx.client_ip)
            {
                return bridge(state, FastBridge::Throttle);
            }
            return Some(record_fast_serve(state, &ctx, proto, req, req_start, resp));
        }
        RwResult::Failed { .. }
        | RwResult::Redirect { .. }
        | RwResult::Status { .. }
        | RwResult::Forbidden { .. }
        | RwResult::Gone { .. }
        | RwResult::InvalidTarget => {
            return bridge(state, FastBridge::RewriteTerminal);
        }
    };
    let local_rewrite = rewritten_query.is_some();
    let route_query = rewritten_query.as_deref().unwrap_or(orig_query);
    // dispatch() renders the context's 403/503 (before any cache lookup).
    if context_refusal(&ctx.vhost.contexts, &route_path).is_some()
        || context_slash_redirect(&ctx.vhost.contexts, &route_path)
    {
        return bridge(state, FastBridge::Context);
    }

    // ---- Branch 1 gate: On-core page-cache HIT (public + cookied/private) ----
    // `lscache::lookup` runs the exact same `private_route` + cookie-vary + shared-paths
    // isolation as `dispatch()`, so cookied guests and logged-in members (private tier)
    // can hit on-core without bridging to Tokio. `fast_memo` stays cookieless-only.
    // (#857) `needs_dispatch` above guarantees `chain_with_dirs` is every chain
    // whose rules ran, so it is the whole input set of this request's response.
    let page_cache_branch = state.page_cache.is_some()
        && !post_oncore
        && !early_script_cache_absent
        && lscache::raw_path_is_cache_canonical(req.uri().path(), &orig_path)
        && lscache::raw_host_is_cache_canonical(req, ctx.is_tls)
        && !rewrite_glue::page_cache_unkeyed(state, &ctx, chain.iter().map(|h| &**h));
    // Without that branch only the static branch can serve, and its own bridges do not
    // depend on the target policy: decide them before paying for it.
    if !page_cache_branch
        && let Some(slot) = lsapi_out.as_deref_mut()
        && !host_foreign
        && !proxy_rewrite
        && !local_rewrite
        && rewrite_env_empty
        && !has_conditional_or_auth
        && let Some(cached_script) = probe_script_target_cache(
            state,
            &ctx.vhost_name,
            &method,
            &orig_path,
            &chain,
            req_start,
        )
    {
        if let Some(prep) = prepare_fast_lsapi(
            state,
            ctx,
            req,
            proto,
            req_start,
            Arc::clone(&chain),
            &orig_path,
            orig_query,
            &orig_rel,
            host_foreign,
            proxy_rewrite,
            local_rewrite,
            rewrite_env_empty,
            None,
            Some(cached_script),
        ) {
            maybe_store_fast_script_route(
                state,
                listener,
                effective_https,
                trusted_proxy,
                host_src,
                route_key.unwrap_or("").as_bytes(),
                req,
                &orig_path,
                memo_chain_ok,
                memo_inline,
                &chain_with_dirs,
                policy_deadline,
                &prep,
            );
            *slot = Some(Box::new(prep));
            return None;
        }
        return bridge(state, FastBridge::Script);
    }
    let mut pre_split: Option<(PathBuf, String, String)> = None;
    if !page_cache_branch
        && let Some(why) = static_branch_bridge(
            state,
            &ctx,
            &chain,
            &route_path,
            &route_rel,
            method.as_str(),
            host_foreign,
            proxy_rewrite,
            local_rewrite,
            rewrite_env_empty,
            Some(&mut pre_split),
        )
    {
        if matches!(why, FastBridge::Script)
            && let Some(slot) = lsapi_out
            && let Some(prep) = prepare_fast_lsapi(
                state,
                ctx,
                req,
                proto,
                req_start,
                Arc::clone(&chain),
                &orig_path,
                orig_query,
                &orig_rel,
                host_foreign,
                proxy_rewrite,
                local_rewrite,
                rewrite_env_empty,
                pre_split,
                None,
            )
        {
            maybe_store_fast_script_route(
                state,
                listener,
                effective_https,
                trusted_proxy,
                host_src,
                route_key.unwrap_or("").as_bytes(),
                req,
                &orig_path,
                memo_chain_ok,
                memo_inline,
                &chain_with_dirs,
                policy_deadline,
                &prep,
            );
            *slot = Some(Box::new(prep));
            return None;
        }
        return bridge(state, why);
    }
    // A POST had exactly one way to be answered here, the on-core LSAPI path above.
    if post_oncore {
        return bridge(state, FastBridge::Method);
    }

    // A symlinked target's own chain may deny by env or client IP, so it is judged
    // only once both are final (SetEnvIf AND the rewrite's [E=] env, #747), exactly as dispatch()'s target enforcer sees them.
    let target_policy = if orig_virtual_prefix {
        scoped_auth::TargetPolicy {
            memo_ok: true,
            ..Default::default()
        }
    } else {
        scoped_auth::target_policy(
            state,
            &ctx,
            ResourceRequest::new(req, &orig_query),
            &orig_path,
            &chain,
            rewrite_env_empty,
        )
    };
    if let Some(deadline) = target_policy.deadline {
        policy_deadline = policy_deadline.min(deadline);
    }
    if target_policy.protected {
        return bridge(state, FastBridge::Auth);
    }
    memo_store_ok &= target_policy.memo_ok;

    // ---- Branch 1: GUEST cookieless page-cache HIT (B1) ----
    if page_cache_branch {
        set_redirect_guard(&mut ctx, req.uri(), &req_host);
        let rewritten = *route_path != *orig_path;
        let post_rewrite_ok = if rewrite_env_empty && memo_chain_ok {
            let state_ptr = std::ptr::from_ref(&**state) as usize;
            let chain_sig = chain_ptr_signature(&chain);
            let key_hash = rewrite_target_ok_hash(
                state.generation,
                &ctx.vhost_name,
                &method,
                &route_path,
                rewritten,
                chain_sig,
            );
            let slot_idx = (key_hash as usize) & (REWRITE_TARGET_OK_SLOTS - 1);
            let cached_ok = VHOST_REWRITE_TARGET_OK.with(|cell| {
                let table = cell.borrow();
                let entry = table.get(slot_idx).and_then(Option::as_ref)?;
                Some(
                    entry.state_ptr == state_ptr
                        && entry.generation == state.generation
                        && req_start < entry.expires
                        && entry.key_hash == key_hash
                        && entry.chain_sig == chain_sig
                        && entry.rewritten == rewritten
                        && entry.method == method
                        && entry.vhost_name.as_ref() == ctx.vhost_name
                        && entry.route_path.as_ref() == &*route_path,
                )
            });
            if cached_ok == Some(true) {
                true
            } else {
                let bridges = fast_post_rewrite_bridges(
                    state,
                    &ctx,
                    &chain,
                    &route_path,
                    &route_rel,
                    ResourceRequest::new(req, route_query),
                    rewritten,
                    rewrite_env_empty,
                    target_policy.script.as_ref(),
                );
                if !bridges {
                    let lexical = ctx.vhost.doc_root.join(route_path.trim_start_matches('/'));
                    let unaliased = opened_target_path(&lexical)
                        .ok()
                        .is_some_and(|opened| opened == lexical);
                    let expires =
                        policy_deadline.min(req_start + std::time::Duration::from_secs(1));
                    if unaliased && expires > req_start {
                        VHOST_REWRITE_TARGET_OK.with(|cell| {
                            if let Some(slot) = cell.borrow_mut().get_mut(slot_idx) {
                                *slot = Some(RewriteTargetOkEntry {
                                    state_ptr,
                                    generation: state.generation,
                                    expires,
                                    key_hash,
                                    vhost_name: ctx.vhost_name.as_str().into(),
                                    method: method.clone(),
                                    route_path: route_path.as_ref().into(),
                                    rewritten,
                                    chain_sig,
                                });
                            }
                        });
                    }
                }
                !bridges
            }
        } else {
            !fast_post_rewrite_bridges(
                state,
                &ctx,
                &chain,
                &route_path,
                &route_rel,
                ResourceRequest::new(req, route_query),
                rewritten,
                rewrite_env_empty,
                target_policy.script.as_ref(),
            )
        };
        if !post_rewrite_ok {
            return bridge(state, FastBridge::PostRewrite);
        }
        let identity = cache_identity_for(
            ctx.is_tls,
            &ctx.vhost_name,
            lscache::cache_alias_host(&ctx.vhost_name, &req_host, host_foreign),
            &orig_path,
        );
        let origin_vary = req
            .headers()
            .get(http::header::ORIGIN)
            .map(hj_core::header_value_lossy);
        let ua_class =
            rewrite_glue::page_cache_ua_class(state, &ctx, &chain_with_dirs, req.headers());
        let header_vary =
            rewrite_glue::page_cache_header_vary(state, &ctx, &chain_with_dirs, req.headers());
        let cookie_hdr = if has_cookie {
            cookie_header_joined(req.headers())
        } else {
            None
        };
        let cc = lscache::CacheCtx {
            enabled: true,
            method: &method,
            host: &req_host,
            cookie: cookie_hdr.as_deref(),
            identity: &identity,
            req_path: &orig_path,
            req_query: &orig_query,
            chain: &chain,
            // Only a store reads the render epoch, and this branch never stores.
            render_epoch: 0,
            // Range requests already returned early at the top of `fast_serve`.
            has_range: false,
            host_foreign,
            // Cookieless requests know the public vary value is ""; cookied requests
            // let `lscache::lookup` compute vary / private-tier routing identically to `dispatch()`.
            vary_value: if has_cookie { None } else { Some("") },
            origin: origin_vary.as_deref(),
            ua_class: ua_class.as_deref(),
            header_vary: header_vary.as_deref(),
            env_vary: cache_vary_env,
        };
        let inm = if has_conditional_or_auth {
            req.headers()
                .get(http::header::IF_NONE_MATCH)
                .and_then(|v| v.to_str().ok())
        } else {
            None
        };
        // The fast-path lookup records the hit it returns; an over-rate client must
        // not reach it, or its 429 would count as a cache hit (#838).
        if !state.client_throttle.would_allow(ctx.client_ip) {
            return bridge(state, FastBridge::Throttle);
        }
        if let lscache::CacheOutcome::Hit(mut resp) = lscache::cache_lookup_fast_path_with_memo(
            state,
            &ctx,
            &cc,
            inm,
            allow_page_responses && memo_store_ok && (!has_cookie || guest_cookie_vary.is_some()),
        ) {
            attach_directory_response_policy(&chain, &route_rel, None, &orig_path, &mut resp);
            stamp_bandwidth(
                &ctx,
                &orig_path,
                state.serve_config.bandwidth_limit,
                &mut resp,
            );
            // Same funnel as handle(): an Authorization request is never shared-cacheable (#414, #841).
            mark_auth_sensitive(
                has_conditional_or_auth && req.headers().contains_key(http::header::AUTHORIZATION),
                &ctx,
                &mut resp,
            );
            apply_response_transforms(state, &ctx, &mut resp, false).await;
            if !state
                .client_throttle
                .allow_deferring_rejection(ctx.client_ip)
            {
                return bridge(state, FastBridge::Throttle); // over the per-IP rate: dispatch() renders the 429
            }
            state
                .telemetry
                .record_cache_hit(peer_ip.is_loopback(), &ctx.vhost_name);
            if early_predicted {
                state.early_bridge.forfeit(early_bridge::Branch::PageCache);
            }
            // A public cookieless or guest-cookied page-cache hit may be memoized while its memo lease holds.
            let inm_synth_ok = resp.status() == StatusCode::OK
                && resp.headers().contains_key(http::header::ETAG)
                && !chain
                    .iter()
                    .any(|h| h.response_headers_have_status_guards());
            if allow_page_responses
                && memo_store_ok
                && (!has_cookie || guest_cookie_vary.is_some())
                && matches!(
                    resp.status(),
                    StatusCode::OK
                        | StatusCode::MOVED_PERMANENTLY
                        | StatusCode::FOUND
                        | StatusCode::SEE_OTHER
                        | StatusCode::TEMPORARY_REDIRECT
                        | StatusCode::PERMANENT_REDIRECT
                        | StatusCode::NOT_FOUND
                        | StatusCode::GONE
                )
                && !resp.headers().contains_key(http::header::SET_COOKIE)
                && !lscache::has_purge_header(resp.headers())
                && resp
                    .extensions()
                    .get::<lscache::PublicResponseMemo>()
                    .is_some()
                && fast_memo::page_hit_seen_recently(
                    &[
                        ctx.vhost_name.as_bytes(),
                        route_key.as_deref().unwrap_or("").as_bytes(),
                        req.uri().path().as_bytes(),
                        req.uri().query().unwrap_or("").as_bytes(),
                        ae_bytes,
                        guest_cookie_vary.as_deref().unwrap_or("").as_bytes(),
                        &[u8::from(effective_https)],
                    ],
                    req_start,
                )
                && let Some(vary) = memo_vary_set(state, &ctx, req, memo_inline, &chain_with_dirs)
                && let Some(vary) = page_memo_vary(req, resp.headers(), vary)
                && fast_memo::store_until_opts(
                    &fast_memo::MemoKey {
                        generation: state.generation,
                        allow_page_responses,
                        response_epoch: state.response_cache_epoch.as_deref(),
                        purge_epoch: memo_purge_epoch,
                        listener,
                        https: effective_https,
                        h3: proto == Proto::Http3,
                        trusted_proxy,
                        vhost: &ctx.vhost_name,
                        host_src,
                        host: route_key.as_deref().unwrap_or("").as_bytes(),
                        path: req.uri().path(),
                        query: req.uri().query().unwrap_or(""),
                        ae: ae_bytes,
                        has_cookie,
                        cookie_vary: guest_cookie_vary.as_deref().unwrap_or(""),
                    },
                    vary,
                    &resp,
                    req_start,
                    policy_deadline,
                    inm_synth_ok,
                    false,
                )
            {
                state
                    .metrics
                    .fast_memo_stores
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            let mut resp = record_fast_serve(state, &ctx, proto, req, req_start, resp);
            if proto == Proto::Http2
                && !state.request_id_header
                && method == http::Method::GET
                && rewrite_env_empty
                && !has_cookie
                && resp.status() == StatusCode::OK
                && matches!(resp.body(), Body::Empty | Body::Full(_))
                && resp.extensions().get::<hj_core::SharedHeaders>().is_none()
            {
                promote_page_hit_shared_headers(state.generation, &mut resp);
            }
            return Some(resp);
        }
    }

    // ---- Branch 2: STATIC file served on-core (cookie-independent) ----
    // Faithfully reproduce dispatch()'s SYNC prefix with the SAME helpers in the SAME
    // order (path canonicalization, per-dir deny, accessDenyDir, PHP-suffix source
    // protection), then serve via the static handler. CONSERVATIVE: bridge (None) on
    // ANY non-trivial outcome — foreign host, a rewritten backend route,
    // proxy <context>, a PHP/script suffix, an access deny, or a non-success
    // status (so a `.htaccess` ErrorDocument, possibly a .php subrequest, renders on
    // the tokio path). dispatch() itself is untouched (this is an additive uring path).
    if page_cache_branch
        && let Some(slot) = lsapi_out.as_deref_mut()
        && !host_foreign
        && !proxy_rewrite
        && !local_rewrite
        && rewrite_env_empty
        && !has_conditional_or_auth
        && let Some(cached_script) = probe_script_target_cache(
            state,
            &ctx.vhost_name,
            &method,
            &orig_path,
            &chain,
            req_start,
        )
    {
        if let Some(prep) = prepare_fast_lsapi(
            state,
            ctx,
            req,
            proto,
            req_start,
            Arc::clone(&chain),
            &orig_path,
            orig_query,
            &orig_rel,
            host_foreign,
            proxy_rewrite,
            local_rewrite,
            rewrite_env_empty,
            None,
            Some(cached_script),
        ) {
            maybe_store_fast_script_route(
                state,
                listener,
                effective_https,
                trusted_proxy,
                host_src,
                route_key.unwrap_or("").as_bytes(),
                req,
                &orig_path,
                memo_chain_ok,
                memo_inline,
                &chain_with_dirs,
                policy_deadline,
                &prep,
            );
            *slot = Some(Box::new(prep));
            return None;
        }
        return bridge(state, FastBridge::Script);
    }
    let mut pre_split: Option<(PathBuf, String, String)> = None;
    if page_cache_branch
        && let Some(why) = static_branch_bridge(
            state,
            &ctx,
            &chain,
            &route_path,
            &route_rel,
            method.as_str(),
            host_foreign,
            proxy_rewrite,
            local_rewrite,
            rewrite_env_empty,
            Some(&mut pre_split),
        )
    {
        if matches!(why, FastBridge::Script)
            && let Some(slot) = lsapi_out
            && let Some(prep) = prepare_fast_lsapi(
                state,
                ctx,
                req,
                proto,
                req_start,
                Arc::clone(&chain),
                &orig_path,
                orig_query,
                &orig_rel,
                host_foreign,
                proxy_rewrite,
                local_rewrite,
                rewrite_env_empty,
                pre_split,
                None,
            )
        {
            maybe_store_fast_script_route(
                state,
                listener,
                effective_https,
                trusted_proxy,
                host_src,
                route_key.unwrap_or("").as_bytes(),
                req,
                &orig_path,
                memo_chain_ok,
                memo_inline,
                &chain_with_dirs,
                policy_deadline,
                &prep,
            );
            *slot = Some(Box::new(prep));
            return None;
        }
        return bridge(state, why);
    }
    let rewritten_target = if local_rewrite {
        // Private cache hits, standards-mode stores and upgrade routing still
        // belong to dispatch. Public LSCache hits ran above.
        if is_websocket_upgrade(req.headers())
            || !state.extensions.is_empty()
            || state.page_cache.as_ref().is_some_and(|store| {
                has_cookie || store.config().is_standards_vhost(&ctx.vhost_name)
            })
        {
            return bridge(state, FastBridge::Rewritten);
        }
        let policy = scoped_auth::target_policy(
            state,
            &ctx,
            ResourceRequest::new(req, route_query),
            &route_path,
            &chain,
            false,
        );
        if policy.protected {
            return bridge(state, FastBridge::Auth);
        }
        memo_store_ok &= policy.memo_ok;
        if let Some(deadline) = policy.deadline {
            policy_deadline = policy_deadline.min(deadline);
        }
        Some(policy)
    } else {
        None
    };
    let static_uri = if local_rewrite && *route_path != *orig_path {
        let Some(uri) = build_rewritten_static_uri(&route_path, route_query) else {
            return bridge(state, FastBridge::MalformedPath);
        };
        Some(uri)
    } else {
        None
    };
    let static_uri = static_uri.as_ref().unwrap_or_else(|| req.uri());
    let static_policy = rewritten_target.as_ref().unwrap_or(&target_policy);

    // (#349) A matching static <context> no longer forces the bridge: mirror
    // dispatch's handling (DocRootOverride when the location differs from the
    // docroot, extraHeaders after the handler, default charset) so
    // context-bearing vhosts — e.g. the mcp hybrid docroot, whose `/` static
    // context used to push EVERY static request through the tokio pipeline —
    // serve on-core. The post-handler `resolved_static_target_denied` net
    // still fail-closes an override root against accessDenyDir, exactly as on
    // the bridged path.
    let static_extra_headers: Option<Vec<(String, String)>> =
        matching_static_context(&ctx, &route_path)
            .map(|_| static_context_extra_headers(&ctx, &route_path));
    let static_charset = static_context_charset(&ctx, &route_path);
    let (static_type, file_etag) =
        static_file_overrides(&chain, &route_path, ctx.server.tuning.file_etag);
    let static_filter = sub_filter_matches(&ctx, &orig_path);
    let static_overrides = hj_static::StaticRequestOverrides {
        doc_root: static_location_override(&ctx, &route_path)
            .map(|(root, uri)| (root.as_path(), uri)),
        index_files: htaccess_index_files(&chain),
        default_charset: static_charset.as_deref(),
        content_type: static_type.as_ref(),
        file_etag: file_etag.as_ref(),
        no_precompressed_sibling: static_filter,
        ignore_range: static_filter,
    };
    let mut identity = false;
    let mut resp = loop {
        let resp = run_static_head(
            &state.static_handler,
            &ctx,
            req,
            static_uri,
            hj_static::StaticRequestOverrides {
                no_precompressed_sibling: identity || static_filter,
                ..static_overrides
            },
        )
        .await;
        let sibling = resp
            .extensions()
            .get::<hj_static::PrecompressedSiblingSelected>()
            .is_some();
        // The handler may open a file the prediction never judged (a symlinked
        // precompressed sibling); dispatch() checks the opened inode, so must we.
        // A DENIED sibling falls back to the identity file exactly as dispatch()
        // does; one that only demands auth bridges (only dispatch() can tell
        // whether the client's credentials admit it).
        let denied = resolved_static_target_denied(&ctx, &state.acl, &chain, &resp);
        let policy = if denied {
            None
        } else {
            scoped_auth::served_target_policy(
                state,
                &ctx,
                ResourceRequest::new(req, route_query),
                &route_path,
                &static_policy.targets,
                &resp,
            )
        };
        if let Some(policy) = &policy {
            memo_store_ok &= policy.memo_ok;
            policy_deadline = policy_deadline.min(policy.until);
        }
        let denied = denied || policy.as_ref().is_some_and(|p| p.denied);
        if denied && sibling && !identity {
            identity = true;
            continue;
        }
        if denied {
            return bridge(state, FastBridge::StaticDenied);
        }
        if policy.is_some_and(|p| p.protected) {
            return bridge(state, FastBridge::Auth);
        }
        break resp;
    };
    if !matches!(resp.status().as_u16(), 200 | 206 | 304) {
        return bridge(state, FastBridge::StaticStatus); // 404/403/416 → the ErrorDocument renders on tokio
    }
    if resolved_static_target_is_script(state, &ctx, &route_path, &chain, &resp) {
        // The shared static resolver selected the actual DirectoryIndex (or
        // direct/precompressed file). Bridge before buffering any bytes;
        // dispatch returns the fail-closed 503.
        return bridge(state, FastBridge::Script);
    }
    if let Some(extra) = &static_extra_headers {
        apply_static_context_headers(extra, &mut resp);
    }
    let index_basename = served_index_basename(&route_path, &resp);
    let served_precompressed_sibling = resp
        .extensions()
        .get::<hj_static::PrecompressedSiblingSelected>()
        .is_some();
    // Rewritten files reuse the bytes filled by full dispatch. Keep cold
    // reads on that pipeline so a series of new aliases cannot add blocking
    // body reads to the connection worker.
    let read_mode = if local_rewrite {
        StaticReadMode::CacheOnly
    } else {
        StaticReadMode::Direct
    };
    let Some(mut resp) = buffer_static_file(
        state,
        lscache::vhost_id_hash(&ctx.vhost_name),
        resp,
        read_mode,
    ) else {
        return bridge(state, FastBridge::StaticUnbuffered);
    };
    finalize_response(
        state,
        &mut ctx,
        req.headers(),
        &chain,
        &route_rel,
        index_basename.as_deref(),
        &orig_path,
        &route_path,
        &mut resp,
    )
    .await;
    // `Header set X-LiteSpeed-*` on a static file: a purge must run on every request,
    // so it bridges to the full pipeline (a memo replay would skip it). The cache
    // directives alone are stripped here: the static file is served from the static
    // cache either way, and bridging every tagged asset (moontimenow tags them all)
    // cost ~37% static throughput.
    if lscache::has_control_header(resp.headers()) {
        if lscache::has_purge_header(resp.headers()) {
            return bridge(state, FastBridge::PurgeHeader);
        }
        if local_rewrite && state.page_cache.is_some() {
            return bridge(state, FastBridge::Rewritten);
        }
        lscache::strip_static_control_headers(resp.headers_mut());
    }
    // (Tier 2) Stamp BEFORE the transform loop so SubFilterTransform sees the plan.
    stamp_sub_filter(&ctx, &orig_path, &mut resp);
    mark_auth_sensitive(
        req.headers().contains_key(http::header::AUTHORIZATION),
        &ctx,
        &mut resp,
    );
    if local_rewrite && method == http::Method::HEAD {
        resp.extensions_mut().insert(hj_compress::HeadResponse);
    }
    // Header transforms (expires / Alt-Svc / compress) — they see an in-memory body now,
    // so caching small static files is a no-op (no block_in_place) and compression
    // negotiates per AE.
    apply_response_transforms(state, &ctx, &mut resp, false).await;
    stamp_bandwidth(
        &ctx,
        &orig_path,
        state.serve_config.bandwidth_limit,
        &mut resp,
    );
    if resp.status() == StatusCode::OK && !resp.headers().contains_key(http::header::SET_COOKIE) {
        if memo_store_ok && !has_cookie {
            let inm_synth_ok = resp.headers().contains_key(http::header::ETAG)
                && !chain
                    .iter()
                    .any(|h| h.response_headers_have_status_guards());
            if let Some(vary) = memo_vary_set(state, &ctx, req, memo_inline, &chain_with_dirs)
                && fast_memo::store_until_opts(
                    &fast_memo::MemoKey {
                        generation: state.generation,
                        allow_page_responses,
                        response_epoch: state.response_cache_epoch.as_deref(),
                        purge_epoch: memo_purge_epoch,
                        listener,
                        https: effective_https,
                        h3: proto == Proto::Http3,
                        trusted_proxy,
                        vhost: &ctx.vhost_name,
                        host_src,
                        host: route_key.as_deref().unwrap_or("").as_bytes(),
                        path: req.uri().path(),
                        query: req.uri().query().unwrap_or(""),
                        ae: req
                            .headers()
                            .get(http::header::ACCEPT_ENCODING)
                            .map(|v| v.as_bytes())
                            .unwrap_or(b""),
                        has_cookie: false,
                        cookie_vary: "",
                    },
                    vary,
                    &resp,
                    req_start,
                    policy_deadline,
                    inm_synth_ok,
                    served_precompressed_sibling,
                )
            {
                state
                    .metrics
                    .fast_memo_stores
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
        } else if memo_eligible_req {
            state
                .metrics
                .fast_memo_ineligible
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }
    if !state
        .client_throttle
        .allow_deferring_rejection(ctx.client_ip)
    {
        return bridge(state, FastBridge::Throttle); // over the per-IP rate: dispatch() renders the 429
    }
    if early_predicted {
        state.early_bridge.forfeit(early_bridge::Branch::Static);
    }
    Some(record_fast_serve(state, &ctx, proto, req, req_start, resp))
}

/// (`--fast-early-bridge`) Why a cookieless request can be bridged before the prefix, if it can:
/// the page cache cannot answer it (there is none, the host is foreign, or no entry can be
/// resident for the path) and the static branch is certain to decline (the cookied gates'
/// test). Reads no `.htaccess` chain. A path that may be cached returns at the filter probe,
/// so an on-core hit pays one hash and one atomic load for the check.
fn early_bridge_reason(
    state: &ServerState,
    ctx: &ReqCtx,
    orig_path: &str,
    host_foreign: bool,
) -> Option<FastBridge> {
    let why = early_cache_decline(state, &ctx.vhost_name, orig_path, host_foreign)?;
    let static_declines = host_foreign
        || suffix_routing::last_segment_is_script(state, ctx, orig_path)
        || (looks_like_route(orig_path)
            && matching_static_context(ctx, orig_path).is_none()
            && !docroot_target_may_exist(state, &ctx.vhost.doc_root, orig_path));
    static_declines.then_some(why)
}

fn early_cache_decline(
    state: &ServerState,
    vhost_name: &str,
    orig_path: &str,
    host_foreign: bool,
) -> Option<FastBridge> {
    match state.page_cache.as_ref() {
        None => Some(FastBridge::EarlyNoCache),
        Some(_) if host_foreign => Some(FastBridge::EarlyNoCache),
        Some(store) if !store.may_hold_path(lscache::vhost_id_hash(vhost_name), orig_path) => {
            Some(FastBridge::EarlyCacheAbsent)
        }
        Some(_) => None,
    }
}

/// Fast synchronous pre-check for `H3RequestEngine::execute`: H3 never runs
/// `monoio_lsapi` on-core (`lsapi_out` is always `None`), so an uncached `.php`
/// script or `POST` would otherwise run `probe_borrowed_h3_memo` + `fast_serve_uring`
/// on the single-threaded QUIC core only to decline and re-run the entire
/// `.htaccess` + rewrite pipeline on Tokio.
pub(crate) fn h3_should_early_bridge_script(
    state: &ServerState,
    listener: &str,
    req: &Request,
) -> bool {
    let path = req.uri().path();
    if path.starts_with("/__hj_cache_")
        || state.server.health_path.as_deref() == Some(path)
        || path.contains('%')
        || path.contains("/.")
        || path.contains("//")
    {
        return false;
    }
    let method = req.method();
    if method == http::Method::POST {
        state.metrics.fast_bridge.bump(FastBridge::Method);
        return true;
    }
    if method != http::Method::GET && method != http::Method::HEAD {
        return false;
    }
    if !matches!(
        state.early_bridge.mode(),
        early_bridge::Mode::Scripts | early_bridge::Mode::On
    ) {
        return false;
    }
    // Quick lexical tail filter: skip router/ACL work when the final path segment
    // has no extension at all (e.g. `/threads/123/` or `/`).
    if !path.rsplit('/').next().is_some_and(|seg| seg.contains('.')) {
        return false;
    }
    let route_key = req
        .headers()
        .get(http::header::HOST)
        .and_then(|v| v.to_str().ok())
        .or_else(|| req.uri().authority().map(|a| a.host()));
    let Some((vhost_name, vhost_cfg, _)) = state.router.resolve_ref_with_match(listener, route_key)
    else {
        return false;
    };
    if vhost_cfg.disabled || !suffix_routing::last_segment_is_script_vhost(state, vhost_cfg, path) {
        return false;
    }
    if req.headers().contains_key(http::header::COOKIE) {
        let Some(store) = state.page_cache.as_ref() else {
            state.metrics.fast_bridge.bump(FastBridge::CookiedScript);
            return true;
        };
        let cfg = store.config();
        let member = cookie_header_joined(req.headers()).is_some_and(|c| {
            has_member_session_cookie(&c, &cfg.private_session_cookie, &cfg.private_user_cookie)
        });
        if member {
            return false;
        }
    }
    if let Some(why) = early_cache_decline(state, vhost_name, path, false) {
        state.metrics.fast_bridge.bump(why);
        return true;
    }
    false
}

/// (#349) The vary-set a memo entry for this request must carry: the raw value
/// of every request header the chain's `SetEnvIf`/`RewriteCond` read, and a
/// UA-cond bitmap per User-Agent-reading ruleset (raw `User-Agent` when the
/// ruleset is not classify-eligible or classification is tuned off — the same
/// choice `run_rewrite` makes for its outcome key). `None` refuses the store:
/// an `%{ENV:}` name the rewrite classifier assumed constant-empty is actually
/// seeded on this request (mirrors `run_rewrite`'s `assumed_env_absent`).
fn page_memo_vary(
    request: &Request,
    headers: &http::HeaderMap,
    mut vary: Vec<fast_memo::VaryItem>,
) -> Option<Vec<fast_memo::VaryItem>> {
    if vary.len() > 16 {
        return None;
    }
    for value in headers.get_all(http::header::VARY) {
        for raw in value.as_bytes().split(|byte| *byte == b',') {
            let raw = raw.trim_ascii();
            if raw == b"*" {
                return None;
            }
            let name = http::HeaderName::from_bytes(raw).ok()?;
            if !vary.iter().any(|item| {
                matches!(item,
                fast_memo::VaryItem::Header { name: stored, .. } if stored == name)
            }) {
                vary.push(fast_memo::vary_header(request, name));
            }
            if vary.len() > 16 {
                return None;
            }
        }
    }
    Some(vary)
}

fn memo_vary_set(
    state: &ServerState,
    ctx: &ReqCtx,
    req: &Request,
    inline: Option<&Arc<hj_rewrite::RuleSet>>,
    chain: &[(PathBuf, Arc<Htaccess>)],
) -> Option<Vec<fast_memo::VaryItem>> {
    let seeded = |rs: &hj_rewrite::RuleSet| {
        rs.assumed_empty_env
            .iter()
            .any(|name| ctx.get_env(name).is_some())
    };
    if inline.is_some_and(|rs| seeded(rs)) || chain.iter().any(|(_, ht)| seeded(&ht.rules)) {
        return None;
    }
    let mut vary: Vec<fast_memo::VaryItem> = Vec::new();
    let push_header = |vary: &mut Vec<fast_memo::VaryItem>, name: &str| -> bool {
        let Ok(name) = http::HeaderName::from_bytes(name.as_bytes()) else {
            return false;
        };
        if !vary
            .iter()
            .any(|v| matches!(v, fast_memo::VaryItem::Header { name: n, .. } if *n == name))
        {
            vary.push(fast_memo::vary_header(req, name));
        }
        true
    };
    let push_rules = |vary: &mut Vec<fast_memo::VaryItem>,
                      rs: &hj_rewrite::RuleSet,
                      pin: fast_memo::UaRules|
     -> bool {
        for v in &rs.cache_key_vars {
            let ok = match v {
                hj_rewrite::CacheKeyVar::Origin => push_header(vary, "origin"),
                hj_rewrite::CacheKeyVar::Accept => push_header(vary, "accept"),
                hj_rewrite::CacheKeyVar::UserAgent => {
                    if state.rewrite_ua_classify && rs.ua_classify_eligible() {
                        let bits = state
                            .ua_classify
                            .get_or_compute(rs, &fast_memo::ua_for_classify(req));
                        let raw_ua = req
                            .headers()
                            .get(http::header::USER_AGENT)
                            .map(|v| bytes::Bytes::copy_from_slice(v.as_bytes()));
                        vary.push(fast_memo::VaryItem::UaClass {
                            rules: pin.clone(),
                            bits,
                            raw_ua,
                        });
                        true
                    } else {
                        push_header(vary, "user-agent")
                    }
                }
            };
            if !ok {
                return false;
            }
        }
        true
    };
    if let Some(rs) = inline
        && !push_rules(&mut vary, rs, fast_memo::UaRules::Inline(rs.clone()))
    {
        return None;
    }
    for (_, ht) in chain {
        for name in &ht.memo.vary_headers {
            if !push_header(&mut vary, name) {
                return None;
            }
        }
        if !push_rules(&mut vary, &ht.rules, fast_memo::UaRules::Chain(ht.clone())) {
            return None;
        }
    }
    Some(vary)
}

/// The request's Cookie header as ONE string for cache classification.
/// (security #267) Every Cookie line is joined with ", " — exactly how PHP/lsphp
/// reassembles multi-line Cookie headers; reading only the first line let a request
/// present as guest to the cache tier while PHP saw the logged-in cookie on a second
/// line (tier desync). (#319) The overwhelmingly common single-line case borrows the
/// header value instead of building a Vec + joined String. (#360) A line carrying a
/// non-ASCII byte is decoded lossily — the same view lsphp gets — never skipped:
/// skipping it presented the request as cookieless (public route, default vary)
/// while PHP still honored its `xf_*` crumbs.
pub(crate) fn cookie_header_joined(headers: &http::HeaderMap) -> Option<String> {
    let mut lines = headers
        .get_all(http::header::COOKIE)
        .iter()
        .map(hj_core::header_value_lossy);
    match (lines.next(), lines.next()) {
        (Some(first), None) => (!first.is_empty()).then(|| first.into_owned()),
        (None, _) => None,
        (Some(first), Some(second)) => {
            let mut joined = String::with_capacity(first.len() + second.len() + 16);
            // `; ` like coalesce_cookie_crumbs: every cookie parser splits on `;` (#671).
            joined.push_str(&first);
            joined.push_str("; ");
            joined.push_str(&second);
            for line in lines {
                joined.push_str("; ");
                joined.push_str(&line);
            }
            Some(joined)
        }
    }
}

/// The on-core STATIC branch's own bridges: a foreign host, a proxy rewrite,
/// a post-rewrite deny, a proxy `<context>`, or a path that resolves to a script handler
/// — the static handler must NEVER serve one (source disclosure). `&chain` lets an
/// `.htaccess` `SetHandler`/`AddHandler`/`AddType` force a non-PHP-suffixed file to
/// script here too, so the on-core static fast path never serves its source.
/// Synchronously validate and prepare an eligible unrewritten, bodyless
/// GET/HEAD PHP request for on-core `monoio::net::UnixStream` dispatch when
/// the page cache is disabled. Fails closed (`None`) to the full Tokio pipeline
/// on any non-default jail, auth, rewrite, proxy context, FastCGI route, or
/// slow-log condition.
struct ScriptTargetCacheEntry {
    state_ptr: usize,
    generation: u64,
    vhost_name: String,
    vhost_idx: usize,
    method: http::Method,
    orig_path: String,
    chain_weaks: Vec<std::sync::Weak<Htaccess>>,
    expires: std::time::Instant,
    script: Arc<LsapiScript>,
}

thread_local! {
    static SCRIPT_TARGET_CACHE: std::cell::RefCell<Vec<ScriptTargetCacheEntry>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

const SCRIPT_TARGET_CACHE_SLOTS: usize = 8;
const SCRIPT_TARGET_CACHE_TTL: std::time::Duration = std::time::Duration::from_secs(1);

fn probe_script_target_cache(
    state: &Arc<ServerState>,
    vhost_name: &str,
    method: &http::Method,
    orig_path: &str,
    chain: &[Arc<Htaccess>],
    req_start: std::time::Instant,
) -> Option<(Arc<LsapiScript>, usize)> {
    let state_ptr = std::ptr::from_ref(&**state) as usize;
    SCRIPT_TARGET_CACHE.with(|cell| {
        let cache = cell.borrow();
        cache.iter().find_map(|entry| {
            if entry.state_ptr == state_ptr
                && entry.generation == state.generation
                && req_start < entry.expires
                && entry.method == *method
                && entry.orig_path == orig_path
                && entry.vhost_name == vhost_name
                && entry.chain_weaks.len() == chain.len()
                && entry
                    .chain_weaks
                    .iter()
                    .zip(chain.iter())
                    .all(|(w, h)| w.as_ptr() == Arc::as_ptr(h) && w.strong_count() > 0)
            {
                Some((Arc::clone(&entry.script), entry.vhost_idx))
            } else {
                None
            }
        })
    })
}

#[allow(clippy::too_many_arguments)]
fn maybe_store_fast_script_route(
    state: &Arc<ServerState>,
    listener: &str,
    https: bool,
    trusted_proxy: bool,
    host_src: fast_memo::HostSource,
    host: &[u8],
    req: &Request,
    orig_path: &str,
    memo_chain_ok: bool,
    memo_inline: Option<&Arc<hj_rewrite::RuleSet>>,
    chain_with_dirs: &[(PathBuf, Arc<Htaccess>)],
    policy_deadline: std::time::Instant,
    prep: &PreparedFastLsapi,
) {
    if !memo_chain_ok
        || !matches!(*req.method(), http::Method::GET | http::Method::HEAD)
        || req.headers().contains_key(http::header::AUTHORIZATION)
    {
        return;
    }
    let Some(vary) = memo_vary_set(state, &prep.ctx, req, memo_inline, chain_with_dirs) else {
        return;
    };
    let expires = policy_deadline.min(prep.req_start + SCRIPT_TARGET_CACHE_TTL);
    if expires <= prep.req_start {
        return;
    }
    let raw_path = req.uri().path();
    let raw_query = req.uri().query().unwrap_or("");
    let key_hash = fast_script_route_hash(
        state.generation,
        https,
        trusted_proxy,
        listener,
        &prep.ctx.vhost_name,
        host_src,
        host,
        req.method(),
        raw_path,
        raw_query,
    );
    let extra_env: Arc<[(String, String)]> = prep
        .ctx
        .env
        .iter()
        .filter(|(k, _)| k != "HTTP_ACCEPT_ENCODING" && k != "HTTPS")
        .cloned()
        .collect();
    let has_cache_policy = vhost_has_cache_policy(state, &prep.ctx.vhost_name, &prep.ctx.vhost);
    let slot_idx = (key_hash as usize) & (FAST_SCRIPT_ROUTE_SLOTS - 1);
    let state_ptr = std::ptr::from_ref(&**state) as usize;
    FAST_SCRIPT_ROUTE_MEMO.with(|cell| {
        if let Some(slot) = cell.borrow_mut().get_mut(slot_idx) {
            *slot = Some(FastScriptRouteEntry {
                state_ptr,
                generation: state.generation,
                expires,
                key_hash,
                https,
                trusted_proxy,
                listener: listener.into(),
                vhost_name: Arc::from(prep.ctx.vhost_name.as_str()),
                vhost_cfg: Arc::clone(&prep.ctx.vhost),
                host_src,
                host: host.into(),
                method: req.method().clone(),
                raw_path: raw_path.into(),
                raw_query: raw_query.into(),
                orig_path: orig_path.into(),
                has_cache_policy,
                vary,
                extra_env,
                target: Arc::clone(&prep.target),
                chain: Arc::clone(&prep.chain),
                script: Arc::clone(&prep.script),
                vhost_idx: prep.vhost_idx,
            });
        }
    });
}

#[allow(clippy::too_many_arguments)]
fn prepare_fast_lsapi(
    state: &Arc<ServerState>,
    ctx: ReqCtx,
    req: &Request,
    proto: Proto,
    req_start: std::time::Instant,
    chain: Arc<[Arc<Htaccess>]>,
    orig_path: &str,
    orig_query: &str,
    orig_rel: &str,
    host_foreign: bool,
    proxy_rewrite: bool,
    local_rewrite: bool,
    rewrite_env_empty: bool,
    pre_split: Option<(PathBuf, String, String)>,
    pre_cached_script: Option<(Arc<LsapiScript>, usize)>,
) -> Option<PreparedFastLsapi> {
    // A GET/HEAD in front of a page cache belongs to dispatch (lookup, single flight,
    // store). A POST is never looked up or stored: what the store step does for its
    // response (purges, a login change) is handed back by `finish_fast_lsapi`. A
    // standards-mode vhost keeps every method on dispatch, except a POST to a path on
    // --ack-first-paths: it is never stored there either, and its purges are executed
    // by the acknowledged path or handed back like any other on-core response.
    let is_post = req.method() == http::Method::POST;
    // A visitor with a member session never takes the memo route: the session-end step of the
    // store runs on the request's cookie, which a resumed GET does not carry.
    let member_cookie = state.page_cache.as_ref().is_some_and(|store| {
        let cfg = store.config();
        req.headers()
            .get(http::header::COOKIE)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|c| {
                has_member_session_cookie(c, &cfg.private_session_cookie, &cfg.private_user_cookie)
            })
    });
    let ack_listed =
        is_post && ack_first::listed(req.uri().path(), req.uri().query().unwrap_or(""));
    let cache_in_front = state.page_cache.as_ref().is_some_and(|store| {
        (store.config().is_standards_vhost(&ctx.vhost_name)
            && !ack_listed
            && (is_post
                || !memo_script_get(state, &ctx.vhost_name, orig_path, orig_query, member_cookie)))
            || (!is_post
                && ctx
                    .vhost
                    .cache_policy
                    .as_ref()
                    .is_some_and(|p| p.enable_cache || p.enable_private)
                && !memo_script_get(state, &ctx.vhost_name, orig_path, orig_query, member_cookie))
    });
    let body_ok = if is_post {
        // Sized here; `Lsapi::encode_preread_post_begin_request` judges the rest.
        !req.headers().contains_key(http::header::TRANSFER_ENCODING)
            && matching_max_body_limit(&ctx, orig_path, u64::MAX).is_none()
    } else {
        hj_core::body::is_empty_incoming(req.body())
            && !req.headers().contains_key(http::header::CONTENT_LENGTH)
            && !req.headers().contains_key(http::header::TRANSFER_ENCODING)
    };
    if cache_in_front
        || !state.extensions.is_empty()
        || host_foreign
        || proxy_rewrite
        || local_rewrite
        || sub_filter_matches(&ctx, orig_path)
        || !body_ok
    {
        return None;
    }
    if !oncore_lsapi_enabled() {
        return None;
    }
    let registry = state.lsapi.as_ref()?;
    let target = registry.default_monoio_target()?;
    if ctx.vhost.isolation.is_some() || state.server.suexec.enable {
        let jail = resolve_vhost_jail(state, &ctx).ok()?;
        if jail.credentials.is_some() || jail.chroot.is_some() || !jail.namespaces.is_empty() {
            return None;
        }
    }
    if !suffix_routing::vhost_scripts_enabled(state, &ctx)
        || matching_proxy_context(&ctx, orig_path).is_some()
        || static_location_override(&ctx, orig_path).is_some()
    {
        return None;
    }
    if !state.client_throttle.would_allow(ctx.client_ip) {
        return None;
    }

    // 1-second thread-local cache of verified non-symlink script targets:
    // eliminates `scoped_auth::target_policy` (openat2+fstat+close), duplicate
    // `split_script_path`, `allowed_script_target`, and `php_directives` on
    // repeated hits to the same PHP endpoint within the same `.htaccess` chain. The query string
    // is not part of the resolved target (a rewrite that read it left `rewrite_env_empty` or
    // `local_rewrite` set for this request), so `/proxy.php?image=...` shares one entry.
    let cacheable = rewrite_env_empty && !req.headers().contains_key(http::header::AUTHORIZATION);
    let state_ptr = std::ptr::from_ref(&**state) as usize;
    if let Some((script, vhost_idx)) = pre_cached_script.or_else(|| {
        cacheable
            .then(|| {
                probe_script_target_cache(
                    state,
                    &ctx.vhost_name,
                    req.method(),
                    orig_path,
                    &chain,
                    req_start,
                )
            })
            .flatten()
    }) {
        let orig_path_override = (orig_path != req.uri().path()).then(|| orig_path.to_owned());
        return Some(PreparedFastLsapi {
            target,
            ctx,
            proto,
            req_start,
            chain,
            orig_path_override,
            vhost_idx,
            script,
        });
    }

    let policy = scoped_auth::target_policy(
        state,
        &ctx,
        ResourceRequest::new(req, orig_query),
        orig_path,
        &chain,
        rewrite_env_empty,
    );
    if policy.protected {
        return None;
    }
    let (script_abs, script_name, path_info) = match pre_split {
        Some(split) => split,
        None => {
            let index_files = effective_index_files(state, &ctx, &chain);
            split_script_path(state, &ctx, orig_path, index_files, &chain)?
        }
    };
    let configured_handler = configured_script_handler_for_script(&ctx, &script_abs);
    if configured_handler.is_some_and(script_handler_is_unusable) {
        return None;
    }
    if state.has_cgi_script_routes
        && configured_handler
            .and_then(script_handler_fastcgi_name)
            .is_some()
    {
        return None;
    }
    let pinned = if let Some(opened) = policy.script.as_ref()
        && opened.lexical == script_abs
        && let Some(target) = opened.target.as_ref()
        && !state.acl.deny_dir_match(target)
    {
        target.clone()
    } else {
        allowed_script_target(&state.acl, &script_abs)?
    };
    if script_through_withdrawn_symlink(&ctx, &chain, &script_abs, &pinned) {
        return None;
    }
    let mut script_rel_matches_orig = false;
    if let Ok(rel) = script_abs.strip_prefix(&ctx.vhost.doc_root) {
        let orig_rel_trimmed = orig_rel.trim_start_matches('/');
        if rel.as_os_str() == orig_rel_trimmed {
            script_rel_matches_orig = true;
        } else {
            let script_rel = format!("/{}", rel.to_string_lossy());
            if script_rel == orig_rel {
                script_rel_matches_orig = true;
            } else if access_denied(&chain, &script_rel, req.method().as_str(), &ctx)
                || access_deny_dir(&state.acl, &ctx.vhost.doc_root, &script_rel)
            {
                return None;
            }
        }
    }
    let script_basename = script_abs
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    let special_env: Vec<(SpecialEnvType, String, String)> =
        hj_rewrite::php_directives(&chain, &script_name, script_basename)
            .into_iter()
            .map(|d| {
                let ty = if d.admin {
                    SpecialEnvType::Admin
                } else {
                    SpecialEnvType::User
                };
                (ty, d.name, d.value)
            })
            .collect();
    // Only cache when `script_rel == orig_rel` (so per-request `access_denied` in
    // `fast_serve_inner` already evaluated the exact resolved script) or when the
    // chain is `memo.eligible` with no request-varying headers, preventing <Files>/
    // <Limit>/IP access bypasses (#1287).
    let access_cache_safe = script_rel_matches_orig
        || chain
            .iter()
            .all(|h| h.memo.eligible && h.memo.vary_headers.is_empty());
    let script = Arc::new(LsapiScript {
        script: pinned,
        script_name: Some(script_name),
        path_info: if path_info.is_empty() {
            None
        } else {
            Some(path_info)
        },
        special_env,
    });
    let vhost_idx = state.telemetry.vhost_idx(&ctx.vhost_name);
    if cacheable && policy.memo_ok && access_cache_safe {
        let expires = policy
            .deadline
            .map_or(req_start + SCRIPT_TARGET_CACHE_TTL, |d| {
                d.min(req_start + SCRIPT_TARGET_CACHE_TTL)
            });
        let chain_weaks: Vec<std::sync::Weak<Htaccess>> =
            chain.iter().map(Arc::downgrade).collect();
        SCRIPT_TARGET_CACHE.with(|cell| {
            let mut cache = cell.borrow_mut();
            if cache.len() >= SCRIPT_TARGET_CACHE_SLOTS {
                cache.remove(0);
            }
            cache.push(ScriptTargetCacheEntry {
                state_ptr,
                generation: state.generation,
                vhost_name: ctx.vhost_name.clone(),
                vhost_idx,
                method: req.method().clone(),
                orig_path: orig_path.to_owned(),
                chain_weaks,
                expires,
                script: Arc::clone(&script),
            });
        });
    }
    let orig_path_override = (orig_path != req.uri().path()).then(|| orig_path.to_owned());
    Some(PreparedFastLsapi {
        target,
        ctx,
        proto,
        req_start,
        chain,
        orig_path_override,
        vhost_idx,
        script,
    })
}

/// True when a page cache stands in front of this vhost's scripts (a cache policy, or
/// standards mode): a GET there is looked up and stored by dispatch.
fn vhost_has_cache_policy(
    state: &ServerState,
    vhost_name: &str,
    vhost: &hj_core::config::VHostConfig,
) -> bool {
    state.page_cache.as_ref().is_some_and(|store| {
        store.config().is_standards_vhost(vhost_name)
            || vhost
                .cache_policy
                .as_ref()
                .is_some_and(|p| p.enable_cache || p.enable_private)
    })
}

/// A GET to a script behind a cache policy that may still run on the serving core: dispatch
/// has seen the path answer without any cache opt-in (`script_memo`), and the page-cache
/// presence filter proves no entry for it is resident, so nothing is skipped that dispatch
/// would have served. A capsule vhost's `/index.php` never qualifies (its shell is stored). A
/// response the store step would act on is handed back by `finish_fast_lsapi`, judged by the
/// page cache's own classifier, so standards-mode vhosts qualify too.
fn memo_script_get(
    state: &ServerState,
    vhost_name: &str,
    orig_path: &str,
    orig_query: &str,
    member_cookie: bool,
) -> bool {
    let Some(store) = state.page_cache.as_ref() else {
        return false;
    };
    !member_cookie
        && crate::script_memo::allows(state.generation, vhost_name, orig_path, orig_query)
        && !store.may_hold_path(lscache::vhost_id_hash(vhost_name), orig_path)
        && !lscache::capsule_script_path(state, vhost_name, orig_path)
}

/// Kill switch for the on-core LSAPI path (env `HJ_ONCORE_LSAPI=0`, read once): every
/// PHP request then takes the pooled Tokio path.
fn oncore_lsapi_enabled() -> bool {
    static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ENABLED.get_or_init(|| !std::env::var("HJ_ONCORE_LSAPI").is_ok_and(|v| v == "0"))
}

/// PHP counters, backend timing and the slow log for a response read on-core.
/// `ttfb` is measured at `RespHeader` arrival so `lsapi_ttfb` stays distinct from
/// total `lsapi_dispatch` (`sent_at.elapsed()`).
fn record_oncore_lsapi(
    state: &Arc<ServerState>,
    ctx: &ReqCtx,
    req: &Request,
    resp: &Response,
    sent_at: std::time::Instant,
    acquire: std::time::Duration,
    ttfb: std::time::Duration,
) {
    state
        .telemetry
        .shard()
        .served_php
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let lsapi_elapsed = sent_at.elapsed();
    {
        let shard = state.telemetry.shard();
        shard.lsapi_dispatch.record(lsapi_elapsed);
        shard.lsapi_acquire.record(acquire);
        shard.lsapi_ttfb.record(ttfb);
    }
    if let Some(slow) = state.php_slow.as_ref() {
        let bytes = resp.body().content_length().unwrap_or(0);
        const HDR_X_XF_CACHE_STATUS: http::HeaderName =
            http::HeaderName::from_static("x-xf-cache-status");
        let xf_cache = resp
            .headers()
            .get(&HDR_X_XF_CACHE_STATUS)
            .and_then(|v| v.to_str().ok());
        slow.record(
            || {
                crate::phpslow::PreCapture::from_request(
                    req,
                    lscache::request_host(req, ctx),
                    ctx.request_id.to_string(),
                )
            },
            Some((acquire, ttfb)),
            lsapi_elapsed,
            resp.status().as_u16(),
            bytes,
            ctx.peer_ip.is_loopback(),
            "-",
            xf_cache,
        );
    }
}

fn script_memo_flip(
    state: &ServerState,
    prep: &PreparedFastLsapi,
    req: &Request,
    why: crate::script_memo::Flip,
) {
    // Only a plain GET judges a URL: a HEAD, a Range or a conditional request gets statuses (405,
    // 206, 304) that say nothing about what the URL answers to everyone else.
    let h = req.headers();
    let plain_get = *req.method() == http::Method::GET
        && !h.contains_key(http::header::RANGE)
        && !h.contains_key(http::header::IF_RANGE)
        && !h.contains_key(http::header::IF_NONE_MATCH)
        && !h.contains_key(http::header::IF_MODIFIED_SINCE)
        && !h.contains_key(http::header::IF_MATCH)
        && !h.contains_key(http::header::IF_UNMODIFIED_SINCE);
    if plain_get {
        let path = prep
            .orig_path_override
            .as_deref()
            .unwrap_or_else(|| req.uri().path());
        crate::script_memo::flip(
            state.generation,
            &prep.ctx.vhost_name,
            path,
            req.uri().query().unwrap_or(""),
            why,
        );
    }
}

/// A script GET learned as never opting in came back with something the store step acts on.
fn forget_script_memo(
    state: &ServerState,
    prep: &PreparedFastLsapi,
    req: &Request,
    resp: &Response,
) {
    use crate::script_memo::Flip;
    let why = if lscache::has_purge_header(resp.headers()) {
        Flip::Purge
    } else if lscache::has_control_header(resp.headers()) {
        Flip::Control
    } else if resp.headers().contains_key(http::header::SET_COOKIE) {
        Flip::Cookie
    } else if matches!(resp.status().as_u16(), 200 | 204) {
        Flip::Control
    } else {
        Flip::Status
    };
    script_memo_flip(state, prep, req, why);
}

/// Finalize an on-core LSAPI response. `Err` hands the response back untouched:
/// the script already ran for it, so the bridged dispatch finishes that response
/// instead of sending the request again. Every `Err` exit is therefore above the
/// first transform and the first counter.
const HANDBACK_REASONS: [&str; 10] = [
    "redirect",
    "client_error",
    "server_error",
    "other_status",
    "purge",
    "set_cookie",
    "cacheable",
    "throttle",
    "live",
    "login_cookie",
];
const HANDBACK_METHODS: [&str; 3] = ["get", "post", "other"];
/// On-core PHP responses finished by dispatch instead, by method and reason
/// (`httpjet_oncore_handback_total`).
static HANDBACKS: [std::sync::atomic::AtomicU64; 30] =
    [const { std::sync::atomic::AtomicU64::new(0) }; 30];

fn note_handback(method: &http::Method, reason: usize) {
    let m = match *method {
        http::Method::GET | http::Method::HEAD => 0,
        http::Method::POST => 1,
        _ => 2,
    };
    HANDBACKS[m * HANDBACK_REASONS.len() + reason]
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
}

/// Why an on-core response must be finished by dispatch: an index into [`HANDBACK_REASONS`].
fn handback_reason(state: &ServerState, status: StatusCode, headers: &http::HeaderMap) -> usize {
    match status.as_u16() {
        200 | 204 => {}
        300..=399 => return 0,
        400..=499 => return 1,
        500..=599 => return 2,
        _ => return 3,
    }
    if lscache::has_purge_header(headers) {
        4
    } else if lscache::response_changes_login(state, headers) {
        9
    } else if headers.contains_key(http::header::SET_COOKIE) {
        5
    } else {
        6
    }
}

/// Counter lines for `/metrics`.
pub(crate) fn render_handbacks(out: &mut String) {
    out.push_str("# HELP httpjet_oncore_handback_total On-core PHP responses handed to dispatch to finish, by method and reason.\n# TYPE httpjet_oncore_handback_total counter\n");
    for (mi, m) in HANDBACK_METHODS.iter().enumerate() {
        for (ri, r) in HANDBACK_REASONS.iter().enumerate() {
            let n = HANDBACKS[mi * HANDBACK_REASONS.len() + ri]
                .load(std::sync::atomic::Ordering::Relaxed);
            out.push_str(&format!(
                "httpjet_oncore_handback_total{{method=\"{m}\",reason=\"{r}\"}} {n}\n"
            ));
        }
    }
}

/// Which hand-back classes a POST answered on the core may finish there instead of in
/// dispatch: env `HJ_ONCORE_FINISH` as a bit mask, read once (default 1; 0 = none).
/// 1: a 200/204 that sets cookies other than the private tier's session and user cookies
/// (windowsforum's beacons: about a tenth of its requests were handed over for this alone).
/// 2: a redirect (3xx). Dispatch would only strip headers for these: a POST is never stored,
/// ErrorDocument does not apply below 400, and purges and login changes stay excluded.
fn oncore_finish_mask() -> u8 {
    static MASK: std::sync::OnceLock<u8> = std::sync::OnceLock::new();
    *MASK.get_or_init(|| {
        std::env::var("HJ_ONCORE_FINISH")
            .ok()
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or(1)
    })
}

fn oncore_finish_allowed(state: &ServerState, req: &Request, resp: &Response) -> bool {
    let mask = oncore_finish_mask();
    if mask == 0
        || *req.method() != http::Method::POST
        || lscache::has_purge_header(resp.headers())
        || lscache::has_control_header(resp.headers())
        || lscache::response_changes_login(state, resp.headers())
    {
        return false;
    }
    match resp.status().as_u16() {
        200 | 204 => mask & 1 != 0,
        300..=399 => {
            mask & 2 != 0
                && (mask & 1 != 0 || !resp.headers().contains_key(http::header::SET_COOKIE))
        }
        _ => false,
    }
}

fn finish_fast_lsapi(
    state: &Arc<ServerState>,
    mut prep: PreparedFastLsapi,
    req: &Request,
    mut resp: Response,
    sent_at: std::time::Instant,
    acquire: std::time::Duration,
    ttfb: std::time::Duration,
) -> Result<Response, Response> {
    // Only clean 200 OK responses without purge/cache-control headers finalize
    // on-core; any 3xx/4xx/5xx, purge header, or cacheable X-LiteSpeed-Cache-Control
    // response (when page cache is active) goes to dispatch() so page-cache
    // store, ErrorDocument, self-redirect, and purge handling run identically.
    // With a page cache, a response that sets a cookie goes to dispatch too: the store
    // step is where a login change ends the session's private pages.
    let get_with_cache = state.page_cache.is_some()
        && matches!(*req.method(), http::Method::GET | http::Method::HEAD);
    let needs_dispatch = if get_with_cache {
        lscache::oncore_get_needs_dispatch(state, &prep.ctx, resp.status(), resp.headers())
    } else {
        !matches!(resp.status(), StatusCode::OK | StatusCode::NO_CONTENT)
            || lscache::has_purge_header(resp.headers())
            || (state.page_cache.is_some()
                && (lscache::has_control_header(resp.headers())
                    || resp.headers().contains_key(http::header::SET_COOKIE)))
    };
    if needs_dispatch && !oncore_finish_allowed(state, req, &resp) {
        note_handback(
            req.method(),
            handback_reason(state, resp.status(), resp.headers()),
        );
        forget_script_memo(state, &prep, req, &resp);
        return Err(resp);
    }
    if !state
        .client_throttle
        .allow_deferring_rejection(prep.ctx.client_ip)
    {
        note_handback(req.method(), 7);
        return Err(resp);
    }
    if lscache::has_control_header(resp.headers()) {
        lscache::strip_static_control_headers(resp.headers_mut());
    }
    if *req.method() == http::Method::GET
        && vhost_has_cache_policy(state, &prep.ctx.vhost_name, &prep.ctx.vhost)
    {
        crate::script_memo::SERVED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
    record_oncore_lsapi(state, &prep.ctx, req, &resp, sent_at, acquire, ttfb);
    let finalize_sample = state
        .telemetry
        .sample_phase(crate::telemetry::PHASE_SAMPLE_RATE)
        .then(|| {
            let pre_dispatch = sent_at
                .saturating_duration_since(prep.req_start)
                .saturating_sub(acquire);
            state
                .telemetry
                .shard()
                .phase_oncore_pre_dispatch
                .record(pre_dispatch);
            std::time::Instant::now()
        });
    let orig_path = prep
        .orig_path_override
        .as_deref()
        .unwrap_or_else(|| req.uri().path());
    // Status is 2xx or 3xx, so ErrorDocument is a no-op; run header steps
    // synchronously without constructing an async `finalize_response` future.
    // Skip entirely when the directory chain has no `.htaccess` files.
    if !prep.chain.is_empty() {
        let orig_rel = rewrite_glue::rel_from_normalized(orig_path);
        let script_basename = prep.script.script.file_name().and_then(|s| s.to_str());
        response_util::apply_error_response_headers(
            &mut prep.ctx,
            &prep.chain,
            orig_rel,
            script_basename,
            orig_path,
            req.headers(),
            resp.status(),
            &mut resp,
        );
        // (#1311) `.htaccess` `Header set X-LiteSpeed-*` / `X-WF-Capsule*` directives
        // run inside `apply_error_response_headers` above: hand any purge to the
        // blocking pool and strip the control headers here.
        if lscache::has_control_header(resp.headers()) {
            script_memo_flip(state, &prep, req, crate::script_memo::Flip::Control);
            lscache::defer_purges(state, &prep.ctx.vhost_name, resp.headers_mut());
            lscache::settle_control_headers(state, &prep.ctx.vhost_name, resp.headers_mut());
        }
    }
    mark_auth_sensitive(
        req.headers().contains_key(http::header::AUTHORIZATION),
        &prep.ctx,
        &mut resp,
    );
    if req.method() == http::Method::HEAD {
        resp.extensions_mut().insert(hj_compress::HeadResponse);
    }
    // `prepare_fast_lsapi` already gated `extensions.is_empty()` and
    // `!sub_filter_matches`, and on-core `bridged == false` sets compression
    // slicing threshold to 0: run expires, sync compression, CDN label strip,
    // and Alt-Svc advertisement directly (#1288).
    state.expires_transform.apply(&prep.ctx, &mut resp);
    state.compress.transform_sync(&prep.ctx, &mut resp);
    DenyRedirectCdnTransform::apply(&prep.ctx, &mut resp);
    if prep.ctx.tls.is_some() && prep.ctx.protocol != Proto::Http3 {
        if let Some(alt) = state.alt_svc_for(prep.ctx.local_addr) {
            if !resp.headers().contains_key(http::header::ALT_SVC) {
                resp.headers_mut()
                    .insert(http::header::ALT_SVC, alt.clone());
            }
        }
    }
    if state.serve_config.bandwidth_limit > 0 || !prep.ctx.vhost.contexts.is_empty() {
        stamp_bandwidth(
            &prep.ctx,
            orig_path,
            state.serve_config.bandwidth_limit,
            &mut resp,
        );
    }
    // Stamp Date from `ctx.request_time` so `fast_local`'s `stamp_date` skips
    // an extra `SystemTime::now()` vDSO call on every PHP response.
    resp = hj_core::stamp_date_at(resp, prep.ctx.request_time);
    apply_request_id_header(state, &prep.ctx, &mut resp);
    if prep.proto == Proto::Http2 && !state.request_id_header {
        maybe_attach_lsapi_shared_headers(state.generation, &prep.script, &mut resp);
    }
    if let Some(t0) = finalize_sample {
        state
            .telemetry
            .shard()
            .phase_oncore_finalize
            .record(t0.elapsed());
    }
    Ok(record_served_response_with_vhost_idx(
        state,
        &prep.ctx,
        prep.proto,
        req,
        prep.req_start,
        prep.vhost_idx,
        resp,
    ))
}

#[allow(clippy::too_many_arguments)]
fn static_branch_bridge(
    state: &ServerState,
    ctx: &ReqCtx,
    chain: &[Arc<Htaccess>],
    path: &str,
    relative_path: &str,
    method: &str,
    host_foreign: bool,
    proxy_rewrite: bool,
    local_rewrite: bool,
    rewrite_env_empty: bool,
    split_out: Option<&mut Option<(PathBuf, String, String)>>,
) -> Option<FastBridge> {
    if host_foreign {
        return Some(FastBridge::HostForeign);
    }
    if proxy_rewrite {
        return Some(FastBridge::Rewritten);
    }
    if ((local_rewrite || !rewrite_env_empty) && access_denied(chain, path, method, ctx))
        || (local_rewrite && access_deny_dir(&state.acl, &ctx.vhost.doc_root, relative_path))
    {
        return Some(FastBridge::AccessDenied);
    }
    if matching_proxy_context(ctx, path).is_some() {
        return Some(FastBridge::ProxyContext);
    }
    if local_rewrite && suffix_routing::last_segment_is_script(state, ctx, path) {
        return Some(FastBridge::Script);
    }
    let index_files = effective_index_files(state, ctx, chain);
    let scripts_enabled = suffix_routing::vhost_scripts_enabled(state, ctx);
    let alternate_root = local_rewrite && static_location_override(ctx, path).is_some();
    if (!scripts_enabled || alternate_root)
        && suffix_routing::path_may_resolve_to_script(state, ctx, path, index_files, chain)
    {
        return Some(FastBridge::Script);
    }
    if local_rewrite
        && suffix_routing::path_may_resolve_to_precompressed_script(
            state,
            ctx,
            path,
            index_files,
            chain,
        )
    {
        return Some(FastBridge::Script);
    }
    if let Some(split) = split_script_path(state, ctx, path, index_files, chain) {
        if let Some(out) = split_out {
            *out = Some(split);
        }
        return Some(FastBridge::Script);
    }
    None
}

/// dispatch()'s post-rewrite gates (step 4) for the on-core cache-hit branch: the
/// post-rewrite `.htaccess` access decision (now seeing any `[E=]` env), `accessDenyDir`,
/// and the resolved-script re-deny (PATH_INFO / DirectoryIndex, `<Files>` scoped to the
/// file the request MAPS TO). `true` = dispatch() would 403 → the caller bridges so the
/// tokio path renders it instead of a stale hit. `opened` is a script the caller
/// already opened (the target policy's), reused when the split maps to it.
#[allow(clippy::too_many_arguments)]
fn fast_post_rewrite_bridges(
    state: &ServerState,
    ctx: &ReqCtx,
    chain: &[Arc<Htaccess>],
    cur_path: &str,
    cur_rel: &str,
    request: ResourceRequest<'_>,
    rewritten: bool,
    rewrite_env_empty: bool,
    opened: Option<&scoped_auth::OpenedScript>,
) -> bool {
    let method = request.method;
    if (rewritten || !rewrite_env_empty)
        && (access_denied(chain, cur_path, method, ctx)
            || access_deny_dir(&state.acl, &ctx.vhost.doc_root, cur_rel))
    {
        return true;
    }
    let index_files = effective_index_files(state, ctx, chain);
    if suffix_routing::path_may_resolve_to_precompressed_script(
        state,
        ctx,
        cur_path,
        index_files,
        chain,
    ) {
        return true;
    }
    let script_split = split_script_path(state, ctx, cur_path, index_files, chain);
    let alternate_static_root = static_location_override(ctx, cur_path).is_some();
    if script_split.is_none()
        && (!suffix_routing::vhost_scripts_enabled(state, ctx) || alternate_static_root)
        && suffix_routing::path_may_resolve_to_script(state, ctx, cur_path, index_files, chain)
    {
        return true;
    }
    // dispatch() authenticates a rewritten target's mapped resources; the auth-free
    // original chain says nothing about a symlinked or context-aliased target.
    if rewritten
        && script_split.is_none()
        && scoped_auth::target_has_auth(state, ctx, request, cur_path, chain).0
    {
        return true;
    }
    if let Some((script_abs, _, _)) = script_split {
        if unusable_script_handler_for_script(ctx, &script_abs).is_some() {
            return true;
        }
        let target = match opened.filter(|opened| opened.lexical == script_abs) {
            Some(opened) => opened
                .target
                .as_deref()
                .filter(|target| !state.acl.deny_dir_match(target))
                .map(Cow::Borrowed),
            None => allowed_script_target(&state.acl, &script_abs).map(Cow::Owned),
        };
        let Some(target) = target else {
            return true;
        };
        if script_through_withdrawn_symlink(ctx, chain, &script_abs, &target) {
            return true;
        }
        if rewritten
            && scoped_auth::resolved_target_has_auth(state, ctx, request, cur_path, &target)
        {
            return true;
        }
        if let Ok(rel) = script_abs.strip_prefix(&ctx.vhost.doc_root) {
            let script_rel = format!("/{}", rel.to_string_lossy());
            if script_rel != cur_rel
                && (access_denied(chain, &script_rel, method, ctx)
                    || access_deny_dir(&state.acl, &ctx.vhost.doc_root, &script_rel))
            {
                return true;
            }
        }
    }
    false
}

/// Mirror `handle()`'s served-request observability funnel on the on-core fast path so a
/// guest cache HIT / static serve is counted (`requests_total` + telemetry) and
/// access-logged like every other response — they were previously invisible to ops. The
/// callers resolve the real client IP into `ctx.client_ip` (XFF / CF-Connecting-IP for a
/// trusted+mTLS peer) before calling, so the fast path does not log the Cloudflare edge
/// IP for every guest.
#[allow(clippy::too_many_arguments)]
#[allow(clippy::too_many_arguments)]
fn record_fast_memo_serve(
    state: &Arc<ServerState>,
    vhost_name: &str,
    vhost_idx: usize,
    client_ip: IpAddr,
    peer_unix: bool,
    proto: Proto,
    req: &Request,
    req_start: std::time::Instant,
    date_sec: u64,
    mut resp: Response,
) -> Response {
    let log = state.access_logger_for(vhost_name);
    let req_id = if state.request_id_header || log.is_some() {
        let id = hj_core::reqid::next();
        if state.request_id_header
            && let Ok(v) = http::HeaderValue::from_str(&id.to_string())
        {
            resp.headers_mut().insert(X_REQUEST_ID, v);
        }
        id.as_u64()
    } else {
        0
    };
    record_fast_memo_fields(
        state,
        vhost_idx,
        client_ip,
        peer_unix,
        proto,
        req.method(),
        req.uri(),
        req.headers(),
        req_start,
        date_sec,
        req_id,
        log,
        resp.status().as_u16(),
        resp.body().content_length(),
    );
    resp
}

#[allow(clippy::too_many_arguments)]
fn record_fast_memo_fields(
    state: &ServerState,
    vhost_idx: usize,
    client_ip: IpAddr,
    peer_unix: bool,
    proto: Proto,
    method: &http::Method,
    uri: &http::Uri,
    headers: &http::HeaderMap,
    req_start: std::time::Instant,
    date_sec: u64,
    req_id: u64,
    log: Option<&Arc<hj_log::AccessLogger>>,
    status: u16,
    body_bytes: Option<u64>,
) {
    state
        .telemetry
        .record_request(proto, status, std::time::Duration::ZERO, vhost_idx);
    let Some(log) = log else {
        return;
    };
    if let Some(body_bytes) = body_bytes {
        record_fast_memo_log_only(
            log, client_ip, peer_unix, proto, method, uri, headers, req_start, date_sec, req_id,
            status, body_bytes,
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn record_fast_memo_log_only(
    log: &Arc<hj_log::AccessLogger>,
    client_ip: IpAddr,
    peer_unix: bool,
    proto: Proto,
    method: &http::Method,
    uri: &http::Uri,
    headers: &http::HeaderMap,
    now: std::time::Instant,
    date_sec: u64,
    req_id: u64,
    status: u16,
    body_bytes: u64,
) {
    let mask = log.format().header_mask();
    let header = |name| headers.get(name).map(http::HeaderValue::as_bytes);
    let referer = if (mask & 1) != 0 {
        header(http::header::REFERER)
    } else {
        None
    };
    let user_agent = if (mask & 2) != 0 {
        header(http::header::USER_AGENT)
    } else {
        None
    };
    let host = if (mask & 4) != 0 {
        header(http::header::HOST)
    } else {
        None
    };
    let ts = std::time::UNIX_EPOCH + std::time::Duration::from_secs(date_sec);
    chunk_access_line_at(log, now, |buf, format| {
        hj_log::render_access_line_with_host_reqid_u64_into(
            buf,
            format,
            client_ip,
            ts,
            method.as_str(),
            uri.path(),
            uri.query(),
            proto.as_str(),
            status,
            body_bytes,
            referer,
            user_agent,
            host,
            None,
            req_id,
            peer_unix,
        );
    });
}

/// Thread-local 16-slot direct-mapped cache of finalized, hop-by-hop-stripped
/// `Arc<HeaderMap>` values for on-core HTTP/2 page-cache hits (`PC_zstd`, `PC_gzip`,
/// etc.). Sharing the same `Arc<HeaderMap>` pointer across hits within the same second
/// lets `hj-h2::server::send::begin_ready_response` take its 1-`memcpy` HPACK + 103
/// Early Hints wire-replay path instead of re-scanning `Link` headers and re-encoding
/// ~25–40 headers per response.
#[derive(Clone, Copy, PartialEq, Eq)]
struct PageHitSharedCacheKey {
    generation: u64,
    entry_ptr: usize,
    age_sec: u64,
    date_bytes: [u8; 29],
    ce_tag: u8,
    body_len: usize,
    headers_len: usize,
}

struct PageHitSharedCacheEntry {
    key: PageHitSharedCacheKey,
    headers: Arc<http::HeaderMap>,
}

thread_local! {
    static PAGE_HIT_SHARED_HEADERS: std::cell::RefCell<[Option<PageHitSharedCacheEntry>; 16]> =
        const { std::cell::RefCell::new([const { None }; 16]) };
}

fn promote_page_hit_shared_headers(generation: u64, resp: &mut Response) {
    let Some(meta) = resp.extensions_mut().remove::<lscache::PageHitSharedKey>() else {
        return;
    };
    if resp.headers().contains_key(http::header::SET_COOKIE) {
        return;
    }
    let Some(date_raw) = resp
        .headers()
        .get(http::header::DATE)
        .map(http::HeaderValue::as_bytes)
    else {
        return;
    };
    let Ok(date_bytes) = <[u8; 29]>::try_from(date_raw) else {
        return;
    };
    let ce_tag = match resp
        .headers()
        .get(http::header::CONTENT_ENCODING)
        .map(http::HeaderValue::as_bytes)
    {
        None => 0,
        Some(b"zstd") => 1,
        Some(b"br") => 2,
        Some(b"gzip") => 3,
        Some(_) => return,
    };
    let body_len = match resp.body() {
        Body::Empty => 0,
        Body::Full(b) => b.len(),
        _ => return,
    };
    let key = PageHitSharedCacheKey {
        generation,
        entry_ptr: meta.entry_ptr,
        age_sec: meta.age_sec,
        date_bytes,
        ce_tag,
        body_len,
        headers_len: resp.headers().len(),
    };
    let slot_idx = ((meta.entry_ptr >> 6) ^ (ce_tag as usize)) & 15;
    let shared = PAGE_HIT_SHARED_HEADERS.with(|cell| {
        let mut cache = cell.borrow_mut();
        if let Some(Some(hit)) = cache.get(slot_idx)
            && hit.key == key
        {
            let _ = std::mem::take(resp.headers_mut());
            return Arc::clone(&hit.headers);
        }
        let mut owned = std::mem::take(resp.headers_mut());
        hj_core::strip_hop_by_hop_response(&mut owned);
        let arc = Arc::new(owned);
        if let Some(slot) = cache.get_mut(slot_idx) {
            *slot = Some(PageHitSharedCacheEntry {
                key,
                headers: Arc::clone(&arc),
            });
        }
        arc
    });
    resp.extensions_mut().insert(hj_core::SharedHeaders(shared));
}

struct LsapiSharedCacheEntry {
    generation: u64,
    script_ptr: usize,
    fingerprint: u64,
    headers: Arc<http::HeaderMap>,
}

thread_local! {
    static LSAPI_SHARED_HEADERS: std::cell::RefCell<[Option<LsapiSharedCacheEntry>; 16]> =
        const { std::cell::RefCell::new([const { None }; 16]) };
}

fn header_maps_exact_eq(a: &http::HeaderMap, b: &http::HeaderMap) -> bool {
    a.len() == b.len()
        && a.iter()
            .zip(b.iter())
            .all(|((na, va), (nb, vb))| na == nb && va.as_bytes() == vb.as_bytes())
}

/// Promote deterministic 200 OK H2 PHP responses (without `Set-Cookie`) into a
/// 16-slot thread-local `SharedHeaders` cache verified by exact byte-for-byte
/// `HeaderMap` equality so `hj-h2` replays the pre-encoded HPACK wire block
/// within each 1-second `Date` tick without re-running Huffman HPACK encoding.
fn maybe_attach_lsapi_shared_headers(
    generation: u64,
    script: &Arc<hj_lsapi::LsapiScript>,
    resp: &mut Response,
) {
    if resp.status() != StatusCode::OK
        || !matches!(resp.body(), Body::Empty | Body::Full(_))
        || resp.headers().len() > 32
        || resp.headers().contains_key(http::header::SET_COOKIE)
        || !resp.extensions().is_empty()
    {
        return;
    }
    use std::hash::{Hash, Hasher};
    let script_ptr = Arc::as_ptr(script) as usize;
    let mut hasher = rustc_hash::FxHasher::default();
    generation.hash(&mut hasher);
    script_ptr.hash(&mut hasher);
    resp.headers().len().hash(&mut hasher);
    for (name, val) in resp.headers() {
        name.as_str().hash(&mut hasher);
        val.as_bytes().hash(&mut hasher);
    }
    let fingerprint = hasher.finish();
    let slot_idx = (fingerprint as usize) & 15;
    let shared = LSAPI_SHARED_HEADERS.with(|cell| {
        let mut cache = cell.borrow_mut();
        if let Some(Some(hit)) = cache.get(slot_idx)
            && hit.generation == generation
            && hit.script_ptr == script_ptr
            && hit.fingerprint == fingerprint
            && header_maps_exact_eq(&hit.headers, resp.headers())
        {
            resp.headers_mut().clear();
            return Some(Arc::clone(&hit.headers));
        }
        let mut candidate = resp.headers().clone();
        hj_core::strip_hop_by_hop_response(&mut candidate);
        if candidate.len() != resp.headers().len() {
            // Hop-by-hop fields needed stripping; leave on ordinary path.
            return None;
        }
        let arc = Arc::new(std::mem::take(resp.headers_mut()));
        if let Some(slot) = cache.get_mut(slot_idx) {
            *slot = Some(LsapiSharedCacheEntry {
                generation,
                script_ptr,
                fingerprint,
                headers: Arc::clone(&arc),
            });
        }
        Some(arc)
    });
    if let Some(shared) = shared {
        resp.extensions_mut().insert(hj_core::SharedHeaders(shared));
    }
}

fn record_fast_serve(
    state: &Arc<ServerState>,
    ctx: &ReqCtx,
    proto: Proto,
    req: &Request,
    req_start: std::time::Instant,
    mut resp: Response,
) -> Response {
    apply_request_id_header(state, ctx, &mut resp);
    record_served_response(state, ctx, proto, req, req_start, resp)
}

fn record_served_response(
    state: &Arc<ServerState>,
    ctx: &ReqCtx,
    proto: Proto,
    req: &Request,
    req_start: std::time::Instant,
    resp: Response,
) -> Response {
    let vhost_idx = state.telemetry.vhost_idx(&ctx.vhost_name);
    record_served_response_with_vhost_idx(state, ctx, proto, req, req_start, vhost_idx, resp)
}

fn record_served_response_with_vhost_idx(
    state: &Arc<ServerState>,
    ctx: &ReqCtx,
    proto: Proto,
    req: &Request,
    req_start: std::time::Instant,
    vhost_idx: usize,
    resp: Response,
) -> Response {
    let status = resp.status().as_u16();
    let now = std::time::Instant::now();
    state.telemetry.record_request(
        proto,
        status,
        now.saturating_duration_since(req_start),
        vhost_idx,
    );
    let Some(log) = state.access_logger_for(&ctx.vhost_name) else {
        return resp;
    };
    // (#349) Common fast-path case (known body length): render the line on-core
    // from borrowed request data into this thread's chunk — no per-line Strings,
    // no per-line channel send. The chunk path measured ~11% throughput hidden
    // in per-request logging.
    {
        if let Some(body_bytes) = resp
            .body()
            .content_length()
            .filter(|len| !logs_at_completion(*len))
        {
            let mask = log.format().header_mask();
            let header = |name| req.headers().get(name).map(http::HeaderValue::as_bytes);
            let referer = if (mask & 1) != 0 {
                header(http::header::REFERER)
            } else {
                None
            };
            let user_agent = if (mask & 2) != 0 {
                header(http::header::USER_AGENT)
            } else {
                None
            };
            let host = if (mask & 4) != 0 {
                header(http::header::HOST)
            } else {
                None
            };
            chunk_access_line_at(log, now, |buf, format| {
                hj_log::render_access_line_with_host_reqid_u64_into(
                    buf,
                    format,
                    ctx.client_ip,
                    ctx.request_time,
                    req.method().as_str(),
                    req.uri().path(),
                    req.uri().query(),
                    proto.as_str(),
                    status,
                    body_bytes,
                    referer,
                    user_agent,
                    host,
                    ctx.get_env(hj_lsapi::cgi::AUTH_USER_ENV),
                    ctx.request_id.as_u64(),
                    ctx.peer_unix,
                );
            });
            return resp;
        }
    }
    // (#283) fast_serve already resolved the real client IP into ctx; re-resolving
    // here repeated the trusted-peer scan (incl. per-XFF-entry CIDR checks) for the
    // log record only.
    let client_ip = ctx.client_ip;
    let log_uri = req
        .uri()
        .path_and_query()
        .map_or("/", http::uri::PathAndQuery::as_str)
        .to_owned();
    let record = hj_log::AccessRecord {
        client_ip,
        ts: ctx.request_time,
        method: method_static(req.method()),
        uri: log_uri,
        protocol: proto.as_str(),
        status,
        bytes: 0,
        referer: header_bytes(req, http::header::REFERER),
        user_agent: header_bytes(req, http::header::USER_AGENT),
        host: header_bytes(req, http::header::HOST),
        remote_user: log_remote_user(ctx),
        request_id: Some(ctx.request_id.to_string()),
        peer_unix: ctx.peer_unix,
    };
    // LSWS `logHeaders` selects the Referer / User-Agent / Host fields of this line
    // (the vhost logger's format), never a dump of the request headers (#825).
    log_access(log, resp, record, None)
}

/// Count, time and access-log a response produced before vhost resolution (no vhost
/// matched, a mapped-but-unloaded vhost, the loopback purge/ready endpoints) on the
/// UNIFIED log, like the mTLS-bounce path (#916). OLS logs no-vhost requests to the
/// server access log. `peer_ip` is logged because trust has not been resolved yet; a
/// fresh request id keeps the line joinable. The response itself is unchanged.
fn record_unrouted(
    state: &Arc<ServerState>,
    proto: Proto,
    peer_ip: IpAddr,
    peer_unix: bool,
    req: &Request,
    req_start: std::time::Instant,
    mut resp: Response,
) -> Response {
    state.telemetry.record_request(
        proto,
        resp.status().as_u16(),
        req_start.elapsed(),
        state.telemetry.vhost_idx(""),
    );
    if let Some(log) = &state.access_log {
        let log_uri = match req.uri().query() {
            Some(q) => format!("{}?{}", req.uri().path(), q),
            None => req.uri().path().to_string(),
        };
        let record = hj_log::AccessRecord {
            client_ip: peer_ip,
            ts: std::time::SystemTime::now(),
            method: method_static(req.method()),
            uri: log_uri,
            protocol: proto.as_str(),
            status: resp.status().as_u16(),
            bytes: 0, // filled with the REAL bytes by log_access
            referer: header_bytes(req, http::header::REFERER),
            user_agent: header_bytes(req, http::header::USER_AGENT),
            host: header_bytes(req, http::header::HOST),
            remote_user: None,
            request_id: Some(hj_core::reqid::next().to_string()),
            peer_unix,
        };
        resp = log_access(log, resp, record, None);
    }
    resp
}

/// Turn a static `Body::File` response into an in-memory `Body::Full` on the calling
/// (monoio) core. Files too large for the static cache, ranged `File` bodies, a cache
/// size-mismatch, or any `Stream` return `None` so the caller bridges them.
/// `Full`/`Empty` pass through.
fn buffer_static_file(
    state: &Arc<ServerState>,
    vhost_id: u32,
    mut resp: Response,
    read_mode: StaticReadMode,
) -> Option<Response> {
    let (len, cached) = match resp.body() {
        Body::Full(_) | Body::Empty => return Some(resp),
        Body::File(f) if f.range.is_none() => (f.len, f.cached.clone()),
        _ => return None,
    };
    if len > state.static_cache.config().max_static_obj_bytes {
        return None; // larger than the static cache → bridge (streams from disk on tokio)
    }
    if let Some(bytes) = cached {
        if bytes.len() as u64 == len {
            *resp.body_mut() = Body::Full(bytes);
            return Some(resp);
        }
        return None;
    }
    let selected = match resp.body() {
        Body::File(f) => f,
        _ => return Some(resp),
    };
    match static_cached_bytes(
        &state.static_cache,
        vhost_id,
        selected,
        resp.headers(),
        read_mode,
    ) {
        Some(bytes) => {
            *resp.body_mut() = Body::Full(bytes);
            Some(resp)
        }
        None => None,
    }
}

#[allow(clippy::too_many_arguments)]
/// Rewrite a request URI carrying a **trailing empty query** ("/x?") to the query-less form
/// ("/x"), preserving scheme + authority; returns `None` (leave the URI untouched) for a URI
/// with no query or a non-empty query.
///
/// A bare "?" is RFC-3986-equivalent to no query, and the page-cache key already collapses it
/// (`normalize_query` returns "" for an empty query — same as OpenLiteSpeed's `if (len > 0)`
/// cache-key drop in `cache.cpp`). Left intact, a bare "?" reaches the backend, which
/// 301-canonicalizes to the query-less URL; the self-redirect guard then (correctly) refuses
/// to cache that loop and burns a re-render — the bulk of the "backend self-redirect
/// persisted" churn (Amazonbot's bare-"?" thread crawl). Dropping it before dispatch lets the
/// backend render the canonical page (200) directly, so it caches with no redirect.
fn strip_empty_query(uri: &http::Uri) -> Option<http::Uri> {
    if uri.query() != Some("") {
        return None;
    }
    let path = uri.path().to_owned();
    let mut parts = uri.clone().into_parts();
    parts.path_and_query = Some(http::uri::PathAndQuery::try_from(path.as_str()).ok()?);
    http::Uri::from_parts(parts).ok()
}

/// Apply compile-time response extensions before the host-owned transforms.
///
/// This ordering gives extensions the terminal/cache response before compression,
/// while keeping cache-safety, compression and transport headers under httpjet's
/// final control. Every full and on-core response funnel calls this helper.
async fn apply_response_transforms(
    state: &ServerState,
    ctx: &ReqCtx,
    resp: &mut Response,
    bridged: bool,
) {
    if matches!(resp.body(), Body::Stream(_))
        && resp
            .extensions()
            .get::<hj_core::websocket::TunnelResponse>()
            .is_some()
    {
        return;
    }
    // The distributed binary ships an empty compile-time registry. Avoid
    // constructing and polling its no-op async dispatcher on every response.
    if !state.extensions.is_empty() {
        state.extensions.run_response_transforms(ctx, resp).await;
    }
    if resp
        .extensions()
        .get::<hj_core::grpc::GrpcResponse>()
        .is_some()
    {
        resp.headers_mut().insert(
            http::header::CACHE_CONTROL,
            http::HeaderValue::from_static("no-store, no-transform"),
        );
        resp.headers_mut().remove("cloudflare-cdn-cache-control");
        resp.headers_mut().remove("cdn-cache-control");
        resp.headers_mut().remove(http::header::EXPIRES);
        return;
    }
    // 1. Cache small static files in RAM (sync).
    maybe_cache_static(
        &state.static_cache,
        crate::lscache::vhost_id_hash(&ctx.vhost_name),
        resp,
    );
    // 2. Apply Expires / Cache-Control rules (sync; short-circuits on existing CC/Expires).
    state.expires_transform.apply(ctx, resp);
    // 3. (Tier 2) sub_filter runs BEFORE compress; only async when a plan is stamped.
    if resp.extensions().get::<SubFilterPlan>().is_some() {
        SubFilterTransform.transform(ctx, resp).await;
    }
    // 4. Response compression (sync, or sliced async when above buffered_work threshold).
    let threshold = if bridged {
        state.buffered_work.threshold()
    } else {
        0
    };
    if threshold > 0 {
        let bytes = match resp.body() {
            Body::Full(bytes) => bytes.len() as u64,
            Body::File(file) => file.cached.as_ref().map_or(0, |bytes| bytes.len() as u64),
            _ => 0,
        };
        if bytes >= threshold && !hj_compress::no_gzip(ctx) {
            let accept = if state.compress.cf_send_zstd() && ctx.trusted_proxy {
                "zstd"
            } else {
                ctx.get_env(hj_compress::ACCEPT_ENCODING_ENV)
                    .or_else(|| ctx.get_env("accept-encoding"))
                    .unwrap_or("")
            };
            if state.compress.should_compress(resp, accept).is_some() {
                state.buffered_work.record_encode(bytes);
                state.compress.transform_in_slices(ctx, resp).await;
            } else {
                state.compress.transform_sync(ctx, resp);
            }
        } else {
            state.compress.transform_sync(ctx, resp);
        }
    } else {
        state.compress.transform_sync(ctx, resp);
    }
    // 5. Deny CDN caching on same-host origin redirects and strip internal label (sync).
    DenyRedirectCdnTransform::apply(ctx, resp);
    // 6. Advertise HTTP/3 via Alt-Svc on TLS H1/H2 responses (sync).
    if ctx.tls.is_some() && ctx.protocol != Proto::Http3 {
        if let Some(alt) = state.alt_svc_for(ctx.local_addr) {
            if !resp.headers().contains_key(http::header::ALT_SVC) {
                resp.headers_mut()
                    .insert(http::header::ALT_SVC, alt.clone());
            }
        }
    }
}

/// Default-build entry point: return the pipeline future directly so every
/// request does not pay for a redundant outer async state machine. The OTel
/// build keeps its wrapper below because it may need to establish trace context
/// around that future.
#[cfg(not(feature = "otel"))]
#[allow(clippy::too_many_arguments)]
pub fn handle<'a>(
    state: Arc<ServerState>,
    listener: &'a str,
    peer_ip: IpAddr,
    local_addr: std::net::SocketAddr,
    peer_port: u16,
    is_tls: bool,
    peer_unix: bool,
    client_auth_requested: bool,
    tls: Option<hj_core::TlsParams>,
    proto: Proto,
    sni: Option<&'a str>,
    req: Request,
) -> impl std::future::Future<Output = Response> + 'a {
    handle_inner(
        state,
        listener,
        peer_ip,
        local_addr,
        peer_port,
        is_tls,
        peer_unix,
        client_auth_requested,
        tls,
        proto,
        sni,
        req,
    )
}

#[cfg(feature = "otel")]
#[allow(clippy::too_many_arguments)]
pub async fn handle(
    state: Arc<ServerState>,
    listener: &str,
    peer_ip: IpAddr,
    local_addr: std::net::SocketAddr,
    peer_port: u16,
    is_tls: bool,
    peer_unix: bool,
    client_auth_requested: bool,
    tls: Option<hj_core::TlsParams>,
    proto: Proto,
    sni: Option<&str>,
    req: Request,
) -> Response {
    if crate::otel::enabled() {
        let mut req = req;
        let transport = req
            .extensions_mut()
            .remove::<crate::otel::TransportContext>();
        // PROXY protocol replaces peer_ip with an asserted address. Until the
        // original transport peer is carried separately, never trust it here.
        let direct_tcp = !peer_unix
            && state
                .server
                .listeners
                .iter()
                .find(|configured| configured.name == listener)
                .is_some_and(|configured| !configured.proxy_protocol);
        let parent = crate::otel::inbound_parent(req.headers_mut(), peer_ip, direct_tcp);
        let future = handle_inner(
            state,
            listener,
            peer_ip,
            local_addr,
            peer_port,
            is_tls,
            peer_unix,
            client_auth_requested,
            tls,
            proto,
            sni,
            req,
        );
        return match transport {
            Some(context) => crate::otel::in_context(context.0, future).await,
            None if proto == Proto::Http3 => {
                crate::otel::request_with_completion(parent, future).await
            }
            None => crate::otel::request_with_parent(parent, future).await,
        };
    }
    handle_inner(
        state,
        listener,
        peer_ip,
        local_addr,
        peer_port,
        is_tls,
        peer_unix,
        client_auth_requested,
        tls,
        proto,
        sni,
        req,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
#[cold]
fn esi_subrequest<'a>(
    state: Arc<ServerState>,
    listener: &'a str,
    peer_ip: IpAddr,
    local_addr: std::net::SocketAddr,
    peer_port: u16,
    is_tls: bool,
    peer_unix: bool,
    client_auth_requested: bool,
    tls: Option<hj_core::TlsParams>,
    proto: Proto,
    sni: Option<&'a str>,
    req: Request,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Response> + Send + 'a>> {
    Box::pin(handle_inner(
        state,
        listener,
        peer_ip,
        local_addr,
        peer_port,
        is_tls,
        peer_unix,
        client_auth_requested,
        tls,
        proto,
        sni,
        req,
    ))
}

async fn handle_inner(
    state: Arc<ServerState>,
    listener: &str,
    peer_ip: IpAddr,
    local_addr: std::net::SocketAddr,
    peer_port: u16,
    is_tls: bool,
    peer_unix: bool,
    client_auth_requested: bool,
    tls: Option<hj_core::TlsParams>,
    proto: Proto,
    sni: Option<&str>,
    mut req: Request,
) -> Response {
    let proto = effective_proto(proto, &req);
    // (OPS2) Count this request as in-flight for the duration of handle().
    let _req_guard = RequestGuard::new(&state.metrics.active_requests);
    // (telemetry) Total wall time, recorded at the single response funnel below.
    let req_start = std::time::Instant::now();

    if let Some(health_resp) = native_mw::check_health_endpoint(&state, &req) {
        return record_unrouted(
            &state,
            proto,
            peer_ip,
            peer_unix,
            &req,
            req_start,
            health_resp,
        );
    }

    #[cfg(feature = "acme")]
    if let Some(mut response) = state
        .acme
        .as_ref()
        .and_then(|acme| acme.response(listener, &req, is_tls))
    {
        state.telemetry.record_request(
            proto,
            response.status().as_u16(),
            req_start.elapsed(),
            state.telemetry.vhost_idx(""),
        );
        if let Some(log) = &state.access_log {
            let record = hj_log::AccessRecord {
                client_ip: peer_ip,
                ts: std::time::SystemTime::now(),
                method: method_static(req.method()),
                uri: "/.well-known/acme-challenge/[redacted]".into(),
                protocol: proto.as_str(),
                status: response.status().as_u16(),
                bytes: 0,
                referer: None,
                user_agent: None,
                host: header_bytes(&req, http::header::HOST),
                remote_user: None,
                request_id: Some(hj_core::reqid::next().to_string()),
                peer_unix,
            };
            response = log_access(log, response, record, None);
        }
        return response;
    }

    let has_authorization = req.headers().contains_key(http::header::AUTHORIZATION);
    // Normalize a trailing empty query ("/x?" -> "/x") before anything reads the URI. See
    // strip_empty_query for the rationale (it prevents the backend-canonicalization redirect
    // that the self-redirect guard would otherwise burn a re-render on and refuse to cache).
    if let Some(uri) = strip_empty_query(req.uri()) {
        *req.uri_mut() = uri;
    }

    // Page-cache purge and readiness endpoints, intercepted on the EXISTING listener
    // (no extra port): reserved paths gated on a loopback raw peer IP, checked
    // before vhost routing / the mTLS gate. For all normal traffic this is a
    // single path comparison; anything not from loopback (incl. CF-sourced
    // probes) falls through to normal handling.
    if let Some(pp) = state.purge.as_ref() {
        let resp = match pp.handle_inbound(&req, peer_ip, &state) {
            Some(crate::purge::Inbound::Respond(resp)) => Some(resp),
            Some(crate::purge::Inbound::Purge(purge)) => {
                Some(crate::purge::apply(purge, &state).await)
            }
            None => None,
        };
        if let Some(resp) = resp {
            return record_unrouted(&state, proto, peer_ip, peer_unix, &req, req_start, resp);
        }
    }

    let route_key = request_route_key(&req, sni);

    let (resolved, route_kind) = match state
        .router
        .resolve_with_match(listener, route_key.as_deref())
    {
        Some(r) => r,
        None => {
            // A host that resolves to a real vhost whose per-vhost config file failed to load is an
            // operator misconfiguration, not a missing host — surface a loud 503 (not a silent 404
            // that's easy to misattribute to "no such host"). check --strict + the SIGHUP guard
            // should keep this from ever reaching prod, but if it does it must be diagnosable.
            if state
                .router
                .host_known_but_unloaded(listener, route_key.as_deref())
            {
                tracing::error!(
                    host = route_key.as_deref().unwrap_or("<none>"),
                    listener,
                    "vhost is mapped but its config file did not load — serving 503 (misconfigured), not 404"
                );
                let resp = error_page(StatusCode::SERVICE_UNAVAILABLE);
                return record_unrouted(&state, proto, peer_ip, peer_unix, &req, req_start, resp);
            }
            let resp = error_page(StatusCode::NOT_FOUND);
            return record_unrouted(&state, proto, peer_ip, peer_unix, &req, req_start, resp);
        }
    };

    // ---- mTLS trust-boundary enforcement (#2) ----------------------------
    // The production origin only trusts traffic that arrived through Cloudflare,
    // which presents a client cert to the `clientVerify>=2` :443 listener
    // (fail-closed at the TLS handshake). The SAME vhosts are also mapped on the
    // plain :80 listener, where no client cert is presented and `is_tls=false`.
    // Without a gate here, a direct connection to the origin's port 80 would reach
    // the DB-backed PHP apps / proxy backends with the mTLS check simply never on
    // the code path. So: if this request is NOT on TLS and its resolved vhost is
    // one that a secure listener requires a client cert for, force it to HTTPS
    // BEFORE the rewrite engine / access checks / handlers run (so the
    // unauthenticated backend is never touched).
    //
    // Exemptions (peers already inside the trust boundary, mirroring the :443
    // app-layer client-cert exemption in `hj-tls`): loopback peers
    // (`is_trusted_internal_peer`) reach plaintext :80 directly — on-box and
    // internal callers (health checks, services that hit the vhost
    // over `/etc/hosts`→127.0.0.1) must not be bounced to HTTPS. The other
    // plaintext exception is the ACME http-01 challenge (handled in
    // `mtls_https_redirect_target`), which must stay reachable for cert issuance.
    // Effective request scheme. The CDN→origin hop may be cleartext (`:80`) while the
    // real client is on HTTPS — honor the proxy's `X-Forwarded-Proto`/`CF-Visitor`, but
    // ONLY when `peer_ip` is a trusted proxy, so an untrusted `:80` client cannot spoof
    // `https` to slip past the mTLS gate below (or be treated as secure by the backend).
    // `tls.is_some()` stays the test for a *physical* TLS handshake (client cert / SSL_*
    // env / Alt-Svc). With the current CF→origin-over-HTTPS topology this is identical to
    // `is_tls` for live traffic; it only engages if CF is switched to "Flexible" SSL.
    let (peer_acl, trusted_proxy) = state.acl.classify_peer(peer_ip);
    let effective_https = effective_request_https(is_tls, trusted_proxy, req.headers());

    match mtls_gate(
        &state,
        proto,
        peer_ip,
        effective_https,
        route_key.as_deref(),
        &resolved.name,
        &req,
        req_start,
        false,
    ) {
        MtlsGate::Pass => {}
        MtlsGate::Redirect(resp) => return resp,
        // The cleartext ACME exemption serves a token file and nothing else.
        MtlsGate::AcmePlaintextOnly => {
            req.extensions_mut().insert(AcmePlaintextOnly);
        }
    }

    // ---- Access control + trusted-proxy client IP ------------------------
    // (#16, corrected) Whether to treat this connection as mTLS-trusted for honoring forwarded
    // client-IP headers (resolve_client_ip mode 2 honors them only when is_trusted(peer) && mtls_ok).
    // When the listener REQUESTS client certs (`clientVerify >= 1`), require an actually-PRESENTED
    // cert: a cert-less internal/loopback TLS peer must not be trusted should a private-LAN CIDR ever
    // join trusted_nets. When the listener requests NO client cert (`--no-mtls` / `clientVerify=0`,
    // now reserved for local testing or an explicit operator rollback), trust is established by the
    // network boundary, so any completed TLS connection counts (the pre-#16 behavior).
    // Requiring a cert UNCONDITIONALLY made mtls_ok false for 100% of --no-mtls traffic, silently
    // disabling CF-Connecting-IP real-IP resolution (every visitor resolved to the CF edge IP).
    let mtls_ok = mtls_ok(client_auth_requested, is_tls, tls.as_ref());
    let forwarding_trusted = forwarding_trusted(trusted_proxy, client_auth_requested, tls.as_ref());
    let client_ip = state.acl.resolve_client_ip_with_trust(
        peer_ip,
        trusted_proxy,
        req.headers(),
        state.server.use_ip_in_proxy_header,
        mtls_ok,
    );

    // Capture log fields before the request body is consumed downstream, gated on
    // whether an access logger is active and which headers its LogFormat renders.
    let access_log = state.access_logger_for(&resolved.name);
    let log_mask = access_log.map_or(0, |l| l.format().header_mask());
    let log_method = method_static(req.method());
    let log_uri = if access_log.is_some() || state.vhost_error_logger(&resolved.name).is_some() {
        req.uri()
            .path_and_query()
            .map_or("/", http::uri::PathAndQuery::as_str)
            .to_owned()
    } else {
        String::new()
    };
    let referer = if log_mask & 1 != 0 {
        header_bytes(&req, http::header::REFERER)
    } else {
        None
    };
    let user_agent = if log_mask & 2 != 0 {
        header_bytes(&req, http::header::USER_AGENT)
    } else {
        None
    };
    let host_hdr = if log_mask & 4 != 0 {
        header_bytes(&req, http::header::HOST)
    } else {
        None
    };

    let mut ctx = ReqCtx {
        server: state.server.clone(),
        vhost_name: resolved.name,
        vhost: resolved.config,
        peer_ip,
        client_ip,
        is_tls: effective_https,
        peer_unix,
        protocol: proto,
        trusted_proxy,
        forwarding_trusted,
        // Pre-size past the first growth doublings: the PHP path pushes ~8-24 entries
        // (HTTPS seed + SetEnvIf + SCRIPT_NAME/QUERY_STRING/REDIRECT_URL + [E=] sets).
        env: Vec::with_capacity(8),
        local_addr,
        peer_port,
        tls,
        request_time: std::time::SystemTime::now(),
        request_id: hj_core::reqid::next(),
        redirect_guard: None,
    };

    // A Host is FOREIGN to its resolved vhost when it reached the vhost only via the `*`
    // wildcard or an iterative subdomain fallback (not an exact `<vhostMap>` domain) and is
    // not the vhost's own canonical name — e.g. an unconfigured `www.publisher.example` landing
    // on the `forum.example` default. Such a host must never serve, populate, or let
    // Cloudflare edge-cache the vhost's content. Computed once here (independent of
    // `--page-cache`): it gates BOTH the page-cache bypass (passed to `dispatch`) and the
    // CF de-cache below. Uses the SAME `request_host` the cache keys by, so the two agree.
    // Computed ONCE here (B4) and moved into `dispatch`, which reuses it as `cache_host` instead
    // of recomputing the identical value — the comment below already requires the two to agree.
    let req_host = lscache::request_host(&req, &ctx);
    let route_exact = route_kind == hj_core::RouteMatch::Exact;
    let host_foreign = !route_exact && !req_host.eq_ignore_ascii_case(&ctx.vhost_name);

    // (Tier 2) Captured only when a context declares a bandwidthLimit — the per-request
    // path allocation stays off the hot path otherwise (the connection-wide tuning rate
    // needs no stamp; the transport already carries it).
    // Matched on the decoded, dot-normalized path every other context matcher uses, so
    // `/%73ub/` or `/x/../sub/` cannot slip past a context's rules.
    let bw_path = (has_bandwidth_context(&ctx.vhost) || has_sub_filter_context(&ctx.vhost))
        .then(|| decode_request_path(req.uri().path()).map(|p| normalized_request_path(&p)))
        .flatten();
    let sub_filtered = bw_path
        .as_ref()
        .is_some_and(|p| sub_filter_matches(&ctx, p));
    if sub_filtered {
        // Like nginx sub_filter: a filtered body is a whole new entity, so a
        // byte range of the source file must never be served in its place.
        strip_sub_filter_request(&mut req);
    }

    let native_active = ctx.vhost.has_native_middleware();
    let canonical_mw_path = if native_active {
        match decode_request_path(req.uri().path()) {
            Some(decoded) => Some(normalized_request_path(&decoded)),
            // Fail closed on invalid percent-encoding or embedded NUL when
            // prefix-scoped auth, rate-limit, or middleware rules are active.
            None => {
                return record_unrouted(
                    &state,
                    proto,
                    peer_ip,
                    peer_unix,
                    &req,
                    req_start,
                    error_page(StatusCode::BAD_REQUEST),
                );
            }
        }
    } else {
        None
    };

    // OLS `processNewReqData`: a disabled/suspended vhost answers 403 to every
    // request before any handler or the page cache runs (#1000).
    let esi_input =
        esi::enabled(&state, &ctx.vhost_name).then(|| Box::new(esi::Input::capture(&req)));
    let mut waf_check = None;
    let mut resp = if ctx.vhost.disabled {
        error_page(StatusCode::FORBIDDEN)
    } else if !state
        .acl
        .check_client_after_peer(peer_ip, peer_acl.is_allowed(), client_ip)
        .is_allowed()
    {
        error_page(StatusCode::FORBIDDEN)
    } else if !state.client_throttle.allow(client_ip) {
        let mut r = error_page(StatusCode::TOO_MANY_REQUESTS);
        let secs = state.server.tuning.per_ip_rate_window.as_secs().max(1);
        if let Ok(v) = HeaderValue::from_str(&secs.to_string()) {
            r.headers_mut().insert(http::header::RETRY_AFTER, v);
        }
        r
    } else if let Err(retry_secs) = state.allow_route_rate(
        &ctx.vhost_name,
        canonical_mw_path.as_deref().unwrap_or(req.uri().path()),
        client_ip,
    ) {
        let mut r = error_page(StatusCode::TOO_MANY_REQUESTS);
        if let Ok(v) = HeaderValue::from_str(&retry_secs.to_string()) {
            r.headers_mut().insert(http::header::RETRY_AFTER, v);
        }
        r
    } else if !state.geo.allows(client_ip) {
        // (Tier 2) GeoIP/ASN ACL: judged by the resolved client IP, so a
        // CF-fronted visitor is evaluated by their real address.
        error_page(StatusCode::FORBIDDEN)
    } else {
        #[cfg(feature = "acme")]
        if !effective_https
            && route_kind.is_configured()
            && let Some(location) = state.acme.as_ref().and_then(|acme| {
                acme.https_location(
                    listener,
                    route_key.as_deref()?,
                    &ctx.vhost_name,
                    req.uri(),
                    &state.router,
                )
            })
        {
            let mut response = redirect(308, &location);
            deny_redirect_cdn_caching(&mut response);
            return record_unrouted(&state, proto, peer_ip, peer_unix, &req, req_start, response);
        }
        // Expose Accept-Encoding to the compression transform (which only sees ctx).
        if let Some(ae) = req
            .headers()
            .get(http::header::ACCEPT_ENCODING)
            .and_then(|v| v.to_str().ok())
        {
            ctx.set_env("HTTP_ACCEPT_ENCODING", ae.to_string());
        }
        if sub_filtered {
            // A proxied upstream that honours the client's Accept-Encoding answers
            // with bytes the filter cannot read, and the body would pass unfiltered.
            // The client's own encoding is negotiated from the value captured above.
            req.headers_mut().insert(
                http::header::ACCEPT_ENCODING,
                HeaderValue::from_static("identity"),
            );
        }
        set_redirect_guard(&mut ctx, req.uri(), &req_host);
        let (orig_method, req_origin) = if native_active {
            (
                Some(req.method().clone()),
                req.headers()
                    .get(http::header::ORIGIN)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_string),
            )
        } else {
            (None, None)
        };
        let pre_resp = if let Some(cpath) = canonical_mw_path.as_deref() {
            native_mw::pre_dispatch(&state, &ctx, &req, cpath, host_foreign).await
        } else {
            None
        };
        let mut inner_resp = if let Some(response) = pre_resp {
            response
        } else {
            let auth_denied = if (!ctx.vhost.forward_auth.is_empty()
                || !ctx.vhost.jwt_auth.is_empty())
                && let Some(cpath) = canonical_mw_path.as_deref()
            {
                forward_auth::enforce(&state, &ctx, &mut req, cpath, host_foreign).await
            } else {
                None
            };
            if let Some(response) = auth_denied {
                response
            } else if state.extensions.has_pre_handlers() {
                match state.extensions.run_pre_handlers(&ctx, &req).await {
                    Ok(hj_extension::PreHandlerDecision::Continue) => {
                        dispatch(
                            &state,
                            host_foreign,
                            req_host,
                            &mut ctx,
                            req,
                            &mut waf_check,
                        )
                        .await
                    }
                    Ok(hj_extension::PreHandlerDecision::Respond(response)) => response,
                    Err(error) => {
                        let status = error.status();
                        tracing::warn!(
                            request_id = %ctx.request_id,
                            vhost = %ctx.vhost_name,
                            status = status.as_u16(),
                            error = %error,
                            "compile-time pre-handler extension failed"
                        );
                        error_page(status)
                    }
                }
            } else {
                dispatch(
                    &state,
                    host_foreign,
                    req_host,
                    &mut ctx,
                    req,
                    &mut waf_check,
                )
                .await
            }
        };
        if let (Some(m), Some(cpath)) = (orig_method.as_ref(), canonical_mw_path.as_deref()) {
            inner_resp =
                native_mw::post_dispatch(&ctx, m, cpath, req_origin.as_deref(), inner_resp).await;
        }
        inner_resp
    };

    if log_method == "CONNECT"
        && proto == Proto::Http2
        && resp.status().is_success()
        && resp
            .extensions()
            .get::<hj_core::websocket::TunnelResponse>()
            .is_none()
    {
        // A CONNECT 2xx opens a tunnel. A rewrite or other request handler
        // cannot claim success without an established relay.
        resp = error_page(StatusCode::BAD_GATEWAY);
    }

    let response_waf = state.waf.as_ref().filter(|waf| waf.checks_response());
    let cache_fill = response_waf.and_then(|_| {
        resp.extensions_mut()
            .remove::<Arc<lscache::InspectedCacheFill>>()
    });
    esi::mark_if_requested(&state, &ctx.vhost_name, &mut resp);
    if resp.extensions_mut().remove::<esi::Template>().is_some() {
        if let Some(input) = esi_input {
            let tls = ctx.tls.clone();
            resp = esi::assemble(&state, *input, resp, |subrequest| {
                esi_subrequest(
                    state.clone(),
                    listener,
                    peer_ip,
                    local_addr,
                    peer_port,
                    is_tls,
                    peer_unix,
                    client_auth_requested,
                    tls.clone(),
                    proto,
                    sni,
                    subrequest,
                )
            })
            .await;
        } else {
            return error_page(StatusCode::BAD_GATEWAY);
        }
    }

    // Terminals that skip `cache_store` (generated error pages, redirects, extension
    // responses) still owe their purges and must never egress the control headers.
    lscache::settle_control_headers(&state, &ctx.vhost_name, resp.headers_mut());
    // After every store: a rewrite cookie belongs to this request's response only.
    emit_rewrite_cookies(&mut ctx, &mut resp);

    if let Some(p) = &bw_path {
        stamp_bandwidth(&ctx, p, state.serve_config.bandwidth_limit, &mut resp);
        stamp_sub_filter(&ctx, p, &mut resp);
    }

    mark_auth_sensitive(has_authorization, &ctx, &mut resp);
    if log_method == "HEAD" {
        resp.extensions_mut().insert(hj_compress::HeadResponse);
    }
    // ---- Response-transform pipeline (the post-handler stage) --------------
    // `apply_response_transforms`, in order: cache-small-static (so gzip can compress it)
    // -> expires -> compress -> deny-CDN-cache-on-redirects (the "Too Many Redirects" loop
    // class, on the single funnel so it covers backend AND page-cache 301s) -> advertise-h3
    // on TLS. The requests_total counter + access log below are not response transforms.
    let _ct = state
        .telemetry
        .sample_phase(crate::telemetry::PHASE_SAMPLE_RATE)
        .then(std::time::Instant::now);
    if response_waf.is_some() {
        ctx.set_env("no-gzip", "1");
    }
    apply_response_transforms(&state, &ctx, &mut resp, true).await;
    if let Some(t) = _ct {
        state.telemetry.shard().phase_compress.record(t.elapsed());
    }
    if let Some(check) = waf_check {
        let cache_fill = cache_fill.filter(|_| !sub_filtered);
        Box::pin(finish_waf_response(
            &state, &ctx, &mut resp, check, cache_fill, true,
        ))
        .await;
    }

    // A foreign Host must never get an edge-cacheable response: Cloudflare caches per
    // hostname, so a `public`/`s-maxage` body under a non-canonical host gets stored under
    // that brand's zone (the foreign-host regression, which the page-cache bypass alone does
    // NOT stop — the origin still SENDS the response). Runs AFTER the transform loop so a
    // foreign-host static asset can't keep the `public` header `apply_expires` added, and
    // covers EVERY status (the existing redirect-decache only covers 3xx). Inert for
    // canonical hosts. Independent of `--page-cache`.
    if host_foreign || response_waf.is_some() || ctx.get_env("HJ_REQUEST_HEADER_PRIVATE").is_some()
    {
        deny_foreign_host_cdn_caching(&mut resp);
    }
    apply_request_id_header(&state, &ctx, &mut resp);

    // Count and record every served request here, even without an access log.
    state.telemetry.record_request(
        proto,
        resp.status().as_u16(),
        req_start.elapsed(),
        state.telemetry.vhost_idx(&ctx.vhost_name),
    );

    // (#248) Mirror 5xx responses into the vhost's own error file when it
    // declares one — even if access logging is disabled (--no-access-log).
    if resp.status().is_server_error() {
        if let Some(errlog) = state.vhost_error_logger(&ctx.vhost_name) {
            errlog.log_line(format!(
                "[{}] error status={} uri={} request_id={}",
                hj_log::clf_time(ctx.request_time),
                resp.status().as_u16(),
                log_uri,
                ctx.request_id
            ));
        }
    }

    // ---- Access log ------------------------------------------------------
    // (#248) A vhost declaring its own `<logging><accessLog>` records there;
    // everyone else rides the unified log.
    if let Some(log) = access_log {
        let record = hj_log::AccessRecord {
            client_ip,
            // CLF `%t` is the time the request was RECEIVED — reuse the arrival stamp
            // (also one fewer clock read per request than re-reading at log time).
            ts: ctx.request_time,
            method: log_method,
            uri: log_uri,
            protocol: proto.as_str(),
            status: resp.status().as_u16(),
            bytes: 0, // filled with the REAL bytes by log_access (see below)
            referer,
            user_agent,
            host: host_hdr,
            remote_user: log_remote_user(&ctx),
            request_id: Some(ctx.request_id.to_string()),
            peer_unix: ctx.peer_unix,
        };
        let notes = htaccess_apply::access_log_notes(&ctx, &resp);
        resp = log_access(log, resp, record, notes);
    }

    resp
}

/// Emit an access-log record with the correct bytes-sent figure (Apache `%B`/`%O`
/// semantics — bytes actually written, not the declared `Content-Length`).
///
/// A known-length body (`Full`/`File`/`Empty` — cache hits, static files,
/// redirects, error pages) is logged immediately from its content length. A
/// streamed body (`Body::Stream` — LSAPI/PHP output and proxy pass-through) carries
/// no `Content-Length`, so reading the header logged `0` even though bytes flow;
/// instead we wrap it to tally the bytes written at the wire and emit the line when
/// the stream ends or is dropped (a client disconnect logs the partial count). The
/// trade-off is that a streamed response is logged at completion rather than at
/// header time — which is how Apache/LiteSpeed already behave. Returns the response
/// (body rewrapped in the streaming case).
const ACCESS_CHUNK_FLUSH_BYTES: usize = 64 * 1024;
/// Minimum buffered bytes for `PendingChunk::take()` to swap the pre-faulted chunk
/// buffer directly (zero `memcpy`, zero minor fault, recycled by the writer thread)
/// instead of shipping an exact-size copy for tiny idle-vhost ticker flushes.
const ACCESS_CHUNK_SWAP_MIN_BYTES: usize = 4096;
/// Each thread's chunk buffer is reserved once and reused: regrowing it from empty was
/// ~a dozen reallocs per chunk, and under `MIMALLOC_PURGE_DELAY=0` its larger steps
/// re-faulted fresh pages on every chunk (~0.4 minor faults/request on a busy vhost).
const ACCESS_CHUNK_CAPACITY: usize = ACCESS_CHUNK_FLUSH_BYTES + 8 * 1024;
const ACCESS_CHUNK_MAX_AGE: std::time::Duration = std::time::Duration::from_millis(250);

struct PendingChunk {
    logger: Arc<hj_log::AccessLogger>,
    buf: Vec<u8>,
    lines: u32,
    first: std::time::Instant,
}

impl PendingChunk {
    /// Non-tiny chunks (`>= ACCESS_CHUNK_SWAP_MIN_BYTES`) transfer their pre-faulted
    /// buffer with zero copy (`mem::replace`), avoiding `memcpy` and minor faults on
    /// 250 ms ticker flushes; tiny aged-out chunks (< 4 KiB) still ship an exact-size
    /// copy so idle vhosts never charge 72 KiB for 1–2 lines.
    fn take(&mut self) -> (Vec<u8>, u32) {
        let buf = if self.buf.len() >= ACCESS_CHUNK_SWAP_MIN_BYTES
            && self.buf.capacity() <= 2 * ACCESS_CHUNK_CAPACITY
        {
            std::mem::replace(
                &mut self.buf,
                self.logger.take_chunk_buf(ACCESS_CHUNK_CAPACITY),
            )
        } else {
            let copied = self.buf.as_slice().to_vec();
            if self.buf.capacity() > 2 * ACCESS_CHUNK_CAPACITY {
                self.buf = self.logger.take_chunk_buf(ACCESS_CHUNK_CAPACITY);
            } else {
                self.buf.clear();
            }
            copied
        };
        (buf, std::mem::replace(&mut self.lines, 0))
    }

    fn ship(&mut self) {
        if self.lines == 0 || self.buf.is_empty() {
            self.buf.clear();
            self.lines = 0;
            return;
        }
        // On the zero-copy swap path, check writer-queue admission *before*
        // swapping `self.buf`: when shedding under burst load we clear our warm
        // pre-faulted buffer in-place instead of allocating a fresh 72 KiB Vec
        // and faulting 18 pages only to drop the old one.
        if self.buf.len() >= ACCESS_CHUNK_SWAP_MIN_BYTES
            && self.buf.capacity() <= 2 * ACCESS_CHUNK_CAPACITY
        {
            if !self.logger.try_admit_chunk(self.lines, self.buf.capacity()) {
                self.buf.clear();
                self.lines = 0;
                return;
            }
            let buf = std::mem::replace(
                &mut self.buf,
                self.logger.take_chunk_buf(ACCESS_CHUNK_CAPACITY),
            );
            let lines = std::mem::replace(&mut self.lines, 0);
            self.logger.log_admitted_chunk(buf, lines);
            return;
        }
        let (buf, lines) = self.take();
        self.logger.log_chunk(buf, lines);
    }
}

thread_local! {
    /// (#349) Per-serving-thread access-line chunks, keyed by logger identity.
    /// Stored as a tiny `Vec` (each worker has only a handful of loggers) so
    /// memo hits can index directly via their cached `log_chunk_slot` with
    /// zero hashing or `FxHashMap` probing.
    static ACCESS_CHUNKS: std::cell::RefCell<Vec<(usize, PendingChunk)>> =
        const { std::cell::RefCell::new(Vec::new()) };
    /// Flush tickers of this thread parked until a chunk starts (see [`access_chunk_started`]).
    static ACCESS_CHUNK_TICKERS: std::cell::RefCell<Vec<std::task::Waker>> =
        const { std::cell::RefCell::new(Vec::new()) };
}

/// Resolves once this thread holds an unflushed access-line chunk. The per-worker flush
/// ticker waits on this instead of waking every 250 ms, so an idle serving core takes
/// no timer wake-ups at all.
pub(crate) fn access_chunk_pending() -> impl std::future::Future<Output = ()> {
    std::future::poll_fn(|cx| {
        if ACCESS_CHUNKS.with(|c| c.borrow().iter().any(|(_, e)| e.lines > 0)) {
            return std::task::Poll::Ready(());
        }
        ACCESS_CHUNK_TICKERS.with(|t| {
            let mut t = t.borrow_mut();
            if !t.iter().any(|w| w.will_wake(cx.waker())) {
                t.push(cx.waker().clone());
            }
        });
        std::task::Poll::Pending
    })
}

fn access_chunk_started() {
    ACCESS_CHUNK_TICKERS.with(|t| {
        for waker in t.borrow_mut().drain(..) {
            waker.wake();
        }
    });
}

fn access_chunk_slot_for(log: &Arc<hj_log::AccessLogger>, now: std::time::Instant) -> usize {
    let key = Arc::as_ptr(log) as usize;
    ACCESS_CHUNKS.with(|chunks| {
        let mut chunks = chunks.borrow_mut();
        if let Some(idx) = chunks.iter().position(|(k, _)| *k == key) {
            return idx;
        }
        let idx = chunks.len();
        chunks.push((
            key,
            PendingChunk {
                logger: log.clone(),
                buf: log.take_chunk_buf(ACCESS_CHUNK_CAPACITY),
                lines: 0,
                first: now,
            },
        ));
        idx
    })
}

#[cfg(test)]
fn chunk_access_line(
    log: &Arc<hj_log::AccessLogger>,
    render: impl FnOnce(&mut Vec<u8>, hj_log::LogFormat),
) {
    chunk_access_line_at(log, std::time::Instant::now(), render);
}

fn chunk_access_line_at(
    log: &Arc<hj_log::AccessLogger>,
    now: std::time::Instant,
    render: impl FnOnce(&mut Vec<u8>, hj_log::LogFormat),
) {
    let key = Arc::as_ptr(log) as usize;
    ACCESS_CHUNKS.with(|chunks| {
        let mut chunks = chunks.borrow_mut();
        let entry = if let Some((_, e)) = chunks.iter_mut().find(|(k, _)| *k == key) {
            e
        } else {
            chunks.push((
                key,
                PendingChunk {
                    logger: log.clone(),
                    buf: log.take_chunk_buf(ACCESS_CHUNK_CAPACITY),
                    lines: 0,
                    first: now,
                },
            ));
            let Some((_, e)) = chunks.last_mut() else {
                return;
            };
            e
        };
        let started = entry.lines == 0;
        if started {
            entry.first = now;
        }
        render(&mut entry.buf, log.format());
        entry.lines += 1;
        if entry.buf.len() >= ACCESS_CHUNK_FLUSH_BYTES
            || now.saturating_duration_since(entry.first) >= ACCESS_CHUNK_MAX_AGE
        {
            entry.ship();
        } else if started {
            access_chunk_started();
        }
    });
}

#[inline]
fn chunk_access_line_slotted(
    log: &Arc<hj_log::AccessLogger>,
    slot: usize,
    now: std::time::Instant,
    render: impl FnOnce(&mut Vec<u8>),
) {
    let key = Arc::as_ptr(log) as usize;
    ACCESS_CHUNKS.with(|chunks| {
        let mut chunks = chunks.borrow_mut();
        let entry = match chunks.get_mut(slot) {
            Some((k, e)) if *k == key => e,
            _ => {
                if let Some((_, e)) = chunks.iter_mut().find(|(k, _)| *k == key) {
                    e
                } else {
                    chunks.push((
                        key,
                        PendingChunk {
                            logger: log.clone(),
                            buf: log.take_chunk_buf(ACCESS_CHUNK_CAPACITY),
                            lines: 0,
                            first: now,
                        },
                    ));
                    let Some((_, e)) = chunks.last_mut() else {
                        return;
                    };
                    e
                }
            }
        };
        let started = entry.lines == 0;
        if started {
            entry.first = now;
        }
        render(&mut entry.buf);
        entry.lines += 1;
        if entry.buf.len() >= ACCESS_CHUNK_FLUSH_BYTES
            || now.saturating_duration_since(entry.first) >= ACCESS_CHUNK_MAX_AGE
        {
            entry.ship();
        } else if started {
            access_chunk_started();
        }
    });
}

/// (#349) Flush this thread's pending access-line chunks (per-worker ticker +
/// worker drain call this; size/age flushes happen inline on append).
pub(crate) fn flush_access_chunks() {
    ACCESS_CHUNKS.with(|chunks| {
        let mut chunks = chunks.borrow_mut();
        for (_, entry) in chunks.iter_mut() {
            if entry.lines > 0 {
                entry.ship();
            }
        }
    });
}

/// A body at least this large has its access line written when the response ends
/// rather than when it starts, so a download the client abandoned is logged with the
/// bytes written and not with the size it would have had. Smaller bodies almost always
/// go out whole in one write, and keep the cheaper immediate line.
const LOG_AT_COMPLETION_MIN: u64 = 1024 * 1024;

fn logs_at_completion(len: u64) -> bool {
    len >= LOG_AT_COMPLETION_MIN
}

fn log_access(
    log: &Arc<hj_log::AccessLogger>,
    mut resp: Response,
    mut record: hj_log::AccessRecord,
    extra: Option<String>,
) -> Response {
    if let Some(len) = resp.body().content_length() {
        if logs_at_completion(len) {
            let log = log.clone();
            hj_core::ResponseCompletion::counting(move |end, sent| {
                // A transport that did not count, or a response that completed,
                // logs the body's length as before. The count includes the response
                // head, so it is capped at the body.
                record.bytes = match (end, sent) {
                    (hj_core::ResponseEnd::Complete, _) | (_, None) => len,
                    (_, Some(sent)) => sent.min(len),
                };
                log.log_with_extra(record, extra);
            })
            .attach(resp.extensions_mut());
            return resp;
        }
        record.bytes = len;
        log.log_with_extra(record, extra);
        return resp;
    }
    let log = log.clone();
    let (parts, body) = resp.into_parts();
    let body = match body {
        Body::Stream(inner) => hj_core::CountingBody::wrap(inner, move |n| {
            record.bytes = n;
            // `extra` moves with the record: the +headers continuation stays glued to
            // its line even when logging is deferred to stream end.
            log.log_with_extra(record, extra);
        }),
        // content_length() is None only for Body::Stream; this arm can't run today
        // but keeps a future Body variant from silently logging a wrong size.
        other => {
            log.log_with_extra(record, extra);
            other
        }
    };
    Response::from_parts(parts, body)
}

/// Dispatch a resolved request: rewrite → websocket → proxy context → suffix.
/// How long a single-flight follower waits for the leader to fill the cache before giving
/// up and rendering itself. The leader wakes followers the instant it stores (typically far
/// sooner), so this only bounds the degenerate case of a leader that hangs or produces an
/// uncacheable response — generous so a legitimately slow render never trips it early.
const SINGLEFLIGHT_WAIT: Duration = Duration::from_secs(10);

/// Request-extension marker set on a stale-while-revalidate background refresh, so the
/// re-entered [`dispatch`] forces a cache MISS (renders + stores) instead of re-serving the
/// stale entry that triggered it.
#[derive(Clone, Copy)]
struct RefreshMode;

/// (Tier 2) Response-extension carrying the per-connection egress rate (bytes/sec) the
/// transport should pace this response with — set when the matched `<context>` declares a
/// `bandwidthLimit`. Absent ⇒ the transport's connection-wide default applies.
#[derive(Clone, Copy)]
pub(crate) struct PerConnBandwidth(pub u64);

/// (Tier 2) Response extension carrying the resolved sub_filter plan — set when
/// the matched `<context>` declares rules, read by [`SubFilterTransform`]. The
/// plan is resolved against the ORIGINAL request path (same deliberate
/// deviation the page cache documents: contexts are matched pre-rewrite).
#[derive(Clone)]
pub(crate) struct SubFilterPlan(pub Arc<hj_core::config::SubFilterConfig>);

/// The innermost (longest matching URI prefix) enabled context that declares
/// active sub_filter rules for `path`.
fn resolve_sub_filter<'a>(
    ctx: &'a ReqCtx,
    path: &str,
) -> Option<&'a hj_core::config::SubFilterConfig> {
    ctx.vhost
        .contexts
        .iter()
        .filter(|c| {
            c.enabled
                && c.sub_filter.as_ref().is_some_and(|s| s.is_active())
                && context_uri_matches(path, &c.uri)
        })
        .max_by_key(|c| c.uri.len())
        .and_then(|c| c.sub_filter.as_deref())
}

/// Stamp the sub_filter plan onto a terminal response (mirror of
/// [`stamp_bandwidth`]); skipped when no context declares rules.
fn stamp_sub_filter(ctx: &ReqCtx, path: &str, resp: &mut Response) {
    if let Some(cfg) = resolve_sub_filter(ctx, path) {
        resp.extensions_mut()
            .insert(SubFilterPlan(Arc::new(cfg.clone())));
    }
}

/// Does ANY enabled context with active sub_filter rules match this path?
/// Gates the decoded-path work and page-cache bypass: page-cache hits re-enter
/// response transforms and must never receive already-filtered stored bytes.
fn has_sub_filter_context(vhost: &hj_core::config::VHostConfig) -> bool {
    vhost
        .contexts
        .iter()
        .any(|c| c.enabled && c.sub_filter.as_ref().is_some_and(|s| s.is_active()))
}

/// Serve a sub_filter path as one complete identity entity: no source byte
/// ranges and no precompressed sibling, both of which bypass the filter.
fn strip_sub_filter_request(req: &mut Request) {
    let h = req.headers_mut();
    h.remove(http::header::RANGE);
    h.remove(http::header::IF_RANGE);
    req.extensions_mut()
        .insert(hj_static::NoPrecompressedSibling);
}

fn sub_filter_matches(ctx: &ReqCtx, path: &str) -> bool {
    ctx.vhost.contexts.iter().any(|c| {
        c.enabled
            && c.sub_filter.as_ref().is_some_and(|s| s.is_active())
            && context_uri_matches(path, &c.uri)
    })
}

/// (Tier 2) Literal search/replace over an eligible response body. Runs between
/// expires and compress so the filtered body is compressed by the ordinary
/// transform, and every serve funnel re-applies it to unfiltered bytes.
pub(crate) struct SubFilterTransform;

impl SubFilterTransform {
    /// 200 only; never filter already-encoded bytes; Content-Type must match.
    fn eligible(plan: &hj_core::config::SubFilterConfig, resp: &Response) -> bool {
        resp.status() == StatusCode::OK
            && !resp.headers().contains_key(CONTENT_ENCODING)
            && resp
                .headers()
                .get(CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|ct| plan.matches_type(ct))
    }
}

#[async_trait]
impl hj_core::ResponseTransform for SubFilterTransform {
    async fn transform(&self, _ctx: &ReqCtx, resp: &mut Response) {
        let Some(plan) = resp.extensions().get::<SubFilterPlan>().cloned() else {
            return;
        };
        let plan = plan.0;
        // The request reached its handler without `Range`, so no response on this
        // path honours one.
        resp.headers_mut().remove(http::header::ACCEPT_RANGES);
        if !Self::eligible(&plan, resp) {
            return;
        }
        if resp
            .extensions()
            .get::<hj_compress::HeadResponse>()
            .is_some()
            && !matches!(resp.body(), Body::Empty)
        {
            // A backend's reply to HEAD carries an empty stream: "filtering" it would
            // replace the entity's length with zero.
            forget_unfiltered_entity(&plan, resp);
            return;
        }
        let body = std::mem::replace(resp.body_mut(), Body::Empty);
        match body {
            Body::Full(bytes) => {
                let filtered = (bytes.len() as u64 <= plan.max_body)
                    .then(|| apply_sub_filter(&plan, bytes.clone()))
                    .flatten();
                *resp.body_mut() = Body::Full(match filtered {
                    Some(filtered) => {
                        finalize_filtered(resp, &plan, filtered.len());
                        filtered
                    }
                    None => bytes,
                });
            }
            Body::File(f) if f.range.is_none() && f.len <= plan.max_body => {
                // Buffer the exact representation selected upstream. FileBody may
                // carry cache bytes or a descriptor pinned before path replacement.
                match selected_file_bytes(&f).map(|bytes| apply_sub_filter(&plan, bytes)) {
                    Ok(Some(filtered)) => {
                        finalize_filtered(resp, &plan, filtered.len());
                        *resp.body_mut() = Body::Full(filtered);
                    }
                    Ok(None) | Err(_) => *resp.body_mut() = Body::File(f),
                }
            }
            Body::Stream(mut s) => {
                // Buffer with a cap: a stream that completes within it is filtered;
                // one that overflows passes through RAW (prefix + remainder chained)
                // — never a half-filtered entity.
                use http_body_util::BodyExt;
                let mut buf = bytes::BytesMut::new();
                let mut overflow_chunk = None;
                let mut failure = None;
                let mut trailers = Vec::new();
                loop {
                    match s.frame().await {
                        Some(Ok(frame)) => {
                            if frame.is_data() {
                                let data = frame.into_data().expect("data frame");
                                if (buf.len() as u64).saturating_add(data.len() as u64)
                                    > plan.max_body
                                {
                                    // Keep the chunk intact for raw replay. Do not
                                    // copy bytes that already prove the cap exceeded.
                                    overflow_chunk = Some(data);
                                    break;
                                }
                                buf.extend_from_slice(&data);
                            } else {
                                let trailer = frame.into_trailers().expect("trailers frame");
                                trailers.push(trailer);
                            }
                        }
                        Some(Err(err)) => {
                            // The prefix has already left the source body. Replay it
                            // unchanged, followed by the exact error, so a truncated
                            // upstream can never become a successful filtered entity.
                            failure = Some(err);
                            break;
                        }
                        None => break,
                    }
                }
                if overflow_chunk.is_some() || failure.is_some() {
                    // Coalesce all accepted DATA into one frame: chunk count must
                    // not become an allocation multiplier under the byte cap.
                    let buffered = buf.freeze();
                    let prefix_len = (buffered.len() as u64).saturating_add(
                        overflow_chunk.as_ref().map_or(0, |data| data.len() as u64),
                    );
                    let mut prefix = std::collections::VecDeque::new();
                    if !buffered.is_empty() {
                        prefix.push_back(Ok(http_body::Frame::data(buffered)));
                    }
                    if let Some(data) = overflow_chunk {
                        prefix.push_back(Ok(http_body::Frame::data(data)));
                    }
                    prefix.extend(
                        trailers
                            .into_iter()
                            .map(|t| Ok(http_body::Frame::trailers(t))),
                    );
                    if let Some(err) = failure {
                        prefix.push_back(Err(err));
                    }
                    use http_body_util::BodyExt;
                    *resp.body_mut() = Body::Stream(
                        PrefixBody {
                            prefix,
                            prefix_len,
                            inner: s,
                        }
                        .boxed(),
                    );
                } else {
                    let raw = buf.freeze();
                    let filtered = match apply_sub_filter(&plan, raw.clone()) {
                        Some(filtered) => {
                            finalize_filtered(resp, &plan, filtered.len());
                            if !trailers.is_empty() {
                                // HTTP/1 trailers require chunked framing: leave the
                                // filtered length unknown to the transport.
                                resp.headers_mut().remove(CONTENT_LENGTH);
                            }
                            filtered
                        }
                        // The output would pass the cap: replay the entity unfiltered.
                        None => raw,
                    };
                    if trailers.is_empty() {
                        *resp.body_mut() = Body::Full(filtered);
                    } else {
                        // Preserve the original trailers after the data.
                        let prefix_len = filtered.len() as u64;
                        let mut prefix = std::collections::VecDeque::new();
                        if !filtered.is_empty() {
                            prefix.push_back(Ok(http_body::Frame::data(filtered)));
                        }
                        prefix.extend(
                            trailers
                                .into_iter()
                                .map(|t| Ok(http_body::Frame::trailers(t))),
                        );
                        use http_body_util::BodyExt;
                        *resp.body_mut() = Body::Stream(
                            PrefixBody {
                                prefix,
                                prefix_len,
                                inner: s,
                            }
                            .boxed(),
                        );
                    }
                }
            }
            Body::Empty => head_sub_filter(&plan, resp),
            other => *resp.body_mut() = other,
        }
    }
}

/// A bodyless 200 that still declares a length is a HEAD: advertise what the
/// matching GET would send, from the file the static resolver selected.
fn head_sub_filter(plan: &hj_core::config::SubFilterConfig, resp: &mut Response) {
    let Some(declared) = resp
        .headers()
        .get(CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|len| *len > 0 && *len <= plan.max_body)
    else {
        return;
    };
    let Some(target) = resp.extensions().get::<hj_static::ResolvedTargetPath>() else {
        forget_unfiltered_entity(plan, resp);
        return;
    };
    let Ok(bytes) = read_regular_file_exact(&target.0, declared) else {
        return; // the GET fails the same read and passes through unfiltered
    };
    // Past the output cap the GET also serves the unfiltered entity.
    let Some(filtered) = apply_sub_filter(plan, bytes) else {
        return;
    };
    finalize_filtered(resp, plan, filtered.len());
}

/// A HEAD answered by a backend describes the unfiltered entity. Its GET body may be
/// filtered, so neither that length nor those validators can be handed out.
fn forget_unfiltered_entity(plan: &hj_core::config::SubFilterConfig, resp: &mut Response) {
    let h = resp.headers_mut();
    h.remove(CONTENT_LENGTH);
    h.remove(ETAG);
    if !plan.keep_last_modified {
        h.remove(LAST_MODIFIED);
    }
}

/// Read a regular file of exactly `len` bytes without blocking on a planted FIFO.
fn read_regular_file_exact(path: &Path, len: u64) -> std::io::Result<bytes::Bytes> {
    let file = rustix::fs::open(
        path,
        rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::CLOEXEC | rustix::fs::OFlags::NONBLOCK,
        rustix::fs::Mode::empty(),
    )
    .map_err(std::io::Error::from)?;
    let meta = rustix::fs::fstat(&file).map_err(std::io::Error::from)?;
    const S_IFREG: u32 = 0o100000;
    if meta.st_mode & 0o170000 != S_IFREG || u64::try_from(meta.st_size).ok() != Some(len) {
        return Err(std::io::Error::from(rustix::io::Errno::NXIO));
    }
    let file = std::fs::File::from(file);
    let size = usize::try_from(len).map_err(|_| std::io::Error::from(rustix::io::Errno::FBIG))?;
    let mut bytes = vec![0; size];
    use std::os::unix::fs::FileExt;
    file.read_exact_at(&mut bytes, 0)?;
    Ok(bytes.into())
}

/// Read the exact representation selected by the static/cache layer. Cached
/// bytes take precedence, followed by the pinned descriptor; the pathname is
/// only a fallback for legacy FileBody producers that supply neither.
fn selected_file_bytes(file: &hj_core::FileBody) -> std::io::Result<bytes::Bytes> {
    if let Some(bytes) = &file.cached {
        return Ok(bytes.clone());
    }
    let opened;
    let selected = if let Some(pinned) = &file.file {
        pinned
    } else {
        opened = std::fs::File::open(&file.path)?;
        &opened
    };
    use std::os::unix::fs::FileExt;
    let len = usize::try_from(file.len).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "file body length too large",
        )
    })?;
    let mut bytes = vec![0; len];
    selected.read_exact_at(&mut bytes, 0)?;
    Ok(bytes.into())
}

/// A body that replays frames consumed during inspection before forwarding the
/// inner stream. Used for raw passthrough after overflow/error and to retain
/// trailers on successfully filtered streams.
struct PrefixBody {
    prefix: std::collections::VecDeque<Result<http_body::Frame<bytes::Bytes>, hj_core::BoxError>>,
    prefix_len: u64,
    inner: hj_core::StreamBody,
}

impl http_body::Body for PrefixBody {
    type Data = bytes::Bytes;
    type Error = hj_core::BoxError;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        if let Some(frame) = self.prefix.pop_front() {
            if let Ok(frame) = &frame
                && let Some(data) = frame.data_ref()
            {
                self.prefix_len = self.prefix_len.saturating_sub(data.len() as u64);
            }
            return std::task::Poll::Ready(Some(frame));
        }
        std::pin::Pin::new(&mut self.inner).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.prefix.is_empty() && self.inner.is_end_stream()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        // The prefix is known; the inner stream is not — lower bound only.
        let mut hint = http_body::SizeHint::default();
        hint.set_lower(self.prefix_len);
        hint
    }
}

/// Apply the rules in order (all occurrences, or the first only under `once`).
/// Apply the rules in order, or `None` when an output would exceed
/// `plan.max_body`; the caller then serves the entity unfiltered. Rules compound,
/// so each output is checked before it is built.
fn apply_sub_filter(
    plan: &hj_core::config::SubFilterConfig,
    body: bytes::Bytes,
) -> Option<bytes::Bytes> {
    let mut bytes = body;
    for (search, replace) in &plan.rules {
        if search.is_empty() {
            continue;
        }
        bytes = replace_bytes(
            bytes,
            search.as_bytes(),
            replace.as_bytes(),
            plan.once,
            plan.max_body,
        )?;
    }
    Some(bytes)
}

/// Literal, non-overlapping byte replacement. Rules are configured as UTF-8
/// strings, but eligible response bodies may use another charset, so bytes
/// outside the matched tokens must pass through unchanged. `None` when the
/// output would exceed `max_len`.
fn replace_bytes(
    body: bytes::Bytes,
    search: &[u8],
    replacement: &[u8],
    once: bool,
    max_len: u64,
) -> Option<bytes::Bytes> {
    if search.is_empty() {
        return Some(body);
    }
    let finder = memchr::memmem::Finder::new(search);
    let limit = if once { 1 } else { usize::MAX };
    let matches = finder.find_iter(&body).take(limit).count();
    if matches == 0 {
        return Some(body);
    }
    let out_len = (body.len() - matches * search.len())
        .checked_add(matches.checked_mul(replacement.len())?)?;
    if out_len as u64 > max_len {
        return None;
    }
    let mut out = Vec::with_capacity(out_len);
    let mut cursor = 0;
    for pos in finder.find_iter(&body).take(limit) {
        out.extend_from_slice(body.get(cursor..pos).unwrap_or_default());
        out.extend_from_slice(replacement);
        cursor = pos + search.len();
    }
    out.extend_from_slice(body.get(cursor..).unwrap_or_default());
    Some(out.into())
}

/// Recompute Content-Length and drop the entity validators: the bytes changed,
/// so the strong ETag is wrong by construction, and Last-Modified defaults off
/// (nginx sub_filter_last_modified).
fn finalize_filtered(resp: &mut Response, plan: &hj_core::config::SubFilterConfig, len: usize) {
    let h = resp.headers_mut();
    h.remove(CONTENT_LENGTH);
    h.remove(ETAG);
    if !plan.keep_last_modified {
        h.remove(LAST_MODIFIED);
    }
    h.remove(http::header::ACCEPT_RANGES);
    if let Ok(v) = http::HeaderValue::from_str(&len.to_string()) {
        h.insert(CONTENT_LENGTH, v);
    }
}

enum RefreshCookie {
    Preserve,
    Replace(Option<HeaderValue>),
}

fn build_revalidation_request(req: &Request, cookie: RefreshCookie) -> Request {
    let mut sub: Request = Request::new(hj_core::empty_incoming());
    *sub.method_mut() = http::Method::GET;
    *sub.uri_mut() = req.uri().clone();
    *sub.version_mut() = req.version();
    *sub.headers_mut() = req.headers().clone();
    for name in [
        http::header::IF_MATCH,
        http::header::IF_NONE_MATCH,
        http::header::IF_MODIFIED_SINCE,
        http::header::IF_UNMODIFIED_SINCE,
        http::header::IF_RANGE,
        http::header::RANGE,
        http::header::CONTENT_LENGTH,
        http::header::TRANSFER_ENCODING,
        http::header::EXPECT,
    ] {
        sub.headers_mut().remove(name);
    }
    if let RefreshCookie::Replace(cookie) = cookie {
        sub.headers_mut().remove(COOKIE);
        // The replaced-cookie render is stored as the public shell, so it must carry no
        // visitor credential: PHP receives these headers too (HTTP_AUTHORIZATION).
        sub.headers_mut().remove(http::header::AUTHORIZATION);
        sub.headers_mut().remove(http::header::PROXY_AUTHORIZATION);
        if let Some(cookie) = cookie {
            sub.headers_mut().insert(COOKIE, cookie);
        }
    }
    sub.extensions_mut().insert(RefreshMode);
    sub
}

/// Stale-while-revalidate: kick off (at most) ONE detached background re-render for `key_hash`,
/// so the client that received the stale body never waits and the next request lands on a
/// fresh entry. Reuses the FULL [`dispatch`] path (identical rewrite → classify → key → store
/// + every correctness guard) by re-issuing the request internally with a [`RefreshMode`]
/// marker; the rendered response is discarded — only the `cache_store` side effect matters.
///
/// Safe by construction: the [`RefreshRegistry`](crate::lscache::RefreshRegistry) CAS makes it
/// idempotent per key (no refresh-storms, no refresh-spawns-refresh loop) and globally caps
/// concurrent refreshes; if the slot/permit can't be taken the refresh is simply skipped and
/// the stale entry is retried on the next hit. Only cacheable GET/HEAD reach a stale hit.

/// Exact request-body size when the incoming body implementation knows it.
/// All active H1/H2/H3 transports buffer request bodies before entering the
/// pipeline, so this accounts for actual bytes even when Content-Length is
/// absent (for example HTTP/2 DATA or H1 chunked encoding).
fn exact_request_body_size(req: &Request) -> Option<u64> {
    let hint = req.body().size_hint();
    (hint.upper() == Some(hint.lower())).then_some(hint.lower())
}

/// The whole of a small buffered request body, for the on-core LSAPI path. The body is
/// left in place (as an equal buffered body) whatever the answer, so the request can
/// still be dispatched in full. `None` when it is not a plain body of at most
/// `ONCORE_POST_MAX` bytes: it has trailers, is larger, or failed to read.
async fn buffered_small_body(req: &mut Request) -> Option<bytes::Bytes> {
    use http_body_util::BodyExt;
    let body = std::mem::replace(req.body_mut(), hj_core::empty_incoming());
    let mut frames = std::collections::VecDeque::new();
    let mut data: Option<bytes::Bytes> = None;
    let mut joined: Vec<u8> = Vec::new();
    let mut plain = true;
    let mut total = 0u64;
    let mut body = body;
    loop {
        match body.frame().await {
            None => break,
            Some(Err(_)) => {
                // Nothing usable is left; dispatch reports the broken body.
                *req.body_mut() = body;
                return None;
            }
            Some(Ok(frame)) => {
                match frame.data_ref() {
                    Some(chunk) => {
                        total += chunk.len() as u64;
                        if total <= hj_lsapi::ONCORE_POST_MAX as u64 {
                            match data.take() {
                                None if joined.is_empty() => data = Some(chunk.clone()),
                                first => {
                                    if let Some(first) = first {
                                        joined.extend_from_slice(&first);
                                    }
                                    joined.extend_from_slice(chunk);
                                }
                            }
                        }
                    }
                    None => plain = false,
                }
                frames.push_back(frame);
            }
        }
    }
    *req.body_mut() = http_body_util::BodyExt::boxed(BufferedRequestBody {
        frames,
        remaining_data: total,
    });
    if !plain || total == 0 || total > hj_lsapi::ONCORE_POST_MAX as u64 {
        return None;
    }
    Some(match data {
        Some(single) => single,
        None => bytes::Bytes::from(joined),
    })
}

struct BufferedRequestBody {
    frames: std::collections::VecDeque<http_body::Frame<bytes::Bytes>>,
    remaining_data: u64,
}

impl http_body::Body for BufferedRequestBody {
    type Data = bytes::Bytes;
    type Error = hj_core::BoxError;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        let frame = self.frames.pop_front();
        if let Some(data) = frame.as_ref().and_then(http_body::Frame::data_ref) {
            self.remaining_data = self.remaining_data.saturating_sub(data.len() as u64);
        }
        std::task::Poll::Ready(frame.map(Ok))
    }

    fn is_end_stream(&self) -> bool {
        self.frames.is_empty()
    }

    fn size_hint(&self) -> http_body::SizeHint {
        http_body::SizeHint::with_exact(self.remaining_data)
    }
}

/// Find the tightest declared context body limit matching `path`. The
/// server-wide cap remains a ceiling: a context may only tighten it. `None`
/// means no matching enabled context declares an override.
fn matching_max_body_limit(ctx: &ReqCtx, path: &str, server_default: u64) -> Option<u64> {
    ctx.vhost
        .contexts
        .iter()
        .filter(|c| c.enabled && c.max_body_override.is_some() && context_uri_matches(path, &c.uri))
        .filter_map(|c| c.max_body_override)
        .fold(None, |best, value| {
            Some(best.map_or(server_default.min(value), |b: u64| b.min(value)))
        })
}

/// Enforce a matching context cap against actual bytes. Active transports enter
/// with an exact buffered body; if a future/internal caller supplies a stream,
/// collect only up to the cap and replace the request body so valid bytes and
/// trailers remain available to the terminal handler.
async fn enforce_context_body_limit(
    ctx: &ReqCtx,
    path: &str,
    server_default: u64,
    req: &mut Request,
) -> Result<(), StatusCode> {
    let Some(limit) = matching_max_body_limit(ctx, path, server_default) else {
        return Ok(());
    };
    if let Some(size) = exact_request_body_size(req) {
        return if size <= limit {
            Ok(())
        } else {
            Err(StatusCode::PAYLOAD_TOO_LARGE)
        };
    }

    if req
        .extensions()
        .get::<hj_core::body::StreamingRequest>()
        .is_some()
    {
        let body = std::mem::replace(req.body_mut(), hj_core::empty_incoming());
        *req.body_mut() = hj_core::body::limit_incoming(body, limit);
        return Ok(());
    }

    use http_body_util::BodyExt;
    let mut body = std::mem::replace(req.body_mut(), hj_core::empty_incoming());
    let mut frames = std::collections::VecDeque::new();
    let mut size = 0u64;
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|_| StatusCode::BAD_REQUEST)?;
        if let Some(data) = frame.data_ref() {
            size = size
                .checked_add(data.len() as u64)
                .ok_or(StatusCode::PAYLOAD_TOO_LARGE)?;
            if size > limit {
                return Err(StatusCode::PAYLOAD_TOO_LARGE);
            }
        }
        frames.push_back(frame);
    }
    *req.body_mut() = BufferedRequestBody {
        frames,
        remaining_data: size,
    }
    .boxed();
    Ok(())
}

/// Most-specific enabled context that both matches `path` and declares a
/// response timeout. A more-specific context with no override inherits the
/// nearest declaring ancestor rather than masking it.
fn effective_response_timeout(ctx: &ReqCtx, path: &str) -> Option<u64> {
    ctx.vhost
        .contexts
        .iter()
        .filter(|c| c.enabled && c.timeout_override.is_some() && context_uri_matches(path, &c.uri))
        .max_by_key(|c| c.uri.len())
        .and_then(|c| c.timeout_override)
}

/// Why a rewrite-driven `[P]` target must be refused, if it is.
///
/// `[P]` URLs are request-influenceable (`.htaccess` authors; `$N`/`%N`
/// backrefs), so a target that names the origin's own local trust plane would
/// turn any `.htaccess` writer into a loopback peer: the control endpoints
/// (purge/ready, metrics, admin listeners) gate on the raw TCP peer being
/// loopback, and a same-host dial IS loopback. `unix:` transports reach local
/// sockets directly and are refused wholesale. Config-declared proxy targets
/// (`<context>` processors, websocket maps) are operator-trusted and skip this.
fn rewrite_proxy_target_refused(target: &ProxyTarget) -> Option<String> {
    if target.is_unix_transport() {
        return Some("unix-socket transports are not allowed in [P] targets".into());
    }
    None
}

/// OLS `encodeReqLine`: a request internally rewritten into a proxy context (or
/// websocket map) forwards the REWRITTEN path and query, re-encoded from the canonical
/// decoded path. An unrewritten request keeps the client's raw request target.
fn forward_rewritten_uri(
    req: &mut Request,
    rewritten: bool,
    orig_path: &str,
    orig_query: &str,
    cur_path: &str,
    cur_query: &str,
) -> Result<(), StatusCode> {
    if !rewritten || (cur_path == orig_path && cur_query == orig_query) {
        return Ok(());
    }
    let encoded = percent_encode_path(cur_path);
    let pq = if cur_query.is_empty() {
        encoded
    } else {
        format!("{encoded}?{cur_query}")
    };
    let mut parts = req.uri().clone().into_parts();
    match pq.parse::<http::uri::PathAndQuery>() {
        Ok(pq) => parts.path_and_query = Some(pq),
        Err(_) => return Err(StatusCode::BAD_REQUEST),
    }
    match http::Uri::from_parts(parts) {
        Ok(uri) => {
            *req.uri_mut() = uri;
            Ok(())
        }
        Err(_) => Err(StatusCode::BAD_REQUEST),
    }
}

/// The address screen for a resolved `[P]` authority: loopback, unspecified,
/// and link-local (cloud metadata services live there). Name resolution is
/// included because `/etc/hosts` pins (e.g. vhosts → 127.0.0.1 in R&D) are a
/// literal-screen bypass. Unresolvable = refused; the dial would fail anyway.
fn banned_resolved_authority(addrs: &[std::net::SocketAddr]) -> Option<String> {
    if addrs.is_empty() {
        return Some("resolved to no addresses".into());
    }
    addrs
        .iter()
        .find(|a| !public_proxy_ip(a.ip().to_canonical()))
        .map(|a| format!("{} is not a public-unicast destination", a.ip()))
}

// Same conservative special-use exclusions as the OCSP outbound recipient
// policy; exact operator-declared backends are handled separately below.
fn public_proxy_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(ip) => public_v4(ip),
        std::net::IpAddr::V6(ip) => public_v6(ip),
    }
}
fn public_v4(ip: std::net::Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(a == 0
        || a == 10
        || a == 127
        || a >= 224
        || (a == 100 && (64..=127).contains(&b))
        || (a == 169 && b == 254)
        || (a == 172 && (16..=31).contains(&b))
        || (a == 192 && (b == 168 || (b == 0 && (c == 0 || c == 2)) || (b == 88 && c == 99)))
        || (a == 198 && ((18..=19).contains(&b) || (b == 51 && c == 100)))
        || (a == 203 && b == 0 && c == 113))
}
fn public_v6(ip: std::net::Ipv6Addr) -> bool {
    let s = ip.segments();
    (0x2000..=0x3fff).contains(&s[0])
        && s[0] != 0x2002
        && !(s[0] == 0x2001 && (s[1] <= 0x1ff || s[1] == 0xdb8))
        && !(s[0] == 0x3fff && s[1] <= 0xfff)
}

/// `[P]` name lookups running at once. A lookup the request stopped waiting for
/// keeps its permit until the resolver returns, so slow DNS ties up at most this
/// many blocking-pool threads.
const P_RESOLVE_CONCURRENCY: usize = 8;
/// Requests that may wait for a lookup slot at once.
const P_RESOLVE_QUEUE: usize = 32;
const P_RESOLVE_SLOT_WAIT: std::time::Duration = std::time::Duration::from_millis(100);
const P_RESOLVE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3);
static P_RESOLVE_WORK: std::sync::LazyLock<Arc<tokio::sync::Semaphore>> =
    std::sync::LazyLock::new(|| Arc::new(tokio::sync::Semaphore::new(P_RESOLVE_CONCURRENCY)));
static P_RESOLVE_WAITING: std::sync::LazyLock<Arc<tokio::sync::Semaphore>> =
    std::sync::LazyLock::new(|| Arc::new(tokio::sync::Semaphore::new(P_RESOLVE_QUEUE)));

/// Why a `[P]` authority gets no address to dial.
#[derive(Debug, PartialEq, Eq)]
enum PTargetRefusal {
    /// Refused or unresolvable: 403.
    Refused(String),
    /// Every lookup slot is taken: 503, retryable.
    Busy,
}

/// Resolve a `[P]` authority (bounded), returning the addresses or a refusal.
/// A literal `ip:port` authority is parsed in place (no blocking-pool hop).
async fn resolve_p_target_authority(
    authority: &str,
) -> Result<Vec<std::net::SocketAddr>, PTargetRefusal> {
    if let Ok(addr) = authority.parse::<std::net::SocketAddr>() {
        return Ok(vec![addr]);
    }
    let authority = authority.to_string();
    resolve_bounded(
        &P_RESOLVE_WORK,
        &P_RESOLVE_WAITING,
        P_RESOLVE_TIMEOUT,
        move || {
            std::net::ToSocketAddrs::to_socket_addrs(&authority).map(|it| it.collect::<Vec<_>>())
        },
    )
    .await
}

/// Run `lookup` on the blocking pool under a `work` permit taken before it starts
/// and released only when it returns, waiting briefly (one of `waiting`) for one.
async fn resolve_bounded(
    work: &Arc<tokio::sync::Semaphore>,
    waiting: &Arc<tokio::sync::Semaphore>,
    timeout: std::time::Duration,
    lookup: impl FnOnce() -> std::io::Result<Vec<std::net::SocketAddr>> + Send + 'static,
) -> Result<Vec<std::net::SocketAddr>, PTargetRefusal> {
    let permit = {
        let Ok(_waiting) = waiting.clone().try_acquire_owned() else {
            return Err(PTargetRefusal::Busy);
        };
        match tokio::time::timeout(P_RESOLVE_SLOT_WAIT, work.clone().acquire_owned()).await {
            Ok(Ok(permit)) => permit,
            _ => return Err(PTargetRefusal::Busy),
        }
    };
    let refused = |why: String| Err(PTargetRefusal::Refused(why));
    match tokio::time::timeout(
        timeout,
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            lookup()
        }),
    )
    .await
    {
        Ok(Ok(Ok(addrs))) if !addrs.is_empty() => Ok(addrs),
        Ok(Ok(Ok(_))) => refused("resolved to no addresses".into()),
        Ok(Ok(Err(e))) => refused(format!("does not resolve ({e})")),
        Ok(Err(e)) => refused(format!("resolution task failed ({e})")),
        Err(_) => refused("resolution timed out".into()),
    }
}

/// The address to dial when a `[P]` authority names an operator-declared backend
/// (a global or vhost extProcessor, including its extra load-balance addresses, or a
/// vhost websocket map). A literal backend matches a resolved address exactly and
/// that exact address is dialed; a hostname backend matches only when the `[P]`
/// authority names it verbatim. No resolution happens here: this runs on every
/// `[P]` request, and a blocking lookup would stall the async worker.
fn operator_target_addr(
    global_ext: &std::collections::HashMap<String, hj_core::config::ExtProcessor>,
    vhost_ext: &[hj_core::config::ExtProcessor],
    websockets: &[hj_core::config::WebSocketMap],
    target_authority: &str,
    addrs: &[std::net::SocketAddr],
) -> Option<std::net::SocketAddr> {
    use hj_core::config::ExtAddress;

    let by_literal = |sa: std::net::SocketAddr| addrs.contains(&sa).then_some(sa);
    let by_host_port = |hp: &str| {
        let parsed = ProxyTarget::parse_url(hp).ok();
        let authority = parsed
            .as_ref()
            .map_or(hp, |target| target.authority.as_str());
        match authority.parse::<std::net::SocketAddr>() {
            Ok(sa) => by_literal(sa),
            Err(_) => target_authority
                .eq_ignore_ascii_case(authority)
                .then(|| addrs.first().copied())
                .flatten(),
        }
    };
    let by_address = |address: &ExtAddress| match address {
        ExtAddress::Tcp(sa) => by_literal(*sa),
        ExtAddress::HostPort(hp) => by_host_port(hp),
        ExtAddress::Uds(_) => None,
    };
    let by_processor = |ep: &hj_core::config::ExtProcessor| {
        std::iter::once(&ep.address)
            .chain(ep.extra_addresses.iter())
            .find_map(by_address)
    };

    global_ext
        .values()
        .chain(vhost_ext.iter())
        .find_map(by_processor)
        .or_else(|| websockets.iter().find_map(|ws| by_host_port(&ws.address)))
}

/// Screen a rewrite `[P]` authority and return the single address the proxy must dial.
///
/// Loopback/unspecified/link-local addresses reach the raw-peer-loopback-gated control
/// plane, so they are refused unless the authority names an operator-declared backend
/// (e.g. mcp-api on 127.0.0.1:8002). The caller pins the dial to the returned address:
/// letting the proxy resolve the name again would let a rebinding name answer the screen
/// with a public address and the dial with 127.0.0.1.
async fn screen_p_target(
    state: &ServerState,
    ctx: &ReqCtx,
    authority: &str,
) -> Result<std::net::SocketAddr, PTargetRefusal> {
    let addrs = resolve_p_target_authority(authority).await?;
    if let Some(addr) = operator_target_addr(
        &state.ext_by_name,
        &ctx.vhost.extra_ext_processors,
        &ctx.vhost.websockets,
        authority,
        &addrs,
    ) {
        return Ok(addr);
    }
    if let Some(why) = banned_resolved_authority(&addrs) {
        return Err(PTargetRefusal::Refused(why));
    }
    Ok(addrs[0])
}

#[cfg(test)]
mod proxy_screen_tests {
    use super::*;

    fn addr(ip: &str, port: u16) -> std::net::SocketAddr {
        std::net::SocketAddr::new(ip.parse().expect("test ip"), port)
    }

    #[test]
    fn unix_transports_are_refused_in_p_targets() {
        let t = ProxyTarget::parse_url("unix:/run/some.sock|/req/path").unwrap();
        assert!(rewrite_proxy_target_refused(&t).is_some());
        let t = ProxyTarget::parse_url("http://203.0.113.9:8080/x").unwrap();
        assert!(rewrite_proxy_target_refused(&t).is_none());
    }

    #[test]
    fn resolved_local_planes_are_refused() {
        assert!(banned_resolved_authority(&[addr("127.0.0.1", 9090)]).is_some());
        assert!(banned_resolved_authority(&[addr("127.8.8.8", 80)]).is_some());
        assert!(banned_resolved_authority(&[addr("0.0.0.0", 80)]).is_some());
        assert!(banned_resolved_authority(&[addr("169.254.169.254", 80)]).is_some());
        assert!(banned_resolved_authority(&[addr("::1", 80)]).is_some());
        assert!(banned_resolved_authority(&[addr("::ffff:127.0.0.1", 80)]).is_some());
        assert!(banned_resolved_authority(&[addr("fe80::1", 80)]).is_some());
        assert!(banned_resolved_authority(&[addr("8.8.8.8", 80)]).is_none());
        assert!(banned_resolved_authority(&[addr("10.1.2.3", 8080)]).is_some());
        assert!(banned_resolved_authority(&[]).is_some());
    }

    #[tokio::test]
    async fn localhost_authority_resolves_into_the_ban_list() {
        // `/etc/hosts` pins names to loopback on typical hosts; the literal screen
        // alone would miss exactly that bypass.
        let addrs = resolve_p_target_authority("localhost:9090")
            .await
            .expect("localhost resolves");
        assert!(banned_resolved_authority(&addrs).is_some());
    }

    fn ext(name: &str, address: hj_core::config::ExtAddress) -> hj_core::config::ExtProcessor {
        hj_core::config::ExtProcessor {
            name: name.into(),
            kind: hj_core::config::ExtKind::Proxy,
            address,
            extra_addresses: Vec::new(),
            load_balance: Default::default(),
            client_cert_file: None,
            client_key_file: None,
            max_conns: 10,
            init_timeout: std::time::Duration::from_secs(5),
            retry_timeout: std::time::Duration::ZERO,
            pc_keep_alive_timeout: std::time::Duration::from_secs(60),
            resp_buffer: false,
            env: Vec::new(),
            auto_start: 0,
            path: None,
            backlog: 0,
            instances: 0,
            run_on_startup: 0,
        }
    }

    #[test]
    fn special_use_and_mixed_answers_are_refused() {
        for ip in [
            "172.16.0.1",
            "192.168.1.1",
            "100.64.0.1",
            "198.18.0.1",
            "203.0.113.1",
            "224.0.0.1",
            "240.0.0.1",
            "fc00::1",
            "2001:db8::1",
            "2002:0a00:0001::1",
            "ff02::1",
            "::ffff:10.1.2.3",
        ] {
            assert!(banned_resolved_authority(&[addr(ip, 80)]).is_some(), "{ip}");
            assert!(banned_resolved_authority(&[addr("8.8.8.8", 80), addr(ip, 80)]).is_some());
        }
        assert!(banned_resolved_authority(&[addr("2606:4700:4700::1111", 443)]).is_none());
    }

    #[test]
    fn operator_backend_is_dialed_at_its_declared_address() {
        use hj_core::config::ExtAddress;
        let mut map = std::collections::HashMap::new();
        map.insert(
            "mcp-api".to_string(),
            ext("mcp-api", ExtAddress::Tcp(addr("127.0.0.1", 8002))),
        );
        assert_eq!(
            operator_target_addr(&map, &[], &[], "127.0.0.1:8002", &[addr("127.0.0.1", 8002)]),
            Some(addr("127.0.0.1", 8002))
        );
        assert_eq!(
            operator_target_addr(&map, &[], &[], "127.0.0.1:9090", &[addr("127.0.0.1", 9090)]),
            None
        );
        // A name answering {link-local, backend} is exempt only for the backend
        // address, and that is the one dialed.
        assert_eq!(
            operator_target_addr(
                &map,
                &[],
                &[],
                "rebind.example:8002",
                &[addr("169.254.169.254", 8002), addr("127.0.0.1", 8002)],
            ),
            Some(addr("127.0.0.1", 8002))
        );
    }

    #[test]
    fn hostname_backends_match_verbatim_without_resolution() {
        use hj_core::config::{ExtAddress, WebSocketMap};
        let vhost_ext = [ext(
            "api",
            ExtAddress::HostPort("backend.internal:8080".into()),
        )];
        let resolved = [addr("10.0.0.5", 8080)];
        assert_eq!(
            operator_target_addr(
                &Default::default(),
                &vhost_ext,
                &[],
                "BACKEND.internal:8080",
                &resolved
            ),
            Some(addr("10.0.0.5", 8080))
        );
        assert_eq!(
            operator_target_addr(
                &Default::default(),
                &vhost_ext,
                &[],
                "other.internal:8080",
                &resolved
            ),
            None
        );
        let ws = [WebSocketMap {
            uri: "/ws".into(),
            address: "127.0.0.1:8003".into(),
            upstream_ca_file: None,
        }];
        assert_eq!(
            operator_target_addr(
                &Default::default(),
                &[],
                &ws,
                "127.0.0.1:8003",
                &[addr("127.0.0.1", 8003)]
            ),
            Some(addr("127.0.0.1", 8003))
        );
    }

    #[test]
    fn load_balance_peers_count_as_operator_backends() {
        use hj_core::config::ExtAddress;
        let mut pool = ext("lb", ExtAddress::Tcp(addr("127.0.0.1", 8000)));
        pool.extra_addresses = vec![ExtAddress::Tcp(addr("127.0.0.1", 8001))];
        let mut map = std::collections::HashMap::new();
        map.insert("lb".to_string(), pool);
        assert_eq!(
            operator_target_addr(&map, &[], &[], "127.0.0.1:8001", &[addr("127.0.0.1", 8001)]),
            Some(addr("127.0.0.1", 8001))
        );
    }

    #[test]
    fn scheme_qualified_configured_backends_keep_private_network_support() {
        use hj_core::config::{ExtAddress, WebSocketMap};
        for scheme in ["http", "https", "h2", "h2s"] {
            let mut backend = ext(
                "api",
                ExtAddress::HostPort(format!("{scheme}://10.0.0.5:8080")),
            );
            backend.extra_addresses = vec![ExtAddress::HostPort(format!(
                "{scheme}://backend.internal:8081"
            ))];
            assert_eq!(
                operator_target_addr(
                    &Default::default(),
                    &[backend.clone()],
                    &[],
                    "10.0.0.5:8080",
                    &[addr("10.0.0.5", 8080)]
                ),
                Some(addr("10.0.0.5", 8080))
            );
            assert_eq!(
                operator_target_addr(
                    &Default::default(),
                    &[backend],
                    &[],
                    "backend.internal:8081",
                    &[addr("10.0.0.6", 8081)]
                ),
                Some(addr("10.0.0.6", 8081))
            );
        }
        let ws = [WebSocketMap {
            uri: "/ws".into(),
            address: "ws://10.0.0.7:8082".into(),
            upstream_ca_file: None,
        }];
        assert_eq!(
            operator_target_addr(
                &Default::default(),
                &[],
                &ws,
                "10.0.0.7:8082",
                &[addr("10.0.0.7", 8082)]
            ),
            Some(addr("10.0.0.7", 8082))
        );
    }

    #[tokio::test]
    async fn saturated_lookups_fail_fast_and_abandoned_ones_keep_their_slot() {
        let work = Arc::new(tokio::sync::Semaphore::new(1));
        let waiting = Arc::new(tokio::sync::Semaphore::new(4));
        let answer = vec![addr("203.0.113.9", 80)];
        let (release, stuck) = std::sync::mpsc::channel::<()>();
        let stuck_answer = answer.clone();
        let abandoned = resolve_bounded(
            &work,
            &waiting,
            std::time::Duration::from_millis(50),
            move || {
                let _ = stuck.recv();
                Ok(stuck_answer)
            },
        )
        .await;
        assert!(matches!(abandoned, Err(PTargetRefusal::Refused(_))));
        // The request gave up, but its lookup still holds the only slot.
        let started = std::time::Instant::now();
        let quick = answer.clone();
        assert_eq!(
            resolve_bounded(&work, &waiting, P_RESOLVE_TIMEOUT, move || Ok(quick)).await,
            Err(PTargetRefusal::Busy)
        );
        assert!(started.elapsed() < std::time::Duration::from_secs(1));
        assert_eq!(
            resolve_bounded(
                &work,
                &Arc::new(tokio::sync::Semaphore::new(0)),
                P_RESOLVE_TIMEOUT,
                || { Ok(Vec::new()) }
            )
            .await,
            Err(PTargetRefusal::Busy),
            "a full wait queue refuses without waiting"
        );
        release.send(()).unwrap();
        let free = tokio::time::timeout(std::time::Duration::from_secs(5), work.acquire())
            .await
            .expect("the abandoned lookup returns its slot");
        drop(free);
        let quick = answer.clone();
        assert_eq!(
            resolve_bounded(&work, &waiting, P_RESOLVE_TIMEOUT, move || Ok(quick)).await,
            Ok(answer)
        );
    }

    #[tokio::test]
    async fn literal_authorities_resolve_in_place() {
        assert_eq!(
            resolve_p_target_authority("203.0.113.9:80").await,
            Ok(vec![addr("203.0.113.9", 80)])
        );
        assert_eq!(
            resolve_p_target_authority("[::1]:8080").await,
            Ok(vec![addr("::1", 8080)])
        );
    }
}

/// (Tier 2) The strictest `bandwidthLimit` among the matching contexts that declare one;
/// the server-wide `<tuning>` rate when none matches. A declared context rate is an
/// OVERRIDE (it may raise as well as lower) — an operator scoping a limit to a subtree
/// is not served by a min-against-server-default rule that can never raise.
fn effective_bandwidth_vhost(
    vhost: &hj_core::config::VHostConfig,
    path: &str,
    server_default: u64,
) -> u64 {
    let mut best: Option<u64> = None;
    for c in &vhost.contexts {
        if !c.enabled || c.bandwidth_limit == 0 {
            continue;
        }
        if context_uri_matches(path, &c.uri) {
            best = Some(best.map_or(c.bandwidth_limit, |b| b.min(c.bandwidth_limit)));
        }
    }
    best.unwrap_or(server_default)
}

/// Any enabled context on this vhost declares a `bandwidthLimit` (the cheap pre-check
/// that keeps the per-request path capture off the hot path when none does).
fn has_bandwidth_context(vhost: &hj_core::config::VHostConfig) -> bool {
    vhost
        .contexts
        .iter()
        .any(|c| c.enabled && c.bandwidth_limit > 0)
}

/// Stamp the transport-facing egress rate onto a terminal response. Skipped entirely when
/// no context declares a rate — the connection-wide tuning default then applies.
fn stamp_bandwidth(ctx: &ReqCtx, path: &str, server_default: u64, resp: &mut Response) {
    stamp_bandwidth_vhost(&ctx.vhost, path, server_default, resp);
}

fn stamp_bandwidth_vhost(
    vhost: &hj_core::config::VHostConfig,
    path: &str,
    server_default: u64,
    resp: &mut Response,
) {
    if !has_bandwidth_context(vhost) {
        return;
    }
    let rate = effective_bandwidth_vhost(vhost, path, server_default);
    if rate > 0 {
        resp.extensions_mut().insert(PerConnBandwidth(rate));
    }
}

fn spawn_revalidate(
    state: &Arc<ServerState>,
    host_foreign: bool,
    ctx: &ReqCtx,
    req: &Request,
    key_hash: u64,
) {
    let Some(guard) = state.page_cache_refresh.try_begin(key_hash) else {
        return; // already refreshing this key, or the global concurrency cap is saturated
    };
    // Preserve the inputs that feed vary/identity, but force a full unconditional render.
    // Replaying HEAD or validators can only produce an unstorable HEAD/304 response.
    let sub = build_revalidation_request(req, RefreshCookie::Preserve);
    let state = state.clone();
    let mut ctx = ctx.clone();
    // Re-run rewrite from a clean slate: the captured ctx already holds the triggering
    // request's post-rewrite env, and dispatch re-runs rewrite — clear it so env isn't
    // double-applied (a fresh request starts with no rewrite env).
    ctx.env.clear();
    tokio::spawn(async move {
        let _guard = guard; // frees the per-key slot + the global permit on completion
        // `sub` carries the original request's host header, so this equals the triggering
        // request's host; recomputed here (off the hot path — revalidation only).
        let sub_host = lscache::request_host(&sub, &ctx);
        let mut check = None;
        let mut resp = dispatch(&state, host_foreign, sub_host, &mut ctx, sub, &mut check).await;
        if let Some(check) = check {
            let cache_fill = resp
                .extensions_mut()
                .remove::<Arc<lscache::InspectedCacheFill>>();
            finish_waf_response(&state, &ctx, &mut resp, check, cache_fill, false).await;
        }
        drain_response(resp).await;
    });
}

fn spawn_capsule_revalidate(
    state: &Arc<ServerState>,
    host_foreign: bool,
    ctx: &ReqCtx,
    req: &Request,
    key_hash: u64,
) {
    let Some(guard) = state.page_cache_refresh.try_begin(key_hash) else {
        return;
    };
    let public_cookie: Option<HeaderValue> = state
        .page_cache
        .as_ref()
        .and_then(|store| lscache::capsule_public_refresh_cookie(req.headers().get(COOKIE), store));
    let sub = build_revalidation_request(req, RefreshCookie::Replace(public_cookie));
    let state = state.clone();
    let mut ctx = ctx.clone();
    ctx.env.clear();
    tokio::spawn(async move {
        let _guard = guard;
        let sub_host = lscache::request_host(&sub, &ctx);
        let mut check = None;
        let mut resp = dispatch(&state, host_foreign, sub_host, &mut ctx, sub, &mut check).await;
        if let Some(check) = check {
            let cache_fill = resp
                .extensions_mut()
                .remove::<Arc<lscache::InspectedCacheFill>>();
            finish_waf_response(&state, &ctx, &mut resp, check, cache_fill, false).await;
        }
        drain_response(resp).await;
    });
}

#[cold]
async fn finish_waf_response(
    state: &Arc<ServerState>,
    ctx: &ReqCtx,
    resp: &mut Response,
    mut check: Box<crate::waf::ResponseCheck>,
    cache_fill: Option<Arc<lscache::InspectedCacheFill>>,
    allow_template: bool,
) {
    if let Some(waf) = state.waf.as_ref().filter(|waf| waf.checks_response()) {
        match check.inspect(resp, &state.body_budget).await {
            Ok(crate::waf::Verdict::Allow) => {
                if let Some(fill) = cache_fill {
                    fill.commit(state, ctx, resp.status(), allow_template);
                }
            }
            Ok(crate::waf::Verdict::Block(status)) => *resp = error_page(status),
            Err(error)
                if error.can_pass_response()
                    && waf.failure_policy() == crate::waf::FailurePolicy::Open =>
            {
                tracing::warn!(request_id = %ctx.request_id, %error, "WAF response inspection failure allowed by explicit fail-open policy");
            }
            Err(error) => {
                tracing::error!(request_id = %ctx.request_id, %error, "WAF response inspection failure rejected response");
                *resp = error_page(StatusCode::SERVICE_UNAVAILABLE);
            }
        }
    }
    check.attach(resp);
}

/// Read a background render's response to the end: a page-cache miss stored while it streams
/// (`--page-cache-stream-fill-vhosts`) commits only once its body has been fully read.
async fn drain_response(resp: Response) {
    let (_parts, body) = resp.into_parts();
    if let Body::Stream(mut body) = body {
        use http_body_util::BodyExt;
        while let Some(Ok(_)) = body.frame().await {}
    }
}

async fn dispatch(
    state: &Arc<ServerState>,
    host_foreign: bool,
    req_host: String,
    ctx: &mut ReqCtx,
    mut req: Request,
    waf_check: &mut Option<Box<crate::waf::ResponseCheck>>,
) -> Response {
    let esi_enabled = esi::enabled(state, &ctx.vhost_name);
    if esi_enabled && state.page_cache.is_some() {
        // LiteSpeed-aware PHP applications use this CGI variable to enable
        // cache and ESI integration. It is separate from any HTTP header.
        ctx.set_env("X-LSCACHE", "on");
    }
    let esi_fragment = req.extensions().get::<esi::Fragment>();
    let uncached_esi_fragment = esi_fragment.is_some_and(|fragment| !fragment.cacheable);
    if esi_fragment.is_some() {
        ctx.set_env("no-gzip", "1");
    }
    let has_request_trailers = req
        .extensions()
        .get::<hj_core::body::RequestTrailers>()
        .is_some();
    if has_request_trailers {
        ctx.set_env("HJ_REQUEST_HEADER_PRIVATE", "1");
    }
    // (SEC1) Enforce LiteSpeed `maxReqURLLen` (default 8192): reject an over-long
    // request-target (path + `?query`) with 414 before doing any work. The header
    // size limit is enforced at the transport layer (hyper `max_buf_size` /
    // `max_header_list_size`); this guards the URL the rewrite/stat path handles.
    let target_len = req.uri().path().len() + req.uri().query().map_or(0, |q| q.len() + 1);
    if target_len > state.serve_config.max_req_url_len {
        return error_page(StatusCode::URI_TOO_LONG);
    }

    // (#1 security) Hyper does NOT percent-decode the URI path, but the terminal
    // handlers (static via `clean_request_path`, LSAPI/script resolution) decode
    // it before touching the filesystem. If access control / header scoping ran
    // on the raw, still-encoded request-target while the handler opened the
    // DECODED file, a denied file could be reached via `%72`/`%2E`/`%2F` tricks.
    // Decode once, up front, so every consumer — the rewrite engine (whose `uri`
    // contract is "percent-decoded"), the access check, header/error scoping, and
    // the filesystem handlers — sees the exact same canonical path. A path that
    // cannot be decoded (bad escape), contains a NUL, or is not valid UTF-8 is
    // rejected outright (400), matching `clean_request_path`'s fail-closed stance.
    // `req.uri().path()` is already `&str` and `decode_request_path` returns an owned String, so
    // pass it directly — no intermediate `raw_path` allocation (the borrow ends at the call).
    let decoded_path = match decode_request_path(req.uri().path()) {
        Some(p) => p,
        None => return error_page(StatusCode::BAD_REQUEST),
    };
    // (M1 security) Canonicalize the decoded path *before* anything consumes it:
    // collapse `.`/`..`/empty segments while keeping the leading `/`. Apache
    // normalizes `..` up front, so a missing intermediate directory cannot be
    // used to defeat a per-directory deny. Previously `orig_path` still carried
    // raw `..` segments, so `load_chain_with_dirs` joined them literally — a
    // request like `/zz/../internal_data/config.php` (with `zz` absent) made the
    // chain loader stat `<docroot>/zz/../internal_data/.htaccess`, which ENOENTs
    // on the missing `zz` and silently SKIPS the protected `internal_data` deny,
    // even though the access check (which uses `resolved_rel_path`) DID collapse
    // to `/internal_data/config.php`. Collapsing here makes the chain load, the
    // rewrite engine, and the access check all operate on the same canonical
    // path. The front controller / existing rewrites already saw a leading-`/`
    // path, and a no-`.`/`..` path is unchanged by the collapse, so they are
    // unaffected.
    //
    // CRITICAL: preserve a TRAILING slash. `resolved_rel_path` collapses *every*
    // empty segment, including the one a trailing `/` produces, so it would turn
    // `/community/` into `/community`. That slash is load-bearing for directory
    // routing: `resolve_script`'s dir-index fallback gates on
    // `path.ends_with('/')`, so stripping it makes a request to a real
    // subdirectory whose only index is `index.php` resolve to `None` at the
    // LSAPI stage and fall through to the STATIC handler — which reads the
    // un-collapsed `req.uri()` (still `/community/`), resolves the directory, and
    // serves `community/index.php` as raw source (PHP source disclosure, the bug
    // class commit 0960ce0 fixed). Use the slash-preserving normalizer so the
    // canonical path the rewrite engine + dir-index routing see still ends in `/`
    // exactly as `req.uri()` does, while the access/header scoping helpers
    // continue to call `resolved_rel_path` (slash irrelevant there).
    let orig_path = normalized_request_path(&decoded_path);
    let orig_query = req.uri().query().unwrap_or("").to_string();
    let extended_websocket = req.method() == http::Method::CONNECT
        && req
            .extensions()
            .get::<hj_core::websocket::ExtendedConnect>()
            .is_some();
    // Enforce the context body cap before rewrite can return a terminal result
    // and before any page-cache lookup or handler. The transport-buffered body's
    // exact size is authoritative and therefore also covers requests with no
    // Content-Length. Fail closed if a future transport supplies an inexact
    // streaming body under a capped path.
    if !extended_websocket
        && let Err(status) = enforce_context_body_limit(
            ctx,
            &orig_path,
            state.serve_config.max_req_body_size as u64,
            &mut req,
        )
        .await
    {
        return error_page(status);
    }
    // Run the configured WAF before rewrite, cache lookup and terminal dispatch.
    // The sidecar can decide on omitted bodies. The embedded connector requires
    // a complete body within its configured inspection bound.
    if let Some(waf) = &state.waf {
        let include_body = req
            .extensions()
            .get::<hj_core::body::StreamingRequest>()
            .is_none()
            && exact_request_body_size(&req).is_some_and(|length| length <= waf.inspect_body_max());
        match waf.inspect(ctx, &mut req, &orig_path, include_body).await {
            Ok(crate::waf::RequestDecision::Allow(check)) => *waf_check = check,
            Ok(crate::waf::RequestDecision::Block(status)) => {
                let mut response = error_page(status);
                // A request-specific denial may carry a heuristically
                // cacheable status such as 404 or 410.
                deny_foreign_host_cdn_caching(&mut response);
                return response;
            }
            Err(error) if waf.failure_policy() == crate::waf::FailurePolicy::Open => {
                tracing::warn!(request_id = %ctx.request_id, %error, "WAF inspection failure allowed by explicit fail-open policy");
            }
            Err(error) => {
                tracing::error!(request_id = %ctx.request_id, %error, "WAF inspection failure rejected request");
                return error_page(StatusCode::SERVICE_UNAVAILABLE);
            }
        }
        if waf.checks_response() {
            req.headers_mut().insert(
                http::header::ACCEPT_ENCODING,
                HeaderValue::from_static("identity"),
            );
        }
    }
    // Borrow the original path/query; only the `Rewritten` arm below promotes them to Owned, so
    // the common unchanged case (e.g. a static `.bin` whose rewrite is a no-op) clones neither.
    let mut cur_path: Cow<str> = Cow::Borrowed(&orig_path);
    let mut cur_query: Cow<str> = Cow::Borrowed(&orig_query);
    let mut rewritten = false;

    // ---- 1. .htaccess chain (gated by allowOverride / autoLoadHtaccess) ----
    // (#10) Load the per-directory access-file chain when the vhost enables
    // `.htaccess` via EITHER signal: `<htAccess><allowOverride>` != 0 OR the
    // inline rewrite block's `autoLoadHtaccess`. The two are independent in the
    // common imported configs set `allowOverride=31` with no
    // `<rewrite>` block, while mcp sets `autoLoadHtaccess=1` with no
    // `<htAccess>` — so an `AND` would disable `.htaccess` for every vhost.
    // Vhosts that set neither policy get an
    // empty chain and run inline rules only, exactly as before. Each entry
    // carries its source directory so we can derive the per-directory prefix (#6).
    // An EXPLICIT `<allowOverride>0` still forbids the chain outright (overrides_enabled).
    let htaccess_enabled = ctx
        .vhost
        .overrides_enabled(ctx.vhost.rewrite.auto_load_htaccess);
    let chain_with_dirs: Vec<(PathBuf, Arc<Htaccess>)> = if htaccess_enabled {
        state.rewrite_cache.load_chain_with_dirs(
            &ctx.vhost.doc_root,
            &orig_path,
            ctx.vhost.access_file_name_or_default(),
        )
    } else {
        Vec::new()
    };
    // A flat view for the access / header / error-doc helpers (order preserved).
    let chain: Vec<Arc<Htaccess>> = chain_with_dirs.iter().map(|(_, h)| h.clone()).collect();

    // ---- 2. Seed server env (HTTPS=on for TLS), then SetEnvIf (#8b): merge into
    // ctx.env BEFORE the rewrite so later RewriteConds and Header env= guards see
    // the variables. HTTPS must be seeded first so `Header ... env=HTTPS` (HSTS)
    // and `%{ENV:HTTPS}` observe it, exactly as Apache/OLS set it. ----------------
    seed_server_env(ctx);
    let set_env_basename = set_env_scope_basename(state, ctx, &orig_path, &chain);
    if let Err(reason) = apply_set_env_scoped(
        ctx,
        &chain,
        &req,
        &orig_path,
        &orig_query,
        set_env_basename.as_deref(),
    ) {
        tracing::error!(request_id = %ctx.request_id, reason, "SetEnvIf evaluation failed closed");
        return error_page(StatusCode::INTERNAL_SERVER_ERROR);
    }

    if req.extensions().get::<AcmePlaintextOnly>().is_some() {
        return acme_plaintext_static(state, ctx, &chain, &orig_path, req).await;
    }

    // ---- 2b. Access control on the ORIGINAL request path, BEFORE rewrite ---
    // Apache/LiteSpeed evaluate <Files>/<FilesMatch>/Require + accessDenyDir
    // against the REQUESTED path; a rewrite (front controller, `[P]` proxy, ...)
    // must NOT bypass a deny. Without this, a denied-but-absent path (e.g.
    // `/.htpasswd`, `/secret.md`) would be front-controller-rewritten to
    // index.php and escape the deny (403 only happens for existing files), and a
    // `[P]` rule could proxy a denied path. The post-rewrite checks below still
    // catch a rewrite INTO a denied path; this adds the pre-rewrite guarantee.
    let orig_rel = rewrite_glue::rel_from_normalized(&orig_path);
    if access_denied(&chain, &orig_path, req.method().as_str(), ctx)
        || access_deny_dir(&state.acl, &ctx.vhost.doc_root, &orig_rel)
    {
        return error_doc_or_page(
            state,
            ctx,
            req.headers(),
            &chain,
            &orig_path,
            &orig_path,
            StatusCode::FORBIDDEN,
        )
        .await;
    }

    // Authorize the source resource before rewrite can return a redirect,
    // proxy response, or replace its directory chain with a different one.
    let mut authenticated_realms = Vec::new();
    if let Err(resp) = scoped_auth::enforce_chain(
        state,
        ctx,
        req.headers(),
        &chain,
        &orig_rel,
        &orig_path,
        &mut authenticated_realms,
    )
    .await
    {
        return response_util::auth_refusal(
            state,
            ctx,
            req.headers(),
            &chain,
            &orig_path,
            &orig_path,
            resp,
        )
        .await;
    }
    let original_indexes = effective_index_files(state, ctx, &chain);
    let original_script_split = split_script_path(state, ctx, &orig_path, original_indexes, &chain);
    let scripts_enabled = suffix_routing::vhost_scripts_enabled(state, ctx);
    let mut original_target = scripts_enabled
        .then(|| {
            original_script_split
                .as_ref()
                .and_then(|(path, _, _)| opened_target_path(path).ok())
        })
        .flatten();
    if let Err(resp) = scoped_auth::enforce_mapped_resources(
        state,
        ctx,
        ResourceRequest::new(&req, &orig_query),
        &orig_path,
        &orig_path,
        &chain,
        scripts_enabled
            .then(|| {
                original_script_split
                    .as_ref()
                    .map(|(path, _, _)| path.as_path())
            })
            .flatten(),
        original_target.as_deref(),
        &mut authenticated_realms,
    )
    .await
    {
        return response_util::auth_refusal(
            state,
            ctx,
            req.headers(),
            &chain,
            &orig_path,
            &orig_path,
            resp,
        )
        .await;
    }

    // ---- 3. Rewrite -------------------------------------------------------
    let _rt = state
        .telemetry
        .sample_phase(crate::telemetry::PHASE_SAMPLE_RATE)
        .then(std::time::Instant::now);
    let mut rewrite_trace = RewriteTrace::default();
    let mut rw_result = run_rewrite_traced(
        state,
        ctx,
        &req,
        &chain_with_dirs,
        &cur_path,
        &cur_query,
        &mut rewrite_trace,
    );
    if let Some(t) = _rt {
        state.telemetry.shard().phase_rewrite.record(t.elapsed());
    }
    // (#836) Each move into a different chain is an internal redirect (Apache/OLS):
    // the hop URI passes that chain's access phase before the outcome its rules
    // produced is honoured. Fail closed, rendered with the hop's chain. The final
    // rewritten path is still checked below like any rewrite target.
    // A rewrite `[E=Cache-Vary:…]` makes this request vary per URL (see lscache).
    let mut cache_vary_env = false;
    let hop_render: Option<(Vec<Arc<Htaccess>>, &str)> = match rewrite_trace.hops.last() {
        None => None,
        Some(last) => {
            cache_vary_env |= merge_rewrite_env(ctx, rw_result.take_env());
            for hop in &rewrite_trace.hops {
                let hop_chain: Vec<Arc<Htaccess>> =
                    hop.chain.iter().map(|(_, h)| h.clone()).collect();
                if let Err(resp) = enforce_hop_access(
                    state,
                    ctx,
                    &mut req,
                    &hop_chain,
                    &hop.path,
                    &hop.query,
                    &orig_path,
                    &mut authenticated_realms,
                )
                .await
                {
                    return resp;
                }
            }
            Some((
                last.chain.iter().map(|(_, h)| h.clone()).collect(),
                last.path.as_str(),
            ))
        }
    };
    // A terminal outcome is rendered with the chain (and path) whose rules produced it.
    let (outcome_chain, outcome_path): (&[Arc<Htaccess>], &str) = match &hop_render {
        Some((hop_chain, hop_path)) => (hop_chain, hop_path),
        None => (&chain, &orig_path),
    };
    // A terminal `[P]` proxy target is DEFERRED to the dispatch site after the cache context
    // (cc) is built (below) so a cacheable proxied response can participate in the origin page
    // cache, like the proxy-<context>/LSAPI/static paths; `None` for every other outcome.
    let mut proxy_target: Option<(String, Option<String>, bool)> = None;
    match rw_result {
        RwResult::Failed { reason } => {
            tracing::error!(request_id = %ctx.request_id, reason, "rewrite evaluation failed closed");
            return error_page(StatusCode::INTERNAL_SERVER_ERROR);
        }
        RwResult::InvalidTarget => {
            tracing::debug!(request_id = %ctx.request_id, "rewritten target does not decode");
            return error_doc_or_page(
                state,
                ctx,
                req.headers(),
                outcome_chain,
                outcome_path,
                &orig_path,
                StatusCode::BAD_REQUEST,
            )
            .await;
        }
        RwResult::Proxy {
            target_url,
            proxy_host,
            env,
            authority_substituted,
        } => {
            if extended_websocket {
                return error_page(StatusCode::NOT_FOUND);
            }
            // Merge the rewrite chain's env (incl. preceding `[E=]` rulesets) into ctx.env so
            // env-gated `Header ... env=` directives fire on the proxied response, and so
            // `[E=no-cache]` is visible to the page-cache lookup at the deferred dispatch below.
            cache_vary_env |= merge_rewrite_env(ctx, env);
            proxy_target = Some((target_url, proxy_host, authority_substituted));
        }
        RwResult::Redirect {
            code,
            location,
            env,
        } => {
            merge_rewrite_env(ctx, env);
            // (#11) `Header always set` applies to a rewrite-generated 3xx too (Apache
            // scopes `always` to redirects — directives.rs), matching the Status arm.
            let mut resp = redirect(code, &location);
            let rel = resolved_rel_path(outcome_path);
            apply_response_headers_for_request(
                ctx,
                outcome_chain,
                &rel,
                &orig_path,
                Some(req.headers()),
                &mut resp,
            );
            return resp;
        }
        RwResult::Status { code, env } => {
            // (#8) [R=NNN] with a non-3xx status: respond with that bare status,
            // applying any [E=...] / Header set directives, and NO Location or
            // "moved" body. The CORS preflight rule is the live example.
            merge_rewrite_env(ctx, env);
            let rel = resolved_rel_path(outcome_path);
            // Apache routes a 4xx/5xx `[R=]` through `ap_die`, so ErrorDocument applies.
            if let Ok(status) = StatusCode::from_u16(code)
                && code >= 400
            {
                return error_doc_or_page(
                    state,
                    ctx,
                    req.headers(),
                    outcome_chain,
                    outcome_path,
                    &orig_path,
                    status,
                )
                .await;
            }
            let mut resp = status_response(code);
            apply_response_headers_for_request(
                ctx,
                outcome_chain,
                &rel,
                &orig_path,
                Some(req.headers()),
                &mut resp,
            );
            return resp;
        }
        RwResult::Forbidden { env } => {
            merge_rewrite_env(ctx, env);
            return error_doc_or_page(
                state,
                ctx,
                req.headers(),
                outcome_chain,
                outcome_path,
                &orig_path,
                StatusCode::FORBIDDEN,
            )
            .await;
        }
        RwResult::Gone { env } => {
            merge_rewrite_env(ctx, env);
            return error_doc_or_page(
                state,
                ctx,
                req.headers(),
                outcome_chain,
                outcome_path,
                &orig_path,
                StatusCode::GONE,
            )
            .await;
        }
        RwResult::Rewritten { path, query, env } => {
            cur_path = Cow::Owned(path);
            // `None` = the rewrite left no query (e.g. `[QSD]`) → empty, not the original.
            cur_query = Cow::Owned(query.unwrap_or_default());
            rewritten = true;
            cache_vary_env |= merge_rewrite_env(ctx, env);
        }
        RwResult::Unchanged { env } => {
            cache_vary_env |= merge_rewrite_env(ctx, env);
        }
    }

    // (#8) A rewrite that routes into a directory whose .htaccess was NOT already loaded must
    // consult the DESTINATION directory's chain for the post-rewrite access checks — otherwise a
    // <Files>/<FilesMatch>/Require deny living in the dir the request was rewritten INTO is never
    // seen (the chain was built for orig_path's ancestor dirs). The original chain already covers
    // every ANCESTOR of orig_path, so a reload is only needed when the destination directory is NOT
    // an ancestor-or-equal of the original's — i.e. the rewrite went sideways or DEEPER. This keeps
    // the hot front-controller rewrite (/whats-new/ -> /index.php: root "/" IS an ancestor of
    // "/whats-new/") paying nothing, while a rewrite into "/protected/x" reloads. Mirrors Apache's
    // internal-redirect re-evaluation. Not triggered by the live config (its directory-crossing
    // rules are all external [R] redirects), so this closes a latent gap with zero hot-path or
    // live-behavior change.
    let reloaded = rewritten
        && htaccess_enabled
        && !url_parent_dir(&orig_path).starts_with(url_parent_dir(&cur_path));
    let chain: Vec<Arc<Htaccess>> = if reloaded {
        state
            .rewrite_cache
            .load_chain_with_dirs(
                &ctx.vhost.doc_root,
                &cur_path,
                ctx.vhost.access_file_name_or_default(),
            )
            .into_iter()
            .map(|(_, h)| h)
            .collect()
    } else {
        chain
    };

    // The docroot-relative, normalized path used for access / header scoping. When the rewrite
    // left the path unchanged (the common case), this equals `orig_rel` already computed for the
    // pre-rewrite access check — reuse it (a move, no second normalization alloc).
    let rel_path: Cow<'_, str> = if rewritten {
        Cow::Owned(resolved_rel_path(&cur_path))
    } else {
        Cow::Borrowed(orig_rel)
    };

    // A rewrite may route an originally unbounded URI into a context with a
    // tighter cap. Recheck the final normalized path before any access result,
    // page-cache lookup, or terminal handler. If the original-path check had to
    // collect a stream, the replacement body now has an exact size and this is
    // a cheap comparison.
    if !extended_websocket
        && let Err(status) = enforce_context_body_limit(
            ctx,
            cur_path.as_ref(),
            state.serve_config.max_req_body_size as u64,
            &mut req,
        )
        .await
    {
        return error_page(status);
    }

    // ---- 4. ACCESS enforcement (#1): a denied path is a 403 BEFORE any
    // terminal handler (proxy / LSAPI / static). Fail-safe: any matching
    // `denied` section anywhere in the chain wins. A reloaded destination
    // chain is judged after its own env phase, as an internal redirect. ----
    let destination_ctx = if reloaded {
        match chain_access_ctx(
            state,
            ctx,
            &chain,
            ResourceRequest::new(&req, &cur_query),
            &cur_path,
        ) {
            Ok(Cow::Owned(scoped)) => Some(scoped),
            Ok(Cow::Borrowed(_)) => None,
            Err(reason) => {
                tracing::error!(request_id = %ctx.request_id, reason, "destination SetEnvIf evaluation failed closed");
                return error_page(StatusCode::INTERNAL_SERVER_ERROR);
            }
        }
    } else {
        None
    };
    if access_denied(
        &chain,
        &cur_path,
        req.method().as_str(),
        destination_ctx.as_ref().unwrap_or(ctx),
    ) {
        return error_doc_or_page(
            state,
            ctx,
            req.headers(),
            &chain,
            &cur_path,
            &orig_path,
            StatusCode::FORBIDDEN,
        )
        .await;
    }
    // (M4 security) `accessDenyDir` enforcement: the resolved docroot-relative
    // path is mapped to its absolute on-disk path and tested against the
    // compiled deny globs (`security.access_deny_dir` PLUS the built-in `.ht*`
    // default). `deny_dir_match` was previously DEAD CODE — built but never
    // called — so configured deny dirs (and the `.htaccess`/`.htpasswd`
    // protection every vhost is supposed to have, LiteSpeed/Apache parity) were
    // not enforced. We gate ALL terminal handlers (proxy / LSAPI / static) here,
    // alongside the chain access check above, so e.g. a request for any
    // `.htaccess` is a 403 regardless of which handler would otherwise serve it.
    if access_deny_dir(&state.acl, &ctx.vhost.doc_root, &rel_path) {
        return error_doc_or_page(
            state,
            ctx,
            req.headers(),
            &chain,
            &cur_path,
            &orig_path,
            StatusCode::FORBIDDEN,
        )
        .await;
    }
    if context_slash_redirect(&ctx.vhost.contexts, &cur_path) {
        let mut location = percent_encode_path(&format!("{cur_path}/"));
        if !cur_query.is_empty() {
            location.push('?');
            location.push_str(&cur_query);
        }
        let mut resp = redirect(301, &location);
        apply_response_headers_for_request(
            ctx,
            &chain,
            &rel_path,
            &orig_path,
            Some(req.headers()),
            &mut resp,
        );
        return resp;
    }
    if let Some(status) = context_refusal(&ctx.vhost.contexts, &cur_path) {
        return error_doc_or_page(
            state,
            ctx,
            req.headers(),
            &chain,
            &cur_path,
            &orig_path,
            status,
        )
        .await;
    }
    // (#1, PATH_INFO deny bypass) `<Files>`/`<FilesMatch>` are scoped by Apache to
    // the file the request MAPS TO — i.e. the resolved script — not the trailing
    // PATH_INFO segment. When `split_script_path` would route `/config.php/x` to
    // script `/config.php` (PATH_INFO `/x`), the access check above only saw
    // basename `x` and missed a `<FilesMatch "config\.php$"> Require all denied`.
    // Re-run the access decision against the SCRIPT's docroot-relative path so a
    // denied script cannot be executed by appending a PATH_INFO segment. We only
    // do the extra check when the resolved script path differs from `rel_path`
    // (i.e. there IS a PATH_INFO tail), so the common no-PATH_INFO case is
    // unaffected. Both the literal (`/install.php/x`) and the encoded
    // (`/install.php%2Fx`, already decoded upstream) forms hit this.
    // Resolve the script split ONCE (B5): `cur_path` is final after rewrite (line ~614) and is
    // not mutated below, so both this PATH_INFO-deny re-check and the suffix routing in step 7
    // need the identical split. Computed here so the MISS path doesn't scan + stat-lookup twice;
    // a cache HIT / WS / proxy returns before step 7 and simply drops it (one call, as before).
    let index_files = effective_index_files(state, ctx, &chain);
    let script_split = if !scripts_enabled {
        None
    } else if rewritten {
        split_script_path(state, ctx, &cur_path, index_files, &chain)
    } else {
        original_script_split
    };
    let precompressed_script_candidate = suffix_routing::path_may_resolve_to_precompressed_script(
        state,
        ctx,
        &cur_path,
        index_files,
        &chain,
    );
    let alternate_static_root = static_location_override(ctx, &cur_path).is_some();
    let unresolved_script_candidate = script_split.is_none()
        && (!scripts_enabled || alternate_static_root)
        && suffix_routing::path_may_resolve_to_script(state, ctx, &cur_path, index_files, &chain);
    let disabled_script_candidate = !scripts_enabled && unresolved_script_candidate;
    let mut pinned_script_target = None;
    if let Some((script_abs, _script_name, _path_info)) = &script_split
        && scripts_enabled
    {
        // `accessDenyDir` is a filesystem-target policy. The lexical request-path check above
        // cannot see a PHP symlink whose target is inside a denied tree, so resolve through an
        // opened descriptor and retain that exact target as lsphp's SCRIPT_FILENAME. An
        // unrewritten request keeps the script the source checks opened and authorized.
        let target = if rewritten {
            allowed_script_target(&state.acl, script_abs)
        } else {
            original_target
                .take()
                .filter(|target| !state.acl.deny_dir_match(target))
        }
        .filter(|target| !script_through_withdrawn_symlink(ctx, &chain, script_abs, target));
        let Some(target) = target else {
            return error_doc_or_page(
                state,
                ctx,
                req.headers(),
                &chain,
                &cur_path,
                &orig_path,
                StatusCode::FORBIDDEN,
            )
            .await;
        };
        pinned_script_target = Some(target);
        // Re-run the access decision against the RESOLVED script whenever it differs from the
        // request path — covering BOTH the PATH_INFO tail (`/config.php/x` → script `/config.php`)
        // AND a DirectoryIndex resolution (`/dir/` → `/dir/index.php`). `<Files>`/`<FilesMatch>`
        // are scoped to the file the request MAPS TO, so the earlier check on the request path
        // (basename `x`, or the directory `dir`) misses a deny on the script's basename.
        //
        // Derive the rel path from the RESOLVED script's absolute path (strip the docroot), NOT
        // `script_name`: for a DirectoryIndex `resolve_script` returns `script_name` = the request
        // directory (`/protected/`), so keying off it leaves `script_rel == rel_path` and the
        // re-check is skipped — letting a `<Files "index.php"> Require all denied` be bypassed by
        // requesting the directory. `script_abs` is the actual index file, so it does not.
        if let Ok(rel) = script_abs.strip_prefix(&ctx.vhost.doc_root) {
            // Re-canonicalize to the LEADING-SLASH form `resolved_rel_path` produces and that the
            // htaccess access matchers expect: path-anchored rules (`<DirectoryMatch>`, `<If
            // "%{REQUEST_URI} =~ m#^/...#">`) regex-match the full rel_path, so the bare
            // `strip_prefix` output (no leading slash) would silently miss every path-anchored deny.
            // `access_deny_dir` trims the leading slash itself, so the slash form is correct there too.
            let script_rel = format!("/{}", rel.to_string_lossy());
            // Re-run BOTH deny mechanisms (the `.htaccess` `<Files>`/`Require` chain AND the
            // `accessDenyDir` glob set) against the resolved script, mirroring the request-path check.
            if script_rel != rel_path
                && (access_denied(
                    &chain,
                    &script_rel,
                    req.method().as_str(),
                    destination_ctx.as_ref().unwrap_or(ctx),
                ) || access_deny_dir(&state.acl, &ctx.vhost.doc_root, &script_rel))
            {
                return error_doc_or_page(
                    state,
                    ctx,
                    req.headers(),
                    &chain,
                    &cur_path,
                    &orig_path,
                    StatusCode::FORBIDDEN,
                )
                .await;
            }
        }
    }

    // Independently authorize the final URL and the resources it maps to. The
    // original source check above remains in force; credentials for a sibling
    // realm cannot substitute for either resource's own effective requirements.
    if let Err(resp) = scoped_auth::enforce_mapped_resources(
        state,
        ctx,
        ResourceRequest::new(&req, &cur_query),
        &orig_path,
        &cur_path,
        &chain,
        scripts_enabled
            .then(|| script_split.as_ref().map(|(path, _, _)| path.as_path()))
            .flatten(),
        pinned_script_target.as_deref(),
        &mut authenticated_realms,
    )
    .await
    {
        return response_util::auth_refusal(
            state,
            ctx,
            req.headers(),
            &chain,
            &cur_path,
            &orig_path,
            resp,
        )
        .await;
    }

    // A rewrite into another directory is an internal redirect: that directory's own
    // mod_alias `Redirect`s judge the rewritten URL, once its access rules, its context
    // and its realm have passed (an unauthenticated client learns no target).
    // (The originating chain's redirects were judged on the requested URL, with the
    // rewrite.)
    if reloaded
        && let Some((code, mut location)) = chain
            .iter()
            .rev()
            .filter(|ht| ht.has_alias_redirects())
            .find_map(|ht| ht.alias_redirect(&cur_path, req.method().as_str(), percent_encode_path))
    {
        if !cur_query.is_empty() && !location.contains('?') {
            location.push('?');
            location.push_str(&cur_query);
        }
        let mut resp = redirect(code, &location);
        apply_response_headers_for_request(
            ctx,
            &chain,
            &rel_path,
            &orig_path,
            Some(req.headers()),
            &mut resp,
        );
        return resp;
    }
    // Late RequestHeader fixups run only after the final resource's access and
    // authentication decisions. The originating client identity remains pinned.
    if chain.iter().any(|ht| ht.has_request_headers()) {
        let target_basename = script_split
            .as_ref()
            .and_then(|(path, _, _)| path.file_name())
            .and_then(|name| name.to_str());
        let header_values = chain
            .iter()
            .any(|file| file.has_request_header_templates())
            .then(|| htaccess_apply::header_value_context(ctx, &orig_path));
        match hj_rewrite::apply_request_headers_with_context(
            chain.iter().map(AsRef::as_ref),
            &rel_path,
            target_basename,
            &orig_path,
            &ctx.env,
            req.headers_mut(),
            state.server.tuning.max_req_header_size,
            header_values.as_ref(),
        ) {
            Ok(true) => ctx.set_env("HJ_REQUEST_HEADER_PRIVATE", "1"),
            Ok(false) => {}
            Err(error) => {
                tracing::warn!(%error, request_id = %ctx.request_id, "request header mutation failed");
                return error_page(StatusCode::INTERNAL_SERVER_ERROR);
            }
        }
    }

    // ---- 4c. Origin full-page cache lookup (LSCache equivalent) ----------
    // Runs AFTER rewrite/ACL merged the `[E=no-cache]` env (so logged-in/AJAX
    // bypass is visible) but keys by the ORIGINAL request URI `orig_path`/
    // `orig_query`, NOT the rewrite-resolved `cur_path`. The XenForo front
    // controller rewrites every page to `/index.php`, so keying by `cur_path`
    // would collapse all pages to one entry and serve the wrong page (this was
    // a real cache-poisoning bug). LSCache likewise keys by `REQUEST_URI`.
    // Inert unless `--page-cache` is set. `method`/`host`/`cookie` are captured
    // here while `req` is still owned, and reused identically by the store seams
    // below so the lookup and store keys always agree.
    // Do not replay a cached response across a route that is script-shaped but
    // unresolved in the main docroot (an alternate static root may contain the
    // source), or across a precompressed script representation.
    // A GET whose script already ran on the serving core (`LsapiResume`) is finished here, never
    // looked up or stored: the lookup could answer from the cache and drop the executed
    // response with its purge headers, or park behind a single-flight leader holding it. The
    // store step still executes its purges and strips its control headers.
    let resumed_get = matches!(*req.method(), http::Method::GET | http::Method::HEAD)
        && req.extensions().get::<hj_lsapi::LsapiResume>().is_some();
    if resumed_get {
        crate::script_memo::RESUMED_GET.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
    if state.waf.as_ref().is_some_and(|waf| waf.checks_response()) {
        ctx.set_env("no-gzip", "1");
        // A 304 would reuse bytes sent under an earlier WAF decision. Apply
        // this after RequestHeader fixups so the cache and backend both see
        // an unconditional GET.
        if req.method() == http::Method::GET && state.page_cache.is_some() {
            req.headers_mut().remove(http::header::IF_NONE_MATCH);
            req.headers_mut().remove(http::header::IF_MODIFIED_SINCE);
        }
    }
    let cache_on = state.page_cache.is_some()
        && !uncached_esi_fragment
        && !extended_websocket
        && !has_request_trailers
        && !resumed_get
        && !unresolved_script_candidate
        && !precompressed_script_candidate
        && lscache::raw_path_is_cache_canonical(req.uri().path(), &orig_path)
        && lscache::raw_host_is_cache_canonical(&req, ctx.is_tls)
        // A handshake belongs to the upgrade relay (OLS routes it before cache), and a
        // stale hit's revalidation would dial the backend replaying the Upgrade headers.
        && !is_websocket_upgrade(req.headers())
        // (#857) A rule or SetEnvIf on an input outside the key (client address,
        // port, protocol, time, env) shapes the response: neither serve nor store.
        // Covers the request's chain, every chain a rewrite ran (#826) and the
        // reloaded destination chain whose headers finalize the response.
        && !rewrite_glue::page_cache_unkeyed(
            state,
            ctx,
            chain_with_dirs
                .iter()
                .chain(rewrite_trace.extra.iter())
                .map(|(_, h)| &**h)
                .chain(chain.iter().map(|h| &**h)),
        );
    // (#983) Only GET/HEAD ever read or populate an entry, so only they need the key
    // inputs below. Every other method keeps `cc.enabled = cache_on`: its response still
    // executes purges and is classified in the store, and its lookup records the bypass.
    let cache_keyed = cache_on && matches!(*req.method(), http::Method::GET | http::Method::HEAD);
    let cache_method = req.method().clone();
    // Reuse the host already computed in `handle()` (B4) instead of recomputing the identical
    // value; dropped unused when the cache is off (cache_host stays empty as before).
    let cache_host = if cache_on { req_host } else { String::new() };
    // A resumed GET is not looked up or stored (`cache_on` is off), but the store step still ends a
    // private session on a response that replaces its cookie, which it reads from this value.
    let cache_cookie = if cache_keyed || resumed_get {
        cookie_header_joined(req.headers())
    } else {
        None
    };
    // Collision guard identity: scheme + canonical vhost + the canonical request path.
    // A cached entry is only ever served when this matches, so a key bug can never serve
    // the wrong page — it degrades to a miss. Scheme is included for the same reason it is
    // in the cache key: an HTTP-origin canonical 301 must never match an HTTPS request
    // (cross-scheme redirect loop). Reused by the store seams below.
    //
    // (#6) Use the CANONICAL `orig_path` (percent-decoded + dot-normalized), the SAME
    // path that feeds the cache key — NOT the raw `req.uri().path()`. Two
    // encoding-variants of one URL (`/index.php` vs `/index%2Ephp`) share a key but,
    // with the raw path, produced DIFFERENT identities — so every lookup failed the
    // guard, re-rendered, and overwrote: an endless overwrite cycle that nullified the
    // cache for any URL with a valid percent-encoded variant CF doesn't normalize. The
    // guard still distinguishes genuinely-different `orig_path`s (its collision-detection
    // purpose); it just no longer fires on encoding-equal URLs.
    // (#5/#20) Identify by the canonical vhost name, NOT the raw `cache_host`. The key
    // already collapses every Host value routed to a vhost onto one entry (#5); embedding
    // the raw Host here would instead make each distinct attacker-chosen Host MISS the
    // shared entry, re-render, and overwrite (a Host cache-buster + a flood of false
    // collision-guard warnings). The vhost name still refuses a genuine cross-vhost key
    // collision (same path routed to a different vhost on a shared cache). An EXACT
    // vhostMap alias is the one bounded exception (#938): the backend renders the raw Host,
    // so the alias is folded into both the key and this identity.
    let cache_identity = if cache_keyed {
        let mut identity = cache_identity_for(
            ctx.is_tls,
            &ctx.vhost_name,
            lscache::cache_alias_host(&ctx.vhost_name, &cache_host, host_foreign),
            &orig_path,
        );
        if esi_enabled {
            // An older binary uses the same URL key but does not know the ESI
            // marker. Its collision guard must reject our persisted template.
            identity.insert_str(0, "esi-v1:");
        }
        identity
    } else {
        String::new()
    };
    // A Host that reached this vhost ONLY via the listener's `*` wildcard (it is neither an
    // exact vhostMap domain nor the default vhost's own name) is foreign to the resolved
    // vhost — e.g. an unconfigured `www.publisher.example` falling through to the
    // `forum.example` default. Since the cache keys by the resolved vhost, serving it the
    // default vhost's cached page would mask the backend's canonical 301 and leak one brand's
    // content under another's hostname (the foreign-host regression). When set, the lookup
    // bypasses and the store is skipped — LiteSpeed LSCache embeds the Host in its key, so a
    // foreign host misses there by construction. `host_foreign` is computed once in `handle()`
    // (the same `request_host` the cache keys by) and gates BOTH this and the CF de-cache, so
    // an explicitly-configured alias (a `www.` listed in a vhostMap, like `www.tenant.example`)
    // stays cacheable while an unconfigured `www.` does not.
    let cache_host_foreign = cache_on && host_foreign;
    let cache_has_range = cache_on && req.headers().contains_key(http::header::RANGE);
    let cache_render_epoch = if cache_keyed {
        state
            .page_cache
            .as_ref()
            .map(|pc| pc.purge_epoch())
            .unwrap_or(0)
    } else {
        0
    };
    let _cache_render_guard = if cache_keyed {
        state
            .page_cache
            .as_ref()
            .map(|pc| pc.begin_render(cache_render_epoch))
    } else {
        None
    };
    // (#275) The public vary discriminant, computed ONCE for the lookup + all
    // store sites (build_cache_key/capsule_key otherwise re-split the Cookie
    // header per call).
    let cache_vary = if cache_keyed {
        state
            .page_cache
            .as_ref()
            .map(|pc| {
                hj_pagecache::compute_vary_value_with_defaults(
                    cache_cookie.as_deref(),
                    &pc.config().vary_cookies,
                    &pc.config().vary_defaults,
                )
            })
            .unwrap_or_default()
    } else {
        String::new()
    };
    // Built once, threaded unchanged to the lookup + all three store sites so their
    // keys + identity guard can never drift apart (see lscache::CacheCtx).
    let origin_vary = if cache_keyed {
        req.headers()
            .get(http::header::ORIGIN)
            .map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned())
    } else {
        None
    };
    let (ua_class, header_vary) = if cache_keyed {
        // From every chain whose conds actually ran (the request's chain plus any
        // destination chain a cross-directory rewrite ran, #826) plus the vhost's
        // inline rules.
        let vary_chain: Cow<'_, [(PathBuf, Arc<Htaccess>)]> = if rewrite_trace.extra.is_empty() {
            Cow::Borrowed(&chain_with_dirs)
        } else {
            Cow::Owned(
                chain_with_dirs
                    .iter()
                    .chain(rewrite_trace.extra.iter())
                    .cloned()
                    .collect(),
            )
        };
        (
            rewrite_glue::page_cache_ua_class(state, ctx, &vary_chain, req.headers()),
            rewrite_glue::page_cache_header_vary(state, ctx, &vary_chain, req.headers()),
        )
    } else {
        (None, None)
    };
    // Auth-protected routes (forward_auth / jwt_auth / basic_auth) must never read
    // from or populate the public page cache, preventing cross-user data leakage
    // even if a backend omits `Cache-Control: private`. `orig_path` is already
    // single-decoded and dot-normalized at the top of `dispatch`; match directly
    // without a second decode.
    let has_any_auth = !ctx.vhost.forward_auth.is_empty()
        || !ctx.vhost.jwt_auth.is_empty()
        || !ctx.vhost.basic_auth.is_empty();
    let auth_protected = if has_any_auth {
        ctx.vhost
            .forward_auth
            .iter()
            .any(|r| r.matches_path(&orig_path))
            || ctx
                .vhost
                .jwt_auth
                .iter()
                .any(|r| r.matches_path(&orig_path))
            || ctx
                .vhost
                .basic_auth
                .iter()
                .any(|r| r.matches_path(&orig_path))
    } else {
        false
    };
    let cache_on = cache_on && !auth_protected;
    let cc = lscache::CacheCtx {
        enabled: cache_on,
        method: &cache_method,
        host: &cache_host,
        cookie: cache_cookie.as_deref(),
        identity: &cache_identity,
        req_path: &orig_path,
        req_query: &orig_query,
        chain: &chain,
        render_epoch: cache_render_epoch,
        has_range: cache_has_range,
        host_foreign: cache_host_foreign,
        vary_value: (cache_keyed && state.page_cache.is_some()).then_some(cache_vary.as_str()),
        origin: origin_vary.as_deref(),
        ua_class: ua_class.as_deref(),
        header_vary: header_vary.as_deref(),
        env_vary: cache_vary_env,
    };

    // ---- 4d. Deferred terminal `[P]` proxy, with page-cache participation ------------
    // Mirrors the proxy-<context> arm (lookup -> render -> store) but for a rewrite `[P]`
    // target. Keyed by the original request URI (cc); respects the `[E=no-cache]` env merged
    // in the rewrite arm above. Range/refresh bypass the lookup; cache_store is identity- /
    // 206- / self-redirect-guarded and no-ops for a non-cacheable response (today's Monit
    // `[P]` is non-cacheable, so this is inert for it). No single-flight: the `[P]` path is
    // low-volume; add it if a high-traffic cacheable `[P]` ever appears.
    if let Some((target_url, proxy_host, authority_substituted)) = proxy_target {
        // The rule's source chain governs [P] responses, including cached ones.
        let (header_chain, header_path): (&[Arc<Htaccess>], &str) = match &hop_render {
            Some((hop_chain, hop_path)) => (hop_chain, hop_path),
            None => (&chain, &cur_path),
        };
        let rel = resolved_rel_path(header_path);
        let is_refresh_p = req.extensions().get::<RefreshMode>().is_some();
        // OLS hands a ws/wss `[P]` target of an upgrade request to its WebSocket
        // handler; that relay is never a cacheable response.
        let ws_relay = is_websocket_upgrade(req.headers())
            && ProxyTarget::parse_url(&target_url).is_ok_and(|t| t.is_websocket());
        if cache_on && !cache_has_range && !is_refresh_p && !ws_relay {
            let inm = req
                .headers()
                .get(http::header::IF_NONE_MATCH)
                .and_then(|v| v.to_str().ok());
            if let lscache::CacheOutcome::Hit(mut hit) =
                lscache::cache_lookup(state, ctx, &cc, inm, false, None)
            {
                attach_directory_response_policy(header_chain, &rel, None, &orig_path, &mut hit);
                state
                    .telemetry
                    .record_cache_hit(ctx.peer_ip.is_loopback(), &ctx.vhost_name);
                return hit;
            }
        }
        // (#11) `.htaccess` `Header always set` (HSTS/CSP/CORS/...) applies to a [P] response,
        // from the chain whose rule produced it (#836).
        let response_request_headers =
            htaccess_apply::snapshot_response_request_headers(header_chain, req.headers());
        let mut resp = match ProxyTarget::parse_url(&target_url) {
            Ok(target) if rewrite_proxy_target_refused(&target).is_some() => {
                tracing::warn!(request_id = %ctx.request_id, target = %target_url, "[P] target refused: unix transports are reserved for operator config");
                error_page(StatusCode::FORBIDDEN)
            }
            Ok(mut target) => {
                match screen_p_target(state, ctx, &target.authority).await {
                    Ok(addr) => target.pin_tcp_addr(addr),
                    Err(PTargetRefusal::Refused(why)) => {
                        tracing::warn!(request_id = %ctx.request_id, target = %target_url, why = %why, "[P] target refused");
                        return error_page(StatusCode::FORBIDDEN);
                    }
                    Err(PTargetRefusal::Busy) => {
                        tracing::warn!(request_id = %ctx.request_id, target = %target_url, "[P] name lookups saturated -> 503");
                        let mut resp = error_page(StatusCode::SERVICE_UNAVAILABLE);
                        resp.headers_mut().insert(
                            http::header::RETRY_AFTER,
                            http::HeaderValue::from_static("1"),
                        );
                        return resp;
                    }
                }
                // A host the request chose must not receive the visitor's credentials.
                if authority_substituted {
                    for name in [
                        http::header::COOKIE,
                        http::header::AUTHORIZATION,
                        http::header::PROXY_AUTHORIZATION,
                    ] {
                        req.headers_mut().remove(name);
                    }
                }
                // After the pin: Proxy-Host renames the Host/SNI, never the dialed address.
                if let Some(host) = proxy_host.as_deref()
                    && let Err(e) = target.override_host(host)
                {
                    tracing::warn!(request_id = %ctx.request_id, target = %target_url, error = %e, "[P] Proxy-Host refused -> 502");
                    return error_page(StatusCode::BAD_GATEWAY);
                }
                if ws_relay {
                    return proxy_websocket(state, ctx, req, target).await;
                }
                if req
                    .extensions()
                    .get::<hj_core::body::StreamingRequest>()
                    .is_some()
                    && !target.http2
                {
                    return error_page(StatusCode::BAD_GATEWAY);
                }
                let h = ProxyHandler {
                    proxy: state.proxy.clone(),
                    telemetry: state.telemetry.clone(),
                    target,
                    response_timeout_override: effective_response_timeout(ctx, cur_path.as_ref()),
                };
                state
                    .telemetry
                    .shard()
                    .served_proxy
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                run_handler(&h, ctx, req).await
            }
            Err(e) => {
                // Config/rewrite bug -> always a 502; low volume -> warn.
                tracing::warn!(request_id = %ctx.request_id, target = %target_url, error = %e, "bad [P] rewrite target -> 502");
                error_page(StatusCode::BAD_GATEWAY)
            }
        };
        apply_response_headers_for_request(
            ctx,
            header_chain,
            &rel,
            &orig_path,
            response_request_headers.as_ref(),
            &mut resp,
        );
        // Upstream LSCache controls were removed by hj-proxy. Trusted local
        // Header directives are applied above and must still execute purges and
        // be stripped even when this route has lookup/storage disabled.
        return if state.page_cache.is_some() {
            lscache::cache_store(state, ctx, &cc, resp).await
        } else {
            resp
        };
    }

    // Single-flight: collapse concurrent MISSES of the same cacheable key into ONE backend
    // render so a hot page's TTL expiry doesn't stampede the (PHP) backend with N identical
    // renders. The leader holds `_sf_leader` — a local that drops at any dispatch return
    // (after cache_store on the cacheable paths), waking followers; followers wait for that,
    // then serve from the cache the leader filled. `Bypass` (logged-in / non-GET / disabled)
    // never single-flights. Inert when --page-cache is off (`cache_on` false).
    let apply_cached_directory_policy = |mut response: Response| {
        attach_directory_response_policy(
            &chain,
            rewrite_glue::rel_from_normalized(&cur_path),
            None,
            &orig_path,
            &mut response,
        );
        response
    };
    let mut _sf_leader: Option<lscache::InflightLeader> = None;
    // (range) A Range request bypasses the page cache: serving a full cached 200 to a Range
    // client ignores the range, and range-aware cache hits aren't implemented — let it reach
    // the backend (static/LSAPI), which produces a proper 206. The store-side guard
    // (status != 206) keeps that partial out of the cache.
    if cache_on && !cache_has_range {
        // A background stale-while-revalidate refresh re-enters dispatch with this marker:
        // it must RENDER + store a fresh entry (force a cache miss), never re-serve the stale
        // copy that triggered it.
        let is_refresh = req.extensions().get::<RefreshMode>().is_some();
        if is_refresh {
            // Signal the app's `auto_prepend` page cache (`pagecache.php`) to BYPASS its own
            // pre-bootstrap hit and render fresh. A stale-while-revalidate refresh MUST reach a
            // genuine origin render — if the app cache replays its own (aging) copy, the entry
            // can never converge back to fresh (the homepage perpetual-stale loop). Rides to
            // lsphp as `$_SERVER['HJ_CACHE_REFRESH']`; unforgeable since a client header would
            // arrive as `HTTP_*` (see `hj_lsapi::cgi`).
            ctx.env.push((
                hj_lsapi::cgi::CACHE_REFRESH_ENV.to_string(),
                "1".to_string(),
            ));
        }
        let inm = req
            .headers()
            .get(http::header::IF_NONE_MATCH)
            .and_then(|v| v.to_str().ok());
        let _lt = state
            .telemetry
            .sample_phase(crate::telemetry::PHASE_SAMPLE_RATE)
            .then(std::time::Instant::now);
        // (#320) Evaluate the shared cache gates ONCE for both sequential lookups. An unkeyed
        // method skips both: `cache_lookup` bypasses it before reading a gate, and the capsule
        // probe would only count it as a member `not_allowed` miss (#983).
        let shared_gates = state
            .page_cache
            .as_ref()
            .filter(|_| cache_keyed)
            .map(|store| lscache::compute_shared_gates(ctx, &cc, store));
        if cache_keyed && !is_refresh {
            match lscache::capsule_lookup(state, ctx, &cc, inm, shared_gates.as_ref()) {
                lscache::CacheOutcome::Hit(hit) => {
                    state
                        .telemetry
                        .record_cache_hit(ctx.peer_ip.is_loopback(), &ctx.vhost_name);
                    return apply_cached_directory_policy(hit);
                }
                lscache::CacheOutcome::StaleHit(stale, key_hash) => {
                    let lb = ctx.peer_ip.is_loopback();
                    state.telemetry.record_cache_hit(lb, &ctx.vhost_name);
                    state.telemetry.record_cache_stale_serve(lb);
                    spawn_revalidate(state, host_foreign, ctx, &req, key_hash);
                    return apply_cached_directory_policy(stale);
                }
                lscache::CacheOutcome::CapsuleStaleHit(stale, key_hash) => {
                    let lb = ctx.peer_ip.is_loopback();
                    state.telemetry.record_cache_hit(lb, &ctx.vhost_name);
                    state.telemetry.record_cache_stale_serve(lb);
                    spawn_capsule_revalidate(state, host_foreign, ctx, &req, key_hash);
                    return apply_cached_directory_policy(stale);
                }
                lscache::CacheOutcome::Miss(_) | lscache::CacheOutcome::Bypass => {}
            }
        }
        let cache_outcome =
            lscache::cache_lookup(state, ctx, &cc, inm, is_refresh, shared_gates.as_ref());
        if let Some(t) = _lt {
            state
                .telemetry
                .shard()
                .phase_cache_lookup
                .record(t.elapsed());
        }
        match cache_outcome {
            lscache::CacheOutcome::Hit(hit) => {
                state
                    .telemetry
                    .record_cache_hit(ctx.peer_ip.is_loopback(), &ctx.vhost_name);
                return apply_cached_directory_policy(hit);
            }
            lscache::CacheOutcome::StaleHit(stale, key_hash) => {
                // Serve the stale (CF-poison-guarded) body NOW and kick off exactly one
                // background refresh — the client never waits on the re-render. Counts as a
                // hit (it avoided the backend). A refresh request never reaches here (its
                // initial lookup is force-missed), so this only fires for real traffic.
                let lb = ctx.peer_ip.is_loopback();
                state.telemetry.record_cache_hit(lb, &ctx.vhost_name);
                state.telemetry.record_cache_stale_serve(lb);
                spawn_revalidate(state, host_foreign, ctx, &req, key_hash);
                return apply_cached_directory_policy(stale);
            }
            lscache::CacheOutcome::CapsuleStaleHit(stale, key_hash) => {
                let lb = ctx.peer_ip.is_loopback();
                state.telemetry.record_cache_hit(lb, &ctx.vhost_name);
                state.telemetry.record_cache_stale_serve(lb);
                spawn_capsule_revalidate(state, host_foreign, ctx, &req, key_hash);
                return apply_cached_directory_policy(stale);
            }
            lscache::CacheOutcome::Bypass => {
                state
                    .telemetry
                    .record_cache_bypass(ctx.peer_ip.is_loopback());
            }
            // Only a GET can store, so only a GET may lead: a HEAD leader would park
            // every concurrent GET for SINGLEFLIGHT_WAIT and then release them all at
            // once with nothing stored (#657).
            lscache::CacheOutcome::Miss(_) if req.method() != http::Method::GET => {
                state
                    .telemetry
                    .record_cache_miss(ctx.peer_ip.is_loopback(), &ctx.vhost_name);
            }
            lscache::CacheOutcome::Miss(key_hash) => {
                let tag = lscache::identity_tag(&cache_identity);
                match state.page_cache_inflight.enter(key_hash, tag) {
                    lscache::Enter::Leader(guard) => {
                        // Genuine miss: this request renders (and maybe stores).
                        state
                            .telemetry
                            .record_cache_miss(ctx.peer_ip.is_loopback(), &ctx.vhost_name);
                        _sf_leader = Some(guard);
                    }
                    lscache::Enter::Follower(follower) => {
                        // Another request is rendering this key. It may have already stored;
                        // otherwise wait (bounded) for it to wake us, then serve from cache.
                        // (force_miss=false here: a follower WANTS the leader's fresh entry.)
                        //
                        // (2026-10-04) Follower probes are UNCOUNTED (fast-path mode): the
                        // leader's lookup already recorded this request's sighting in the
                        // admission sketch and its miss in the counters; counting the followers'
                        // re-probes inflated both (one burst = N "accesses" of one page).
                        if let lscache::CacheOutcome::Hit(hit) =
                            lscache::cache_lookup_fast_path(state, ctx, &cc, inm)
                        {
                            // Follower served the leader's freshly-stored entry: a HIT, not a miss.
                            state
                                .telemetry
                                .record_cache_hit(ctx.peer_ip.is_loopback(), &ctx.vhost_name);
                            return apply_cached_directory_policy(hit);
                        }
                        let _ = tokio::time::timeout(SINGLEFLIGHT_WAIT, follower.wait()).await;
                        if let lscache::CacheOutcome::Hit(hit) =
                            lscache::cache_lookup_fast_path(state, ctx, &cc, inm)
                        {
                            // Follower served the leader's freshly-stored entry: a HIT, not a miss.
                            state
                                .telemetry
                                .record_cache_hit(ctx.peer_ip.is_loopback(), &ctx.vhost_name);
                            return apply_cached_directory_policy(hit);
                        }
                        // Leader stored nothing cacheable (or hung past the wait): fall through
                        // and render ourselves. We stay a non-leader (no guard) — a real miss.
                        state
                            .telemetry
                            .record_cache_miss(ctx.peer_ip.is_loopback(), &ctx.vhost_name);
                    }
                }
            }
        }
    }

    // ---- 5. WebSocket upgrade --------------------------------------------
    let ws_upgrade = is_websocket_upgrade(req.headers());
    if ws_upgrade || extended_websocket {
        // Most specific map wins (OLS `bestMatch`); `rev` keeps the first on a tie.
        if let Some(ws) = ctx
            .vhost
            .websockets
            .iter()
            .rev()
            .filter(|w| context_uri_matches(&cur_path, &w.uri))
            .max_by_key(|w| w.uri.len())
        {
            let target = ProxyTarget::from_websocket_map(ws).in_scope(&ctx.vhost_name);
            if let Err(status) = forward_rewritten_uri(
                &mut req,
                rewritten,
                &orig_path,
                &orig_query,
                &cur_path,
                &cur_query,
            ) {
                return error_page(status);
            }
            if extended_websocket {
                return proxy_glue::proxy_extended_websocket(state, ctx, req, target).await;
            }
            return proxy_websocket(state, ctx, req, target).await;
        }
        if extended_websocket {
            return error_page(StatusCode::NOT_FOUND);
        }
    }

    // ---- 6. Proxy context -------------------------------------------------
    if let Some(handler) =
        matching_proxy_context(ctx, &cur_path).map(|context| context.handler.clone())
    {
        // A WebSocket-upgrade request that reached here matched no `websockets` map, so
        // it is being routed to an ORDINARY reverse-proxy context that has no upgrade
        // relay. Forwarding the handshake would produce a non-conformant 101 the client
        // can never use (and pin a pool slot) — refuse cleanly with 426 instead.
        if ws_upgrade {
            return error_page(StatusCode::UPGRADE_REQUIRED);
        }
        let Some(handler) = handler else {
            tracing::error!(
                request_id = %ctx.request_id,
                vhost = %ctx.vhost_name,
                path = %cur_path,
                "proxy context has no handler; refusing terminal fallthrough"
            );
            return lscache::cache_store(
                state,
                ctx,
                &cc,
                error_page(StatusCode::SERVICE_UNAVAILABLE),
            )
            .await;
        };
        // (#3) Per-vhost <extProcessorList> takes precedence over the global map
        // so e.g. status.forum.example's `stats_api` resolves locally.
        if let Some(target) = resolve_proxy_target(state, ctx, &handler) {
            if req
                .extensions()
                .get::<hj_core::body::StreamingRequest>()
                .is_some()
                && !target.http2
            {
                return error_page(StatusCode::BAD_GATEWAY);
            }
            if let Err(status) = forward_rewritten_uri(
                &mut req,
                rewritten,
                &orig_path,
                &orig_query,
                &cur_path,
                &cur_query,
            ) {
                return error_page(status);
            }
            if let Err(status) = native_mw::strip_prefix_if_configured(&ctx.vhost, &mut req) {
                return error_page(status);
            }
            let h = ProxyHandler {
                proxy: state.proxy.clone(),
                telemetry: state.telemetry.clone(),
                target,
                response_timeout_override: effective_response_timeout(ctx, cur_path.as_ref()),
            };
            state
                .telemetry
                .shard()
                .served_proxy
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let response_request_headers =
                htaccess_apply::snapshot_response_request_headers(&chain, req.headers());
            let mut resp = run_handler(&h, ctx, req).await;
            // (#2/#7) `.htaccess` Header directives still apply to a proxied
            // response, but NOT error documents — the body is upstream's.
            apply_response_headers_for_request(
                ctx,
                &chain,
                &rel_path,
                &orig_path,
                response_request_headers.as_ref(),
                &mut resp,
            );
            return lscache::cache_store_leading(state, ctx, &cc, resp, &mut _sf_leader).await;
        }
        tracing::error!(
            request_id = %ctx.request_id,
            vhost = %ctx.vhost_name,
            path = %cur_path,
            handler,
            "proxy context references an unknown or non-proxy ext processor; refusing terminal fallthrough"
        );
        return lscache::cache_store(state, ctx, &cc, error_page(StatusCode::SERVICE_UNAVAILABLE))
            .await;
    }

    // ---- 7. Suffix routing: LSAPI (php/html) or static -------------------
    // A streaming request body (e.g. HTTP/2 gRPC POST) is only valid on a
    // gRPC-capable proxy route; refuse it before non-streaming handlers.
    if req
        .extensions()
        .get::<hj_core::body::StreamingRequest>()
        .is_some()
    {
        return error_page(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    if !scripts_enabled
        && disabled_script_candidate
        && suffix_routing::disabled_path_resolves_to_script(state, ctx, &cur_path, &chain)
    {
        tracing::error!(
            request_id = %ctx.request_id,
            vhost = %ctx.vhost_name,
            path = %cur_path,
            "script-shaped path requested while execution is disabled; refusing to serve as static"
        );
        return lscache::cache_store(state, ctx, &cc, error_page(StatusCode::SERVICE_UNAVAILABLE))
            .await;
    }
    // Reuse the split resolved once above (B5) — `cur_path` is unchanged since.
    if let Some((script_abs, script_name, path_info)) = script_split {
        // Parser-built configurations reject these states, but keep the
        // request boundary fail-closed for normalized configs constructed by
        // callers or carried across a future parser change. A declared script
        // suffix must never reach the static terminal because its type was
        // unsupported or its processor name was empty.
        let configured_handler = configured_script_handler_for_script(ctx, &script_abs);
        if let Some(handler) =
            configured_handler.filter(|handler| script_handler_is_unusable(handler))
        {
            tracing::error!(
                request_id = %ctx.request_id,
                vhost = %ctx.vhost_name,
                suffix = %handler.suffix,
                kind = ?handler.kind,
                "script handler is unsupported or has no processor; refusing to serve as static"
            );
            return lscache::cache_store(
                state,
                ctx,
                &cc,
                error_page(StatusCode::SERVICE_UNAVAILABLE),
            )
            .await;
        }
        if state.has_cgi_script_routes
            && let Some(handler_name) = configured_handler.and_then(script_handler_fastcgi_name)
        {
            let Some(handler) = state
                .fastcgi_handler(&ctx.vhost_name, handler_name)
                .cloned()
            else {
                tracing::error!(request_id = %ctx.request_id, vhost = %ctx.vhost_name, handler = handler_name, "CGI script handler is not an enabled FastCGI processor");
                return lscache::cache_store(
                    state,
                    ctx,
                    &cc,
                    error_page(StatusCode::SERVICE_UNAVAILABLE),
                )
                .await;
            };
            let target = pinned_script_target.clone().unwrap_or_else(|| {
                panic!("script split reached FastCGI without a pinned filesystem target")
            });
            let mut fcgi_script = match FastCgiScript::new(target) {
                Ok(script) => script.script_name(script_name.clone()),
                Err(error) => {
                    tracing::error!(request_id = %ctx.request_id, %error, "invalid pinned FastCGI script target");
                    return error_page(StatusCode::INTERNAL_SERVER_ERROR);
                }
            };
            if !path_info.is_empty() {
                fcgi_script = fcgi_script.path_info(path_info.clone());
            }
            req.extensions_mut().insert(fcgi_script);
            if rewritten {
                ctx.set_env("SCRIPT_NAME", script_name);
                ctx.set_env("QUERY_STRING", cur_query.clone());
                ctx.set_env("REDIRECT_URL", orig_path.clone());
            }
            let response_request_headers =
                htaccess_apply::snapshot_response_request_headers(&chain, req.headers());
            let mut resp = run_handler(handler.as_ref(), ctx, req).await;
            apply_response_headers_for_request(
                ctx,
                &chain,
                &rel_path,
                &orig_path,
                response_request_headers.as_ref(),
                &mut resp,
            );
            return lscache::cache_store_leading(state, ctx, &cc, resp, &mut _sf_leader).await;
        }
        if let Some(registry) = state.lsapi.clone() {
            // Resolve this vhost's jail (config-gated + root-gated inside
            // JailConfig::resolve). With suEXEC off / non-root / no per-vhost
            // isolation this is the all-None jail -> the default "php" pool, so
            // Phase-1 single-pool behavior is preserved byte-for-byte. An Err
            // means the jail is configured but unsafe (e.g. root uid, below the
            // floor, bad chroot) -> we MUST disable PHP for this vhost (503),
            // never run as root and never fall back unjailed.
            let jail = match resolve_vhost_jail(state, ctx) {
                Ok(j) => j,
                Err(e) => {
                    tracing::error!(request_id = %ctx.request_id, vhost = %ctx.vhost_name, error = %e, "suexec jail resolve failed; disabling PHP for vhost");
                    // Through cache_store so a retained entry can serve as the
                    // stale-if-error fallback instead of the 503 (lsphp outage class).
                    return lscache::cache_store(
                        state,
                        ctx,
                        &cc,
                        error_page(StatusCode::SERVICE_UNAVAILABLE),
                    )
                    .await;
                }
            };
            let lsapi = match registry.handler_for(&ctx.vhost_name, &jail).await {
                Ok(h) => h,
                Err(e) => {
                    tracing::error!(request_id = %ctx.request_id, vhost = %ctx.vhost_name, error = %e, "lsphp pool unavailable for vhost");
                    return lscache::cache_store(
                        state,
                        ctx,
                        &cc,
                        error_page(StatusCode::SERVICE_UNAVAILABLE),
                    )
                    .await;
                }
            };
            // `.htaccess` php_value/php_admin_value/php_flag/php_admin_flag — resolved
            // across the docroot→deepest chain (admin LOCKS a name) — ride to lsphp in
            // the LSAPI special-env section. This is what makes the site's
            // `php_value auto_prepend_file "…/pagecache.php"` fast-path fire, exactly as
            // under LiteSpeed. Empty (the common case) ⇒ zero-cost identical wire bytes.
            // `script_name`/`script_basename` honor each directive's enclosing
            // `<Files*>` scope: the basename is the RESOLVED script (e.g. `index.php`
            // for a DirectoryIndex hit), so a `<Files "crontab.html">` override does
            // not leak onto sibling scripts and 500 them via `require 'none'`.
            let script_basename = script_abs
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_owned();
            let special_env: Vec<(SpecialEnvType, String, String)> =
                hj_rewrite::php_directives(&chain, &script_name, &script_basename)
                    .into_iter()
                    .map(|d| {
                        let ty = if d.admin {
                            SpecialEnvType::Admin
                        } else {
                            SpecialEnvType::User
                        };
                        (ty, d.name, d.value)
                    })
                    .collect();
            let lsapi_script = LsapiScript {
                script: pinned_script_target.unwrap_or_else(|| {
                    panic!("script split reached LSAPI without a pinned filesystem target")
                }),
                script_name: Some(script_name.clone()),
                path_info: if path_info.is_empty() {
                    None
                } else {
                    Some(path_info)
                },
                special_env,
            };
            // Never SERVE a self-redirect loop. A backend 3xx whose Location is the request's
            // own URL is a guaranteed loop; it is a transient mis-render (the normal render is
            // the page), so for an idempotent GET/HEAD retain the cheap request identity needed
            // to decide whether to re-render ONCE. The full header map is cloned only after a
            // raw self-redirect is confirmed. Pairs with the store-side guard (a self-redirect
            // is never cached either).
            let sr_retry =
                matches!(*req.method(), http::Method::GET | http::Method::HEAD).then(|| {
                    let host = if cache_host.is_empty() {
                        lscache::request_host(&req, ctx)
                    } else {
                        cache_host.clone()
                    };
                    (req.method().clone(), req.uri().clone(), host)
                });
            req.extensions_mut().insert(lsapi_script);
            if rewritten {
                // Keep the original REQUEST_URI (req.uri untouched); override the
                // script-relative env that the rewrite changed, and expose the
                // pre-rewrite request path as REDIRECT_URL (Apache/LiteSpeed).
                ctx.set_env("SCRIPT_NAME", script_name);
                ctx.set_env("QUERY_STRING", cur_query.clone());
                ctx.set_env("REDIRECT_URL", orig_path.clone());
            }
            // LSAPI returns the original request head. Only the copyable id must
            // be captured before dispatch; identity strings wait for log selection.
            let slow_log = state.php_slow.as_ref().map(|sl| (sl, ctx.request_id));
            // (telemetry) The PHP/LSAPI backend call — served counter + dispatch
            // latency (always-on on this minority cache-miss path; the histogram
            // that fingers the spawn/channel overhead the optimization targets).
            state
                .telemetry
                .shard()
                .served_php
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let lsapi_start = std::time::Instant::now();
            // Move the body into LSAPI and retain the owned request head so target
            // auth/ErrorDocument policy can inspect the original headers without
            // either cloning the full map or allocating an empty replacement body.
            let (mut resp, req_head) = run_lsapi_retaining_head(lsapi.as_ref(), ctx, req).await;
            // Split: pool-acquire (httpjet contention) vs TTFB (lsphp worker pickup
            // + render start) — distinguishes "needs more workers" from "slow PHP".
            let lsapi_timing = resp
                .extensions()
                .get::<hj_lsapi::LsapiTiming>()
                .map(|t| (t.acquire, t.ttfb));
            // A request the on-core path had already sent counts from when it reached lsphp.
            let lsapi_elapsed = resp
                .extensions()
                .get::<hj_lsapi::LsapiTiming>()
                .and_then(|t| t.resumed)
                .unwrap_or_else(|| lsapi_start.elapsed());
            state.telemetry.shard().lsapi_dispatch.record(lsapi_elapsed);
            if let Some((acquire, ttfb)) = lsapi_timing {
                state.telemetry.shard().lsapi_acquire.record(acquire);
                state.telemetry.shard().lsapi_ttfb.record(ttfb);
            }
            // Retry attribution for the php-slow log (#133): the handler stamps this
            // only when the dispatch succeeded after a retry.
            let retry_kind = resp
                .extensions()
                .get::<hj_lsapi::LsapiRetryInfo>()
                .map(|r| r.kind)
                .unwrap_or("-");
            if let Some((method, uri, host)) = sr_retry {
                let is_tls = ctx.is_tls;
                let is_self = |r: &Response| {
                    lscache::is_self_redirect(
                        r.status().as_u16(),
                        r.headers(),
                        is_tls,
                        &host,
                        &orig_path,
                        &orig_query,
                    )
                };
                if is_self(&resp) {
                    // Self only after percent-normalization (raw request `/a%5Fb`,
                    // Location `/a_b`) = a slug-canonicalization redirect, not a
                    // mis-render: the backend deterministically emits the same
                    // redirect again, so a re-render buys nothing — skip the
                    // second render. The store guards keep it uncached either way.
                    let raw_self = lscache::is_self_redirect_raw(
                        resp.status().as_u16(),
                        resp.headers(),
                        is_tls,
                        &host,
                        uri.path(),
                        uri.query().unwrap_or(""),
                    );
                    if !raw_self {
                        tracing::debug!(request_id = %ctx.request_id, path = %orig_path, "self-redirect by percent-normalization only; serving uncached without re-render");
                    } else {
                        let mut req2: Request = Request::new(hj_core::empty_incoming());
                        *req2.method_mut() = method;
                        *req2.uri_mut() = uri;
                        // The retaining LSAPI path returned the original request head.
                        // Pay for a full clone only on this confirmed retry.
                        *req2.headers_mut() = req_head.headers.clone();
                        let script = req_head
                            .extensions
                            .get::<LsapiScript>()
                            .cloned()
                            .expect("LSAPI request lost its script target after dispatch");
                        req2.extensions_mut().insert(script);
                        let resp2 = run_handler(lsapi.as_ref(), ctx, req2).await;
                        if is_self(&resp2) {
                            tracing::warn!(request_id = %ctx.request_id, path = %orig_path, "backend self-redirect persisted on re-render; serving (not cached)");
                        } else {
                            tracing::warn!(request_id = %ctx.request_id, path = %orig_path, "backend self-redirect re-rendered cleanly on retry");
                            resp = resp2;
                        }
                    }
                }
            }
            // (attribution) Emit the slow/sample line now that the final status is
            // known. First-attempt timing — same numbers the histograms recorded.
            if let Some((sl, request_id)) = slow_log {
                let bytes = resp
                    .headers()
                    .get(http::header::CONTENT_LENGTH)
                    .and_then(|v| v.to_str().ok())
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(0);
                // Which origin layer answered: XF sets X-XF-Cache-Status on the two
                // DB1 paths (pre-bootstrap PREBHIT / post-bootstrap HIT); a full
                // render carries none. httpjet strips X-LiteSpeed-* downstream but
                // passes this header through, so it is also what the edge sees.
                let xf_cache = resp
                    .headers()
                    .get("x-xf-cache-status")
                    .and_then(|v| v.to_str().ok());
                sl.record(
                    || {
                        let host = if cache_host.is_empty() {
                            lscache::request_host_from_head(&req_head.headers, &req_head.uri, ctx)
                        } else {
                            cache_host.clone()
                        };
                        crate::phpslow::PreCapture::from_parts(
                            &req_head,
                            host,
                            request_id.to_string(),
                        )
                    },
                    lsapi_timing,
                    lsapi_elapsed,
                    resp.status().as_u16(),
                    bytes,
                    ctx.peer_ip.is_loopback(),
                    retry_kind,
                    xf_cache,
                );
            }
            mark_php_backend_failure(&mut resp);
            finalize_response(
                state,
                ctx,
                &req_head.headers,
                &chain,
                &rel_path,
                Some(script_basename.as_str()),
                &orig_path,
                &cur_path,
                &mut resp,
            )
            .await;
            return lscache::cache_store_leading(state, ctx, &cc, resp, &mut _sf_leader).await;
        }
        // The path resolved to a script handler (php/html), but no lsphp pool is
        // available (PHP disabled, or lsphp failed to start). NEVER fall through
        // to the static handler — that would serve the script's SOURCE CODE
        // (a source-disclosure). Apache/LiteSpeed return an error here, so do we.
        let _ = (script_name, path_info);
        tracing::error!(
            vhost = %ctx.vhost_name,
            script = %script_abs.display(),
            "script handler resolved but PHP pool unavailable; refusing to serve as static"
        );
        // Through cache_store: a retained entry serves as the stale-if-error
        // fallback instead of the 503 (the PHP-disabled / lsphp-down class).
        return lscache::cache_store(state, ctx, &cc, error_page(StatusCode::SERVICE_UNAVAILABLE))
            .await;
    }

    // ---- 8. Static -------------------------------------------------------
    // (#9b) Honor a matching static <context> location override + extraHeaders
    // (the mcp.forum.example hybrid docroot). Capture both as owned data BEFORE
    // the `&mut ctx` borrow needed to serve the file (the context borrows ctx).
    let static_extra_headers: Option<Vec<(String, String)>> =
        matching_static_context(ctx, &cur_path)
            .map(|_| static_context_extra_headers(ctx, &cur_path));
    // The location mapping and inherited charset ride request extensions the
    // static handler reads.
    apply_static_context_request(ctx, &cur_path, &mut req);
    if let Some(index_files) = htaccess_index_files(&chain) {
        req.extensions_mut()
            .insert(hj_static::IndexFilesOverride(index_files.to_vec()));
    }
    apply_static_file_overrides(&chain, &cur_path, ctx.server.tuning.file_etag, &mut req);

    // Static: if a rewrite changed the path, serve the rewritten file. `cur_path` is
    // canonical (decoded once and normalized by `run_rewrite`) and the terminal
    // handlers percent-DECODE `req.uri()`, so it is always re-encoded: one handler
    // decode then recovers exactly the path every access check above judged.
    if rewritten && cur_path.as_ref() != orig_path.as_str() {
        match build_rewritten_static_uri(&cur_path, &cur_query) {
            Some(uri) => *req.uri_mut() = uri,
            // Fail closed: an unparsable rewritten target must not silently
            // keep the PRE-rewrite URI in `req` — the static handler would
            // then serve a file other than the one whose access checks just
            // passed. Render 400 like any other rejected request target.
            None => {
                return error_doc_or_page(
                    state,
                    ctx,
                    req.headers(),
                    &chain,
                    &orig_path,
                    &orig_path,
                    StatusCode::BAD_REQUEST,
                )
                .await;
            }
        }
    }
    state
        .telemetry
        .shard()
        .served_static
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    // Static dispatch borrows the request, retaining its headers for final-target
    // auth and ErrorDocument policy without a per-request HeaderMap clone.
    let mut resp = loop {
        let mut resp = run_borrowed_handler(&state.static_handler, ctx, &mut req).await;
        // Respect `.htaccess` `Options -Indexes` (last-wins across inherited chain).
        if resp
            .extensions()
            .get::<hj_core::AutoindexCandidate>()
            .is_some()
            && chain.iter().filter_map(|h| h.indexes).next_back() == Some(false)
        {
            resp.extensions_mut()
                .remove::<hj_core::AutoindexCandidate>();
        }
        // StaticFiles never consumes a request body. Drop it as soon as its response
        // head is ready so target auth or a script ErrorDocument cannot retain an
        // attacker-supplied GET body while awaiting backend work.
        if req.body().size_hint().upper() != Some(0) {
            *req.body_mut() = hj_core::empty_incoming();
        }
        // A refusal caused only by a substituted precompressed sibling must not
        // refuse the requested file: re-serve identity, judged on its own rules.
        let sibling = resp
            .extensions()
            .get::<hj_static::PrecompressedSiblingSelected>()
            .is_some();
        if htaccess_enabled && let Some(target) = scoped_auth::served_target(&resp) {
            if let Err(auth_resp) = scoped_auth::enforce_target(
                state,
                ctx,
                ResourceRequest::new(&req, &cur_query),
                &target,
                &orig_path,
                &mut authenticated_realms,
            )
            .await
            {
                if sibling {
                    req.extensions_mut()
                        .insert(hj_static::NoPrecompressedSibling);
                    continue;
                }
                return response_util::auth_refusal(
                    state,
                    ctx,
                    req.headers(),
                    &chain,
                    &cur_path,
                    &orig_path,
                    auth_resp,
                )
                .await;
            }
        }
        if resolved_static_target_denied(ctx, &state.acl, &chain, &resp) {
            if sibling {
                req.extensions_mut()
                    .insert(hj_static::NoPrecompressedSibling);
                continue;
            }
            return error_doc_or_page(
                state,
                ctx,
                req.headers(),
                &chain,
                &cur_path,
                &orig_path,
                StatusCode::FORBIDDEN,
            )
            .await;
        }
        break resp;
    };
    if matches!(resp.status().as_u16(), 200 | 206 | 304)
        && resolved_static_target_is_script(state, ctx, &cur_path, &chain, &resp)
    {
        let target = resp
            .extensions()
            .get::<hj_static::ResolvedTargetPath>()
            .map(|target| target.0.display().to_string())
            .unwrap_or_default();
        tracing::error!(
            request_id = %ctx.request_id,
            vhost = %ctx.vhost_name,
            script = %target,
            "static resolver selected a declared script representation; refusing source bytes"
        );
        return lscache::cache_store(state, ctx, &cc, error_page(StatusCode::SERVICE_UNAVAILABLE))
            .await;
    }
    // Apply the static context's extra headers (Vary / Cache-Control) first,
    // then the .htaccess response-header ops + error documents.
    if let Some(extra) = static_extra_headers {
        apply_static_context_headers(&extra, &mut resp);
    }
    let index_basename = served_index_basename(&cur_path, &resp);
    finalize_response(
        state,
        ctx,
        req.headers(),
        &chain,
        &rel_path,
        index_basename.as_deref(),
        &orig_path,
        &cur_path,
        &mut resp,
    )
    .await;
    lscache::cache_store(state, ctx, &cc, resp).await
}

fn mtls_ok(client_auth_requested: bool, is_tls: bool, tls: Option<&hj_core::TlsParams>) -> bool {
    if client_auth_requested {
        tls.is_some_and(|t| t.client_cert.is_some())
    } else {
        is_tls
    }
}

/// Peer addresses are TCP-authenticated, so a trusted network may assert client identity
/// on plaintext as well; a listener that requires client certificates additionally needs
/// one presented, so a cert-less internal peer exempted at accept never qualifies.
fn forwarding_trusted(
    trusted_proxy: bool,
    client_auth_requested: bool,
    tls: Option<&hj_core::TlsParams>,
) -> bool {
    trusted_proxy && (!client_auth_requested || tls.is_some_and(|t| t.client_cert.is_some()))
}

fn resolved_static_target_denied(
    ctx: &ReqCtx,
    acl: &hj_acl::AccessControl,
    chain: &[Arc<Htaccess>],
    resp: &Response,
) -> bool {
    resolved_target_in_deny_dir(acl, resp) || symlink_withdrawn(ctx, chain, resp)
}

fn resolved_target_in_deny_dir(acl: &hj_acl::AccessControl, resp: &Response) -> bool {
    resp.extensions()
        .get::<hj_static::ResolvedTargetPath>()
        .is_some_and(|target| acl.deny_dir_match(&target.0))
}

/// Whether an `.htaccess` in the chain withdraws symlink following. A withdrawal
/// stands for everything below it: a deeper file (which may itself sit behind a
/// symlinked directory) cannot grant it back.
fn symlinks_withdrawn<'a>(chain: impl IntoIterator<Item = &'a Htaccess>) -> bool {
    chain
        .into_iter()
        .any(|ht| ht.follow_symlinks == Some(false))
}

/// Whether `opened` (the canonical path of the opened inode) was reached from
/// `lexical` through a symlink BELOW the root that serves it: the docroot or a
/// context location. A symlink in the root's own path is the operator's layout, so the
/// comparison starts from the root's canonical form.
fn reached_through_symlink(ctx: &ReqCtx, lexical: &Path, opened: &Path) -> bool {
    let root = std::iter::once(ctx.vhost.doc_root.as_path())
        .chain(
            ctx.vhost
                .contexts
                .iter()
                .filter_map(|context| context.location.as_deref()),
        )
        .filter(|root| lexical.starts_with(root))
        .max_by_key(|root| root.as_os_str().len());
    let Some(root) = root else {
        return opened != lexical;
    };
    let Ok(relative) = lexical.strip_prefix(root) else {
        return true;
    };
    canonical_root(root).is_none_or(|canonical| {
        if relative.as_os_str().is_empty() {
            opened != canonical
        } else {
            opened != canonical.join(relative)
        }
    })
}

/// `root.canonicalize()`, remembered per thread for a second: where a chain withdraws
/// symlinks and the docroot's own path holds one, this is asked on every static
/// request, and the answer changes only when an operator relinks the root.
fn canonical_root(root: &Path) -> Option<PathBuf> {
    const TTL: std::time::Duration = std::time::Duration::from_secs(1);
    thread_local! {
        static LAST: std::cell::RefCell<Option<(PathBuf, Option<PathBuf>, std::time::Instant)>> =
            const { std::cell::RefCell::new(None) };
    }
    LAST.with(|last| {
        let mut last = last.borrow_mut();
        if let Some((cached_root, canonical, at)) = last.as_ref()
            && cached_root == root
            && at.elapsed() < TTL
        {
            return canonical.clone();
        }
        let canonical = root.canonicalize().ok();
        *last = Some((
            root.to_path_buf(),
            canonical.clone(),
            std::time::Instant::now(),
        ));
        canonical
    })
}

/// The served file was reached through a symlink under a directory whose `.htaccess`
/// chain withdraws symlink following.
fn symlink_withdrawn(ctx: &ReqCtx, chain: &[Arc<Htaccess>], resp: &Response) -> bool {
    if !symlinks_withdrawn(chain.iter().map(AsRef::as_ref)) {
        return false;
    }
    let extensions = resp.extensions();
    match (
        extensions.get::<hj_static::LexicalTargetPath>(),
        extensions.get::<hj_static::ResolvedTargetPath>(),
    ) {
        (Some(lexical), Some(resolved)) => reached_through_symlink(ctx, &lexical.0, &resolved.0),
        _ => false,
    }
}

fn resolved_static_target_is_script(
    state: &ServerState,
    ctx: &ReqCtx,
    request_path: &str,
    chain: &[Arc<Htaccess>],
    resp: &Response,
) -> bool {
    let Some(resolved) = resp.extensions().get::<hj_static::ResolvedTargetPath>() else {
        return false;
    };
    let selected = resp
        .extensions()
        .get::<hj_static::LexicalTargetPath>()
        .map(|target| target.0.as_path())
        .unwrap_or(&resolved.0);
    suffix_routing::target_is_declared_script(
        state,
        ctx,
        request_path,
        selected,
        &resolved.0,
        chain.iter().map(AsRef::as_ref),
    )
}

/// [`symlink_withdrawn`] for a script: `target` is the opened inode of `script`.
fn script_through_withdrawn_symlink(
    ctx: &ReqCtx,
    chain: &[Arc<Htaccess>],
    script: &Path,
    target: &Path,
) -> bool {
    symlinks_withdrawn(chain.iter().map(AsRef::as_ref))
        && reached_through_symlink(ctx, script, target)
}

fn allowed_script_target(acl: &hj_acl::AccessControl, script: &Path) -> Option<PathBuf> {
    let target = opened_target_path(script).ok()?;
    (!acl.deny_dir_match(&target)).then_some(target)
}

fn opened_target_path(path: &Path) -> std::io::Result<PathBuf> {
    // (security #266) NONBLOCK + regular-file check: `path` is attacker-nameable
    // (.htaccess-derived script target), so a planted FIFO must fail fast here
    // instead of parking the executor thread inside open(2) — same treatment as
    // hj-static's open_beneath.
    // A trailing `/` makes the kernel require a directory, which the regular-file check
    // below refuses: no open of such a candidate can succeed, so skip the syscall.
    if std::os::unix::ffi::OsStrExt::as_bytes(path.as_os_str()).ends_with(b"/") {
        return Err(std::io::Error::from(rustix::io::Errno::NOTDIR));
    }
    let flags =
        rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::CLOEXEC | rustix::fs::OFlags::NONBLOCK;
    // An absolute, `..`-free path that opens with RESOLVE_NO_SYMLINKS crossed no symlink
    // anywhere, so its normalized lexical form IS the canonical path of the opened inode —
    // the /proc/self/fd readlink below would only repeat it. ENOENT/ENOTDIR are final: the
    // walk failed at a component every earlier one of which was a real directory, exactly
    // as a following open would. Anything else (ELOOP = a symlink, ENOSYS, …) takes the
    // original path unchanged.
    if let Some(lexical) = hj_static::symlink_free_candidate(path)
        && !hj_static::openat2_unavailable()
    {
        match rustix::fs::openat2(
            rustix::fs::CWD,
            path,
            flags,
            rustix::fs::Mode::empty(),
            rustix::fs::ResolveFlags::NO_SYMLINKS,
        ) {
            Ok(file) => {
                require_regular_file(&file)?;
                return Ok(lexical);
            }
            Err(e) if e == rustix::io::Errno::NOENT || e == rustix::io::Errno::NOTDIR => {
                return Err(std::io::Error::from(e));
            }
            Err(e) => hj_static::note_openat2_error(e),
        }
    }
    let file =
        rustix::fs::open(path, flags, rustix::fs::Mode::empty()).map_err(std::io::Error::from)?;
    require_regular_file(&file)?;
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        if let Ok(target) = std::fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd())) {
            return Ok(target);
        }
    }
    drop(file);
    path.canonicalize()
}

fn require_regular_file(file: &rustix::fd::OwnedFd) -> std::io::Result<()> {
    let meta = rustix::fs::fstat(file).map_err(std::io::Error::from)?;
    // S_IFMT type bits: 0100000 = regular file (Linux).
    const S_IFREG: u32 = 0o100000;
    if meta.st_mode & 0o170000 != S_IFREG {
        return Err(std::io::Error::from(rustix::io::Errno::NXIO));
    }
    Ok(())
}

/// Post-dispatch transforms shared by the terminal handlers: apply the
/// `.htaccess` response-header ops (#2/#7) and, for an httpjet-generated 4xx/5xx,
/// swap in an `ErrorDocument` body (#8a).
///
/// Async because a script-handled `ErrorDocument` is an internal LSAPI/FastCGI
/// subrequest that RUNS the script (#3/#507) — Apache/LiteSpeed parity — rather
/// than reading and disclosing its raw source.
async fn finalize_response(
    state: &Arc<ServerState>,
    ctx: &mut ReqCtx,
    request_headers: &http::HeaderMap,
    chain: &[Arc<Htaccess>],
    rel_path: &str,
    target_basename: Option<&str>,
    request_path: &str,
    cur_path: &str,
    resp: &mut Response,
) {
    // Header ops run after the ErrorDocument so a replacement page keeps the
    // `always` headers of the error it stands in for.
    let status = resp.status();
    apply_error_document(state, ctx, request_headers, chain, cur_path, resp).await;
    response_util::apply_error_response_headers(
        ctx,
        chain,
        rel_path,
        target_basename,
        request_path,
        request_headers,
        status,
        resp,
    );
    htaccess_apply::attach_expires_decision(chain, rel_path, target_basename, request_path, resp);
}

/// The basename `<Files*>` sections match for a static response to a
/// directory request: the `DirectoryIndex` file the resolver selected (its
/// lexical name; a precompressed sibling maps back to its primary). `None` for
/// any other request, whose own basename is already the served file.
fn served_index_basename(request_path: &str, resp: &Response) -> Option<String> {
    if !suffix_routing::directory_like(request_path) {
        return None;
    }
    let target = match resp.extensions().get::<hj_static::LexicalTargetPath>() {
        Some(lexical) => lexical.0.as_path(),
        None => resp
            .extensions()
            .get::<hj_static::ResolvedTargetPath>()?
            .0
            .as_path(),
    };
    let name = target.file_name()?.to_str()?;
    let name = if resp.headers().contains_key(CONTENT_ENCODING) {
        name.strip_suffix(".br")
            .or_else(|| name.strip_suffix(".gz"))
            .unwrap_or(name)
    } else {
        name
    };
    Some(name.to_owned())
}

/// The basename `<Files*>`-scoped `SetEnv`/`SetEnvIf` match for `path`, judged
/// before the rewrite like Apache's header-parser phase: the script a
/// `PATH_INFO` or `DirectoryIndex` request maps to, else the first existing
/// `DirectoryIndex` file of a directory request. Computed only when some chain
/// file carries such a scoped directive.
/// The inbound request as the access phase of a resource it maps to sees it.
#[derive(Clone, Copy)]
pub(super) struct ResourceRequest<'a> {
    pub(super) method: &'a str,
    pub(super) headers: &'a http::HeaderMap,
    pub(super) query: &'a str,
}

impl<'a> ResourceRequest<'a> {
    pub(super) fn new(req: &'a Request, query: &'a str) -> Self {
        ResourceRequest {
            method: req.method().as_str(),
            headers: req.headers(),
            query,
        }
    }
}

/// `ctx` as `chain`'s access rules must judge `path` when the request reached
/// `chain` without dispatch's env phase having run for it (a symlink target's
/// directory, an internal-redirect destination): Apache reruns the per-directory
/// `SetEnv`/`SetEnvIf` for the new resource before its access check. Borrowed
/// unless that phase can change the verdict; the copy never reaches a backend.
pub(super) fn chain_access_ctx<'c>(
    state: &ServerState,
    ctx: &'c ReqCtx,
    chain: &[Arc<Htaccess>],
    request: ResourceRequest<'_>,
    path: &str,
) -> Result<Cow<'c, ReqCtx>, &'static str> {
    if !htaccess_apply::chain_env_feeds_access(chain) {
        return Ok(Cow::Borrowed(ctx));
    }
    let basename = set_env_scope_basename(state, ctx, path, chain);
    let mut scoped = ctx.clone();
    apply_set_env_iter_with_headers(
        &mut scoped,
        chain.iter().map(AsRef::as_ref),
        request.method,
        request.headers,
        path,
        request.query,
        basename.as_deref(),
    )?;
    Ok(Cow::Owned(scoped))
}

fn set_env_scope_basename(
    state: &ServerState,
    ctx: &ReqCtx,
    path: &str,
    chain: &[Arc<Htaccess>],
) -> Option<String> {
    if !chain.iter().any(|ht| ht.has_scoped_set_env) {
        return None;
    }
    let index_files = effective_index_files(state, ctx, chain);
    if let Some((script, _, _)) = split_script_path(state, ctx, path, index_files, chain) {
        return script.file_name()?.to_str().map(str::to_owned);
    }
    if !suffix_routing::directory_like(path) {
        return None;
    }
    let dir = ctx.vhost.doc_root.join(path.trim_start_matches('/'));
    index_files
        .iter()
        .find(|index| {
            hj_static::safe_index_name(index)
                && state
                    .stat_cache
                    .tests(&dir.join(index.as_str()))
                    .is_some_and(|tests| tests.is_file)
        })
        .cloned()
}

fn apply_static_file_overrides(
    chain: &[Arc<Htaccess>],
    request_path: &str,
    inherited_etag: u32,
    req: &mut Request,
) {
    let (content_type, etag) = static_file_overrides(chain, request_path, inherited_etag);
    if let Some(mapping) = content_type {
        req.extensions_mut().insert(mapping);
    }
    if let Some(etag) = etag {
        req.extensions_mut().insert(etag);
    }
}

/// Defer file-scoped policy for directory requests until the index is selected.
fn static_file_overrides(
    chain: &[Arc<Htaccess>],
    request_path: &str,
    inherited_etag: u32,
) -> (
    Option<hj_static::ContentTypeOverride>,
    Option<hj_static::FileEtagOverride>,
) {
    let (mut has_type, mut has_etag) = (false, false);
    for file in chain {
        has_type |= file.has_type_override;
        has_etag |= file.has_file_etag();
    }
    if !has_type && !has_etag {
        return (None, None);
    }
    let rel = resolved_rel_path(request_path);
    if suffix_routing::directory_like(request_path) {
        let dir = rel.trim_end_matches('/');
        let content_type = has_type.then(|| {
            let chain = chain.to_vec();
            let dir = dir.to_owned();
            hj_static::ContentTypeOverride::ByName(Arc::new(move |basename: &str| {
                hj_rewrite::content_type_override(
                    chain.iter().map(AsRef::as_ref),
                    &format!("{dir}/{basename}"),
                    basename,
                )
            }))
        });
        let etag = has_etag.then(|| {
            let chain = chain.to_vec();
            let dir = dir.to_owned();
            let uri = request_path.to_owned();
            hj_static::FileEtagOverride::ByName(Arc::new(move |basename: &str| {
                Htaccess::static_etag_mask(
                    chain.iter().map(AsRef::as_ref),
                    &format!("{dir}/{basename}"),
                    &uri,
                    basename,
                    inherited_etag,
                )
            }))
        });
        return (content_type, etag);
    }
    let basename = rel.rsplit('/').next().unwrap_or("");
    let content_type = has_type
        .then(|| hj_rewrite::content_type_override(chain.iter().map(AsRef::as_ref), &rel, basename))
        .flatten()
        .map(hj_static::ContentTypeOverride::Fixed);
    let etag = has_etag.then(|| {
        hj_static::FileEtagOverride::Fixed(Htaccess::static_etag_mask(
            chain.iter().map(AsRef::as_ref),
            &rel,
            request_path,
            basename,
            inherited_etag,
        ))
    });
    (content_type, etag)
}

/// (#9a/#505) Build the effective executable-suffix set for a vhost. Per-suffix
/// declarations mirror OpenLiteSpeed's `HttpMime::mergeHandlerList`: an explicit
/// `static` mapping removes a global suffix; every executable mapping adds one.
/// Unsupported normalized kinds stay classified as executable so dispatch can
/// fail 503 instead of serving source. Returns a borrowed reference to the global
/// set (no allocation) when the vhost changes nothing.
pub(super) fn effective_php_suffixes<'s>(
    state: &'s ServerState,
    ctx: &ReqCtx,
) -> std::borrow::Cow<'s, std::collections::HashSet<String>> {
    compute_php_suffixes(&state.php_suffixes, &ctx.vhost.script_handlers)
}

fn configured_script_handler_for_script<'a>(
    ctx: &'a ReqCtx,
    script: &std::path::Path,
) -> Option<&'a hj_core::config::ScriptHandler> {
    let suffix = script.extension()?.to_str()?;
    ctx.vhost
        .script_handlers
        .iter()
        .rev()
        .find(|handler| handler.suffix.eq_ignore_ascii_case(suffix))
}

fn unusable_script_handler_for_script<'a>(
    ctx: &'a ReqCtx,
    script: &std::path::Path,
) -> Option<&'a hj_core::config::ScriptHandler> {
    let handler = configured_script_handler_for_script(ctx, script)?;
    script_handler_is_unusable(handler).then_some(handler)
}

#[cfg(test)]
fn fastcgi_handler_for_script<'a>(ctx: &'a ReqCtx, script: &std::path::Path) -> Option<&'a str> {
    let handler = configured_script_handler_for_script(ctx, script)?;
    script_handler_fastcgi_name(handler)
}

fn script_handler_is_unusable(handler: &hj_core::config::ScriptHandler) -> bool {
    use hj_core::config::ContextKind;

    handler.kind != ContextKind::Static
        && (!matches!(handler.kind, ContextKind::Lsapi | ContextKind::Cgi)
            || handler.handler.trim().is_empty())
}

fn script_handler_fastcgi_name(handler: &hj_core::config::ScriptHandler) -> Option<&str> {
    (handler.kind == hj_core::config::ContextKind::Cgi).then_some(handler.handler.as_str())
}

/// Pure core of [`effective_php_suffixes`]. An explicit `static` mapping removes
/// a suffix; every other declaration keeps the suffix in executable routing so
/// an unsupported normalized kind can fail 503 instead of disclosing source.
/// The last declaration for a suffix wins, matching handler selection.
fn compute_php_suffixes<'a>(
    global: &'a std::collections::HashSet<String>,
    handlers: &[hj_core::config::ScriptHandler],
) -> std::borrow::Cow<'a, std::collections::HashSet<String>> {
    use hj_core::config::ContextKind;
    use std::borrow::Cow;

    fn normalized(suffix: &str) -> Cow<'_, str> {
        if suffix.bytes().any(|byte| byte.is_ascii_uppercase()) {
            Cow::Owned(suffix.to_ascii_lowercase())
        } else {
            Cow::Borrowed(suffix)
        }
    }
    // Parser-built suffixes are already lowercase. When every declaration
    // agrees with the global set, this is one linear borrowed scan with no
    // temporary Vec, strings, or HashSet clone.
    if handlers.iter().all(|handler| {
        let suffix = normalized(&handler.suffix);
        global.contains(suffix.as_ref()) == (handler.kind != ContextKind::Static)
    }) {
        return Cow::Borrowed(global);
    }

    // Walk unique suffixes from the end so each effective declaration is applied
    // once and the last mapping wins. The borrowed Cow keys avoid allocating for
    // parser-normalized lowercase suffixes; uppercase test/programmatic configs
    // allocate only their normalized spelling.
    let mut set = global.clone();
    let mut seen = std::collections::HashSet::<Cow<'_, str>>::with_capacity(handlers.len());
    for handler in handlers.iter().rev() {
        let suffix = normalized(&handler.suffix);
        if seen.contains(suffix.as_ref()) {
            continue;
        }
        if handler.kind != ContextKind::Static {
            set.insert(suffix.as_ref().to_owned());
        } else {
            set.remove(suffix.as_ref());
        }
        seen.insert(suffix);
    }
    Cow::Owned(set)
}

/// Resolve the per-vhost lsphp [`JailConfig`] for the current request.
///
/// Feeds the vhost's parsed isolation intent (`ctx.vhost.isolation`), its
/// `doc_root`, the declared `vh_root` (from the server's vhost declaration), the
/// server-wide `suexec` policy, and `getuid()==0` into [`JailConfig::resolve`],
/// which applies all the dev-safety gates and fail-closed checks. With suEXEC off
/// / non-root / no per-vhost isolation this yields the all-None jail (the default
/// `"php"` pool, today's behavior).
pub(super) fn resolve_vhost_jail(state: &ServerState, ctx: &ReqCtx) -> std::io::Result<JailConfig> {
    let vh_root: &std::path::Path = state
        .server
        .vhosts
        .get(&ctx.vhost_name)
        .map(|d| d.vh_root.as_path())
        .unwrap_or(ctx.vhost.doc_root.as_path());
    // The process's uid does not change after start; asking the kernel per PHP request
    // was one syscall each, behind the unit's seccomp filters.
    static IS_ROOT: std::sync::LazyLock<bool> =
        std::sync::LazyLock::new(|| rustix::process::getuid().is_root());
    let is_root = *IS_ROOT;
    JailConfig::resolve(
        ctx.vhost.isolation.as_ref(),
        &ctx.vhost.doc_root,
        vh_root,
        &state.server.suexec,
        is_root,
    )
}

/// Compile-time terminal classification without changing the frozen Handler seam.
pub(super) trait TelemetryHandler: Handler {
    #[cfg(feature = "otel")]
    const KIND: crate::otel::BackendKind;
}

/// Terminal handlers that can borrow a request while leaving its head with the
/// pipeline. Static responses need post-dispatch target auth/ErrorDocument
/// processing. LSAPI uses its consuming `handle_retaining_head` path below so a
/// streaming body can move without an empty boxed replacement.
#[async_trait]
pub(crate) trait BorrowedTelemetryHandler {
    #[cfg(feature = "otel")]
    const KIND: crate::otel::BackendKind;

    async fn handle_borrowed(
        &self,
        ctx: &mut ReqCtx,
        req: &mut Request,
    ) -> Result<Response, hj_core::HandlerError>;
}

#[async_trait]
impl BorrowedTelemetryHandler for hj_static::StaticFiles {
    #[cfg(feature = "otel")]
    const KIND: crate::otel::BackendKind = crate::otel::BackendKind::Static;

    async fn handle_borrowed(
        &self,
        ctx: &mut ReqCtx,
        req: &mut Request,
    ) -> Result<Response, hj_core::HandlerError> {
        hj_static::StaticFiles::handle_borrowed(self, ctx, req).await
    }
}

impl TelemetryHandler for hj_static::StaticFiles {
    #[cfg(feature = "otel")]
    const KIND: crate::otel::BackendKind = crate::otel::BackendKind::Static;
}
impl TelemetryHandler for proxy_glue::ProxyHandler {
    #[cfg(feature = "otel")]
    const KIND: crate::otel::BackendKind = crate::otel::BackendKind::Proxy;
}
impl TelemetryHandler for hj_lsapi::Lsapi {
    #[cfg(feature = "otel")]
    const KIND: crate::otel::BackendKind = crate::otel::BackendKind::Lsapi;
}
impl TelemetryHandler for hj_fastcgi::FastCgi {
    #[cfg(feature = "otel")]
    const KIND: crate::otel::BackendKind = crate::otel::BackendKind::FastCgi;
}

#[cfg(feature = "otel")]
pub(crate) async fn instrumented_handler<H: TelemetryHandler>(
    h: &H,
    ctx: &mut ReqCtx,
    mut req: Request,
) -> Result<Response, hj_core::HandlerError> {
    crate::otel::backend(H::KIND, async {
        if matches!(
            H::KIND,
            crate::otel::BackendKind::Lsapi | crate::otel::BackendKind::FastCgi
        ) {
            crate::otel::inject(req.headers_mut());
        }
        h.handle(ctx, req).await
    })
    .await
}

#[cfg(feature = "otel")]
pub(crate) async fn instrumented_borrowed_handler<H: BorrowedTelemetryHandler>(
    h: &H,
    ctx: &mut ReqCtx,
    req: &mut Request,
) -> Result<Response, hj_core::HandlerError> {
    let inject_trace = matches!(H::KIND, crate::otel::BackendKind::Lsapi);
    let result = if inject_trace {
        // Inject inside the backend span so lsphp receives that CLIENT span as
        // its parent, matching the owned-handler path.
        crate::otel::backend(H::KIND, async {
            crate::otel::inject(req.headers_mut());
            h.handle_borrowed(ctx, req).await
        })
        .await
    } else {
        crate::otel::backend(H::KIND, h.handle_borrowed(ctx, req)).await
    };
    if inject_trace {
        req.headers_mut().remove("traceparent");
    }
    result
}

#[cfg(feature = "otel")]
pub(crate) async fn instrumented_lsapi_retaining_head(
    h: &hj_lsapi::Lsapi,
    ctx: &mut ReqCtx,
    mut req: Request,
) -> (
    Result<Response, hj_core::HandlerError>,
    http::request::Parts,
) {
    let mut retained_parts = None;
    let result = crate::otel::backend(crate::otel::BackendKind::Lsapi, async {
        crate::otel::inject(req.headers_mut());
        let (result, parts) = h.handle_retaining_head(ctx, req).await;
        retained_parts = Some(parts);
        result
    })
    .await;
    let mut parts = retained_parts.expect("LSAPI dispatch did not retain its request head");
    parts.headers.remove("traceparent");
    (result, parts)
}

pub(super) async fn run_handler<H: TelemetryHandler>(
    h: &H,
    ctx: &mut ReqCtx,
    req: Request,
) -> Response {
    // Capture before `handle` consumes `req`, for the 5xx-with-cause log below.
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let result = {
        #[cfg(feature = "otel")]
        {
            if crate::otel::enabled() {
                instrumented_handler(h, ctx, req).await
            } else {
                h.handle(ctx, req).await
            }
        }
        #[cfg(not(feature = "otel"))]
        {
            h.handle(ctx, req).await
        }
    };
    finish_handler_result(ctx, &method, &path, result)
}

fn build_rewritten_static_uri(path: &str, query: &str) -> Option<http::Uri> {
    build_uri(&percent_encode_path(path), query)
}

async fn run_static_head(
    handler: &hj_static::StaticFiles,
    ctx: &ReqCtx,
    request: &Request,
    uri: &http::Uri,
    overrides: hj_static::StaticRequestOverrides<'_>,
) -> Response {
    let head = hj_static::StaticRequestHead::new(request.method(), uri, request.headers());
    let result = {
        #[cfg(feature = "otel")]
        {
            if crate::otel::enabled() {
                crate::otel::backend(
                    crate::otel::BackendKind::Static,
                    handler.handle_head(ctx, head, overrides),
                )
                .await
            } else {
                handler.handle_head(ctx, head, overrides).await
            }
        }
        #[cfg(not(feature = "otel"))]
        {
            handler.handle_head(ctx, head, overrides).await
        }
    };
    finish_handler_result(ctx, request.method(), uri.path(), result)
}

/// Borrowing counterpart to [`run_handler`] for terminal paths that need the
/// original request headers after dispatch.  OTel's backend-only trace header is
/// removed again before target policy evaluates, preserving the old snapshot's
/// view of the inbound request.
pub(crate) async fn run_borrowed_handler<H: BorrowedTelemetryHandler>(
    h: &H,
    ctx: &mut ReqCtx,
    req: &mut Request,
) -> Response {
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let result = {
        #[cfg(feature = "otel")]
        {
            if crate::otel::enabled() {
                instrumented_borrowed_handler(h, ctx, req).await
            } else {
                h.handle_borrowed(ctx, req).await
            }
        }
        #[cfg(not(feature = "otel"))]
        {
            h.handle_borrowed(ctx, req).await
        }
    };
    finish_handler_result(ctx, &method, &path, result)
}

/// LSAPI counterpart that consumes the request body while returning its owned
/// head for post-dispatch target auth and ErrorDocument policy. This avoids both
/// the old eager HeaderMap clone and an empty boxed-body replacement on every
/// Content-Length request.
pub(crate) async fn run_lsapi_retaining_head(
    h: &hj_lsapi::Lsapi,
    ctx: &mut ReqCtx,
    req: Request,
) -> (Response, http::request::Parts) {
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let (result, parts) = {
        #[cfg(feature = "otel")]
        {
            if crate::otel::enabled() {
                instrumented_lsapi_retaining_head(h, ctx, req).await
            } else {
                h.handle_retaining_head(ctx, req).await
            }
        }
        #[cfg(not(feature = "otel"))]
        {
            h.handle_retaining_head(ctx, req).await
        }
    };
    (finish_handler_result(ctx, &method, &path, result), parts)
}

fn finish_handler_result(
    ctx: &ReqCtx,
    method: &http::Method,
    path: &str,
    result: Result<Response, hj_core::HandlerError>,
) -> Response {
    match result {
        Ok(resp) => resp,
        Err(err) => {
            let status = err.status();
            if status.is_server_error() {
                // (item 4) One structured line per genuine 5xx so the access-log
                // status code is greppable to its cause in the error log.
                tracing::warn!(
                    request_id = %ctx.request_id, vhost = %ctx.vhost_name, method = %method,
                    path = %path, status = status.as_u16(), cause = %err, "5xx serving error"
                );
            } else {
                // Expected 4xx (403/404/410/…): quiet.
                tracing::debug!(vhost = %ctx.vhost_name, error = %err, "handler error");
            }
            let mut resp = error_page(status);
            if matches!(err, hj_core::HandlerError::DirWithoutIndex) {
                resp.extensions_mut().insert(hj_core::AutoindexCandidate);
            }
            resp
        }
    }
}

/// Request marker: a cleartext request admitted only by the ACME http-01
/// exemption to an mTLS-required vhost. dispatch() serves it as a static token
/// file, never through rewrite, a script backend, a proxy, or the page cache.
#[derive(Clone, Copy)]
struct AcmePlaintextOnly;

/// Serve an [`AcmePlaintextOnly`] request: the path's own access and auth
/// policy still apply, and every refusal is a bare page (an ErrorDocument may
/// itself be a script).
async fn acme_plaintext_static(
    state: &Arc<ServerState>,
    ctx: &mut ReqCtx,
    chain: &[Arc<Htaccess>],
    orig_path: &str,
    req: Request,
) -> Response {
    let rel = resolved_rel_path(orig_path);
    if access_denied(chain, orig_path, req.method().as_str(), ctx)
        || access_deny_dir(&state.acl, &ctx.vhost.doc_root, &rel)
    {
        return error_page(StatusCode::FORBIDDEN);
    }
    let mut authenticated = Vec::new();
    if let Err(resp) = scoped_auth::enforce_chain(
        state,
        ctx,
        req.headers(),
        chain,
        &rel,
        orig_path,
        &mut authenticated,
    )
    .await
    {
        return resp;
    }
    let mut sreq: Request = http::Request::new(hj_core::empty_incoming());
    *sreq.method_mut() = req.method().clone();
    *sreq.uri_mut() = req.uri().clone();
    *sreq.headers_mut() = req.headers().clone();
    let response_request_headers =
        htaccess_apply::snapshot_response_request_headers(chain, req.headers());
    drop(req);
    let mut resp = run_borrowed_handler(&state.static_handler, ctx, &mut sreq).await;
    if !matches!(resp.status().as_u16(), 200 | 206 | 304) {
        return error_page(resp.status());
    }
    if resolved_static_target_denied(ctx, &state.acl, chain, &resp) {
        return error_page(StatusCode::FORBIDDEN);
    }
    if resolved_static_target_is_script(state, ctx, orig_path, chain, &resp) {
        return error_page(StatusCode::NOT_FOUND);
    }
    if let Some(target) = scoped_auth::served_target(&resp) {
        if let Err(denied) = scoped_auth::enforce_target(
            state,
            ctx,
            ResourceRequest::new(&sreq, sreq.uri().query().unwrap_or("")),
            &target,
            orig_path,
            &mut authenticated,
        )
        .await
        {
            return denied;
        }
    }
    apply_response_headers_for_request(
        ctx,
        chain,
        &rel,
        orig_path,
        response_request_headers.as_ref(),
        &mut resp,
    );
    resp
}

/// Outcome of the plaintext mTLS trust-boundary gate (#2) for one routed request.
enum MtlsGate {
    /// TLS (or a trusted proxy's HTTPS assertion), an exempt peer, or a vhost that
    /// does not require a client certificate.
    Pass,
    /// Gated, but the request is an ACME http-01 challenge: serve only the token file.
    AcmePlaintextOnly,
    /// The finished 301 to HTTPS, already counted and access-logged.
    Redirect(Response),
}

/// The plaintext mTLS gate shared by [`handle`] and [`plaintext_mtls_redirect`], so the
/// head-time check the H1 transport runs before reading a body and the full pipeline
/// produce the same decision and the same redirect.
#[allow(clippy::too_many_arguments)]
fn mtls_gate(
    state: &Arc<ServerState>,
    proto: Proto,
    peer_ip: IpAddr,
    effective_https: bool,
    route_key: Option<&str>,
    resolved_name: &str,
    req: &Request,
    req_start: std::time::Instant,
    bodiless: bool,
) -> MtlsGate {
    if !mtls_gate_redirects(
        effective_https,
        state.mtls_required_vhosts.contains(resolved_name),
        peer_ip,
    ) {
        return MtlsGate::Pass;
    }
    let host = route_key
        .map(hj_core::host_without_port)
        .unwrap_or_else(|| resolved_name.to_owned());
    if let Some(target) = mtls_https_redirect_target(&host, req.uri().path(), req.uri().query()) {
        // (#13) Route the mTLS 301 through the common funnel instead of a bare
        // early return: a cleartext proxy / ISP transparent cache between the
        // client and origin could otherwise cache this HTTP→HTTPS 301 (it carries
        // no Cache-Control), and :80 probe traffic would be invisible. Apply
        // deny_redirect_cdn_caching (private, no-store), count it in requests_total,
        // and access-log it. client_ip is unresolved here (the request is bounced
        // before trust resolution), so log peer_ip — the literal source of the
        // probe, which is what an operator wants to see for these.
        let mut resp = redirect(301, &target);
        deny_redirect_cdn_caching(&mut resp);
        // The h2c head-time refusal sends no body; log the bytes it actually sends.
        if bodiless {
            *resp.body_mut() = Body::Empty;
            resp.headers_mut().remove(http::header::CONTENT_TYPE);
            resp.headers_mut().insert(
                http::header::CONTENT_LENGTH,
                http::HeaderValue::from_static("0"),
            );
        }
        if let Some(log) = &state.access_log {
            let log_uri = match req.uri().query() {
                Some(q) => format!("{}?{}", req.uri().path(), q),
                None => req.uri().path().to_string(),
            };
            let record = hj_log::AccessRecord {
                client_ip: peer_ip,
                ts: std::time::SystemTime::now(),
                method: method_static(req.method()),
                uri: log_uri,
                protocol: proto.as_str(),
                status: resp.status().as_u16(),
                bytes: 0, // filled with the REAL bytes by log_access
                referer: header_bytes(req, http::header::REFERER),
                user_agent: header_bytes(req, http::header::USER_AGENT),
                host: header_bytes(req, http::header::HOST),
                remote_user: None,
                // No `ctx` yet (bounced before trust resolution): mint a fresh id so
                // even a :80 mTLS-bounce probe is joinable across the logs.
                request_id: Some(hj_core::reqid::next().to_string()),
                peer_unix: false,
            };
            resp = log_access(log, resp, record, None);
        }
        // Mirror the main response funnel (see below): record this 301 in the
        // per-protocol/status/latency telemetry too, not just `requests_total`
        // — otherwise the :80 mTLS-bounce probes are invisible to the metrics
        // endpoint despite being counted and access-logged.
        state.telemetry.record_request(
            proto,
            resp.status().as_u16(),
            req_start.elapsed(),
            state.telemetry.vhost_idx(resolved_name),
        );
        return MtlsGate::Redirect(resp);
    }
    MtlsGate::AcmePlaintextOnly
}

/// The plaintext mTLS-gate 301 for a request whose head is complete but whose body has
/// not been read. The H1 transport asks before sending `100 Continue` or reading a body,
/// so a body the gate refuses is never accepted; `None` defers to [`handle`]. Mirrors
/// `handle_inner` up to its gate (ACME, empty-query normalization, routing), and applies
/// that normalization to `req` itself so the later full pipeline sees the same URI.
pub(crate) fn plaintext_mtls_redirect(
    state: &Arc<ServerState>,
    listener: &str,
    peer_ip: IpAddr,
    proto: Proto,
    req: &mut Request,
    bodiless: bool,
) -> Option<Response> {
    // A loopback peer is exempt; only loopback reaches the peer-purge intercept.
    if state.mtls_required_vhosts.is_empty() || hj_core::is_trusted_internal_peer(peer_ip) {
        return None;
    }
    let req_start = std::time::Instant::now();
    let proto = effective_proto(proto, req);
    #[cfg(feature = "acme")]
    if state
        .acme
        .as_ref()
        .is_some_and(|acme| acme.response(listener, req, false).is_some())
    {
        return None;
    }
    if let Some(uri) = strip_empty_query(req.uri()) {
        *req.uri_mut() = uri;
    }
    let route_key = request_route_key(req, None);
    let resolved = state.router.resolve(listener, route_key.as_deref())?;
    let effective_https =
        effective_request_https(false, state.acl.is_trusted(peer_ip), req.headers());
    match mtls_gate(
        state,
        proto,
        peer_ip,
        effective_https,
        route_key.as_deref(),
        &resolved.name,
        req,
        req_start,
        bodiless,
    ) {
        MtlsGate::Redirect(resp) => Some(resp),
        MtlsGate::Pass | MtlsGate::AcmePlaintextOnly => None,
    }
}

/// Routing key precedence: the request's own authority is authoritative (RFC 9110 §7.4 /
/// RFC 9113 §8.3.1) — the Host header first, then the URI authority (h2/h3 `:authority`,
/// which hj-h2/h3 already surface as a Host header), with the TLS SNI only as a fallback
/// for a request that carries no host at all. For CF-fronted traffic SNI and Host are
/// identical; this just makes Host authoritative for routing, as HTTP requires (and stops
/// an SNI/Host mismatch from resolving the wrong vhost).
fn request_route_key(req: &Request, sni: Option<&str>) -> Option<String> {
    req.headers()
        .get(http::header::HOST)
        .and_then(|h| h.to_str().ok())
        .map(str::to_owned)
        .or_else(|| req.uri().authority().map(|a| a.host().to_string()))
        .or_else(|| sni.map(|s| s.to_string()))
}

/// (#2) Decide the HTTPS redirect target for a plaintext request to an
/// mTLS-required vhost. Returns `None` for the ACME http-01 challenge path (which
/// must stay reachable over plaintext for certificate issuance), otherwise the
/// `https://host/path[?query]` location to 301-redirect to. Pure for testing.
fn mtls_https_redirect_target(host: &str, path: &str, query: Option<&str>) -> Option<String> {
    // (security #259) The ACME http-01 exemption applies ONLY when the path, AFTER the
    // same dot-segment normalization dispatch() performs, is exactly
    // /.well-known/acme-challenge/<token> with a single RFC 8555 token segment. The old
    // RAW-prefix check combined with dispatch's later normalization let
    // /acme-challenge/x/../../../threads serve backend content over plaintext :80,
    // bypassing the mTLS trust boundary (and every Cloudflare control) for all vhosts.
    if acme_challenge_token(path).is_some() {
        return None;
    }
    // `host_without_port` unbrackets an IPv6 literal; a URL authority needs it back (#939).
    let bracketed;
    let host = if host.contains(':') && !host.starts_with('[') {
        bracketed = format!("[{host}]");
        bracketed.as_str()
    } else {
        host
    };
    Some(match query {
        Some(q) if !q.is_empty() => format!("https://{host}{path}?{q}"),
        _ => format!("https://{host}{path}"),
    })
}

/// The ACME challenge token iff `path` normalizes to exactly one token under
/// /.well-known/acme-challenge/ — else None (the caller must redirect).
fn acme_challenge_token(path: &str) -> Option<String> {
    let rest = normalized_request_path(path)
        .strip_prefix("/.well-known/acme-challenge/")?
        .to_string();
    if rest.is_empty()
        || rest.contains('/')
        || rest.starts_with('.')
        || !rest
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return None;
    }
    Some(rest)
}

/// (#2) Whether the mTLS trust-boundary gate should force a plaintext request to
/// HTTPS. True only when the request is NOT already on TLS, its vhost is one a
/// secure listener requires a client cert for, AND the peer is not an exempt
/// loopback internal caller. Internal peers (on-box services,
/// health checks — same exemption as the `:443`
/// app-layer client-cert check in `hj-tls`) reach plaintext `:80` directly.
/// Pure for testing.
fn mtls_gate_redirects(is_tls: bool, vhost_requires_mtls: bool, peer_ip: IpAddr) -> bool {
    !is_tls && vhost_requires_mtls && !hj_core::is_trusted_internal_peer(peer_ip)
}

/// Effective request scheme: the client is on HTTPS if the connection is physically TLS,
/// or a **trusted proxy** asserts https via a forwarded header. The `trusted_proxy` gate
/// is the security boundary — without it, a direct `:80` client could spoof
/// `X-Forwarded-Proto: https` and walk past the mTLS gate / be served as secure.
const HDR_CF_VISITOR: http::HeaderName = http::HeaderName::from_static("cf-visitor");
const HDR_X_FORWARDED_PROTO: http::HeaderName = http::HeaderName::from_static("x-forwarded-proto");
const HDR_CF_CDN_CC: http::HeaderName =
    http::HeaderName::from_static("cloudflare-cdn-cache-control");
const HDR_CDN_CC: http::HeaderName = http::HeaderName::from_static("cdn-cache-control");
const HDR_X_CACHE_OPTIMIZER: http::HeaderName = http::HeaderName::from_static("x-cache-optimizer");

fn effective_request_https(
    physical_tls: bool,
    trusted_proxy: bool,
    headers: &http::HeaderMap,
) -> bool {
    physical_tls || (trusted_proxy && forwarded_scheme_is_https(headers))
}

/// Whether a trusted proxy has asserted the client's request is HTTPS — via either
/// `CF-Visitor: {"scheme":"https"}` (Cloudflare) or `X-Forwarded-Proto: https` (generic
/// reverse proxies). The caller MUST have already confirmed the peer is a trusted proxy:
/// these headers are client-controlled, so honoring them from an untrusted peer would let
/// a direct `:80` client spoof `https` and bypass the mTLS trust-boundary gate.
fn forwarded_scheme_is_https(headers: &http::HeaderMap) -> bool {
    if let Some(v) = headers.get(&HDR_CF_VISITOR).and_then(|v| v.to_str().ok()) {
        // A small JSON object, e.g. `{"scheme":"https"}` (interior spacing varies).
        if v.split_whitespace()
            .collect::<String>()
            .contains("\"scheme\":\"https\"")
        {
            return true;
        }
    }
    if let Some(v) = headers
        .get(&HDR_X_FORWARDED_PROTO)
        .and_then(|v| v.to_str().ok())
    {
        // A proxy chain may comma-join; the left-most is the original client scheme.
        if v.split(',')
            .next()
            .is_some_and(|s| s.trim().eq_ignore_ascii_case("https"))
        {
            return true;
        }
    }
    false
}

/// Stop origin-issued redirects from being cached by a shared cache (Cloudflare) and
/// replayed under a normalized key — the "Too Many Redirects" loop class.
///
/// A redirect that a shared cache stores can be replayed under a cache key that no longer
/// captures what determined the redirect's target, and then it loops. Two real variants:
/// - **Cross-scheme:** a plain-HTTP (`:80`) request makes XenForo emit `301 → https://<same
///   url>`; cached scheme-blind, it is replayed to HTTPS clients → redirect-to-self loop.
/// - **Slug canonicalization:** a non-canonical thread slug makes XenForo emit `301 →
///   <canonical slug>` that its LSCache add-on marks publicly cacheable for 7 days (incl.
///   `cloudflare-cdn-cache-control`, the header Cloudflare honors above `Cache-Control`).
///   Cloudflare keys thread URLs slug-blind (by id), so that 301 becomes the cache entry for
///   the *canonical* slug too — the canonical URL then redirects to itself → the loop. This
///   one is same-scheme over HTTPS, which the earlier cross-scheme-only guard missed.
///
/// httpjet's own page cache keys correctly (scheme + original URI, commit dd2054b) so it
/// never mis-replays; but a per-process key cannot constrain Cloudflare's edge. The default
/// origin-side defense is to make redirects uncacheable by shared caches: drop the CDN-cache
/// directives and downgrade `Cache-Control` to `private, no-store`. A small allow-list lets
/// XenForo explicitly opt vetted, cookie-free redirects back into shared caching after the
/// app has confirmed the target is stable and non-user-specific. Only responses that actually
/// carry a `Location` are touched, so a `304 Not Modified` (also 3xx, but no `Location`) keeps
/// its cacheability.
fn deny_redirect_cdn_caching(resp: &mut Response) {
    if !resp.status().is_redirection() || !resp.headers().contains_key(http::header::LOCATION) {
        return;
    }
    if explicit_cacheable_redirect(resp) {
        return;
    }
    let h = resp.headers_mut();
    h.remove(&HDR_CF_CDN_CC);
    h.remove(&HDR_CDN_CC);
    h.insert(
        http::header::CACHE_CONTROL,
        http::HeaderValue::from_static("private, no-store"),
    );
}

fn explicit_cacheable_redirect(resp: &Response) -> bool {
    if resp.headers().contains_key(http::header::SET_COOKIE) {
        return false;
    }
    let Some(label) = resp
        .headers()
        .get(&HDR_X_CACHE_OPTIMIZER)
        .and_then(|v| v.to_str().ok())
    else {
        return false;
    };
    if !cache_optimizer_allows_redirect_cdn_cache(label) {
        return false;
    }
    response_has_public_cache_control(resp)
}

fn cache_optimizer_allows_redirect_cdn_cache(label: &str) -> bool {
    matches!(
        label,
        "redirect-temp-302"
            | "redirect-temp-303"
            | "unfurl-image-redirect"
            // Generic permanent redirects (slug canonicalization, tag/member/
            // forum trailing-slash forms the edge rule can't know). The origin
            // labels these ONLY after its isSelfRedirect guard has excluded
            // loop shapes, and the labeled-self-redirect hard-deny in
            // DenyRedirectCdnTransform backstops that guard at this layer.
            | "redirect-301"
            | "redirect-308"
            // Guest attachment-page 303s to the public R2 custom domain
            // (stable Location; the origin guards host + non-presigned form).
            | "redirect-attach-303"
    ) || label
        .strip_prefix("redirect-thread-post-")
        .is_some_and(|code| matches!(code, "301" | "308"))
}

/// (#836) The access phase of one internal-redirect hop: `hop_path` against the
/// chain that hop entered — `Require`/`<Limit>`/`<Files>` denies (after that chain's
/// own `SetEnv`/`SetEnvIf` for the hop URI), `accessDenyDir`, the context body cap
/// and the chain's Basic-auth realm. `Err` carries the refusal, rendered with the
/// hop's chain (ErrorDocument + `Header always`).
#[allow(clippy::too_many_arguments)]
async fn enforce_hop_access(
    state: &Arc<ServerState>,
    ctx: &mut ReqCtx,
    req: &mut Request,
    hop_chain: &[Arc<Htaccess>],
    hop_path: &str,
    hop_query: &str,
    orig_path: &str,
    authenticated_realms: &mut Vec<hj_rewrite::AuthRealm>,
) -> Result<(), Response> {
    let hop_rel = resolved_rel_path(hop_path);
    let denied = match chain_access_ctx(
        state,
        ctx,
        hop_chain,
        ResourceRequest::new(req, hop_query),
        hop_path,
    ) {
        Ok(access_ctx) => access_denied(hop_chain, hop_path, req.method().as_str(), &access_ctx),
        Err(reason) => {
            tracing::error!(request_id = %ctx.request_id, reason, "hop SetEnvIf evaluation failed closed");
            return Err(error_page(StatusCode::INTERNAL_SERVER_ERROR));
        }
    };
    if denied || access_deny_dir(&state.acl, &ctx.vhost.doc_root, &hop_rel) {
        return Err(error_doc_or_page(
            state,
            ctx,
            req.headers(),
            hop_chain,
            hop_path,
            orig_path,
            StatusCode::FORBIDDEN,
        )
        .await);
    }
    if let Err(status) = enforce_context_body_limit(
        ctx,
        hop_path,
        state.serve_config.max_req_body_size as u64,
        req,
    )
    .await
    {
        return Err(error_page(status));
    }
    if let Err(resp) = scoped_auth::enforce_chain(
        state,
        ctx,
        req.headers(),
        hop_chain,
        &hop_rel,
        hop_path,
        authenticated_realms,
    )
    .await
    {
        return Err(response_util::auth_refusal(
            state,
            ctx,
            req.headers(),
            hop_chain,
            hop_path,
            orig_path,
            resp,
        )
        .await);
    }
    Ok(())
}

/// `ctx.env` key of a rewrite `[CO=]` cookie waiting for its response: the value is a
/// complete `Set-Cookie` value. Under the reserved `HJ_` prefix, so config cannot
/// write it and the CGI env builder does not forward it.
const REWRITE_COOKIE_ENV: &str = "HJ_REWRITE_COOKIE";

/// True when a rewrite rule set a cookie for this request.
fn has_rewrite_cookie(ctx: &ReqCtx) -> bool {
    ctx.env.iter().any(|(k, _)| k == REWRITE_COOKIE_ENV)
}

/// Move the request's rewrite `[CO=]` cookies onto its response.
fn emit_rewrite_cookies(ctx: &mut ReqCtx, resp: &mut Response) {
    if !has_rewrite_cookie(ctx) {
        return;
    }
    ctx.env.retain(|(k, v)| {
        if k != REWRITE_COOKIE_ENV {
            return true;
        }
        if let Ok(value) = http::HeaderValue::from_str(v) {
            resp.headers_mut().append(http::header::SET_COOKIE, value);
        }
        false
    });
}

/// Merge rewrite-chain `[E=…]` sets into `ctx.env`. Names under the internal
/// `HJ_` prefix are reserved for request-identity plumbing (e.g.
/// `HJ_CACHE_REFRESH`) that a config rule must never be able to overwrite.
/// Reserved keys are skipped with a warning instead of poisoning the
/// pipeline's view of the request.
/// Returns whether the env asked for a per-URL cache vary (`[E=Cache-Vary:…]` or
/// `[E=Cache-Control:vary=…]`), so the page cache scans `ctx.env` for it only then.
fn merge_rewrite_env(ctx: &mut ReqCtx, env: Vec<(String, String)>) -> bool {
    let mut cache_vary = false;
    for (k, v) in env {
        if let Some(name) = k.strip_prefix(hj_rewrite::REWRITE_COOKIE_KEY_PREFIX) {
            // A later `[CO=]` for the same cookie replaces the earlier one.
            ctx.env.retain(|(key, value)| {
                key != REWRITE_COOKIE_ENV || value.split_once('=').is_none_or(|(n, _)| n != name)
            });
            ctx.env.push((REWRITE_COOKIE_ENV.to_string(), v));
            continue;
        }
        cache_vary |= lscache::is_cache_vary_env(&k, &v);
        htaccess_apply::apply_env_assignment(ctx, k, v, "rewrite [E=]");
    }
    cache_vary
}

/// Stash the request identity the redirect-decache transform needs (it only
/// sees `ctx`): the ORIGINAL raw path+query (Bytes-backed, rendered lazily on
/// 3xx) and the request host (already lowercased + port-stripped by
/// `lscache::request_host`). Called on BOTH entry paths — `handle` and
/// `fast_serve` — the labeled-self-redirect hard-deny is inert without it.
fn set_redirect_guard(ctx: &mut ReqCtx, uri: &http::Uri, req_host: &str) {
    ctx.redirect_guard = Some(hj_core::RedirectGuard::new(
        req_host.to_string(),
        uri.path_and_query().cloned(),
    ));
}

/// True when an absolute redirect target's host matches NEITHER the serving
/// vhost's canonical name NOR the request's own Host (modulo case, port, and a
/// bare `www.`). The request host matters because a vhost can carry exact
/// alias hostnames: a backend that reflects the alias into an absolute
/// self-Location must not slip past the self-redirect deny as "cross-host".
/// `req_host` is the pre-normalized `HJ_REQUEST_HOST` value.
fn location_host_is_foreign(loc_host: &str, vhost_name: &str, req_host: Option<&str>) -> bool {
    let strip_www = |h: &str| h.strip_prefix("www.").unwrap_or(h).to_string();
    let l = strip_www(loc_host);
    if l == strip_www(&vhost_name.to_ascii_lowercase()) {
        return false;
    }
    !req_host.is_some_and(|h| l == strip_www(h))
}

/// Hard-deny a SELF-redirect even when it carries an allow-listed label — the
/// belt-and-braces layer for the "Too Many Redirects" incident class now that
/// generic `redirect-301`/`redirect-308` are allow-listed. The origin's
/// isSelfRedirect guard normally prevents a labeled self-loop from ever being
/// emitted; this catches a regression there before Cloudflare can pin a loop.
/// Deliberately SCHEME-BLIND: the http->https upgrade for the same path+query
/// is the exact shape a scheme-blind shared cache replays into a loop (the
/// cache_scheme_test contract), so it is denied too — the origin may label it
/// cacheable, but only the terminal (different-path) hop may keep CDN headers.
/// Returns true when it de-cached the response (caller should stop).
fn deny_labeled_self_redirect(req_path_query: &str, resp: &mut Response) -> bool {
    if !resp.status().is_redirection() || req_path_query.is_empty() {
        return false;
    }
    let Some(loc) = resp
        .headers()
        .get(http::header::LOCATION)
        .and_then(|v| v.to_str().ok())
    else {
        return false;
    };
    let Some(loc_pq) = redirect_target_path_query(loc) else {
        return false;
    };
    // Percent-normalized compare (unreserved bytes only): Cloudflare normalizes
    // its cache key the same way, so `/a%5Fb` and `/a_b` share ONE edge entry —
    // a labeled redirect between them replays as a loop even though the raw
    // strings differ. Same rule as lscache::normalize_self_redirect_pq.
    if lscache::normalize_self_redirect_pq(&loc_pq)
        != lscache::normalize_self_redirect_pq(req_path_query)
    {
        return false;
    }
    let h = resp.headers_mut();
    h.remove(&HDR_CF_CDN_CC);
    h.remove(&HDR_CDN_CC);
    h.insert(
        http::header::CACHE_CONTROL,
        http::HeaderValue::from_static("private, no-store"),
    );
    true
}

/// Path+query of a redirect target, fragment stripped: `/a/b?c=d` for the
/// relative, absolute http(s) (scheme case-insensitive), and protocol-relative
/// forms. A bare-authority target (`https://host`, `https://host?q`) is an
/// implicit root (`/`, `/?q`). `None` only for non-http schemes and
/// relative-without-leading-slash forms (don't guess).
fn redirect_target_path_query(loc: &str) -> Option<String> {
    let loc = loc.split('#').next().unwrap_or(loc);
    let rest = if let Some(rest) = lscache::strip_ascii_prefix(loc, "https://")
        .or_else(|| lscache::strip_ascii_prefix(loc, "http://"))
        .or_else(|| loc.strip_prefix("//").filter(|r| !r.starts_with('/')))
    {
        rest
    } else if loc.starts_with('/') && !loc.starts_with("//") {
        return Some(loc.to_string());
    } else {
        return None;
    };
    match rest.find(['/', '?']) {
        Some(i) if rest.as_bytes()[i] == b'/' => Some(rest[i..].to_string()),
        Some(i) => Some(format!("/{}", &rest[i..])),
        None => Some("/".to_string()),
    }
}

fn response_has_public_cache_control(resp: &Response) -> bool {
    let mut public = false;
    for value in resp.headers().get_all(http::header::CACHE_CONTROL).iter() {
        let Ok(value) = value.to_str() else {
            return false;
        };
        if cache_control_blocks_shared_cache(value) {
            return false;
        }
        if cache_control_has_public(value) {
            public = true;
        }
    }
    for name in ["cloudflare-cdn-cache-control", "cdn-cache-control"] {
        for value in resp.headers().get_all(name).iter() {
            let Ok(value) = value.to_str() else {
                return false;
            };
            if cache_control_blocks_shared_cache(value) {
                return false;
            }
        }
    }
    public
}

fn cache_control_has_public(value: &str) -> bool {
    value
        .split(',')
        .any(|directive| directive.trim().eq_ignore_ascii_case("public"))
}

fn cache_control_blocks_shared_cache(value: &str) -> bool {
    value.split(',').any(|directive| {
        let name = directive
            .trim()
            .split_once('=')
            .map_or(directive.trim(), |(name, _)| name.trim());
        name.eq_ignore_ascii_case("private")
            || name.eq_ignore_ascii_case("no-store")
            || name.eq_ignore_ascii_case("no-cache")
    })
}

/// Make EVERY response under a FOREIGN Host uncacheable by a shared cache (Cloudflare) — for
/// any status, not just redirects (which [`deny_redirect_cdn_caching`] already covers).
///
/// A Host that reached its vhost only via the `*` wildcard or a subdomain fallback (see
/// `handle`'s `host_foreign`) is non-canonical. Cloudflare edge-caches PER HOSTNAME, so a
/// `public`/`s-maxage` response under such a host gets stored under *that brand's* zone — one
/// brand's body served at another brand's URL (the foreign-host regression). The page cache
/// already bypasses foreign hosts, but the origin still SENDS the response; this strips its
/// shared-cacheability so the edge can never store it. The response still works — the foreign
/// host just isn't edge-cached (it should be getting the backend's canonical redirect anyway).
///
/// Overwriting `Cache-Control` wholesale subsumes any `public`/`s-maxage`/`max-age` the
/// backend set (no token surgery); `Expires` is dropped too, since it is an independent
/// shared-cache freshness signal that could otherwise keep a `no-store` response cacheable.
fn deny_foreign_host_cdn_caching(resp: &mut Response) {
    let no_transform = resp
        .extensions()
        .get::<hj_core::grpc::GrpcResponse>()
        .is_some()
        || resp
            .extensions()
            .get::<hj_core::websocket::TunnelResponse>()
            .is_some();
    let h = resp.headers_mut();
    h.remove(&HDR_CF_CDN_CC);
    h.remove(&HDR_CDN_CC);
    h.remove(http::header::EXPIRES);
    h.insert(
        http::header::CACHE_CONTROL,
        http::HeaderValue::from_static(if no_transform {
            "private, no-store, no-transform"
        } else {
            "private, no-store"
        }),
    );
}

/// Load a static file into memory via the unified cache and replace the response
/// body with `Body::Full`. This serves hot files from RAM/tmpfs and lets the gzip
/// transform compress them (it can only compress in-memory bodies). Large files
/// are left as `Body::File` to stream from disk.
pub(super) fn maybe_cache_static(
    static_cache: &hj_pagecache::PageStore,
    vhost_id: u32,
    resp: &mut Response,
) {
    if resp.headers().contains_key("x-litespeed-cache") {
        return;
    }
    // A bodyless static HEAD/304 describes the GET this function would buffer
    // (and so compression would encode) only within the object cap.
    // sub_filter buffers its own GET body (up to its max_body) and so also
    // reaches compression above the cap (#788).
    if matches!(resp.body(), Body::Empty)
        && resp
            .extensions()
            .get::<hj_compress::StaticIdentityLength>()
            .is_some_and(|l| {
                l.0 > static_cache.config().max_static_obj_bytes
                    && !resp
                        .extensions()
                        .get::<SubFilterPlan>()
                        .is_some_and(|plan| {
                            l.0 <= plan.0.max_body && SubFilterTransform::eligible(&plan.0, resp)
                        })
            })
    {
        resp.extensions_mut()
            .remove::<hj_compress::StaticIdentityLength>();
        return;
    }
    // A ranged (206) response keeps its Body::File but gets the cache's bytes
    // ATTACHED via the FileBody.cached seam — every transport already slices
    // cached bytes by the range, so a range over a hot cached file serves with
    // zero syscalls instead of an open+seek+read per request. Full 200 bodies
    // are promoted to Body::Full below (unchanged).
    let ranged = resp.status() == StatusCode::PARTIAL_CONTENT;
    if !ranged && resp.status() != StatusCode::OK {
        return;
    }
    let len = match resp.body() {
        Body::File(f) if f.range.is_some() == ranged && f.cached.is_none() => f.len,
        _ => return,
    };
    if len > static_cache.config().max_static_obj_bytes {
        return;
    }
    let selected = match resp.body() {
        Body::File(f) => f,
        _ => return,
    };
    if let Some(bytes) = static_cached_bytes(
        static_cache,
        vhost_id,
        selected,
        resp.headers(),
        StaticReadMode::TokioBlocking,
    ) {
        if ranged {
            if let Body::File(f) = resp.body_mut() {
                f.cached = Some(bytes);
            }
        } else {
            *resp.body_mut() = Body::Full(bytes);
        }
    }
}

#[derive(Clone, Copy)]
enum StaticReadMode {
    CacheOnly,
    Direct,
    TokioBlocking,
}

/// The cached body of `selected`, read and stored on a miss. `headers` are the response's,
/// recorded with a stored entry.
fn static_cached_bytes(
    cache: &hj_pagecache::PageStore,
    vhost_id: u32,
    selected: &hj_core::FileBody,
    headers: &http::HeaderMap,
    read_mode: StaticReadMode,
) -> Option<bytes::Bytes> {
    let path = &selected.path;
    let len = selected.len;
    if len > cache.config().max_static_obj_bytes {
        return None;
    }
    // The descriptor chosen by hj-static is the representation whose ETag and
    // Last-Modified are already on the response. Derive cache identity and body
    // from that SAME open file. Legacy producers without a descriptor open the
    // pathname once and use that one handle for both operations.
    let opened;
    let file = match selected.file.as_ref() {
        Some(file) => file,
        None => {
            opened = match std::fs::File::open(path) {
                Ok(file) => file,
                Err(_) => {
                    cache.invalidate_static(vhost_id, path);
                    return None;
                }
            };
            &opened
        }
    };
    let fresh_id = match file.metadata() {
        Ok(meta) => hj_pagecache::FileId::from_metadata(&meta),
        Err(_) => {
            cache.invalidate_static(vhost_id, path);
            return None;
        }
    };
    if fresh_id.size != len {
        cache.invalidate_static(vhost_id, path);
        return None;
    }
    if let Some(body) = cache.get_static_body(vhost_id, path, &fresh_id) {
        if body.len() as u64 == len {
            return Some(body);
        }
        cache.invalidate_static(vhost_id, path);
        return None;
    }
    let read = || {
        let size = usize::try_from(len).ok()?;
        let mut bytes = vec![0; size];
        use std::os::unix::fs::FileExt;
        file.read_exact_at(&mut bytes, 0).ok()?;
        Some(bytes)
    };
    let bytes = match read_mode {
        StaticReadMode::CacheOnly => return None,
        StaticReadMode::Direct => read()?,
        StaticReadMode::TokioBlocking => tokio::task::block_in_place(read)?,
    };
    if bytes.len() as u64 != len {
        return None;
    }
    let bytes = bytes::Bytes::from(bytes);
    let content_type = headers
        .get(http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("application/octet-stream");
    let _ = cache.store_static(
        vhost_id,
        path,
        fresh_id,
        bytes.clone(),
        Arc::<str>::from(content_type),
        header_value_string(headers, http::header::ETAG),
        header_value_string(headers, http::header::LAST_MODIFIED),
    );
    Some(bytes)
}

fn header_value_string(headers: &http::HeaderMap, name: http::header::HeaderName) -> String {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string()
}

/// Raw header bytes for the access log: hj-log escapes non-ASCII as `\xNN`, so a
/// UTF-8 or obs-text value is logged instead of collapsing to `-` (#914).
fn header_bytes(req: &Request, name: http::header::HeaderName) -> Option<Vec<u8>> {
    req.headers().get(name).map(|v| v.as_bytes().to_vec())
}

/// The `%u` field: only the user the pipeline VERIFIED against a Basic-auth realm
/// (the same marker `mark_auth_sensitive` reads), never a client-asserted value (#913).
fn log_remote_user(ctx: &ReqCtx) -> Option<String> {
    ctx.get_env(hj_lsapi::cgi::AUTH_USER_ENV).map(str::to_owned)
}

/// The request method as a `&'static str` for the access log, with no allocation for the
/// standard verbs (all CF-fronted traffic). A non-standard/custom method (rare) is owned.
fn method_static(m: &http::Method) -> Cow<'static, str> {
    match *m {
        http::Method::GET => Cow::Borrowed("GET"),
        http::Method::POST => Cow::Borrowed("POST"),
        http::Method::HEAD => Cow::Borrowed("HEAD"),
        http::Method::PUT => Cow::Borrowed("PUT"),
        http::Method::DELETE => Cow::Borrowed("DELETE"),
        http::Method::OPTIONS => Cow::Borrowed("OPTIONS"),
        http::Method::PATCH => Cow::Borrowed("PATCH"),
        http::Method::TRACE => Cow::Borrowed("TRACE"),
        http::Method::CONNECT => Cow::Borrowed("CONNECT"),
        ref other => Cow::Owned(other.as_str().to_string()),
    }
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// Apply `expiresByType` Cache-Control/Expires headers to cacheable static
/// responses (200/206/304 with a content-type, no existing cache-expiry headers).
#[derive(Clone, Copy)]
struct AuthSensitiveResponse;

fn mark_auth_sensitive(has_authorization: bool, ctx: &ReqCtx, resp: &mut Response) {
    if has_authorization
        || ctx.get_env(hj_lsapi::cgi::AUTH_USER_ENV).is_some()
        || ctx.get_env("REMOTE_USER").is_some()
    {
        resp.extensions_mut().insert(AuthSensitiveResponse);
    }
}

fn apply_selected_expires(rule: Option<hj_compress::ExpiresRule>, now: i64, resp: &mut Response) {
    // RFC 9110 §15.4.5: a 304 carries the Cache-Control/Expires its 200 would
    // (the static 304 keeps the Content-Type and Last-Modified the rule reads).
    if !matches!(
        resp.status(),
        StatusCode::OK | StatusCode::PARTIAL_CONTENT | StatusCode::NOT_MODIFIED
    ) {
        return;
    }
    if resp.headers().contains_key(http::header::CACHE_CONTROL)
        || resp.headers().contains_key(http::header::EXPIRES)
    {
        return;
    }
    if resp.extensions().get::<AuthSensitiveResponse>().is_some() {
        resp.headers_mut().insert(
            http::header::CACHE_CONTROL,
            HeaderValue::from_static("private, no-store"),
        );
        return;
    }
    let Some(rule) = rule else { return };
    let last_mod = resp
        .headers()
        .get(http::header::LAST_MODIFIED)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| httpdate::parse_http_date(s).ok())
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64)
        .unwrap_or(now);
    let h = ExpiresHeaders::compute(rule, now, last_mod);
    if let Ok(v) = http::HeaderValue::from_str(&h.cache_control) {
        resp.headers_mut().insert(http::header::CACHE_CONTROL, v);
    }
    // Same-second responses under one rule share an expiry instant, so memo the last
    // rendered `Expires` value per thread instead of re-formatting the HTTP date for
    // every static response (this transform never runs on page-cache hits — they
    // carry Cache-Control — so the memo serves the static fan-out).
    std::thread_local! {
        static EXPIRES_MEMO: std::cell::RefCell<(i64, http::HeaderValue)> =
            std::cell::RefCell::new((i64::MIN, http::HeaderValue::from_static("0")));
    }
    let key = h.expire_unix;
    let memo = EXPIRES_MEMO.with(|m| {
        let mut m = m.borrow_mut();
        if m.0 != key {
            let s = httpdate::fmt_http_date(
                std::time::UNIX_EPOCH + std::time::Duration::from_secs(key as u64),
            );
            match http::HeaderValue::from_str(&s) {
                Ok(hv) => *m = (key, hv),
                Err(_) => return None,
            }
        }
        Some(m.1.clone())
    });
    if let Some(v) = memo {
        resp.headers_mut().insert(http::header::EXPIRES, v);
    }
}

#[cfg(test)]
pub(super) fn apply_expires(expires: &hj_compress::ExpiresRules, now: i64, resp: &mut Response) {
    let rule = resp
        .headers()
        .get(http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|content_type| expires.lookup(content_type));
    apply_selected_expires(rule, now, resp);
}

// ---- Response-transform pipeline (the post-handler stage) ------------------
// Transforms applied by `apply_response_transforms`, in the historical order: cache-small-
// static (so gzip can compress it) -> expires -> compress -> deny-CDN-cache-on-redirects ->
// advertise-h3. Cache-small-static and Alt-Svc run inline there.

/// Apply `expiresByType` Cache-Control/Expires to cacheable static responses.
pub(crate) struct ExpiresTransform {
    pub expires: std::sync::Arc<hj_compress::ExpiresRules>,
    pub expires_enabled: bool,
    /// Per-vhost `<expires>` overrides (audit): a vhost with its own enabled block
    /// replaces the server-wide rules for its requests; everyone else falls back.
    pub vhost_expires: std::collections::HashMap<String, std::sync::Arc<hj_compress::ExpiresRules>>,
    pub vhost_expires_enabled: std::collections::HashMap<String, bool>,
}
impl ExpiresTransform {
    pub(crate) fn apply(&self, ctx: &ReqCtx, resp: &mut Response) {
        // Fast short-circuit BEFORE any HashMap lookup or Content-Type scan:
        // page-cache hits and most dynamic responses already carry Cache-Control
        // or Expires, and non-200/206/304 statuses never receive expires headers.
        if !matches!(
            resp.status(),
            StatusCode::OK | StatusCode::PARTIAL_CONTENT | StatusCode::NOT_MODIFIED
        ) {
            return;
        }
        if resp.headers().contains_key(http::header::CACHE_CONTROL)
            || resp.headers().contains_key(http::header::EXPIRES)
        {
            return;
        }
        if resp.extensions().get::<AuthSensitiveResponse>().is_some() {
            resp.headers_mut().insert(
                http::header::CACHE_CONTROL,
                HeaderValue::from_static("private, no-store"),
            );
            return;
        }
        let decision = resp
            .extensions()
            .get::<hj_rewrite::ExpiresDecision>()
            .copied()
            .unwrap_or(hj_rewrite::ExpiresDecision::Inherit);
        let native_enabled = || {
            self.vhost_expires_enabled
                .get(&ctx.vhost_name)
                .copied()
                .unwrap_or(self.expires_enabled)
        };
        let lookup_native = || {
            let native_rules = self
                .vhost_expires
                .get(&ctx.vhost_name)
                .unwrap_or(&self.expires);
            resp.headers()
                .get(http::header::CONTENT_TYPE)
                .and_then(|value| value.to_str().ok())
                .and_then(|content_type| native_rules.lookup(content_type))
        };
        let selected = match decision {
            hj_rewrite::ExpiresDecision::Off => None,
            hj_rewrite::ExpiresDecision::On => lookup_native(),
            hj_rewrite::ExpiresDecision::Rule {
                rule,
                kind,
                inherit_active,
            } => (!inherit_active || native_enabled()).then(|| match kind {
                hj_rewrite::ExpiresRuleKind::ByType => rule,
                // OLS selects a MIME setting (including an ExpiresByType
                // wildcard) before the context's ExpiresDefault.
                hj_rewrite::ExpiresRuleKind::Default => lookup_native().unwrap_or(rule),
            }),
            hj_rewrite::ExpiresDecision::Inherit => {
                if native_enabled() {
                    lookup_native()
                } else {
                    None
                }
            }
        };
        if selected.is_none() {
            return;
        }
        // Expiry is relative to the request's arrival stamp — one clock read per
        // request (taken at ReqCtx build) instead of another here.
        let now = ctx
            .request_time
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or_else(|_| unix_now());
        apply_selected_expires(selected, now, resp);
    }
}
#[async_trait]
impl ResponseTransform for ExpiresTransform {
    async fn transform(&self, ctx: &ReqCtx, resp: &mut Response) {
        self.apply(ctx, resp);
    }
}

/// Make any origin redirect non-shared-cacheable (the CF "Too Many Redirects" class) —
/// EXCEPT cross-host redirects. Every loop variant the guard exists for (scheme-blind
/// replay, slug canonicalization) requires the Location to land back on the SAME host;
/// a redirect whose absolute target host differs from the serving vhost (modulo a bare
/// `www.`) cannot be cached into a loop, and denying it would defeat deliberate offload
/// redirects (the news img-proxy 301s to the CF-bound R2 attachments domain, which this
/// origin does not serve at all).
pub(crate) struct DenyRedirectCdnTransform;
impl DenyRedirectCdnTransform {
    pub(crate) fn apply(ctx: &ReqCtx, resp: &mut Response) {
        deny_redirect_cdn_headers(ctx, resp);
        // The label is internal metadata (origin CacheOptimizer -> this
        // transform). The page-cache stored copy KEEPS it — a hit re-runs this
        // transform and needs it (cache_store runs before egress transforms) —
        // but it must not leak to Cloudflare/clients, so strip after the
        // evaluation above, on every exit path.
        resp.headers_mut().remove("x-cache-optimizer");
    }
}
#[async_trait]
impl ResponseTransform for DenyRedirectCdnTransform {
    async fn transform(&self, ctx: &ReqCtx, resp: &mut Response) {
        Self::apply(ctx, resp);
    }
}

fn deny_redirect_cdn_headers(ctx: &ReqCtx, resp: &mut Response) {
    if resp.status().is_redirection() {
        if let Some(host) = resp
            .headers()
            .get(http::header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .and_then(redirect_target_host)
        {
            let req_host = ctx.redirect_guard.as_ref().map(|g| g.host.as_str());
            if location_host_is_foreign(&host, &ctx.vhost_name, req_host) {
                return;
            }
        }
        // Same-host from here down. A labeled self-redirect is de-cached
        // unconditionally (see deny_labeled_self_redirect) — the label
        // allow-list below must never be able to re-cache a loop.
        if let Some(req_pq) = ctx.redirect_guard.as_ref().and_then(|g| g.path_query()) {
            if deny_labeled_self_redirect(req_pq, resp) {
                return;
            }
        }
    }
    deny_redirect_cdn_caching(resp);
}

/// Host of an absolute http(s) (scheme case-insensitive) or protocol-relative
/// (`//host/…`, same-scheme by construction) redirect target, lowercased,
/// port/userinfo stripped. `None` for relative Locations (same-host by
/// definition) or non-http schemes.
fn redirect_target_host(loc: &str) -> Option<String> {
    let rest = lscache::strip_ascii_prefix(loc, "https://")
        .or_else(|| lscache::strip_ascii_prefix(loc, "http://"))
        .or_else(|| loc.strip_prefix("//").filter(|r| !r.starts_with('/')))?;
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let auth = &rest[..end];
    let host = auth.rsplit_once('@').map_or(auth, |(_, h)| h);
    // IPv6-aware port strip: a naive `rsplit_once(':')` splits inside a `[::1]`
    // literal and mangles the host. Reuse the shared normalizer the rest of the
    // pipeline / page-cache host key already use (it also lowercases).
    let host = hj_core::host_without_port(host);
    (!host.is_empty()).then_some(host)
}

/// Marker on a response that httpjet itself synthesized as an error page (every
/// `error_page()` output). The `.htaccess` `ErrorDocument` body-swap (#8a) keys on
/// this — NOT on the body variant — because a small buffered backend (LSAPI/proxy)
/// error takes the fast path and is delivered as a `Body::Full`, the same variant
/// as a built-in error page. Without this tag, an app's own 4xx/5xx body (e.g.
/// chat.php's `{captcha_required:true}` JSON 403) would be clobbered by the custom
/// error page. See `is_generated_error_body`.
#[derive(Clone, Copy)]
pub(super) struct GeneratedErrorPage;

/// Marker on a generated 502/503/504 from a failed PHP (LSAPI) dispatch. A PHP
/// `ErrorDocument` would render through the pool that just failed and wait out a second
/// backend timeout; during a PHP outage that pushed the stale-if-error copy (applied
/// later, in `cache_store`) past Cloudflare's origin timeout, so visitors got a 524
/// instead of the retained page.
#[derive(Clone, Copy)]
pub(super) struct PhpBackendFailed;

fn mark_php_backend_failure(resp: &mut Response) {
    if matches!(resp.status().as_u16(), 502..=504)
        && resp.extensions().get::<GeneratedErrorPage>().is_some()
    {
        resp.extensions_mut().insert(PhpBackendFailed);
    }
}

pub(crate) fn error_page(status: StatusCode) -> Response {
    let reason = status.canonical_reason().unwrap_or("Error");
    let body = format!(
        "<!DOCTYPE HTML PUBLIC \"-//IETF//DTD HTML 2.0//EN\">\n<html><head>\n<title>{code} {reason}</title>\n</head><body>\n<h1>{reason}</h1>\n</body></html>\n",
        code = status.as_u16()
    );
    let mut resp = Response::new(Body::Full(bytes::Bytes::from(body)));
    *resp.status_mut() = status;
    resp.headers_mut().insert(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static("text/html"),
    );
    resp.extensions_mut().insert(GeneratedErrorPage);
    resp
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn buffered_handoff_respects_core_funnel_and_compression_guards() {
        let root =
            std::env::temp_dir().join(format!("hj-buffered-transform-{}", std::process::id()));
        std::fs::create_dir_all(root.join("public")).unwrap();
        let state = e2e::build_state(root.join("public"));
        state.buffered_work.set_threshold(1024);
        let cases = [
            (false, "normal", false),
            (true, "normal", true),
            (true, "no-gzip", false),
            (true, "no-transform", false),
            (true, "range", false),
            (true, "head", false),
        ];
        for (bridged, kind, enters) in cases {
            let state = state.clone();
            tokio::spawn(async move {
                let mut ctx = bare_ctx_for_headers();
                ctx.env
                    .push((hj_compress::ACCEPT_ENCODING_ENV.into(), "gzip".into()));
                if kind == "no-gzip" {
                    ctx.env.push(("no-gzip".into(), "1".into()));
                }
                let payload = bytes::Bytes::from(vec![b'x'; 4096]);
                let mut response = Response::new(Body::Full(payload.clone()));
                response
                    .headers_mut()
                    .insert(CONTENT_TYPE, HeaderValue::from_static("text/plain"));
                if kind == "no-transform" {
                    response.headers_mut().insert(
                        http::header::CACHE_CONTROL,
                        HeaderValue::from_static("no-transform"),
                    );
                }
                if kind == "range" {
                    *response.status_mut() = StatusCode::PARTIAL_CONTENT;
                }
                if kind == "head" {
                    response.extensions_mut().insert(hj_compress::HeadResponse);
                }
                let before = state.buffered_work.encodes();
                apply_response_transforms(&state, &ctx, &mut response, bridged).await;
                let after = state.buffered_work.encodes();
                assert_eq!(after - before, u64::from(enters), "{kind}/{bridged}");
                let Body::Full(body) = response.into_body() else {
                    panic!("full body")
                };
                if kind == "normal" {
                    assert_eq!(
                        hj_compress::decode_bytes(hj_compress::Encoding::Gzip, &body).unwrap(),
                        payload
                    );
                } else {
                    assert_eq!(body, payload, "{kind}");
                }
            })
            .await
            .unwrap();
        }
        let reloaded = ServerState::reload(&state, state.server.clone()).unwrap();
        assert!(Arc::ptr_eq(&state.buffered_work, &reloaded.buffered_work));
        assert_eq!(reloaded.buffered_work.threshold(), 1024);
        drop(reloaded);
        drop(state);
        let _ = std::fs::remove_dir_all(root);
    }

    /// The thread keeps one full reservation across flushes (regrowing from empty
    /// re-faulted pages per chunk), and ships each chunk at its exact size.
    #[tokio::test]
    async fn every_chunk_starts_from_one_full_reservation() {
        let dir = std::env::temp_dir().join(format!("hj-chunk-cap-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let log = Arc::new(hj_log::AccessLogger::spawn(
            dir.join("access.log"),
            hj_log::LogFormat::Common,
            0,
            0,
            false,
        ));
        let capacity = |log: &Arc<hj_log::AccessLogger>| {
            let key = Arc::as_ptr(log) as usize;
            ACCESS_CHUNKS.with(|c| {
                c.borrow()
                    .iter()
                    .find(|(k, _)| *k == key)
                    .unwrap()
                    .1
                    .buf
                    .capacity()
            })
        };
        let line = vec![b'x'; 300];
        chunk_access_line(&log, |buf, _| buf.extend_from_slice(&line));
        assert!(capacity(&log) >= ACCESS_CHUNK_CAPACITY);
        // Fill past the size threshold: the chunk flushes inline and hands its buffer off.
        while ACCESS_CHUNKS.with(|c| {
            let key = Arc::as_ptr(&log) as usize;
            c.borrow().iter().find(|(k, _)| *k == key).unwrap().1.lines
        }) > 0
        {
            chunk_access_line(&log, |buf, _| buf.extend_from_slice(&line));
        }
        chunk_access_line(&log, |buf, _| buf.extend_from_slice(&line));
        assert!(
            capacity(&log) >= ACCESS_CHUNK_CAPACITY,
            "after a size flush"
        );
        flush_access_chunks();
        chunk_access_line(&log, |buf, _| buf.extend_from_slice(&line));
        assert!(
            capacity(&log) >= ACCESS_CHUNK_CAPACITY,
            "after a ticker flush"
        );
        let (shipped, lines) = ACCESS_CHUNKS.with(|c| {
            let key = Arc::as_ptr(&log) as usize;
            c.borrow_mut()
                .iter_mut()
                .find(|(k, _)| *k == key)
                .unwrap()
                .1
                .take()
        });
        assert_eq!((shipped.len(), lines), (line.len(), 1));
        assert_eq!(
            shipped.capacity(),
            line.len(),
            "a one-line chunk ships at its size"
        );
        assert!(capacity(&log) >= ACCESS_CHUNK_CAPACITY, "after a take");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The per-worker flush ticker parks on `access_chunk_pending` and must be woken by the
    /// first line of a chunk — and only then — or an idle core would either take timer
    /// wake-ups forever or strand a partial chunk.
    #[tokio::test]
    async fn chunk_ticker_parks_until_a_chunk_starts() {
        struct Count(std::sync::atomic::AtomicUsize);
        impl std::task::Wake for Count {
            fn wake(self: Arc<Self>) {
                self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            }
        }
        let dir = std::env::temp_dir().join(format!("hj-chunk-ticker-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let log = Arc::new(hj_log::AccessLogger::spawn(
            dir.join("access.log"),
            hj_log::LogFormat::Common,
            0,
            0,
            false,
        ));
        let count = Arc::new(Count(std::sync::atomic::AtomicUsize::new(0)));
        let waker = std::task::Waker::from(count.clone());
        let mut cx = std::task::Context::from_waker(&waker);
        let poll = |cx: &mut std::task::Context<'_>| {
            let mut fut = std::pin::pin!(access_chunk_pending());
            fut.as_mut().poll(cx).is_ready()
        };
        assert!(!poll(&mut cx), "no chunk: the ticker parks");
        assert!(!poll(&mut cx), "re-polling does not double-register");
        chunk_access_line(&log, |buf, _| buf.extend_from_slice(b"first\n"));
        assert_eq!(
            count.0.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "first line wakes once"
        );
        chunk_access_line(&log, |buf, _| buf.extend_from_slice(b"second\n"));
        assert_eq!(
            count.0.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "later lines do not"
        );
        assert!(poll(&mut cx), "a pending chunk resolves the wait");
        flush_access_chunks();
        assert!(!poll(&mut cx), "after the flush the ticker parks again");
        let _ = std::fs::remove_dir_all(dir);
    }

    /// The RESOLVE_NO_SYMLINKS fast path must name exactly the inode the slow
    /// (open + /proc/self/fd readlink) path names, for every shape it accepts or declines.
    #[test]
    fn opened_target_path_matches_canonicalize_with_and_without_symlinks() {
        let root = std::env::temp_dir()
            .canonicalize()
            .unwrap()
            .join(format!("hj-opened-target-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("real/sub")).unwrap();
        std::fs::write(root.join("real/sub/index.php"), b"<?php").unwrap();
        std::os::unix::fs::symlink(root.join("real/sub/index.php"), root.join("file-link.php"))
            .unwrap();
        std::os::unix::fs::symlink(root.join("real"), root.join("dir-link")).unwrap();
        let fifo = root.join("pipe.php");
        rustix::fs::mknodat(
            rustix::fs::CWD,
            &fifo,
            rustix::fs::FileType::Fifo,
            rustix::fs::Mode::from_raw_mode(0o600),
            0,
        )
        .unwrap();

        let canonical = root.join("real/sub/index.php");
        for p in [
            root.join("real/sub/index.php"),
            PathBuf::from(format!("{}//real/./sub//index.php", root.display())),
            root.join("file-link.php"),
            root.join("dir-link/sub/index.php"),
        ] {
            assert_eq!(
                opened_target_path(&p).unwrap(),
                canonical,
                "{}",
                p.display()
            );
            assert_eq!(p.canonicalize().unwrap(), canonical);
        }
        // `..` declines the fast path; the resolving walk still names the target.
        let dotdot = root.join("real/sub/../sub/index.php");
        assert_eq!(opened_target_path(&dotdot).unwrap(), canonical);
        assert!(hj_static::symlink_free_candidate(&dotdot).is_none());
        // A FIFO is refused without blocking; a missing target is NotFound.
        assert_eq!(
            opened_target_path(&fifo).unwrap_err().raw_os_error(),
            Some(rustix::io::Errno::NXIO.raw_os_error())
        );
        assert_eq!(
            opened_target_path(&root.join("real/missing.php"))
                .unwrap_err()
                .kind(),
            std::io::ErrorKind::NotFound
        );
        assert_eq!(
            opened_target_path(&root.join("real/sub/index.php/x"))
                .unwrap_err()
                .raw_os_error(),
            Some(rustix::io::Errno::NOTDIR.raw_os_error())
        );
        // A `/`-terminated candidate (a file, a directory, a missing name, or a
        // symlink to either) can never open as a regular file.
        for p in [
            "real/sub/index.php/",
            "real/sub/",
            "real/missing/",
            "dir-link/",
        ] {
            let p = PathBuf::from(format!("{}/{p}", root.display()));
            assert!(opened_target_path(&p).is_err(), "{}", p.display());
            let opens_as_file =
                rustix::fs::open(&p, rustix::fs::OFlags::RDONLY, rustix::fs::Mode::empty())
                    .ok()
                    .and_then(|fd| rustix::fs::fstat(&fd).ok())
                    .is_some_and(|st| rustix::fs::FileType::from_raw_mode(st.st_mode).is_file());
            assert!(!opens_as_file, "{}", p.display());
        }
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn http10_requests_report_http10() {
        let mut req: Request = http::Request::new(hj_core::empty_incoming());
        assert_eq!(effective_proto(Proto::Http1, &req), Proto::Http1);
        req.extensions_mut().insert(hj_core::Http10Request);
        assert_eq!(effective_proto(Proto::Http1, &req).as_str(), "HTTP/1.0");
        assert_eq!(effective_proto(Proto::Http2, &req), Proto::Http2);
    }

    #[test]
    fn member_session_cookie_classification() {
        // Member marker present (either name, any case, any position).
        assert!(has_member_session_cookie(
            "xf_style_variation=dark; xf_user=42",
            "xf_session",
            "xf_user"
        ));
        assert!(has_member_session_cookie(
            "XF_SESSION=abc; theme=x",
            "xf_session",
            "xf_user"
        ));
        assert!(has_member_session_cookie(
            "consent=1; xf_session=abc",
            "xf_session",
            "xf_user"
        ));
        assert!(has_member_session_cookie(
            "xf[user=42",
            "xf_session",
            "xf_user"
        ));
        assert!(has_member_session_cookie(
            "xf_session[a]=1",
            "xf_session",
            "xf_user"
        ));
        // Benign-only: vary/analytics-style names without markers.
        assert!(!has_member_session_cookie(
            "xf_style_variation=dark; xf_style_id=3; consent=1",
            "xf_session",
            "xf_user"
        ));
        assert!(!has_member_session_cookie(
            "cf_bm=abc",
            "xf_session",
            "xf_user"
        ));
        // A marker PREFIX must not match (name equality, not prefix).
        assert!(!has_member_session_cookie(
            "xf_username=evil",
            "xf_session",
            "xf_user"
        ));
        // Values containing the marker name don't count (names before '=' only).
        assert!(!has_member_session_cookie(
            "theme=xf_user",
            "xf_session",
            "xf_user"
        ));
        // Empty configured names never match.
        assert!(!has_member_session_cookie("xf_session=abc", "", "xf_user"));
    }

    #[test]
    fn revalidation_request_is_an_unconditional_get_with_vary_inputs() {
        let req = http::Request::builder()
            .method(http::Method::HEAD)
            .uri("/threads/example.1/?page=2")
            .version(http::Version::HTTP_3)
            .header(http::header::HOST, "example.com")
            .header(COOKIE, "style=4; language=2")
            .header(http::header::ACCEPT_ENCODING, "br, gzip")
            .header(http::header::IF_MATCH, "\"old\"")
            .header(http::header::IF_NONE_MATCH, "\"old\"")
            .header(
                http::header::IF_MODIFIED_SINCE,
                "Wed, 21 Oct 2015 07:28:00 GMT",
            )
            .header(
                http::header::IF_UNMODIFIED_SINCE,
                "Wed, 21 Oct 2015 07:28:00 GMT",
            )
            .header(http::header::IF_RANGE, "\"old\"")
            .header(http::header::RANGE, "bytes=0-99")
            .header(http::header::CONTENT_LENGTH, "123")
            .header(http::header::TRANSFER_ENCODING, "chunked")
            .header(http::header::EXPECT, "100-continue")
            .body(hj_core::empty_incoming())
            .unwrap();

        let sub = build_revalidation_request(&req, RefreshCookie::Preserve);
        assert_eq!(sub.method(), http::Method::GET);
        assert_eq!(sub.uri(), req.uri());
        assert_eq!(sub.version(), http::Version::HTTP_3);
        assert_eq!(
            sub.headers().get(http::header::HOST).unwrap(),
            "example.com"
        );
        assert_eq!(sub.headers().get(COOKIE).unwrap(), "style=4; language=2");
        assert_eq!(
            sub.headers().get(http::header::ACCEPT_ENCODING).unwrap(),
            "br, gzip"
        );
        for name in [
            http::header::IF_MATCH,
            http::header::IF_NONE_MATCH,
            http::header::IF_MODIFIED_SINCE,
            http::header::IF_UNMODIFIED_SINCE,
            http::header::IF_RANGE,
            http::header::RANGE,
            http::header::CONTENT_LENGTH,
            http::header::TRANSFER_ENCODING,
            http::header::EXPECT,
        ] {
            assert!(!sub.headers().contains_key(name));
        }
        assert!(sub.extensions().get::<RefreshMode>().is_some());
    }

    #[test]
    fn capsule_revalidation_replaces_private_cookie_with_public_vary_cookie() {
        let req = http::Request::builder()
            .uri("/help/")
            .header(COOKIE, "xf_session=secret; style=4")
            .body(hj_core::empty_incoming())
            .unwrap();

        let sub = build_revalidation_request(
            &req,
            RefreshCookie::Replace(Some(HeaderValue::from_static("style=4"))),
        );
        assert_eq!(sub.headers().get(COOKIE).unwrap(), "style=4");

        let without_public_cookie = build_revalidation_request(&req, RefreshCookie::Replace(None));
        assert!(!without_public_cookie.headers().contains_key(COOKIE));
    }

    #[test]
    fn capsule_revalidation_drops_request_credentials() {
        let req = http::Request::builder()
            .uri("/help/")
            .header(COOKIE, "xf_session=secret; style=4")
            .header(http::header::AUTHORIZATION, "Basic bWVtYmVyOnNlY3JldA==")
            .header(http::header::PROXY_AUTHORIZATION, "Basic cHJveHk6c2VjcmV0")
            .header(http::header::ACCEPT_LANGUAGE, "en")
            .body(hj_core::empty_incoming())
            .unwrap();

        for cookie in [Some(HeaderValue::from_static("style=4")), None] {
            let sub = build_revalidation_request(&req, RefreshCookie::Replace(cookie));
            assert!(!sub.headers().contains_key(http::header::AUTHORIZATION));
            assert!(
                !sub.headers()
                    .contains_key(http::header::PROXY_AUTHORIZATION)
            );
            assert_eq!(
                sub.headers().get(http::header::ACCEPT_LANGUAGE).unwrap(),
                "en"
            );
        }
    }

    #[test]
    fn strip_empty_query_only_touches_bare_question_mark() {
        // Bare "?" (empty query) is dropped, path preserved, query becomes None.
        let u: http::Uri = "/threads/x.1/?".parse().unwrap();
        assert_eq!(u.query(), Some(""));
        let n = strip_empty_query(&u).expect("bare ? should be rewritten");
        assert_eq!(n.path(), "/threads/x.1/");
        assert_eq!(n.query(), None);

        // Root "/?" -> "/".
        let root: http::Uri = "/?".parse().unwrap();
        assert_eq!(strip_empty_query(&root).unwrap().to_string(), "/");

        // No query -> untouched (None so the caller keeps the original).
        assert!(strip_empty_query(&"/threads/x.1/".parse::<http::Uri>().unwrap()).is_none());

        // Non-empty query -> untouched (these are handled/cached normally).
        assert!(strip_empty_query(&"/threads/x.1/?amp=1".parse::<http::Uri>().unwrap()).is_none());
        assert!(strip_empty_query(&"/threads/x.1/?amp".parse::<http::Uri>().unwrap()).is_none());

        // Scheme + authority are preserved when present (absolute-form URI).
        let abs: http::Uri = "https://forum.example/threads/x.1/?".parse().unwrap();
        let n = strip_empty_query(&abs).unwrap();
        assert_eq!(n.scheme_str(), Some("https"));
        assert_eq!(n.authority().map(|a| a.as_str()), Some("forum.example"));
        assert_eq!(n.path(), "/threads/x.1/");
        assert_eq!(n.query(), None);
    }

    #[test]
    fn context_uri_matches_respects_segment_boundary() {
        // Exact + child paths match.
        assert!(context_uri_matches("/ws", "/ws"));
        assert!(context_uri_matches("/ws/", "/ws"));
        assert!(context_uri_matches("/ws/socket", "/ws"));
        assert!(context_uri_matches("/extended/x", "/extended"));
        // Shared-prefix siblings must NOT match (the parity bug).
        assert!(!context_uri_matches("/ws2", "/ws"));
        assert!(!context_uri_matches("/extendedness", "/extended"));
        assert!(!context_uri_matches("/active-clients-x", "/active-clients"));
        // A non-prefix never matches.
        assert!(!context_uri_matches("/other", "/ws"));
        // A mount URI that already ends in '/' keeps prefix semantics on the child.
        assert!(context_uri_matches("/api/v1/x", "/api/v1/"));
        assert!(!context_uri_matches("/api/v1x", "/api/v1/"));
        // The root context matches everything.
        assert!(context_uri_matches("/anything/at/all", "/"));
    }

    #[test]
    fn resolved_static_target_is_checked_against_access_deny_dir() {
        let mut security = hj_core::config::Security::default();
        security.access_deny_dir = vec!["/srv/denied/*".to_string()];
        let acl = hj_acl::AccessControl::from_security(&security).unwrap();
        let mut resp = Response::new(Body::Empty);
        resp.extensions_mut()
            .insert(hj_static::ResolvedTargetPath("/srv/denied/file.txt".into()));
        assert!(resolved_target_in_deny_dir(&acl, &resp));

        let mut allowed = Response::new(Body::Empty);
        allowed
            .extensions_mut()
            .insert(hj_static::ResolvedTargetPath("/srv/public/file.txt".into()));
        assert!(!resolved_target_in_deny_dir(&acl, &allowed));
    }

    #[cfg(unix)]
    #[test]
    fn script_target_is_resolved_once_denied_and_pinned_for_lsapi() {
        use std::os::unix::fs::symlink;

        let root = std::env::temp_dir().join(format!(
            "httpjet-script-deny-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let public = root.join("public");
        let denied = root.join("denied");
        std::fs::create_dir_all(&public).unwrap();
        std::fs::create_dir_all(&denied).unwrap();
        let target = denied.join("index.php");
        std::fs::write(&target, b"<?php echo 1;").unwrap();
        let script = public.join("index.php");
        symlink(&target, &script).unwrap();

        let mut security = hj_core::config::Security::default();
        security.access_deny_dir = vec![format!("{}/*", denied.display())];
        let acl = hj_acl::AccessControl::from_security(&security).unwrap();
        assert!(allowed_script_target(&acl, &script).is_none());

        let allowed = public.join("allowed.php");
        std::fs::write(&allowed, b"<?php echo 2;").unwrap();
        assert_eq!(
            allowed_script_target(&acl, &allowed).unwrap(),
            std::fs::canonicalize(&allowed).unwrap()
        );

        let first = public.join("first.php");
        let second = public.join("second.php");
        let switch = public.join("switch.php");
        std::fs::write(&first, b"first-script").unwrap();
        std::fs::write(&second, b"second-script").unwrap();
        symlink(&first, &switch).unwrap();
        let pinned = allowed_script_target(&acl, &switch).unwrap();
        std::fs::remove_file(&switch).unwrap();
        symlink(&second, &switch).unwrap();
        assert_eq!(std::fs::read(&pinned).unwrap(), b"first-script");
        assert_eq!(
            allowed_script_target(&acl, &switch).unwrap(),
            std::fs::canonicalize(&second).unwrap()
        );
        std::fs::remove_dir_all(root).ok();
    }

    fn resource_context(
        uri: &str,
        enabled: bool,
        max_body_override: Option<u64>,
        timeout_override: Option<u64>,
    ) -> hj_core::config::Context {
        hj_core::config::Context {
            kind: hj_core::config::ContextKind::Proxy,
            uri: uri.into(),
            location: None,
            handler: Some("app".into()),
            enabled,
            allow_browse: true,
            extra_headers: vec![],
            inherit_extra_headers: true,
            add_default_charset: None,
            charset: None,
            cache_policy: None,
            max_body_override,
            bandwidth_limit: 0,
            timeout_override,
            sub_filter: None,
        }
    }

    fn request_with_bytes(bytes: &'static [u8]) -> Request {
        use http_body_util::BodyExt;
        let body = http_body_util::Full::new(bytes::Bytes::from_static(bytes))
            .map_err(|never: std::convert::Infallible| -> hj_core::BoxError { match never {} })
            .boxed();
        http::Request::builder().uri("/api").body(body).unwrap()
    }

    #[derive(Debug)]
    struct UnknownIncomingBody {
        frame: Option<Result<http_body::Frame<bytes::Bytes>, hj_core::BoxError>>,
    }

    impl http_body::Body for UnknownIncomingBody {
        type Data = bytes::Bytes;
        type Error = hj_core::BoxError;

        fn poll_frame(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
            std::task::Poll::Ready(self.frame.take())
        }
    }

    fn request_with_unknown_body(bytes: &'static [u8]) -> Request {
        use http_body_util::BodyExt;
        http::Request::builder()
            .uri("/api")
            .body(
                UnknownIncomingBody {
                    frame: Some(Ok(http_body::Frame::data(bytes::Bytes::from_static(bytes)))),
                }
                .boxed(),
            )
            .unwrap()
    }

    #[tokio::test]
    async fn context_body_limit_uses_actual_body_size_without_content_length() {
        let mut ctx = bare_ctx_for_headers();
        let mut vhost = hj_core::config::VHostConfig::default();
        vhost.contexts = vec![
            resource_context("/", true, Some(100), None),
            resource_context("/api", true, Some(4), None),
            resource_context("/api", false, Some(1), None),
        ];
        ctx.vhost = Arc::new(vhost);

        let mut oversized = request_with_bytes(b"12345");
        assert!(!oversized.headers().contains_key(CONTENT_LENGTH));
        assert_eq!(exact_request_body_size(&oversized), Some(5));
        assert_eq!(
            enforce_context_body_limit(&ctx, "/api", 50, &mut oversized).await,
            Err(StatusCode::PAYLOAD_TOO_LARGE)
        );

        let mut allowed = request_with_bytes(b"1234");
        assert_eq!(
            enforce_context_body_limit(&ctx, "/api", 50, &mut allowed).await,
            Ok(())
        );

        let empty = request_with_bytes(b"");
        assert_eq!(exact_request_body_size(&empty), Some(0));
    }

    #[tokio::test]
    async fn context_body_limit_keeps_server_ceiling_and_collects_unknown_size() {
        let mut ctx = bare_ctx_for_headers();
        let mut vhost = hj_core::config::VHostConfig::default();
        vhost.contexts = vec![
            resource_context("/", true, Some(100), None),
            resource_context("/zero", true, Some(0), None),
        ];
        ctx.vhost = Arc::new(vhost);

        assert_eq!(matching_max_body_limit(&ctx, "/api", 50), Some(50));
        assert_eq!(matching_max_body_limit(&ctx, "/zero", 50), Some(0));
        assert_eq!(matching_max_body_limit(&ctx, "/other", 50), Some(50));

        let mut unknown = request_with_unknown_body(b"streamed");
        assert_eq!(exact_request_body_size(&unknown), None);
        assert_eq!(
            enforce_context_body_limit(&ctx, "/api", 50, &mut unknown).await,
            Ok(()),
            "an unknown-size body is measured rather than treated as oversized"
        );
        use http_body_util::BodyExt;
        let body = std::mem::replace(unknown.body_mut(), hj_core::empty_incoming());
        assert_eq!(body.collect().await.unwrap().to_bytes(), "streamed");

        let mut oversized = request_with_unknown_body(b"12345");
        assert_eq!(
            enforce_context_body_limit(&ctx, "/zero", 50, &mut oversized).await,
            Err(StatusCode::PAYLOAD_TOO_LARGE)
        );

        let mut failed = http::Request::builder()
            .uri("/api")
            .body(
                UnknownIncomingBody {
                    frame: Some(Err(Box::new(std::io::Error::other("body failed")))),
                }
                .boxed(),
            )
            .unwrap();
        assert_eq!(
            enforce_context_body_limit(&ctx, "/api", 50, &mut failed).await,
            Err(StatusCode::BAD_REQUEST)
        );
    }

    #[test]
    fn response_timeout_uses_most_specific_enabled_declaring_context() {
        let mut ctx = bare_ctx_for_headers();
        let mut vhost = hj_core::config::VHostConfig::default();
        vhost.contexts = vec![
            resource_context("/", true, None, Some(30)),
            resource_context("/api", true, None, Some(7)),
            resource_context("/instant", true, None, Some(0)),
            resource_context("/api/reports", true, None, None),
            resource_context("/api/reports/private", false, None, Some(1)),
        ];
        ctx.vhost = Arc::new(vhost);

        assert_eq!(effective_response_timeout(&ctx, "/other"), Some(30));
        assert_eq!(effective_response_timeout(&ctx, "/api/x"), Some(7));
        assert_eq!(effective_response_timeout(&ctx, "/instant/x"), Some(0));
        assert_eq!(
            effective_response_timeout(&ctx, "/api/reports/monthly"),
            Some(7),
            "a more-specific context with no override inherits the declaring ancestor"
        );
        assert_eq!(
            effective_response_timeout(&ctx, "/api/reports/private/x"),
            Some(7),
            "disabled contexts cannot supply an override"
        );
    }

    #[test]
    fn php_suffixes_per_vhost_override() {
        use hj_core::config::{ContextKind, ScriptHandler};
        use std::collections::HashSet;

        let global: HashSet<String> = ["php".to_string(), "html".to_string()]
            .into_iter()
            .collect();
        let sh = |suffix: &str, kind| ScriptHandler {
            suffix: suffix.to_string(),
            kind,
            handler: String::new(),
        };

        // No per-vhost handlers -> borrow the global set unchanged (fast path).
        let none = compute_php_suffixes(&global, &[]);
        assert!(matches!(none, std::borrow::Cow::Borrowed(_)));
        assert_eq!(none.len(), 2);

        // An lsapi handler for a suffix already global -> no change (still borrowed).
        let same = compute_php_suffixes(&global, &[sh("php", ContextKind::Lsapi)]);
        assert!(matches!(same, std::borrow::Cow::Borrowed(_)));

        // A `static` override removes html; php (from global) stays -> only php scripts.
        let only_php = compute_php_suffixes(
            &global,
            &[
                sh("php", ContextKind::Lsapi),
                sh("html", ContextKind::Static),
            ],
        );
        assert!(only_php.contains("php"));
        assert!(!only_php.contains("html"));

        // An lsapi handler for a NEW suffix adds it (additive union still works).
        let added = compute_php_suffixes(&global, &[sh("phtml", ContextKind::Lsapi)]);
        assert!(added.contains("phtml") && added.contains("php") && added.contains("html"));

        // An unsupported normalized kind remains executable so dispatch can
        // return 503; only an explicit static mapping may expose source bytes.
        let guarded = compute_php_suffixes(&global, &[sh("tmpl", ContextKind::Other)]);
        assert!(guarded.contains("tmpl"));

        // Duplicate declarations follow the same last-wins rule as handler
        // selection, including an explicit static opt-out.
        let last_static = compute_php_suffixes(
            &global,
            &[
                sh("phtml", ContextKind::Lsapi),
                sh("phtml", ContextKind::Static),
            ],
        );
        assert!(!last_static.contains("phtml"));
    }

    #[test]
    fn fastcgi_suffix_mapping_is_explicit_case_insensitive_and_last_wins() {
        use hj_core::config::{ContextKind, ScriptHandler};

        let mut ctx = bare_ctx_for_headers();
        let mut vhost = hj_core::config::VHostConfig::default();
        vhost.script_handlers = vec![
            ScriptHandler {
                suffix: "FCGI".into(),
                kind: ContextKind::Cgi,
                handler: "old".into(),
            },
            ScriptHandler {
                suffix: "fcgi".into(),
                kind: ContextKind::Cgi,
                handler: "app".into(),
            },
            ScriptHandler {
                suffix: "php".into(),
                kind: ContextKind::Lsapi,
                handler: "php".into(),
            },
        ];
        ctx.vhost = Arc::new(vhost);
        assert_eq!(
            fastcgi_handler_for_script(&ctx, std::path::Path::new("/srv/app.FCGI")),
            Some("app")
        );
        assert_eq!(
            fastcgi_handler_for_script(&ctx, std::path::Path::new("/srv/app.php")),
            None
        );

        Arc::make_mut(&mut ctx.vhost)
            .script_handlers
            .push(ScriptHandler {
                suffix: "fcgi".into(),
                kind: ContextKind::Lsapi,
                handler: "php".into(),
            });
        assert_eq!(
            fastcgi_handler_for_script(&ctx, std::path::Path::new("/srv/app.fcgi")),
            None,
            "the last mapping for a suffix wins across handler kinds"
        );
    }

    /// A background refresh discards its response, but a streamed page-cache miss stores only
    /// when its body is read to the end, so the refresher must drain it.
    #[tokio::test]
    async fn background_refresh_reads_a_streamed_response_to_the_end() {
        struct Tracked(u8, Arc<std::sync::atomic::AtomicBool>);
        impl http_body::Body for Tracked {
            type Data = bytes::Bytes;
            type Error = hj_core::BoxError;
            fn poll_frame(
                mut self: std::pin::Pin<&mut Self>,
                _cx: &mut std::task::Context<'_>,
            ) -> std::task::Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>>
            {
                self.0 += 1;
                std::task::Poll::Ready(if self.0 <= 2 {
                    Some(Ok(http_body::Frame::data(bytes::Bytes::from_static(b"x"))))
                } else {
                    self.1.store(true, std::sync::atomic::Ordering::Relaxed);
                    None
                })
            }
        }
        use http_body_util::BodyExt;
        let ended = Arc::new(std::sync::atomic::AtomicBool::new(false));
        drain_response(Response::new(Body::Stream(
            Tracked(0, ended.clone()).boxed(),
        )))
        .await;
        assert!(ended.load(std::sync::atomic::Ordering::Relaxed));
    }

    /// Only httpjet's own 502/503/504 for a failed PHP dispatch is marked; PHP's own
    /// error output and other statuses keep their normal ErrorDocument handling.
    #[test]
    fn php_backend_failure_marks_only_generated_gateway_errors() {
        for (status, marked) in [
            (StatusCode::BAD_GATEWAY, true),
            (StatusCode::SERVICE_UNAVAILABLE, true),
            (StatusCode::GATEWAY_TIMEOUT, true),
            (StatusCode::INTERNAL_SERVER_ERROR, false),
            (StatusCode::NOT_FOUND, false),
        ] {
            let mut resp = error_page(status);
            mark_php_backend_failure(&mut resp);
            assert_eq!(
                resp.extensions().get::<PhpBackendFailed>().is_some(),
                marked,
                "{status}"
            );
        }
        let mut app_page = Response::new(Body::Full(bytes::Bytes::from_static(b"maintenance")));
        *app_page.status_mut() = StatusCode::SERVICE_UNAVAILABLE;
        mark_php_backend_failure(&mut app_page);
        assert!(app_page.extensions().get::<PhpBackendFailed>().is_none());
    }

    #[test]
    fn request_guard_tracks_inflight_and_decrements_on_drop() {
        let c = crate::state::ActiveRequests::default();
        {
            let _g = RequestGuard::new(&c);
            assert_eq!(c.load(), 1);
            let _g2 = RequestGuard::new(&c);
            assert_eq!(c.load(), 2);
        }
        // Both guards dropped (every handle() exit path) → back to zero.
        assert_eq!(c.load(), 0);
    }

    #[test]
    fn mtls_redirect_forces_https_except_acme() {
        // (#2) A plaintext request to an mTLS-required vhost is 301'd to HTTPS,
        // preserving path + query.
        assert_eq!(
            mtls_https_redirect_target("forum.example", "/index.php", None).as_deref(),
            Some("https://forum.example/index.php")
        );
        assert_eq!(
            mtls_https_redirect_target("forum.example", "/search", Some("q=x")).as_deref(),
            Some("https://forum.example/search?q=x")
        );
        // Empty query string does not produce a dangling `?`.
        assert_eq!(
            mtls_https_redirect_target("tenant.example", "/a", Some("")).as_deref(),
            Some("https://tenant.example/a")
        );
        // The ACME http-01 challenge must stay plaintext-reachable (None = serve).
        assert_eq!(
            mtls_https_redirect_target(
                "forum.example",
                "/.well-known/acme-challenge/tokenXYZ",
                None
            ),
            None
        );
    }

    /// Regression (#939): an IPv6-literal Host reaches here unbracketed (`host_without_port`);
    /// the Location must re-bracket it or `https://2001:db8::1/x` is unparseable.
    #[test]
    fn mtls_redirect_rebrackets_an_ipv6_literal_host() {
        let host = hj_core::host_without_port("[2001:db8::1]:80");
        let target = mtls_https_redirect_target(&host, "/index.html", Some("a=1")).unwrap();
        assert_eq!(target, "https://[2001:db8::1]/index.html?a=1");
        let uri: http::Uri = target.parse().expect("Location must be a valid URI");
        assert_eq!(uri.host(), Some("[2001:db8::1]"));
        assert_eq!(
            mtls_https_redirect_target("[::1]", "/", None).as_deref(),
            Some("https://[::1]/")
        );
        assert_eq!(
            mtls_https_redirect_target("192.0.2.1", "/", None).as_deref(),
            Some("https://192.0.2.1/")
        );
    }

    #[test]
    fn mtls_acme_exemption_confined_to_normalized_single_token() {
        // (security #259) The exemption is decided on the NORMALIZED path with a strict
        // single-token shape: traversal that would escape the prefix after dispatch's
        // dot-segment collapse must REDIRECT (Some), never serve over plaintext.
        for escape in [
            "/.well-known/acme-challenge/x/../../../threads",
            "/.well-known/acme-challenge/../index.php",
            "/.well-known/acme-challenge/%2e%2e%2findex.php",
            "/.well-known/acme-challenge/a/b",
            "/.well-known/acme-challenge/.hidden",
            "/.well-known/acme-challenge/",
            "/.well-known/acme-challenge/token/../../admin",
        ] {
            assert!(
                mtls_https_redirect_target("forum.example", escape, None).is_some(),
                "traversal shape {escape} must not be exempt from the mTLS gate"
            );
        }
        // Legit tokens still exempt.
        assert!(acme_challenge_token("/.well-known/acme-challenge/t0kEn-_9").is_some());
    }

    #[test]
    fn mtls_gate_exempts_only_loopback_when_no_peers_installed() {
        use std::net::IpAddr;
        let ext: IpAddr = "203.0.113.7".parse().unwrap(); // public client
        let cdn: IpAddr = "192.0.2.229".parse().unwrap(); // documentation CDN peer
        let lo: IpAddr = "127.0.0.1".parse().unwrap();
        let lan: IpAddr = "10.0.0.3".parse().unwrap(); // a LAN host (NOT an installed peer here)
        let lan2: IpAddr = "192.168.1.5".parse().unwrap();

        // Plaintext :80 to an mTLS-required vhost: external/CDN peers are
        // bounced to HTTPS so an unauthenticated direct hit never reaches backends.
        assert!(mtls_gate_redirects(false, true, ext));
        assert!(mtls_gate_redirects(false, true, cdn));
        // Loopback always reaches :80 directly (on-box `/etc/hosts` fetches).
        assert!(!mtls_gate_redirects(false, true, lo));
        // (audit-2026-06-19 narrowing) An arbitrary RFC1918/LAN host is NOT exempt — it
        // is bounced to HTTPS like any other non-loopback peer. Only loopback is exempt
        // (covered in hj-core::net tests).
        assert!(mtls_gate_redirects(false, true, lan));
        assert!(mtls_gate_redirects(false, true, lan2));
        // Already on TLS, or a vhost that doesn't require mTLS: never redirect.
        assert!(!mtls_gate_redirects(true, true, ext));
        assert!(!mtls_gate_redirects(false, false, ext));
    }

    #[test]
    fn forwarded_scheme_https_parses_cf_visitor_and_xfp() {
        use http::header::HeaderName;
        let hm = |pairs: &[(&str, &str)]| {
            let mut m = http::HeaderMap::new();
            for (k, v) in pairs {
                m.insert(
                    HeaderName::from_bytes(k.as_bytes()).unwrap(),
                    v.parse().unwrap(),
                );
            }
            m
        };
        // CF-Visitor (Cloudflare), spacing-tolerant.
        assert!(forwarded_scheme_is_https(&hm(&[(
            "cf-visitor",
            r#"{"scheme":"https"}"#
        )])));
        assert!(forwarded_scheme_is_https(&hm(&[(
            "cf-visitor",
            r#"{ "scheme": "https" }"#
        )])));
        assert!(!forwarded_scheme_is_https(&hm(&[(
            "cf-visitor",
            r#"{"scheme":"http"}"#
        )])));
        // X-Forwarded-Proto, incl. a proxy chain (left-most is the client scheme).
        assert!(forwarded_scheme_is_https(&hm(&[(
            "x-forwarded-proto",
            "https"
        )])));
        assert!(forwarded_scheme_is_https(&hm(&[(
            "x-forwarded-proto",
            "HTTPS"
        )])));
        assert!(forwarded_scheme_is_https(&hm(&[(
            "x-forwarded-proto",
            "https, http"
        )])));
        assert!(!forwarded_scheme_is_https(&hm(&[(
            "x-forwarded-proto",
            "http"
        )])));
        // Absent → false (the caller then keeps the connection's physical scheme).
        assert!(!forwarded_scheme_is_https(&hm(&[])));
        // NOTE: this parser is only ever consulted after the peer is confirmed a trusted
        // proxy (see `handle`), so an untrusted client setting these cannot spoof https.
    }

    #[test]
    fn effective_https_gates_forwarded_scheme_on_trusted_proxy() {
        use http::header::HeaderName;
        let xfp_https = {
            let mut m = http::HeaderMap::new();
            m.insert(
                HeaderName::from_static("x-forwarded-proto"),
                "https".parse().unwrap(),
            );
            m
        };
        let none = http::HeaderMap::new();
        // Physical TLS is always https, regardless of trust/headers.
        assert!(effective_request_https(true, false, &none));
        // Cleartext + a TRUSTED proxy asserting https → https (the CF "Flexible" case).
        assert!(effective_request_https(false, true, &xfp_https));
        // Cleartext + UNTRUSTED peer asserting https → still http (spoof rejected). This
        // is the security-critical case: a direct :80 client cannot forge the scheme.
        assert!(!effective_request_https(false, false, &xfp_https));
        // Cleartext + trusted proxy but no header → http.
        assert!(!effective_request_https(false, true, &none));
    }

    #[test]
    fn redirect_cdn_caching_is_denied_for_generic_redirects() {
        use http::header::{CACHE_CONTROL, LOCATION};
        // Both loop variants must be de-cached: cross-scheme (http→https) AND same-scheme
        // HTTPS slug-canonicalization (the variant the old cross-scheme-only guard missed,
        // which Cloudflare cached slug-blind and replayed on the canonical URL = self-loop).
        for loc in [
            "https://forum.example/forums/x.302/", // cross-scheme upgrade
            "https://forum.example/threads/canonical-slug.422335/", // same-scheme canonicalization
            "/threads/canonical-slug.422335/",     // relative canonicalization
        ] {
            let mut resp: Response = Response::new(Body::Empty);
            *resp.status_mut() = http::StatusCode::MOVED_PERMANENTLY;
            let h = resp.headers_mut();
            h.insert(LOCATION, http::HeaderValue::from_str(loc).unwrap());
            h.insert(
                CACHE_CONTROL,
                http::HeaderValue::from_static("public, max-age=86400, s-maxage=604800"),
            );
            h.insert(
                http::HeaderName::from_static("cloudflare-cdn-cache-control"),
                http::HeaderValue::from_static("max-age=604800"),
            );
            deny_redirect_cdn_caching(&mut resp);
            assert!(
                !resp.headers().contains_key("cloudflare-cdn-cache-control"),
                "loc={loc}"
            );
            assert_eq!(
                resp.headers().get(CACHE_CONTROL).unwrap(),
                "private, no-store",
                "loc={loc}"
            );
        }
    }

    #[test]
    fn explicit_cacheable_redirects_keep_cdn_cache_headers() {
        use http::header::{CACHE_CONTROL, LOCATION};
        let cf_cc = http::HeaderName::from_static("cloudflare-cdn-cache-control");
        let xco = http::HeaderName::from_static("x-cache-optimizer");
        for (status, loc, label) in [
            (
                http::StatusCode::SEE_OTHER,
                "/threads/canonical-slug.422335/#post-988619",
                "redirect-temp-303",
            ),
            (
                http::StatusCode::MOVED_PERMANENTLY,
                "/threads/canonical-slug.422335/#post-90362",
                "redirect-thread-post-301",
            ),
            (
                http::StatusCode::SEE_OTHER,
                "/proxy.php?image=https%3A%2F%2Fexample.test%2Fx.png&hash=abc",
                "unfurl-image-redirect",
            ),
            (
                http::StatusCode::MOVED_PERMANENTLY,
                "/tags/windows-11/",
                "redirect-301",
            ),
            (
                http::StatusCode::PERMANENT_REDIRECT,
                "/forums/windows-help-and-support.302/",
                "redirect-308",
            ),
            (
                http::StatusCode::SEE_OTHER,
                "https://attachments.forum.example/attachments/137/137096-abc.data?token=x",
                "redirect-attach-303",
            ),
        ] {
            let mut resp: Response = Response::new(Body::Empty);
            *resp.status_mut() = status;
            let h = resp.headers_mut();
            h.insert(LOCATION, http::HeaderValue::from_str(loc).unwrap());
            h.insert(
                CACHE_CONTROL,
                http::HeaderValue::from_static("public, max-age=300, s-maxage=1800"),
            );
            h.insert(
                cf_cc.clone(),
                http::HeaderValue::from_static("max-age=1800"),
            );
            h.insert(xco.clone(), http::HeaderValue::from_static(label));

            deny_redirect_cdn_caching(&mut resp);
            assert_eq!(
                resp.headers().get(CACHE_CONTROL).unwrap(),
                "public, max-age=300, s-maxage=1800",
                "label={label}"
            );
            assert_eq!(
                resp.headers().get(&cf_cc).unwrap(),
                "max-age=1800",
                "label={label}"
            );
        }
    }

    #[test]
    fn explicit_cacheable_redirect_with_set_cookie_is_denied() {
        use http::header::{CACHE_CONTROL, LOCATION, SET_COOKIE};
        let mut resp: Response = Response::new(Body::Empty);
        *resp.status_mut() = http::StatusCode::SEE_OTHER;
        let h = resp.headers_mut();
        h.insert(
            LOCATION,
            http::HeaderValue::from_static("/threads/canonical-slug.422335/#post-988619"),
        );
        h.insert(
            CACHE_CONTROL,
            http::HeaderValue::from_static("public, max-age=300, s-maxage=1800"),
        );
        h.insert(
            http::HeaderName::from_static("cloudflare-cdn-cache-control"),
            http::HeaderValue::from_static("max-age=1800"),
        );
        h.insert(
            http::HeaderName::from_static("x-cache-optimizer"),
            http::HeaderValue::from_static("redirect-temp-303"),
        );
        h.insert(
            SET_COOKIE,
            http::HeaderValue::from_static("xf_session=abc; Path=/; HttpOnly"),
        );

        deny_redirect_cdn_caching(&mut resp);
        assert!(!resp.headers().contains_key("cloudflare-cdn-cache-control"));
        assert_eq!(
            resp.headers().get(CACHE_CONTROL).unwrap(),
            "private, no-store"
        );
    }

    #[test]
    fn labeled_self_redirect_is_hard_denied() {
        use http::header::{CACHE_CONTROL, LOCATION};
        // A response that carries an allow-listed label AND public cache
        // headers must STILL be de-cached when its Location points back at
        // the request's own path+query — the loop shape the allow-list must
        // never re-enable. Covers relative and absolute same-host forms.
        for loc in [
            "/tags/windows-11",
            "/tags/windows-11#frag",
            "https://forum.example/tags/windows-11",
            // Uppercase scheme and protocol-relative must not evade the deny.
            "HTTPS://forum.example/tags/windows-11",
            "//forum.example/tags/windows-11",
            // Percent-encoding of an unreserved byte (%2D = '-'): CF normalizes
            // its cache key, so this is the SAME edge entry as the request URL.
            "/tags/windows%2D11",
        ] {
            let mut resp: Response = Response::new(Body::Empty);
            *resp.status_mut() = http::StatusCode::MOVED_PERMANENTLY;
            let h = resp.headers_mut();
            h.insert(LOCATION, http::HeaderValue::from_str(loc).unwrap());
            h.insert(
                CACHE_CONTROL,
                http::HeaderValue::from_static("public, max-age=86400, s-maxage=604800"),
            );
            h.insert(
                http::HeaderName::from_static("cloudflare-cdn-cache-control"),
                http::HeaderValue::from_static("max-age=604800"),
            );
            h.insert(
                http::HeaderName::from_static("x-cache-optimizer"),
                http::HeaderValue::from_static("redirect-301"),
            );
            assert!(
                deny_labeled_self_redirect("/tags/windows-11", &mut resp),
                "loc={loc}"
            );
            assert_eq!(
                resp.headers().get(CACHE_CONTROL).unwrap(),
                "private, no-store",
                "loc={loc}"
            );
            assert!(!resp.headers().contains_key("cloudflare-cdn-cache-control"));
        }

        // NOT self: different path (the slash-append canonicalization) — untouched.
        let mut resp: Response = Response::new(Body::Empty);
        *resp.status_mut() = http::StatusCode::MOVED_PERMANENTLY;
        resp.headers_mut().insert(
            LOCATION,
            http::HeaderValue::from_static("/tags/windows-11/"),
        );
        resp.headers_mut().insert(
            CACHE_CONTROL,
            http::HeaderValue::from_static("public, max-age=86400"),
        );
        assert!(!deny_labeled_self_redirect("/tags/windows-11", &mut resp));
        assert_eq!(
            resp.headers().get(CACHE_CONTROL).unwrap(),
            "public, max-age=86400"
        );

        // Scheme-BLIND on purpose: the http->https upgrade to the SAME
        // path+query is exactly what a scheme-blind shared cache replays
        // into a loop (cache_scheme_test contract) — denied even though
        // the origin labels upgrades cacheable.
        let mut up: Response = Response::new(Body::Empty);
        *up.status_mut() = http::StatusCode::MOVED_PERMANENTLY;
        up.headers_mut().insert(
            LOCATION,
            http::HeaderValue::from_static("https://forum.example/tags/windows-11"),
        );
        up.headers_mut().insert(
            CACHE_CONTROL,
            http::HeaderValue::from_static("public, max-age=86400"),
        );
        assert!(deny_labeled_self_redirect("/tags/windows-11", &mut up));
        assert_eq!(
            up.headers().get(CACHE_CONTROL).unwrap(),
            "private, no-store"
        );

        // The normalized compare also works with the ENCODED form on the
        // request side (crawlers hit `%5F` URLs; the origin 301s to the
        // decoded canonical slug — one CF cache-key entry, i.e. a loop).
        let mut enc: Response = Response::new(Body::Empty);
        *enc.status_mut() = http::StatusCode::MOVED_PERMANENTLY;
        enc.headers_mut().insert(
            LOCATION,
            http::HeaderValue::from_static("/threads/erlang-ssh_sftpd.405371/"),
        );
        enc.headers_mut().insert(
            CACHE_CONTROL,
            http::HeaderValue::from_static("public, max-age=86400"),
        );
        assert!(deny_labeled_self_redirect(
            "/threads/erlang-ssh%5Fsftpd.405371/",
            &mut enc
        ));
    }

    #[test]
    fn location_host_foreignness_covers_vhost_name_and_request_host() {
        // Canonical vhost name matches (case/www-insensitive) — not foreign.
        assert!(!location_host_is_foreign(
            "forum.example",
            "forum.example",
            None
        ));
        assert!(!location_host_is_foreign(
            "www.forum.example",
            "Forum.Example",
            None
        ));
        // An exact ALIAS host (resolves to the vhost but differs from its
        // canonical name) must count as same-host via the request host —
        // otherwise a backend reflecting the alias into an absolute
        // self-Location slips past the deny as "cross-host".
        assert!(!location_host_is_foreign(
            "alias.example",
            "forum.example",
            Some("alias.example")
        ));
        // Genuinely foreign target (the R2 offload shape) stays exempt even
        // when the request host is present.
        assert!(location_host_is_foreign(
            "attachments.forum.example",
            "forum.example",
            Some("forum.example")
        ));
    }

    #[test]
    fn rewrite_env_merge_reserves_the_hj_prefix() {
        let mut ctx = bare_ctx_for_headers();
        ctx.set_env("HJ_REQUEST_PATH_QUERY", "/real".to_string());
        merge_rewrite_env(
            &mut ctx,
            vec![
                ("no-cache".into(), "1".into()),
                ("HJ_REQUEST_PATH_QUERY".into(), "/poisoned".into()),
                ("HJ_ANYTHING".into(), "x".into()),
            ],
        );
        assert_eq!(ctx.get_env("no-cache"), Some("1"));
        assert_eq!(ctx.get_env("HJ_REQUEST_PATH_QUERY"), Some("/real"));
        assert_eq!(ctx.get_env("HJ_ANYTHING"), None);
    }

    #[test]
    fn rewrite_env_merge_applies_bang_unsets() {
        let mut ctx = bare_ctx_for_headers();
        ctx.set_env("HJ_REQUEST_PATH_QUERY", "/real".to_string());
        ctx.set_env("ok", "1".to_string());
        merge_rewrite_env(
            &mut ctx,
            vec![
                ("!ok".into(), String::new()),
                ("!HJ_REQUEST_PATH_QUERY".into(), String::new()),
            ],
        );
        assert_eq!(ctx.get_env("ok"), None);
        assert_eq!(ctx.get_env("!ok"), None);
        assert_eq!(ctx.get_env("HJ_REQUEST_PATH_QUERY"), Some("/real"));
    }

    #[test]
    fn redirect_guard_set_on_ctx() {
        let mut ctx = bare_ctx_for_headers();
        let uri: http::Uri = "https://forum.example/tags/x?a=b".parse().unwrap();
        set_redirect_guard(&mut ctx, &uri, "alias.example");
        let guard = ctx.redirect_guard.as_ref().unwrap();
        assert_eq!(guard.path_query(), Some("/tags/x?a=b"));
        assert_eq!(guard.host, "alias.example");

        // An empty query is dropped — parity with strip_empty_query on the
        // path that doesn't normalize the URI (fast_serve).
        let mut ctx = bare_ctx_for_headers();
        let uri: http::Uri = "/tags/x?".parse().unwrap();
        set_redirect_guard(&mut ctx, &uri, "forum.example");
        let guard = ctx.redirect_guard.as_ref().unwrap();
        assert_eq!(guard.path_query(), Some("/tags/x"));
    }

    #[tokio::test]
    async fn deny_redirect_transform_needs_the_guard() {
        use http::header::{CACHE_CONTROL, LOCATION};
        let labeled_self = || {
            let mut resp: Response = Response::new(Body::Empty);
            *resp.status_mut() = http::StatusCode::MOVED_PERMANENTLY;
            let h = resp.headers_mut();
            h.insert(LOCATION, http::HeaderValue::from_static("/tags/x"));
            h.insert(
                CACHE_CONTROL,
                http::HeaderValue::from_static("public, max-age=86400"),
            );
            h.insert(
                http::HeaderName::from_static("x-cache-optimizer"),
                http::HeaderValue::from_static("redirect-301"),
            );
            resp
        };

        // With the guard (both entry paths set it): the labeled
        // self-redirect is hard-denied at egress.
        let mut ctx = bare_ctx_for_headers();
        set_redirect_guard(
            &mut ctx,
            &"/tags/x".parse::<http::Uri>().unwrap(),
            "forum.example",
        );
        let mut resp = labeled_self();
        DenyRedirectCdnTransform.transform(&ctx, &mut resp).await;
        assert_eq!(
            resp.headers().get(CACHE_CONTROL).unwrap(),
            "private, no-store"
        );
        assert!(
            !resp.headers().contains_key("x-cache-optimizer"),
            "the internal label must not egress"
        );

        // Without it the allow-listed label keeps CDN headers — the transform
        // is BLIND to self-loops, which is why every serve path (handle AND
        // fast_serve) must call set_redirect_guard.
        let ctx = bare_ctx_for_headers();
        let mut resp = labeled_self();
        DenyRedirectCdnTransform.transform(&ctx, &mut resp).await;
        assert_eq!(
            resp.headers().get(CACHE_CONTROL).unwrap(),
            "public, max-age=86400"
        );
        assert!(!resp.headers().contains_key("x-cache-optimizer"));
    }

    #[test]
    fn redirect_target_path_query_parses_forms() {
        assert_eq!(
            redirect_target_path_query("/threads/x.1/?a=b#frag").as_deref(),
            Some("/threads/x.1/?a=b")
        );
        assert_eq!(
            redirect_target_path_query("https://forum.example/tags/x?q=1").as_deref(),
            Some("/tags/x?q=1")
        );
        // Scheme matching is case-INsensitive (parity with lscache's
        // location_is_self — an uppercase-scheme self-loop must not evade).
        assert_eq!(
            redirect_target_path_query("HTTPS://forum.example/tags/x").as_deref(),
            Some("/tags/x")
        );
        // A bare authority is an implicit root — the homepage self-redirect
        // shape (`/` -> `https://host`) must compare equal to `/`.
        assert_eq!(
            redirect_target_path_query("https://forum.example").as_deref(),
            Some("/")
        );
        assert_eq!(
            redirect_target_path_query("https://forum.example?a=b").as_deref(),
            Some("/?a=b")
        );
        // Protocol-relative is parsed (same-scheme by construction); host
        // gating is the transform's job via redirect_target_host.
        assert_eq!(
            redirect_target_path_query("//forum.example/path").as_deref(),
            Some("/path")
        );
        assert_eq!(redirect_target_path_query("///x"), None);
        assert_eq!(redirect_target_path_query("mailto:a@b"), None);
        assert_eq!(redirect_target_path_query("threads/x"), None);
    }

    #[test]
    fn redirect_cdn_caching_leaves_304_and_non_redirects_untouched() {
        use http::header::CACHE_CONTROL;
        let cc = "public, s-maxage=600";
        // (1) 304 Not Modified is 3xx but carries no Location — its cacheability is preserved
        // (conditional-request revalidation depends on it).
        let mut not_modified: Response = Response::new(Body::Empty);
        *not_modified.status_mut() = http::StatusCode::NOT_MODIFIED;
        not_modified
            .headers_mut()
            .insert(CACHE_CONTROL, http::HeaderValue::from_static(cc));
        deny_redirect_cdn_caching(&mut not_modified);
        assert_eq!(not_modified.headers().get(CACHE_CONTROL).unwrap(), cc);

        // (2) A 200 (not a redirect): untouched.
        let mut ok: Response = Response::new(Body::Empty);
        ok.headers_mut()
            .insert(CACHE_CONTROL, http::HeaderValue::from_static(cc));
        deny_redirect_cdn_caching(&mut ok);
        assert_eq!(ok.headers().get(CACHE_CONTROL).unwrap(), cc);

        // (3) A redirect WITHOUT a Location (degenerate) is also left alone.
        let mut bare: Response = Response::new(Body::Empty);
        *bare.status_mut() = http::StatusCode::MOVED_PERMANENTLY;
        bare.headers_mut()
            .insert(CACHE_CONTROL, http::HeaderValue::from_static(cc));
        deny_redirect_cdn_caching(&mut bare);
        assert_eq!(bare.headers().get(CACHE_CONTROL).unwrap(), cc);
    }

    #[test]
    fn redirect_target_host_parses_absolute_http_urls_only() {
        // The cross-host redirect exemption hinges on this parse: absolute
        // http(s) or protocol-relative target -> Some(host); anything else
        // (relative = same-host, exotic schemes, empty authority) -> None ->
        // the strict deny applies.
        assert_eq!(
            redirect_target_host("HTTPS://Example.COM/x").as_deref(),
            Some("example.com")
        );
        assert_eq!(
            redirect_target_host("//cdn.example/x").as_deref(),
            Some("cdn.example")
        );
        assert_eq!(redirect_target_host("///x"), None);
        assert_eq!(
            redirect_target_host("https://attachments.forum.example/processed-images/a/b.jpg")
                .as_deref(),
            Some("attachments.forum.example")
        );
        assert_eq!(
            redirect_target_host("http://Example.COM:8080/p?q#f").as_deref(),
            Some("example.com")
        );
        assert_eq!(
            redirect_target_host("https://u:p@host.tld/x").as_deref(),
            Some("host.tld")
        );
        // IPv6 literal authority must not be mangled by the port strip.
        assert_eq!(
            redirect_target_host("https://[::1]:8443/x").as_deref(),
            Some("::1")
        );
        assert_eq!(
            redirect_target_host("https://[2001:db8::1]/x").as_deref(),
            Some("2001:db8::1")
        );
        assert_eq!(redirect_target_host("/threads/some-slug.123/"), None);
        assert_eq!(redirect_target_host("ftp://h/x"), None);
        assert_eq!(redirect_target_host("https:///nohost"), None);
    }

    #[test]
    fn foreign_host_decache_forces_private_nostore_for_every_status() {
        use http::header::{CACHE_CONTROL, EXPIRES};
        // Unlike the redirect guard, this covers ALL statuses — a foreign-Host 200 (the
        // homepage-poison shape), a 301, a 304, a 500 — because Cloudflare edge-caches per
        // hostname regardless of status, and the page-cache bypass does NOT stop the origin
        // from SENDING a `public` response.
        for status in [
            http::StatusCode::OK,
            http::StatusCode::MOVED_PERMANENTLY,
            http::StatusCode::NOT_MODIFIED,
            http::StatusCode::INTERNAL_SERVER_ERROR,
        ] {
            let mut resp: Response = Response::new(Body::Empty);
            *resp.status_mut() = status;
            let h = resp.headers_mut();
            h.insert(
                CACHE_CONTROL,
                http::HeaderValue::from_static("public, max-age=300, s-maxage=300"),
            );
            h.insert(
                http::HeaderName::from_static("cloudflare-cdn-cache-control"),
                http::HeaderValue::from_static("max-age=600"),
            );
            h.insert(
                http::HeaderName::from_static("cdn-cache-control"),
                http::HeaderValue::from_static("max-age=600"),
            );
            h.insert(
                EXPIRES,
                http::HeaderValue::from_static("Wed, 21 Oct 2099 07:28:00 GMT"),
            );
            deny_foreign_host_cdn_caching(&mut resp);
            let cc = resp.headers().get(CACHE_CONTROL).unwrap().to_str().unwrap();
            assert_eq!(cc, "private, no-store", "status={status}");
            // No shared-cache directive of any kind survives.
            assert!(
                !cc.contains("public") && !cc.contains("s-maxage"),
                "status={status}"
            );
            assert!(
                !resp.headers().contains_key("cloudflare-cdn-cache-control"),
                "status={status}"
            );
            assert!(
                !resp.headers().contains_key("cdn-cache-control"),
                "status={status}"
            );
            assert!(!resp.headers().contains_key(EXPIRES), "status={status}");
        }
    }

    /// Build a minimal `ReqCtx` whose `env` is empty (enough for `apply_response_headers`,
    /// which only reads `ctx.env`). Avoids spinning up a full ServerState.
    pub(super) fn bare_ctx_for_headers() -> ReqCtx {
        use hj_core::config::{MimeMap, ServerConfig, VHostConfig};
        use std::collections::BTreeMap;
        use std::net::{IpAddr, Ipv4Addr, SocketAddr};
        let server = ServerConfig {
            server_root: std::path::PathBuf::from("/tmp"),
            server_name: "test".into(),
            user: "nobody".into(),
            group: "nobody".into(),
            index_files: vec!["index.html".into()],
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
            vhosts: BTreeMap::new(),
            vhost_order: vec![],
            mime: MimeMap::default(),
            health_path: None,
            access_log_json: None,
        };
        ReqCtx {
            server: Arc::new(server),
            vhost_name: "v".into(),
            vhost: Arc::new(VHostConfig::default()),
            peer_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            client_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            is_tls: true,
            protocol: Proto::Http1,
            trusted_proxy: false,
            forwarding_trusted: false,
            env: Vec::new(),
            local_addr: SocketAddr::from(([127, 0, 0, 1], 443)),
            peer_port: 12345,
            peer_unix: false,
            tls: None,
            redirect_guard: None,
            request_time: std::time::SystemTime::now(),
            request_id: Default::default(),
        }
    }

    #[test]
    fn rewrite_redirect_and_proxy_get_header_always_set() {
        // (#11) `.htaccess` `Header always set` must land on a rewrite-generated 3xx and on
        // a `[P]`-proxied response, exactly as it does on the Status arm — Apache/LiteSpeed
        // scope `always` to redirects and proxied responses. This exercises the same
        // apply_response_headers call the Redirect/Proxy early-return arms now make.
        let ht = Arc::new(Htaccess::parse("Header always set X-Test foo").unwrap());
        let chain = [ht];
        let ctx = bare_ctx_for_headers();

        // Redirect-shaped response (what the Redirect arm builds via `redirect`).
        let mut redir = redirect(301, "https://forum.example/canonical/");
        apply_response_headers_for_request(&ctx, &chain, "/old", "/old", None, &mut redir);
        assert_eq!(
            redir.headers().get("x-test").unwrap(),
            "foo",
            "redirect must carry always-set header"
        );

        // Proxy-shaped response (status 200, opaque upstream body).
        let mut proxied: Response = Response::new(Body::Empty);
        *proxied.status_mut() = StatusCode::OK;
        apply_response_headers_for_request(&ctx, &chain, "/api", "/api", None, &mut proxied);
        assert_eq!(
            proxied.headers().get("x-test").unwrap(),
            "foo",
            "proxied must carry always-set header"
        );
    }

    #[test]
    fn mtls_ok_depends_on_whether_the_listener_requests_client_auth() {
        // (#16, corrected) mtls_ok gates whether forwarded client-IP headers are honored.
        // - When the listener REQUESTS client certs (clientVerify>=1, `client_auth_requested=true`):
        //   require an ACTUAL presented cert (a cert-less internal TLS peer must not be trusted).
        // - When it does NOT (--no-mtls / clientVerify=0, the prod topology, `client_auth_requested=false`):
        //   trust the network boundary — any completed TLS connection counts (pre-#16 behavior).
        // The unconditional cert requirement broke 100% of --no-mtls real-IP resolution.
        let mtls_ok =
            |client_auth_requested: bool, is_tls: bool, tls: &Option<hj_core::TlsParams>| {
                super::mtls_ok(client_auth_requested, is_tls, tls.as_ref())
            };
        let tls_no_cert = Some(hj_core::TlsParams::new(
            "TLSv1.3",
            "TLS_AES_256_GCM_SHA384".into(),
            None,
        ));
        let tls_cert = Some(hj_core::TlsParams::new(
            "TLSv1.3",
            "TLS_AES_256_GCM_SHA384".into(),
            Some(hj_core::ClientCert {
                subject_dn: "CN=origin".into(),
                issuer_dn: "CN=CF".into(),
                serial_hex: "01".into(),
                verified: true,
                not_before: "".into(),
                not_after: "".into(),
            }),
        ));

        // Listener requires client auth (clientVerify>=1): cert presence is decisive.
        assert!(!mtls_ok(true, false, &None)); // plaintext: never ok
        assert!(!mtls_ok(true, true, &tls_no_cert)); // TLS, no cert: NOT ok (hardening)
        assert!(mtls_ok(true, true, &tls_cert)); // TLS + presented cert: ok

        // --no-mtls / clientVerify=0 (local-test or explicit rollback mode): no cert is ever
        // requested, so trust the network boundary — any TLS connection is ok, plaintext is not.
        // THIS is the case the unconditional cert check broke (was false for every CF :443 request).
        assert!(mtls_ok(false, true, &None)); // TLS, no cert, no client-auth: ok (the fix)
        assert!(mtls_ok(false, true, &tls_no_cert)); // ditto
        assert!(!mtls_ok(false, false, &None)); // plaintext :80: not ok

        // Forwarding headers reach backends from a trusted network; on a client-auth
        // listener only with a presented cert. Plaintext from a trusted net keeps them
        // (the TCP peer address is not spoofable), unlike real-IP resolution above.
        let fwd = |trusted: bool, required: bool, tls: &Option<hj_core::TlsParams>| {
            super::forwarding_trusted(trusted, required, tls.as_ref())
        };
        assert!(!fwd(false, false, &None));
        assert!(!fwd(false, true, &tls_cert));
        assert!(fwd(true, false, &None));
        assert!(fwd(true, false, &tls_no_cert));
        assert!(!fwd(true, true, &tls_no_cert));
        assert!(!fwd(true, true, &None));
        assert!(fwd(true, true, &tls_cert));
    }

    #[test]
    fn mtls_redirect_is_uncacheable_by_shared_caches() {
        // (#13) The mTLS HTTP->HTTPS 301 now runs through the funnel: deny_redirect_cdn_caching
        // marks it `private, no-store` so a cleartext proxy / ISP transparent cache cannot
        // cache+replay it. (requests_total/access-log wiring is exercised by handle() in prod;
        // here we lock the observable header behavior the funnel adds to the early-return 301.)
        let mut resp = redirect(301, "https://forum.example/index.php");
        deny_redirect_cdn_caching(&mut resp);
        assert_eq!(
            resp.headers().get(http::header::CACHE_CONTROL).unwrap(),
            "private, no-store"
        );
    }

    #[test]
    fn h1_memo_hint_never_served_without_matching_slot() {
        let mut root = std::env::temp_dir();
        root.push(format!(
            "httpjet-h1-hint-slot-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let doc = root.join("doc");
        std::fs::create_dir_all(root.join("logs")).unwrap();
        std::fs::create_dir_all(&doc).unwrap();
        std::fs::write(doc.join("a.txt"), b"ALPHA").unwrap();
        std::fs::write(doc.join("x.txt"), b"XRAY").unwrap();

        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let state = runtime.block_on(async {
            let mut config = hj_core::config::ServerConfig::default();
            config.server_root = root.clone();
            let mut vh = hj_core::config::VHostConfig::default();
            vh.doc_root = doc.clone();
            config.vhosts.insert(
                "a.test".into(),
                hj_core::config::VHostDecl {
                    name: "a.test".into(),
                    vh_root: doc.clone(),
                    config_file: root.join("conf/vhosts/a.test.xml"),
                    allow_symbol_link: None,
                    restrained: false,
                    enable_script: false,
                    config: Some(Arc::new(vh)),
                },
            );
            config.listeners.push(hj_core::config::Listener {
                name: "Default".into(),
                address: "*:80".into(),
                secure: false,
                tls: None,
                vhost_map: vec![hj_core::config::VhostMap {
                    vhost: "a.test".into(),
                    domains: vec!["a.test".into()],
                }],
                uds_path: None,
                proxy_protocol: false,
                proxy_protocol_peers: Vec::new(),
            });
            crate::state::ServerState::new(
                Arc::new(config),
                None,
                None,
                None,
                Arc::new(hj_compress::PageDictRegistry::empty()),
                1,
                crate::state::XfCapsuleConfig::disabled(),
                None,
                false,
                None,
                false,
                crate::state::RewriteTuning::default(),
            )
            .unwrap()
        });

        // Populate fast_memo via fast_serve_uring_local and probe on the same thread.
        runtime.block_on(async {
            for path in ["/a.txt", "/x.txt"] {
                let mut req = http::Request::builder()
                    .method(http::Method::GET)
                    .uri(path)
                    .header(http::header::HOST, "a.test")
                    .body(hj_core::empty_incoming())
                    .unwrap();
                let mut resume = None;
                let res = super::fast_serve_uring_local(
                    &state,
                    "Default",
                    IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
                    "127.0.0.1:80".parse().unwrap(),
                    12345,
                    false,
                    false,
                    false,
                    Proto::Http1,
                    None,
                    &mut req,
                    false,
                    &mut resume,
                )
                .await;
                assert!(res.is_some());
            }

            let mut hdrs = http::HeaderMap::new();
            hdrs.insert(http::header::HOST, http::HeaderValue::from_static("a.test"));
            let uri_a: http::Uri = "/a.txt".parse().unwrap();
            let uri_x: http::Uri = "/x.txt".parse().unwrap();

            // Populate a hint slot for /a.txt.
            let mut slot_a: Option<super::H1MemoHint> = None;
            let mut got = bytes::Bytes::new();
            let outcome = super::probe_borrowed_h1_memo_with_hint(
                &state,
                "Default",
                IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
                false,
                false,
                false,
                None,
                &http::Method::GET,
                &uri_a,
                &hdrs,
                std::time::Instant::now(),
                Some(&mut slot_a),
                &mut |_, body, _| got = body.clone(),
            );
            assert!(outcome == super::BorrowedMemoOutcome::Hit);
            assert_eq!(got.as_ref(), b"ALPHA");
            assert!(slot_a.is_some());

            // Probing /x.txt with `hint_slot = None` must return /x.txt and leave slot_a untouched.
            got = bytes::Bytes::new();
            let outcome = super::probe_borrowed_h1_memo_with_hint(
                &state,
                "Default",
                IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
                false,
                false,
                false,
                None,
                &http::Method::GET,
                &uri_x,
                &hdrs,
                std::time::Instant::now(),
                None,
                &mut |_, body, _| got = body.clone(),
            );
            assert!(outcome == super::BorrowedMemoOutcome::Hit);
            assert_eq!(got.as_ref(), b"XRAY");

            // Re-probing /a.txt with `slot_a` must still return /a.txt from the hint.
            got = bytes::Bytes::new();
            let outcome = super::probe_borrowed_h1_memo_with_hint(
                &state,
                "Default",
                IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
                false,
                false,
                false,
                None,
                &http::Method::GET,
                &uri_a,
                &hdrs,
                std::time::Instant::now(),
                Some(&mut slot_a),
                &mut |_, body, _| got = body.clone(),
            );
            assert!(outcome == super::BorrowedMemoOutcome::Hit);
            assert_eq!(got.as_ref(), b"ALPHA");
        });
        let _ = std::fs::remove_dir_all(&root);
    }
}
