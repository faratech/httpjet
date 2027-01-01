use super::*;
use crate::state::ShardedAtomic;
use std::sync::LazyLock;

#[derive(Clone)]
pub(super) struct PreparedFastLsapi {
    pub(super) target: Arc<hj_lsapi::MonoioPoolTarget>,
    pub(super) ctx: ReqCtx,
    pub(super) proto: Proto,
    pub(super) req_start: std::time::Instant,
    pub(super) chain: Arc<[Arc<Htaccess>]>,
    pub(super) orig_path_override: Option<String>,
    pub(super) vhost_idx: usize,
    pub(super) script: Arc<LsapiScript>,
    /// Until when this request's route may be memoized: every mapped target's
    /// access chain was memo-eligible (`None` = never).
    pub(super) route_memo_until: Option<std::time::Instant>,
    /// A script-route hit already owns the verified context. Materialize
    /// a separate prefix only if the request returns to full dispatch.
    pub(super) checked_route: Option<hj_core::RouteMatch>,
    /// Lives only from PHP admission through this request's finalization.
    pub(super) batch: Option<Arc<page_core::overlap::Batch>>,
}

pub(super) const FAST_SCRIPT_ROUTE_SLOTS: usize = 64;

pub(super) struct FastScriptRouteEntry {
    pub(super) state_ptr: usize,
    pub(super) generation: u64,
    pub(super) expires: std::time::Instant,
    pub(super) key_hash: u64,
    pub(super) https: bool,
    pub(super) trusted_proxy: bool,
    pub(super) listener: Box<str>,
    pub(super) vhost_name: Arc<str>,
    pub(super) vhost_cfg: Arc<hj_core::config::VHostConfig>,
    pub(super) host_src: fast_memo::HostSource,
    pub(super) host: Box<[u8]>,
    pub(super) method: http::Method,
    pub(super) raw_path: Box<str>,
    pub(super) raw_query: Box<str>,
    pub(super) query_agnostic: bool,
    pub(super) rewrote_query_passthrough: bool,
    pub(super) orig_path: Box<str>,
    pub(super) has_orig_path_override: bool,
    pub(super) cookie_hash: u64,
    pub(super) member_cookie: bool,
    pub(super) has_cache_policy: bool,
    pub(super) vary: Vec<fast_memo::VaryItem>,
    pub(super) extra_env: Arc<[(String, String)]>,
    /// The request this was learned from named its encodings. Only then is it known
    /// whether a rule takes `HTTP_ACCEPT_ENCODING` away.
    pub(super) seen_ae: bool,
    pub(super) target: Arc<hj_lsapi::MonoioPoolTarget>,
    pub(super) chain: Arc<[Arc<Htaccess>]>,
    pub(super) script: Arc<LsapiScript>,
    pub(super) vhost_idx: usize,
}

thread_local! {
    pub(super) static FAST_SCRIPT_ROUTE_MEMO: std::cell::RefCell<[Option<FastScriptRouteEntry>; FAST_SCRIPT_ROUTE_SLOTS]> =
        const { std::cell::RefCell::new([const { None }; FAST_SCRIPT_ROUTE_SLOTS]) };
    static ONCORE_PHP_INFLIGHT: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

#[inline]
fn oncore_php_inflight() -> u32 {
    ONCORE_PHP_INFLIGHT.with(std::cell::Cell::get)
}

struct OncorePhpInflightGuard;

impl OncorePhpInflightGuard {
    #[inline]
    fn enter() -> Self {
        ONCORE_PHP_INFLIGHT.with(|c| c.set(c.get().saturating_add(1)));
        crate::uring::idle_poll::php_runs(true);
        Self
    }
}

impl Drop for OncorePhpInflightGuard {
    #[inline]
    fn drop(&mut self) {
        let left = ONCORE_PHP_INFLIGHT.with(|c| {
            c.set(c.get().saturating_sub(1));
            c.get()
        });
        if left == 0 {
            crate::uring::idle_poll::php_runs(false);
        }
    }
}

/// Fast fingerprint of a single `Cookie` header (`Some(0)` when absent, `None`
/// when repeated `Cookie` headers are present). Used to shard concurrent member
/// sessions across `FAST_SCRIPT_ROUTE_SLOTS` while `entry.vary` still enforces
/// exact `Cookie` byte equality whenever `.htaccess` varies on `Cookie`.
pub(super) fn cookie_fingerprint(headers: &http::HeaderMap) -> Option<u64> {
    use std::hash::{Hash, Hasher};
    let mut iter = headers.get_all(http::header::COOKIE).iter();
    let Some(first) = iter.next() else {
        return Some(0);
    };
    if iter.next().is_some() {
        return None;
    }
    let mut h = rustc_hash::FxHasher::default();
    first.as_bytes().hash(&mut h);
    Some(h.finish() | 1)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn fast_script_route_hash(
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
    cookie_hash: u64,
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
    cookie_hash.hash(&mut h);
    h.finish()
}

/// Thread-local (`!Send`) on-core fast path for monoio H1/H2 connections:
/// includes direct `monoio::net::UnixStream` LSAPI dispatch for eligible
/// PHP requests. A script request this path sent is sent once: whatever it
/// does not finalize here leaves through `resume`, for the bridged dispatch
/// to finish.
pub(crate) async fn fast_serve_uring_local(
    state: &Arc<ServerState>,
    listener: &str,
    conn: &crate::uring::bridge::BridgeCtx,
    req: &mut Request,
    skip_memo_probe: bool,
    load: hj_h2::server::StreamLoad,
    resume: &mut Option<hj_lsapi::LsapiResume>,
    prepared_prefix: &mut Option<Recycled<crate::uring::bridge::PreparedPrefix>>,
) -> Option<Response> {
    page_core::note_requests(1);
    let mut lsapi_prep: Option<Recycled<PreparedFastLsapi>> = None;
    let mut prefix: Option<Recycled<crate::uring::bridge::PreparedPrefix>> = None;
    if let Some(resp) = fast_serve_inner(
        state,
        listener,
        conn.peer.ip(),
        conn.local,
        conn.peer.port(),
        conn.is_tls,
        conn.client_auth_requested,
        conn.peer_unix,
        conn.proto,
        conn.tls.as_ref(),
        req,
        !state.request_id_header,
        skip_memo_probe,
        Some(&mut lsapi_prep),
        Some(&mut prefix),
        fast_serve::PageFiles::OnCore(conn, load.peak),
    )
    .await
    {
        return Some(resp);
    }
    let Some(mut prep) = lsapi_prep else {
        *prepared_prefix = prefix;
        return None;
    };
    let is_ack_first = req.method() == http::Method::POST
        && ack_first::listed(req.uri().path(), req.uri().query().unwrap_or(""));
    if !admit_to_php(state, req, prep.ctx.client_ip) {
        if is_ack_first {
            ack_first::COUNTERS
                .throttled
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        *prepared_prefix = fallback_prefix(state, prep, req, prefix);
        return bridge(state, FastBridge::Throttle);
    }
    prep.batch = page_core::overlap::join_batch(state, &prep.ctx, req);
    let _inflight_guard = OncorePhpInflightGuard::enter();
    let _open = OpenPhp::enter();
    hj_core::timing::Trace::with_current(hj_core::timing::Trace::probed);
    let dispatched = if req.method() == http::Method::POST {
        // The transport buffered the body; it is taken out to be sent and put back,
        // so a request this path does not send still carries it into dispatch.
        let Some(body) = buffered_small_body(req).await else {
            *prepared_prefix = fallback_prefix(state, prep, req, prefix);
            return bridge(state, FastBridge::RequestBody);
        };
        if let Some(slot) = ack_first::try_slot(req.uri().path(), req.uri().query().unwrap_or("")) {
            return hj_core::timing::Trace::upstream(ack_first_dispatch(
                state, prep, req, body, slot, resume,
            ))
            .await;
        }
        hj_core::timing::Trace::upstream(crate::uring::monoio_lsapi::dispatch_preread_post(
            &prep.target,
            req,
            &prep.ctx,
            &prep.script,
            &body,
        ))
        .await
    } else {
        hj_core::timing::Trace::upstream(crate::uring::monoio_lsapi::dispatch_bodyless(
            &prep.target,
            req,
            &prep.ctx,
            &prep.script,
        ))
        .await
    };
    settle_inline_dispatch(
        state,
        prep,
        req,
        dispatched,
        load.live(),
        resume,
        prefix,
        prepared_prefix,
    )
}

/// Whether a context body limit applies to an on-core POST. Dispatch enforces the
/// limits of the requested path and of the rewritten one, so both are tested here: a
/// cap declared only on the rewrite target must keep the request off this path.
pub(super) fn post_body_capped(ctx: &ReqCtx, orig_path: &str, route_path: &str) -> bool {
    matching_max_body_limit(ctx, orig_path, u64::MAX).is_some()
        || (route_path != orig_path && matching_max_body_limit(ctx, route_path, u64::MAX).is_some())
}

/// Marks a request whose per-client throttle charge was taken before it was sent to
/// PHP on the serving core, so the pipeline it may be handed to does not charge it again.
#[derive(Clone, Copy)]
pub(super) struct ThrottleCharged;

/// Charge the per-client throttle before the script runs, not after: every request
/// a client has in flight passes the uncounted precheck at once, and a charge taken
/// when the response is back would let all of them run before any is refused.
/// A request that found no PHP worker there may come here again from the pipeline.
pub(super) fn admit_to_php(
    state: &ServerState,
    req: &mut Request,
    client: std::net::IpAddr,
) -> bool {
    if state.client_throttle.is_disabled() || req.extensions().get::<ThrottleCharged>().is_some() {
        return true;
    }
    if !state.client_throttle.allow_deferring_rejection(client) {
        return false;
    }
    req.extensions_mut().insert(ThrottleCharged);
    true
}

/// The common memo hit finishes locally or transfers the entire approved
/// context. Neither needs a second vhost name, lowercased host or vhost Arc.
fn fallback_prefix(
    state: &ServerState,
    prep: Recycled<PreparedFastLsapi>,
    req: &Request,
    existing: Option<Recycled<crate::uring::bridge::PreparedPrefix>>,
) -> Option<Recycled<crate::uring::bridge::PreparedPrefix>> {
    use crate::uring::bridge::{CheckedPrefix, PreparedPrefix};
    if existing.is_some() {
        return existing;
    }
    let route_kind = prep.checked_route?;
    let ctx = prep.into_inner().ctx;
    let req_host = lscache::request_host(req, &ctx);
    let host_foreign =
        route_kind != hj_core::RouteMatch::Exact && !req_host.eq_ignore_ascii_case(&ctx.vhost_name);
    Some(Recycled::new(PreparedPrefix::Checked(CheckedPrefix {
        generation: state.generation,
        vhost_name: ctx.vhost_name,
        vhost: ctx.vhost,
        route_kind,
        trusted_proxy: ctx.trusted_proxy,
        effective_https: ctx.is_tls,
        forwarding_trusted: ctx.forwarding_trusted,
        client_ip: ctx.client_ip,
        req_host,
        host_foreign,
    })))
}

/// What an on-core dispatch's result becomes: finalized here, or handed to the bridged
/// pipeline without sending the request again.
#[allow(clippy::too_many_arguments)]
pub(super) fn settle_inline_dispatch(
    state: &Arc<ServerState>,
    mut prep: Recycled<PreparedFastLsapi>,
    req: &Request,
    dispatched: crate::uring::monoio_lsapi::InlineDispatch,
    live_streams: usize,
    resume: &mut Option<hj_lsapi::LsapiResume>,
    prefix: Option<Recycled<crate::uring::bridge::PreparedPrefix>>,
    prepared_prefix: &mut Option<Recycled<crate::uring::bridge::PreparedPrefix>>,
) -> Option<Response> {
    use crate::uring::monoio_lsapi::InlineDispatch;
    match dispatched {
        InlineDispatch::Response(mut response, sent_at, acquire, ttfb) => {
            let at = place_response(state, &prep, req, &mut response, live_streams);
            let elapsed = sent_at.elapsed();
            if prep.proto == Proto::Http3
                && let Some(worker) = h3_pages::current()
            {
                worker.php(acquire, elapsed);
            }
            match at {
                Finish::Here { worker, parallel } => {
                    return Some(finish_approved(
                        state,
                        &mut prep,
                        req,
                        response,
                        PhpTiming {
                            sent_at,
                            elapsed,
                            acquire,
                            ttfb,
                        },
                        Finalizer::Local(worker),
                        parallel,
                    ));
                }
                Finish::Page if can_resume_page(state, &prep, req, &response) => {
                    *prepared_prefix = Some(Recycled::new(
                        crate::uring::bridge::PreparedPrefix::Rendered(RenderedPage {
                            generation: state.generation,
                            prep,
                            sent_at,
                            ttfb,
                        }),
                    ));
                }
                Finish::Page | Finish::Dispatch => {
                    *prepared_prefix = fallback_prefix(state, prep, req, prefix)
                }
            }
            // Dispatch consumes this response without another PHP request.
            // Its elapsed interval includes the body and cannot stand in for TTFB.
            response.extensions_mut().insert(hj_lsapi::LsapiTiming {
                acquire,
                ttfb,
                resumed: None,
            });
            *resume = Some(hj_lsapi::LsapiResume::new(hj_lsapi::LsapiOutcome::Done {
                response,
                elapsed,
                acquire,
            }));
            bridge(state, FastBridge::ScriptExecuted)
        }
        InlineDispatch::Executed(executed) => {
            note_handback(req.method(), 8);
            *prepared_prefix = fallback_prefix(state, prep, req, prefix);
            *resume = Some(executed);
            bridge(state, FastBridge::ScriptExecuted)
        }
        InlineDispatch::PoolTimeout { elapsed } => {
            note_handback(req.method(), HANDBACK_POOL_TIMEOUT);
            *prepared_prefix = fallback_prefix(state, prep, req, prefix);
            *resume = Some(hj_lsapi::LsapiResume::new(hj_lsapi::LsapiOutcome::Failed {
                err: hj_core::HandlerError::ServiceUnavailable,
                elapsed,
            }));
            bridge(state, FastBridge::ScriptPoolTimeout)
        }
        InlineDispatch::NotSent => {
            *prepared_prefix = fallback_prefix(state, prep, req, prefix);
            bridge(state, FastBridge::Script)
        }
    }
}

/// The script's response to an acknowledged request: timing and the slow log as for any
/// on-core response, purge headers executed, the rest discarded. `.htaccess` header
/// directives do not run on it, and a cookie it sets is never seen by the client, so a
/// listed path must be one whose response nobody reads.
async fn ack_first_finish(
    state: &Arc<ServerState>,
    prep: &PreparedFastLsapi,
    req: &Request,
    dispatched: crate::uring::monoio_lsapi::InlineDispatch,
) -> ack_first::ScriptEnd {
    use crate::uring::monoio_lsapi::InlineDispatch;
    let result = match dispatched {
        InlineDispatch::Response(resp, sent_at, acquire, ttfb) => {
            record_oncore_lsapi(
                state,
                &prep.ctx,
                req,
                &resp,
                sent_at.elapsed(),
                acquire,
                ttfb,
            );
            Ok(ack_first_settle(
                state,
                &prep.ctx.vhost_name,
                req.headers(),
                resp,
            ))
        }
        InlineDispatch::Executed(resume) => ack_first_resume(state, prep, req, resume).await,
        InlineDispatch::PoolTimeout { .. } => Err(hj_core::HandlerError::ServiceUnavailable),
        InlineDispatch::NotSent => Err(hj_core::HandlerError::BadGateway(
            "acknowledged request never reached PHP".into(),
        )),
    };
    match result {
        Ok(status) => ack_first::ScriptEnd::of(status),
        Err(err) => {
            // The client saw a 204, so the cause is only ever told here.
            finish_handler_result(&prep.ctx, req.method(), req.uri().path(), Err(err));
            ack_first::ScriptEnd::Failed
        }
    }
}

fn ack_first_settle(
    state: &Arc<ServerState>,
    vhost: &str,
    request: &http::HeaderMap,
    mut resp: Response,
) -> StatusCode {
    if lscache::has_purge_header(resp.headers()) {
        let owner = lscache::request_session_owner(state, request);
        lscache::defer_purges_for(state, vhost, resp.headers_mut(), owner);
    }
    resp.status()
}

/// A response the serving core does not finish itself (a large or unbuffered body, a
/// failure): the pipeline's handler reads the rest. The body is read to its end, since a
/// closed socket would stop the script at its next output.
async fn ack_first_resume(
    state: &Arc<ServerState>,
    prep: &PreparedFastLsapi,
    req: &Request,
    resume: hj_lsapi::LsapiResume,
) -> Result<StatusCode, hj_core::HandlerError> {
    let lost = || hj_core::HandlerError::BadGateway("acknowledged request was abandoned".into());
    let Some(runtime) = lscache::pipeline_handle() else {
        return Err(lost());
    };
    let mut handed = Request::new(hj_core::empty_incoming());
    *handed.method_mut() = req.method().clone();
    *handed.uri_mut() = req.uri().clone();
    handed.extensions_mut().insert(resume);
    let (state, target, mut ctx) = (state.clone(), prep.target.clone(), prep.ctx.clone());
    let request = req.headers().clone();
    runtime
        .spawn(async move {
            let (result, _) = target.handler.handle_retaining_head(&mut ctx, handed).await;
            let mut resp = result?;
            let body = std::mem::replace(resp.body_mut(), Body::Empty);
            let status = ack_first_settle(&state, &ctx.vhost_name, &request, resp);
            if let Body::Stream(mut stream) = body {
                use http_body_util::BodyExt;
                while let Some(frame) = stream.frame().await {
                    frame.map_err(|e| hj_core::HandlerError::BadGateway(e.to_string()))?;
                }
            }
            Ok(status)
        })
        .await
        .unwrap_or_else(|_| Err(lost()))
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
    prep: Recycled<PreparedFastLsapi>,
    req: &Request,
    body: bytes::Bytes,
    slot: ack_first::Slot,
    resume: &mut Option<hj_lsapi::LsapiResume>,
) -> Option<Response> {
    use std::sync::atomic::Ordering::Relaxed;
    type Done = (
        crate::uring::monoio_lsapi::InlineDispatch,
        Recycled<PreparedFastLsapi>,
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
        return settle_inline_dispatch(state, prep, req, dispatched, 0, resume, None, &mut None);
    };
    *head.headers_mut() = req.headers().clone();
    let (sent_tx, mut sent_rx) = tokio::sync::oneshot::channel::<()>();
    let (done_tx, mut done_rx) = tokio::sync::oneshot::channel::<Done>();
    let (ctx, proto, req_start, vhost_idx) =
        (prep.ctx.clone(), prep.proto, prep.req_start, prep.vhost_idx);
    let acked = std::rc::Rc::new(std::cell::Cell::new(false));
    let task_acked = acked.clone();
    let task_state = state.clone();
    crate::uring::connection_task::spawn(async move {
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
                    ack_first_finish(&task_state, &prep, &head, dispatched).await;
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
        ack_first_finish(&task_state, &prep, &head, dispatched)
            .await
            .count();
    });
    // PHP's own answer, when it is already here, always wins over the acknowledgement.
    let finished = |done: Done, req: &Request, resume: &mut Option<hj_lsapi::LsapiResume>| {
        ack_first::COUNTERS.not_acked.fetch_add(1, Relaxed);
        settle_inline_dispatch(state, done.1, req, done.0, 0, resume, None, &mut None)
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

/// The script a path went to, for the next request to it with the same `.htaccess` files.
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

/// A routed request as the on-core script gates judge it.
#[derive(Clone, Copy)]
pub(super) struct RouteView<'a> {
    pub(super) state: &'a Arc<ServerState>,
    pub(super) req: &'a Request,
    pub(super) proto: Proto,
    pub(super) req_start: std::time::Instant,
    pub(super) listener: &'a str,
    pub(super) host_src: fast_memo::HostSource,
    pub(super) host: &'a [u8],
    pub(super) memo_chain_ok: bool,
    pub(super) memo_inline: Option<&'a Arc<hj_rewrite::RuleSet>>,
    pub(super) chain: &'a Arc<[Arc<Htaccess>]>,
    pub(super) chain_with_dirs: &'a [(PathBuf, Arc<Htaccess>)],
    pub(super) orig_path: &'a str,
    pub(super) orig_query: &'a str,
    pub(super) route_path: &'a str,
    pub(super) route_query: &'a str,
    pub(super) route_rel: &'a str,
    /// The files of `chain` that govern `route_path`.
    pub(super) route_chain: &'a [Arc<Htaccess>],
    pub(super) host_foreign: bool,
    pub(super) proxy_rewrite: bool,
    pub(super) local_rewrite: bool,
    pub(super) rewrite_env_empty: bool,
    /// The rewrite wrote no variable that an access rule of `chain` could read.
    pub(super) env_settled: bool,
}

/// Where a routed request goes, as far as PHP is concerned.
pub(super) enum ScriptRoute {
    /// Its script runs on this core.
    Prepared(Recycled<PreparedFastLsapi>),
    Bridge(FastBridge),
    /// No script: the static branch answers it.
    Static,
}

/// Route a request to its script. `orig_policy` is the source path's target verdict when
/// the caller already has it, `lsapi` whether the caller can run a prepared script, and
/// `ae` the Accept-Encoding the environment still lacks.
pub(super) fn script_route(
    view: RouteView<'_>,
    ctx: &mut ReqCtx,
    policy_deadline: std::time::Instant,
    orig_policy: Option<(bool, Option<std::time::Instant>)>,
    lsapi: bool,
    has_conditional_or_auth: bool,
    ae: Option<&str>,
) -> ScriptRoute {
    let cached_script = if lsapi
        && !view.host_foreign
        && !view.proxy_rewrite
        && !view.local_rewrite
        && view.env_settled
        && !has_conditional_or_auth
    {
        probe_script_target_cache(view, &ctx.vhost_name)
    } else {
        None
    };
    let mut pre_split = None;
    if cached_script.is_none() {
        match static_branch_bridge(view, ctx, Some(&mut pre_split)) {
            None => return ScriptRoute::Static,
            Some(FastBridge::Script) if lsapi => {}
            Some(why) => return ScriptRoute::Bridge(why),
        }
    }
    if let Some(ae) = ae {
        ctx.set_env("HTTP_ACCEPT_ENCODING", ae.to_string());
    }
    let Some(prep) = prepare_fast_lsapi(view, ctx, orig_policy, pre_split, cached_script) else {
        return ScriptRoute::Bridge(FastBridge::Script);
    };
    if !view.local_rewrite || view.route_query == view.orig_query {
        maybe_store_fast_script_route(view, policy_deadline, &prep);
    }
    ScriptRoute::Prepared(Recycled::new(prep))
}

fn probe_script_target_cache(
    view: RouteView<'_>,
    vhost_name: &str,
) -> Option<(Arc<LsapiScript>, usize, std::time::Instant)> {
    let RouteView {
        state,
        req_start,
        route_path,
        route_chain: chain,
        ..
    } = view;
    let method = view.req.method();
    let state_ptr = std::ptr::from_ref(&**state) as usize;
    SCRIPT_TARGET_CACHE.with(|cell| {
        let cache = cell.borrow();
        cache.iter().find_map(|entry| {
            if entry.state_ptr == state_ptr
                && entry.generation == state.generation
                && req_start < entry.expires
                && entry.method == *method
                && entry.orig_path == route_path
                && entry.vhost_name == vhost_name
                && entry.chain_weaks.len() == chain.len()
                && entry
                    .chain_weaks
                    .iter()
                    .zip(chain.iter())
                    .all(|(w, h)| w.as_ptr() == Arc::as_ptr(h) && w.strong_count() > 0)
            {
                Some((Arc::clone(&entry.script), entry.vhost_idx, entry.expires))
            } else {
                None
            }
        })
    })
}

fn maybe_store_fast_script_route(
    view: RouteView<'_>,
    policy_deadline: std::time::Instant,
    prep: &PreparedFastLsapi,
) {
    let RouteView {
        state,
        req,
        listener,
        host_src,
        host,
        memo_chain_ok,
        memo_inline,
        chain_with_dirs,
        orig_path,
        ..
    } = view;
    let (https, trusted_proxy) = (prep.ctx.is_tls, prep.ctx.trusted_proxy);
    if !memo_chain_ok
        || !matches!(
            *req.method(),
            http::Method::GET | http::Method::HEAD | http::Method::POST
        )
        || req.headers().contains_key(http::header::AUTHORIZATION)
    {
        return;
    }
    if *req.method() == http::Method::POST
        && (req.headers().contains_key(http::header::TRANSFER_ENCODING)
            || state.page_cache.as_ref().is_some_and(|s| {
                s.config().is_standards_vhost(&prep.ctx.vhost_name)
                    && !ack_first::listed(req.uri().path(), req.uri().query().unwrap_or(""))
            }))
    {
        return;
    }
    let Some(cookie_hash) = cookie_fingerprint(req.headers()) else {
        return;
    };
    let Some(vary) = memo_vary_set(state, &prep.ctx, req, memo_inline, chain_with_dirs) else {
        return;
    };
    // The script's own target (through a symlink, under another directory's
    // access rules) must be as memo-eligible as the URL chain.
    let Some(target_until) = prep.route_memo_until else {
        return;
    };
    let expires = policy_deadline
        .min(target_until)
        .min(prep.req_start + SCRIPT_TARGET_CACHE_TTL);
    if expires <= prep.req_start {
        return;
    }
    let member_cookie = cookie_hash != 0
        && state
            .page_cache
            .as_ref()
            .is_some_and(|store| has_member_cookie(req.headers(), store.config()));
    let raw_path = req.uri().path();
    let raw_query = req.uri().query().unwrap_or("");
    let query_agnostic = memo_inline.is_none_or(|r| !r.uses_query_string)
        && chain_with_dirs
            .iter()
            .all(|(_, h)| !h.set_env_if_reads_query && !h.rules.uses_query_string)
        && !(*req.method() == http::Method::POST
            && state
                .page_cache
                .as_ref()
                .is_some_and(|s| s.config().is_standards_vhost(&prep.ctx.vhost_name)))
        && !prep
            .ctx
            .env
            .iter()
            .any(|(k, _)| k == "REDIRECT_QUERY_STRING");
    let rewrote_query_passthrough =
        query_agnostic && prep.ctx.env.iter().any(|(k, _)| k == "QUERY_STRING");
    let memo_query = if query_agnostic { "" } else { raw_query };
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
        memo_query,
        cookie_hash,
    );
    // A hit sets these from its own request, so a rule that writes one cannot be replayed.
    // The memo is keyed on the scheme: for HTTPS the values decide.
    if memo_inline.is_some_and(|r| r.sets_per_request_env())
        || chain_with_dirs.iter().any(|(_, h)| h.sets_per_request_env)
    {
        return;
    }
    let ae = req
        .headers()
        .get(http::header::ACCEPT_ENCODING)
        .and_then(|v| std::str::from_utf8(v.as_bytes()).ok());
    if prep.ctx.get_env("HTTPS") != https.then_some("on") {
        return;
    }
    let extra_env: Arc<[(String, String)]> = prep
        .ctx
        .env
        .iter()
        .filter(|(k, _)| {
            k != "HTTP_ACCEPT_ENCODING" && k != "HTTPS" && (!query_agnostic || k != "QUERY_STRING")
        })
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
                raw_query: memo_query.into(),
                query_agnostic,
                rewrote_query_passthrough,
                orig_path: orig_path.into(),
                has_orig_path_override: prep.orig_path_override.is_some(),
                cookie_hash,
                member_cookie,
                has_cache_policy,
                vary,
                extra_env,
                seen_ae: ae.is_some(),
                target: Arc::clone(&prep.target),
                chain: Arc::clone(&prep.chain),
                script: Arc::clone(&prep.script),
                vhost_idx: prep.vhost_idx,
            });
        }
    });
}

fn prepare_fast_lsapi(
    view: RouteView<'_>,
    ctx: &ReqCtx,
    // The source path's target verdict (memo-eligible, deadline) when the caller
    // already judged it; `None` = judge it here.
    orig_policy: Option<(bool, Option<std::time::Instant>)>,
    pre_split: Option<(PathBuf, String, String)>,
    pre_cached_script: Option<(Arc<LsapiScript>, usize, std::time::Instant)>,
) -> Option<PreparedFastLsapi> {
    let RouteView {
        state,
        req,
        proto,
        req_start,
        chain,
        orig_path,
        orig_query,
        route_path,
        route_query,
        route_rel,
        route_chain,
        host_foreign,
        proxy_rewrite,
        local_rewrite,
        rewrite_env_empty,
        env_settled,
        ..
    } = view;
    // A GET/HEAD in front of a page cache belongs to dispatch (lookup, single flight,
    // store). A POST is never looked up or stored: what the store step does for its
    // response (purges, a login change) is handed back by `place_response`. A
    // standards-mode vhost keeps every method on dispatch, except a POST to a path on
    // --ack-first-paths: it is never stored there either, and its purges are executed
    // by the acknowledged path or handed back like any other on-core response.
    let is_post = req.method() == http::Method::POST;
    // A visitor with a member session never takes the memo route: the session-end step of the
    // store runs on the request's cookie, which a resumed GET does not carry.
    let member_cookie = state
        .page_cache
        .as_ref()
        .is_some_and(|store| has_member_cookie(req.headers(), store.config()));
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
            && !post_body_capped(ctx, orig_path, route_path)
    } else {
        hj_core::body::is_empty_incoming(req.body())
            && !req.headers().contains_key(http::header::CONTENT_LENGTH)
            && !req.headers().contains_key(http::header::TRANSFER_ENCODING)
    };
    let local_rewrite_ok = !local_rewrite || rewrite_env_empty;
    if cache_in_front
        || !state.extensions.is_empty()
        || host_foreign
        || proxy_rewrite
        || !local_rewrite_ok
        || sub_filter_matches(ctx, orig_path)
        || (local_rewrite && sub_filter_matches(ctx, route_path))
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
        let jail = resolve_vhost_jail(state, ctx).ok()?;
        if jail.credentials.is_some() || jail.chroot.is_some() || !jail.namespaces.is_empty() {
            return None;
        }
    }
    if !suffix_routing::vhost_scripts_enabled(state, ctx)
        || matching_proxy_context(ctx, route_path).is_some()
        || static_location_override(ctx, route_path).is_some()
    {
        return None;
    }
    if !state.client_throttle.would_allow(ctx.client_ip) {
        return None;
    }
    let mut source_memo_until = Some(req_start + SCRIPT_TARGET_CACHE_TTL);
    if let Some((memo_ok, deadline)) = orig_policy {
        source_memo_until = memo_until(memo_ok, deadline, source_memo_until);
    } else if local_rewrite {
        let source = scoped_auth::target_policy(
            state,
            ctx,
            ResourceRequest::new(req, orig_query),
            orig_path,
            chain,
            env_settled,
        );
        if source.protected {
            return None;
        }
        source_memo_until = memo_until(source.memo_ok, source.deadline, source_memo_until);
    }

    // 1-second thread-local cache of verified non-symlink script targets:
    // eliminates `scoped_auth::target_policy` (openat2+fstat+close), duplicate
    // `split_script_path`, `allowed_script_target`, and `php_directives` on
    // repeated hits to the same PHP endpoint within the same `.htaccess` chain.
    // Keyed on `route_path` so rewritten front-controller routes share one entry
    // for `/index.php`.
    let cacheable = env_settled && !req.headers().contains_key(http::header::AUTHORIZATION);
    let state_ptr = std::ptr::from_ref(&**state) as usize;
    if let Some((script, vhost_idx, cached_until)) = pre_cached_script.or_else(|| {
        cacheable
            .then(|| probe_script_target_cache(view, &ctx.vhost_name))
            .flatten()
    }) {
        let mut ctx = ctx.clone();
        if local_rewrite {
            let script_name = script.script_name.as_deref().unwrap_or_default();
            set_rewritten_script_env(&mut ctx, script_name, route_query, orig_path);
        }
        let orig_path_override =
            (local_rewrite || orig_path != req.uri().path()).then(|| orig_path.to_owned());
        return Some(PreparedFastLsapi {
            target,
            ctx,
            proto,
            req_start,
            chain: Arc::clone(chain),
            orig_path_override,
            vhost_idx,
            script,
            checked_route: None,
            batch: None,
            route_memo_until: memo_until(true, Some(cached_until), source_memo_until),
        });
    }

    let policy = scoped_auth::target_policy(
        state,
        ctx,
        ResourceRequest::new(req, route_query),
        route_path,
        route_chain,
        env_settled,
    );
    if policy.protected {
        return None;
    }
    let (script_abs, script_name, path_info) = match pre_split {
        Some(split) => split,
        None => {
            let index_files = effective_index_files(state, ctx, route_chain);
            split_script_path(state, ctx, route_path, index_files, route_chain).ok()??
        }
    };
    let configured_handler = configured_script_handler_for_script(ctx, &script_name, &script_abs);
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
        allowed_script_target(&state.stat_cache, &state.acl, &script_abs)?
    };
    if script_through_withdrawn_symlink(ctx, route_chain, &script_abs, &pinned) {
        return None;
    }
    let mut script_rel_matches_route = false;
    if let Ok(rel) = script_abs.strip_prefix(&ctx.vhost.doc_root) {
        let route_rel_trimmed = route_rel.trim_start_matches('/');
        if rel.as_os_str() == route_rel_trimmed {
            script_rel_matches_route = true;
        } else {
            let script_rel = format!("/{}", rel.to_string_lossy());
            if script_rel == route_rel {
                script_rel_matches_route = true;
            } else if access_denied(route_chain, &script_rel, req.method().as_str(), ctx)
                || access_deny_dir(&state.acl, &ctx.vhost.doc_root, &script_rel)
            {
                return None;
            }
        }
    }
    // Only cache when `script_rel == route_rel` (so per-request `access_denied` in
    // `fast_serve_inner` / `static_branch_bridge` already evaluated the exact resolved script)
    // or when the chain is `memo.eligible` with no request-varying headers, preventing <Files>/
    // <Limit>/IP access bypasses (#1287).
    let access_cache_safe = script_rel_matches_route
        || route_chain
            .iter()
            .all(|h| h.memo.eligible && h.memo.vary_headers.is_empty());
    let mut ctx = ctx.clone();
    if local_rewrite {
        set_rewritten_script_env(&mut ctx, &script_name, route_query, orig_path);
    }
    let script = Arc::new(lsapi_script(
        route_chain,
        pinned,
        &script_abs,
        script_name,
        path_info,
    ));
    let vhost_idx = state.telemetry.vhost_idx(&ctx.vhost_name);
    if cacheable && policy.memo_ok && access_cache_safe {
        let expires = policy
            .deadline
            .map_or(req_start + SCRIPT_TARGET_CACHE_TTL, |d| {
                d.min(req_start + SCRIPT_TARGET_CACHE_TTL)
            });
        let chain_weaks: Vec<std::sync::Weak<Htaccess>> =
            route_chain.iter().map(Arc::downgrade).collect();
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
                orig_path: route_path.to_owned(),
                chain_weaks,
                expires,
                script: Arc::clone(&script),
            });
        });
    }
    let orig_path_override =
        (local_rewrite || orig_path != req.uri().path()).then(|| orig_path.to_owned());
    Some(PreparedFastLsapi {
        target,
        ctx,
        proto,
        req_start,
        chain: Arc::clone(chain),
        orig_path_override,
        vhost_idx,
        script,
        checked_route: None,
        batch: None,
        route_memo_until: memo_until(policy.memo_ok, policy.deadline, source_memo_until),
    })
}

/// The earlier of `until` and `deadline`, or `None` when a target chain was not
/// memo-eligible (its access rules read something outside the memo key).
fn memo_until(
    memo_ok: bool,
    deadline: Option<std::time::Instant>,
    until: Option<std::time::Instant>,
) -> Option<std::time::Instant> {
    let until = until.filter(|_| memo_ok)?;
    Some(deadline.map_or(until, |d| d.min(until)))
}

/// True when a page cache stands in front of this vhost's scripts (a cache policy, or
/// standards mode): a GET there is looked up and stored by dispatch.
pub(super) fn vhost_has_cache_policy(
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
/// response the store step would act on is handed back by `place_response`, judged by the
/// page cache's own classifier, so standards-mode vhosts qualify too.
pub(super) fn memo_script_get(
    state: &ServerState,
    vhost_name: &str,
    orig_path: &str,
    orig_query: &str,
    member_cookie: bool,
) -> bool {
    let Some(store) = state.page_cache.as_ref() else {
        return false;
    };
    crate::script_memo::allows_for(
        state.generation,
        vhost_name,
        orig_path,
        orig_query,
        member_cookie,
    ) && !store.may_hold_path(lscache::vhost_id_hash(vhost_name), orig_path)
        && !lscache::capsule_script_path(state, vhost_name, orig_path)
}

/// Kill switch for the on-core LSAPI path (env `HJ_ONCORE_LSAPI=0`, read once): every
/// PHP request then takes the pooled Tokio path.
pub(super) fn oncore_lsapi_enabled() -> bool {
    static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ENABLED.get_or_init(|| !std::env::var("HJ_ONCORE_LSAPI").is_ok_and(|v| v == "0"))
}

/// PHP counters, backend timing and the slow log for a response read on-core.
/// `ttfb` is measured at `RespHeader` arrival so `lsapi_ttfb` stays distinct from
/// total `lsapi_dispatch`. Stop the PHP clock before any wait for a pipeline worker.
fn record_oncore_lsapi(
    state: &Arc<ServerState>,
    ctx: &ReqCtx,
    req: &Request,
    resp: &Response,
    lsapi_elapsed: std::time::Duration,
    acquire: std::time::Duration,
    ttfb: std::time::Duration,
) {
    let shard = state.telemetry.shard();
    shard
        .served_php
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    shard.record_lsapi(ctx.protocol, lsapi_elapsed, Some((acquire, ttfb)));
    if let Some(slow) = state.php_slow.as_ref()
        && let Some(record) = slow.select(Some((acquire, ttfb)), lsapi_elapsed)
    {
        record.record(
            crate::phpslow::PreCapture::from_request(
                req,
                lscache::request_host(req, ctx),
                ctx.request_id.to_string(),
            ),
            resp,
            resp.body().content_length().unwrap_or(0),
            ctx.peer_ip.is_loopback(),
            "-",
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
        let member_cookie = state
            .page_cache
            .as_ref()
            .is_some_and(|store| has_member_cookie(h, store.config()));
        crate::script_memo::flip_for(
            state.generation,
            &prep.ctx.vhost_name,
            path,
            req.uri().query().unwrap_or(""),
            member_cookie,
            why,
        );
    }
}

/// A script GET learned as never opting in came back with something the store step acts on.
pub(super) fn forget_script_memo(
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
const HANDBACK_REASONS: [&str; 12] = [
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
    "large_body",
    "pool_timeout",
];
const HANDBACK_LARGE_BODY: usize = 10;
const HANDBACK_POOL_TIMEOUT: usize = 11;
const HANDBACK_METHODS: [&str; 3] = ["get", "post", "other"];
/// On-core PHP responses finished by dispatch instead, by method and reason
/// (`httpjet_oncore_handback_total`).
static HANDBACKS: [std::sync::atomic::AtomicU64; HANDBACK_METHODS.len() * HANDBACK_REASONS.len()] =
    [const { std::sync::atomic::AtomicU64::new(0) };
        HANDBACK_METHODS.len() * HANDBACK_REASONS.len()];

fn note_handback(method: &http::Method, reason: usize) {
    let m = match *method {
        http::Method::GET | http::Method::HEAD => 0,
        http::Method::POST => 1,
        _ => 2,
    };
    if let Some(counter) = HANDBACKS.get(m * HANDBACK_REASONS.len() + reason) {
        counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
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
    page_core::overlap::render(out);
    use std::fmt::Write;
    let _ = writeln!(
        out,
        "# HELP httpjet_lsapi_slot_transfers_total PHP slots received from a backlogged serving thread.\n\
         # TYPE httpjet_lsapi_slot_transfers_total counter\n\
         httpjet_lsapi_slot_transfers_total {}",
        crate::uring::monoio_lsapi::TURNS.load(std::sync::atomic::Ordering::Relaxed)
    );
    out.push_str("# HELP httpjet_resumed_page_total PHP responses finalized on the pipeline with their original approved context.\n# TYPE httpjet_resumed_page_total counter\n");
    for (proto, count) in [("h2", &RESUMED_H2), ("h3", &RESUMED_H3)] {
        let _ = writeln!(
            out,
            "httpjet_resumed_page_total{{proto=\"{proto}\"}} {}",
            count.load(std::sync::atomic::Ordering::Relaxed)
        );
    }
    out.push_str("# HELP httpjet_oncore_handback_total On-core PHP responses handed to dispatch to finish, by method and reason.\n# TYPE httpjet_oncore_handback_total counter\n");
    for (mi, m) in HANDBACK_METHODS.iter().enumerate() {
        for (ri, r) in HANDBACK_REASONS.iter().enumerate() {
            let n = HANDBACKS
                .get(mi * HANDBACK_REASONS.len() + ri)
                .map_or(0, |c| c.load(std::sync::atomic::Ordering::Relaxed));
            let _ = writeln!(
                out,
                "httpjet_oncore_handback_total{{method=\"{m}\",reason=\"{r}\"}} {n}"
            );
        }
    }
}

/// Whether a POST's response that is not a plain 200/204 finishes on the serving core instead
/// of in dispatch. Three kinds do:
/// - a 200/204 that sets cookies other than the private tier's session and user cookies
///   (windowsforum's beacons: about a tenth of its requests were handed over for this alone);
/// - a redirect: dispatch would only strip headers, because a POST is never stored;
/// - a client error: `apply_error_document` only rewrites httpjet's own error pages
///   (`is_generated_error_body`), never a script's.
///
/// Purges and login changes always go to dispatch, and so does a 5xx, for `stale-if-error`
/// (#502).
fn oncore_finish_allowed(state: &ServerState, req: &Request, resp: &Response) -> bool {
    *req.method() == http::Method::POST
        && matches!(resp.status().as_u16(), 200 | 204 | 300..=499)
        && !lscache::has_purge_header(resp.headers())
        && !lscache::response_changes_login(state, resp.headers())
}

#[cfg(test)]
pub(super) fn finish_fast_lsapi(
    state: &Arc<ServerState>,
    prep: PreparedFastLsapi,
    req: &Request,
    resp: Response,
    sent_at: std::time::Instant,
    acquire: std::time::Duration,
    ttfb: std::time::Duration,
) -> Result<Response, Response> {
    finish_fast_lsapi_inner(state, prep, req, resp, sent_at, acquire, ttfb, 0)
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(super) fn finish_fast_lsapi_inner(
    state: &Arc<ServerState>,
    mut prep: PreparedFastLsapi,
    req: &Request,
    mut resp: Response,
    sent_at: std::time::Instant,
    acquire: std::time::Duration,
    ttfb: std::time::Duration,
    live_streams: usize,
) -> Result<Response, Response> {
    let Finish::Here { worker, parallel } =
        place_response(state, &prep, req, &mut resp, live_streams)
    else {
        return Err(resp);
    };
    Ok(finish_approved(
        state,
        &mut prep,
        req,
        resp,
        PhpTiming {
            sent_at,
            elapsed: sent_at.elapsed(),
            acquire,
            ttfb,
        },
        Finalizer::Local(worker),
        parallel,
    ))
}

enum Finish {
    Here {
        worker: Option<h3_pages::Worker>,
        parallel: bool,
    },
    /// Ready for finalization, only the CPU cost of the transform caused a handoff.
    Page,
    /// Cache policy, a control header, status or another operation requires full dispatch.
    Dispatch,
}

fn place_response(
    state: &ServerState,
    prep: &PreparedFastLsapi,
    req: &Request,
    resp: &mut Response,
    live_streams: usize,
) -> Finish {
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
    if needs_dispatch && !oncore_finish_allowed(state, req, resp) {
        note_handback(
            req.method(),
            handback_reason(state, resp.status(), resp.headers()),
        );
        forget_script_memo(state, prep, req, resp);
        return Finish::Dispatch;
    }
    // A large compressible body that would hold up this connection's other streams or the
    // core's other requests goes back via `LsapiResume`, so that Tokio compresses it off the
    // core, in the order the pages were rendered.
    let mut page_worker = None;
    let mut parallel_page = false;
    // A full response uses the buffered codecs even if streaming compression
    // is disabled. Trusted-proxy zstd can also apply without a forwarded
    // Accept-Encoding. The final transform still checks all response policy.
    if matches!(resp.body(), hj_core::Body::Full(b) if b.len() > 48 * 1024)
        && state.compress.is_enabled()
        && !resp.headers().contains_key(http::header::CONTENT_ENCODING)
        && (req.headers().contains_key(http::header::ACCEPT_ENCODING)
            || (state.compress.cf_send_zstd() && prep.ctx.trusted_proxy)
            || prep.ctx.get_env(hj_compress::ACCEPT_ENCODING_ENV).is_some())
    {
        if prep.proto == Proto::Http3 {
            page_worker = h3_pages::current();
        }
        if !page_core::keeps_page(oncore_php_inflight(), prep.proto, live_streams, page_worker) {
            if let Some(worker) = page_worker {
                worker.hand_back(resp);
            }
            note_handback(req.method(), HANDBACK_LARGE_BODY);
            return Finish::Page;
        }
        parallel_page = prep.proto == Proto::Http3 && page_core::parallel_h3_pages();
    }
    Finish::Here {
        worker: page_worker,
        parallel: parallel_page,
    }
}

struct PhpTiming {
    sent_at: std::time::Instant,
    elapsed: Duration,
    acquire: Duration,
    ttfb: Duration,
}

/// Carry the original access decisions and environment across the thread hop.
/// The response is still owned exclusively by LsapiResume. Never duplicate it
/// or allow a missing response to cause another script dispatch.
#[derive(Clone)]
pub(crate) struct RenderedPage {
    generation: u64,
    prep: Recycled<PreparedFastLsapi>,
    sent_at: std::time::Instant,
    ttfb: Duration,
}

fn can_resume_page(
    state: &ServerState,
    prep: &PreparedFastLsapi,
    req: &Request,
    resp: &Response,
) -> bool {
    let threshold = state.buffered_work.threshold();
    matches!(prep.proto, Proto::Http2 | Proto::Http3)
        && req.method() == http::Method::GET
        && resp.status() == StatusCode::OK
        && !lscache::has_control_header(resp.headers())
        && !resp.headers().contains_key(http::header::SET_COOKIE)
        && matches!(resp.body(), Body::Full(bytes) if threshold == 0 || (bytes.len() as u64) < threshold)
}

impl RenderedPage {
    pub(super) fn matches(&self, state: &ServerState, proto: Proto) -> bool {
        self.generation == state.generation && self.prep.proto == proto
    }

    pub(super) fn finish(
        &mut self,
        state: &Arc<ServerState>,
        proto: Proto,
        req: &Request,
        lsapi_resume: Option<hj_lsapi::LsapiResume>,
    ) -> Response {
        if !self.matches(state, proto) {
            // Never send an executed request through routing again, even if
            // a broken transport supplied the wrong reload snapshot.
            return hj_core::text_response(
                StatusCode::BAD_GATEWAY,
                "PHP response context changed\n",
            );
        }
        let outcome = lsapi_resume.and_then(|r| r.take()).or_else(|| {
            if req.extensions().is_empty() {
                None
            } else {
                req.extensions()
                    .get::<hj_lsapi::LsapiResume>()
                    .and_then(hj_lsapi::LsapiResume::take)
            }
        });
        let Some(hj_lsapi::LsapiOutcome::Done {
            response,
            elapsed,
            acquire,
        }) = outcome
        else {
            return hj_core::text_response(StatusCode::BAD_GATEWAY, "missing PHP response\n");
        };
        let counter = if self.prep.proto == Proto::Http3 {
            &RESUMED_H3
        } else {
            &RESUMED_H2
        };
        counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        finish_approved(
            state,
            &mut self.prep,
            req,
            response,
            PhpTiming {
                sent_at: self.sent_at,
                elapsed,
                acquire,
                ttfb: self.ttfb,
            },
            Finalizer::Pipeline,
            false,
        )
    }
}

static RESUMED_H2: LazyLock<ShardedAtomic> = LazyLock::new(ShardedAtomic::default);
static RESUMED_H3: LazyLock<ShardedAtomic> = LazyLock::new(ShardedAtomic::default);

enum Finalizer {
    Local(Option<h3_pages::Worker>),
    Pipeline,
}

fn finish_approved(
    state: &Arc<ServerState>,
    prep: &mut PreparedFastLsapi,
    req: &Request,
    mut resp: Response,
    timing: PhpTiming,
    finalizer: Finalizer,
    parallel_page: bool,
) -> Response {
    let PhpTiming {
        sent_at,
        elapsed,
        acquire,
        ttfb,
    } = timing;
    let mut controlled = lscache::has_control_header(resp.headers());
    if controlled {
        let owner = lscache::request_session_owner(state, req.headers());
        lscache::settle_control_headers_for(state, &prep.ctx.vhost_name, resp.headers_mut(), owner);
    }
    if *req.method() == http::Method::GET
        && vhost_has_cache_policy(state, &prep.ctx.vhost_name, &prep.ctx.vhost)
    {
        crate::script_memo::SERVED.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
    record_oncore_lsapi(state, &prep.ctx, req, &resp, elapsed, acquire, ttfb);
    let shard = state.telemetry.shard();
    if shard.phase_oncore_pre_dispatch.sample() {
        let pre_dispatch = sent_at
            .saturating_duration_since(prep.req_start)
            .saturating_sub(acquire);
        shard.phase_oncore_pre_dispatch.record(pre_dispatch);
    }
    let phase = match finalizer {
        Finalizer::Local(_) => &shard.phase_oncore_finalize,
        Finalizer::Pipeline => &shard.phase_compress,
    };
    let finalize_sample = phase.sample().then(std::time::Instant::now);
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
            controlled = true;
            script_memo_flip(state, prep, req, crate::script_memo::Flip::Control);
            let owner = lscache::request_session_owner(state, req.headers());
            lscache::defer_purges_for(state, &prep.ctx.vhost_name, resp.headers_mut(), owner);
            lscache::settle_control_headers_for(
                state,
                &prep.ctx.vhost_name,
                resp.headers_mut(),
                owner,
            );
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
    // The original preparation excluded extensions and sub_filter. A
    // deferred page requiring sliced compression stayed on full dispatch.
    state.expires_transform.apply(&prep.ctx, &mut resp);
    let worker = match finalizer {
        Finalizer::Local(worker) => worker,
        Finalizer::Pipeline if prep.proto == Proto::Http3 => {
            resp.extensions_mut().remove::<h3_pages::Worker>()
        }
        Finalizer::Pipeline => None,
    };
    let timed = worker.map(|worker| (worker, std::time::Instant::now()));
    // A local TCP response is normally written before the next one is
    // ready. Avoid pinning its input or consulting the frame slot. The
    // pipeline and a busy QUIC worker can have overlapping sends.
    let encoded = !controlled
        && (matches!(finalizer, Finalizer::Pipeline) || parallel_page)
        && page_core::overlap::try_encode(
            state,
            &prep.ctx,
            req,
            &mut resp,
            parallel_page,
            prep.batch.as_deref(),
        );
    if !encoded {
        if parallel_page {
            state.compress.transform_php_page(&prep.ctx, &mut resp);
        } else {
            state.compress.transform_sync(&prep.ctx, &mut resp);
        }
    }
    if let Some((worker, start)) = timed {
        match finalizer {
            Finalizer::Local(_) => worker.local(start, parallel_page),
            Finalizer::Pipeline => worker.remote(start),
        }
    }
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
    // H1 has no encoded block to replay: sharing would only make its writer keep a copy of
    // every reply.
    if !state.request_id_header && matches!(prep.proto, Proto::Http2 | Proto::Http3) {
        maybe_attach_lsapi_shared_headers(state.generation, &prep.script, &mut resp);
    }
    if let Some(t0) = finalize_sample {
        phase.record(t0.elapsed());
    }
    record_served_response_with_vhost_idx(
        state,
        &prep.ctx,
        prep.proto,
        req,
        prep.req_start,
        prep.vhost_idx,
        resp,
    )
}
