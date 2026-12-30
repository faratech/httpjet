use super::*;

const VIRTUAL_PREFIX_CHAIN_SLOTS: usize = 32;
const REWRITE_TARGET_OK_SLOTS: usize = 32;

struct VirtualPrefixChainEntry {
    state_ptr: usize,
    generation: u64,
    expires: std::time::Instant,
    key_hash: u64,
    vhost_name: Box<str>,
    first_seg: Box<str>,
    chain: hj_rewrite::HtaccessChain,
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
        None,
        PageFiles::Forward,
    )
    .await
}

/// Synchronous (zero-LSAPI-I/O) on-core fast path used by HTTP/3: serves
/// static files, page-cache hits, and fast-memo hits on-core, while declining
/// scripts immediately (`--fast-early-bridge`) so high-concurrency QUIC cores
/// do not contend with on-core `monoio_lsapi` tasks.
pub(crate) async fn fast_serve_uring(
    state: &Arc<ServerState>,
    listener: &str,
    conn: &crate::uring::bridge::BridgeCtx,
    req: &Request,
    skip_memo_probe: bool,
) -> Option<Response> {
    fast_serve_inner(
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
        None,
        None,
        PageFiles::OnCore(conn, 0),
    )
    .await
}

/// A bridged request runs on Tokio and must retain its own file
/// forwarder. Only the monoio callers have a local ring for file reads.
pub(super) enum PageFiles<'a> {
    Forward,
    /// Connection and observed HTTP/2 stream peak (zero when unknown).
    OnCore(&'a crate::uring::bridge::BridgeCtx, usize),
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn fast_serve_inner(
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
    mut lsapi_out: Option<&mut Option<Recycled<PreparedFastLsapi>>>,
    mut prefix_out: Option<&mut Option<Recycled<crate::uring::bridge::PreparedPrefix>>>,
    file_io: PageFiles<'_>,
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
    // A single static byte range can reuse the validated identity body on
    // this worker. Never let it probe the finished-response, page or script
    // caches. Leave multipart assembly and preconditions that can produce
    // a 412 to dispatch.
    let range_header = req.headers().get(http::header::RANGE);
    let range_request = range_header.is_some();
    if let Some(range) = range_header {
        if req.method() != http::Method::GET
            || !range.as_bytes().starts_with(b"bytes=")
            || range.as_bytes().contains(&b',')
            // Avoid a router and static-cache probe for the common script
            // suffixes. This is only a decline hint. Dispatch still resolves
            // per-host overrides, including mappings back to static files.
            || req
                .uri()
                .path()
                .rsplit_once('.')
                .is_some_and(|(_, ext)| state.php_suffixes.contains(ext))
            || req
                .headers()
                .get_all(http::header::RANGE)
                .iter()
                .nth(1)
                .is_some()
        {
            return bridge(state, FastBridge::Range);
        }
        lsapi_out = None;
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
        multi_ae,
        ae_bytes,
        cookie_hdr,
        multi_cookie,
        inm_only,
        has_conditional_or_auth,
        has_cc_or_pragma,
        has_disqualifying_borrowed_hdr: _,
    } = memo_request_facts(req.headers());
    if range_request
        && has_conditional_or_auth
        && (req.headers().contains_key(http::header::AUTHORIZATION)
            || lscache::origin_preconditions(req.headers()))
    {
        return bridge(state, FastBridge::Range);
    }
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
    let Some((vhost_name, vhost_cfg, route_kind)) =
        state.router.resolve_ref_with_match(listener, route_key)
    else {
        return bridge(state, FastBridge::NoVhost);
    };
    let route_exact = route_kind == hj_core::RouteMatch::Exact;
    let mut range_connection = None;
    if let Some(range) = range_header {
        // Only retry a large file here after the forwarder completed a
        // nonblocking read. The hint never substitutes for resolving the
        // target, running policy and checking the requested range below.
        if let PageFiles::OnCore(connection, _) = file_io
            && !connection.direct_file_egress
            && state.extensions.is_empty()
            && state
                .early_bridge
                .recent_range(state.generation, vhost_name, req.uri().path())
            && hj_static::single_range_fits(
                range.as_bytes(),
                crate::uring::bridge::FILE_CHUNK as u64,
            )
        {
            range_connection = Some(connection);
        }
        if range_connection.is_none() {
            let candidate = vhost_cfg
                .doc_root
                .join(req.uri().path().trim_start_matches('/'));
            if !state
                .static_cache
                .may_hold_static(lscache::vhost_id_hash(vhost_name), &candidate)
            {
                return bridge(state, FastBridge::Range);
            }
        }
    }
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
    // Single-pass Cookie normalization (W1.3): borrow for single valid UTF-8
    // headers (99%+ of traffic), join once for split H2/H3 Cookie fields, and
    // reuse across guest vary, cookie census, and page-cache lookup.
    let joined_cookie: Option<Cow<'_, str>> = if !has_cookie {
        None
    } else if !multi_cookie {
        // Lossy, as lsphp reads it: one non-ASCII byte must not hide the session
        // cookies beside it and turn a member into a guest (#360).
        cookie_hdr
            .map(hj_core::header_value_lossy)
            .filter(|c| !c.is_empty())
    } else {
        cookie_header_joined(req.headers())
    };
    let guest_cookie_vary = joined_cookie
        .as_deref()
        .and_then(|raw| lscache::guest_cookie_vary_for_memo_str(state, raw));
    let memo_eligible_req = !range_request
        && memo_request_eligible(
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
    let split_key;
    let memo_ae = if multi_ae {
        // Restrict split fields to the ordinary GET replay path. The
        // borrowed, script and routed-prefix shortcuts have different keys.
        if !memo_eligible_req
            || !memo_inline_ok
            || !route_exact
            || has_cookie
            || has_cc_or_pragma
            || looks_like_route(req.uri().path())
            || suffix_routing::last_segment_is_script_vhost(state, vhost_cfg, req.uri().path())
            || req.headers().contains_key(http::header::CONTENT_LENGTH)
            || req.headers().contains_key(http::header::CONTENT_ENCODING)
            || req.headers().contains_key(http::header::TRANSFER_ENCODING)
            || req
                .headers()
                .contains_key(http::header::PROXY_AUTHORIZATION)
        {
            return bridge(state, FastBridge::SpecialHeaders);
        }
        let Some(encoded) = fast_memo::split_encoding_key(req.headers()) else {
            return bridge(state, FastBridge::SpecialHeaders);
        };
        lsapi_out = None;
        prefix_out = None;
        split_key = encoded;
        split_key.as_slice()
    } else {
        ae_bytes
    };
    let stream_peak = match file_io {
        PageFiles::OnCore(_, peak) => peak,
        PageFiles::Forward => 0,
    };
    let allow_file_replay = fast_memo::allow_file_replay(proto, stream_peak);
    let allow_page_responses = !multi_ae
        && state
            .page_cache
            .as_ref()
            .is_some_and(|store| store.config().response_memo)
        && !has_cc_or_pragma;
    if (!skip_memo_probe || multi_ae)
        && (memo_eligible_req || memo_inm_probe_req.is_some())
        && memo_inline_ok
        && (state.page_cache.is_some()
            || !suffix_routing::last_segment_is_script_vhost(state, vhost_cfg, req.uri().path()))
    {
        let mk = fast_memo::MemoKey {
            generation: state.generation,
            allow_page_responses,
            allow_file_replay,
            response_epoch: state.response_cache_epoch.as_deref(),
            purge_epoch: memo_purge_epoch,
            listener,
            https: effective_https,
            proto,
            trusted_proxy,
            vhost: vhost_name,
            host_src,
            host: route_key.unwrap_or("").as_bytes(),
            path: req.uri().path(),
            query: req.uri().query().unwrap_or(""),
            ae: memo_ae,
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
            if multi_ae {
                state
                    .telemetry
                    .split_encodings(proto)
                    .replay
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            let vhost_idx = record_fast_memo_hit(state, vhost_name, peer_ip, page_serve);
            return Some(record_fast_memo_serve(
                state, vhost_name, vhost_idx, client_ip, peer_unix, proto, req, req_start,
                date_sec, resp,
            ));
        }
    }
    // Keep field boundaries only in the cache identity. Negotiation and
    // environment values must use the same joined list as full dispatch.
    let joined_ae;
    let ae_bytes = if multi_ae {
        let Some(joined) = hj_compress::combined_accept_encoding(req.headers()) else {
            return bridge(state, FastBridge::SpecialHeaders);
        };
        joined_ae = joined;
        joined_ae.as_bytes()
    } else {
        ae_bytes
    };
    // Wave 2: Per-thread routed-prefix memo for cookied page-cache hits.
    // Skips `.htaccess` chain load, non-cookie SetEnvIf, 128-rule rewrite eval,
    // target_policy, post-rewrite checks, and BTreeSet header_vary on repeated
    // cookied/member hits while keeping ACL/Geo, throttling, Cookie SetEnvIf,
    // and lscache::lookup (including private-tier isolation) live per request.
    let prefix_memo_mode = super::prefix_memo::mode();
    let prefix_memo_eligible = prefix_memo_mode != super::prefix_memo::Mode::Off
        && has_cookie
        && !post_oncore
        && !range_request
        && !has_cc_or_pragma
        && state.page_cache.is_some()
        && state.waf.is_none()
        && state.extensions.is_empty()
        && memo_inline_ok
        && !(has_conditional_or_auth && lscache::origin_preconditions(req.headers()));
    let prefix_memo_key = prefix_memo_eligible.then(|| super::prefix_memo::PrefixKey {
        state_ptr: std::ptr::from_ref(&**state) as usize,
        generation: state.generation,
        https: effective_https,
        trusted_proxy,
        host_src,
        listener,
        vhost_name,
        host: route_key.as_deref().unwrap_or("").as_bytes(),
        method: &method,
        raw_path: req.uri().path(),
        raw_query: req.uri().query().unwrap_or(""),
    });
    let prefix_probed = prefix_memo_key
        .as_ref()
        .and_then(|k| super::prefix_memo::probe(state, k, req.headers(), req_start));
    if prefix_memo_mode == super::prefix_memo::Mode::On
        && let Some(ref pm) = prefix_probed
    {
        let mtls_is_ok = mtls_ok(client_auth_requested, is_tls, tls);
        let client_ip = state.acl.resolve_client_ip_with_trust(
            peer_ip,
            trusted_proxy,
            req.headers(),
            state.server.use_ip_in_proxy_header,
            mtls_is_ok,
        );
        if !state
            .acl
            .check_client_after_peer(peer_ip, true, client_ip)
            .is_allowed()
            || !state.geo.allows(client_ip)
        {
            return bridge(state, FastBridge::Acl);
        }
        if !state.client_throttle.would_allow(client_ip) {
            return bridge(state, FastBridge::Throttle);
        }
        let mut env = Vec::with_capacity(
            usize::from(seen_ae) + usize::from(effective_https) + pm.non_cookie_env.len() + 2,
        );
        if seen_ae && let Ok(ae) = std::str::from_utf8(ae_bytes) {
            env.push(("HTTP_ACCEPT_ENCODING".to_string(), ae.to_string()));
        }
        let mut ctx = ReqCtx {
            server: state.server.clone(),
            vhost_name: vhost_name.to_owned(),
            vhost: Arc::clone(vhost_cfg),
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
        for (k, v) in pm.non_cookie_env.iter() {
            ctx.set_env(k.clone(), v.clone());
        }
        let header_vary = match super::prefix_memo::apply_cookie_env_and_vary(
            &mut ctx,
            &pm.chain,
            joined_cookie.as_deref(),
            pm.has_cookie_setenv,
            pm.non_cookie_header_vary.as_deref(),
        ) {
            Ok(v) => v,
            Err(_) => return bridge(state, FastBridge::SetEnv),
        };
        let req_host = lscache::request_host(req, &ctx);
        let host_foreign = !route_exact && !req_host.eq_ignore_ascii_case(&ctx.vhost_name);
        set_redirect_guard(&mut ctx, req.uri(), &req_host);
        let origin_vary = req
            .headers()
            .get(http::header::ORIGIN)
            .map(hj_core::header_value_lossy);
        let req_query = req.uri().query().unwrap_or("");
        let cc = lscache::CacheCtx {
            enabled: true,
            method: &method,
            host: &req_host,
            cookie: joined_cookie.as_deref(),
            identity: &pm.identity,
            req_path: &pm.orig_path,
            req_query,
            chain: &pm.chain,
            render_epoch: 0,
            has_range: false,
            host_foreign,
            vary_value: guest_cookie_vary.as_deref(),
            origin: origin_vary.as_deref(),
            ua_class: pm.ua_class.as_deref(),
            header_vary: header_vary.as_deref(),
            env_vary: pm.cache_vary_env,
        };
        let inm = (has_conditional_or_auth
            && req.headers().contains_key(http::header::IF_NONE_MATCH))
        .then_some(lscache::CachePrecondition {
            headers: req.headers(),
            response_chain: &pm.chain,
            response_rel: &pm.route_rel,
        });
        if let lscache::CacheOutcome::Hit(mut resp) =
            lscache::cache_lookup_fast_path_with_memo(state, &ctx, &cc, inm, None)
        {
            state
                .metrics
                .prefix_memo_hits
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            attach_directory_response_policy(
                &pm.chain,
                &pm.route_rel,
                None,
                &pm.orig_path,
                &mut resp,
            );
            stamp_bandwidth(
                &ctx,
                &pm.orig_path,
                state.serve_config.bandwidth_limit,
                &mut resp,
            );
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
                return bridge(state, FastBridge::Throttle);
            }
            state
                .telemetry
                .record_cache_hit(peer_ip.is_loopback(), &ctx.vhost_name);
            let is_public_hit = lscache::is_public_page_hit(&resp);
            let mut resp = record_fast_serve(state, &ctx, proto, req, req_start, resp);
            if proto == Proto::Http2
                && !state.request_id_header
                && method == http::Method::GET
                && is_public_hit
                && !resp.headers().contains_key(http::header::SET_COOKIE)
                && resp.status() == StatusCode::OK
                && matches!(resp.body(), Body::Empty | Body::Full(_))
                && resp.extensions().get::<hj_core::SharedHeaders>().is_none()
            {
                promote_page_hit_shared_headers(state.generation, &mut resp);
            }
            return Some(resp);
        }
    }
    // Pre-rewrite 1-second route/policy memo for bodyless GET/HEAD and small
    // preread POST PHP scripts: skips `.htaccess` chain cloning, `SetEnvIf`,
    // and 806-line rewrite regex evaluation on repeated hits to `memo.eligible`
    // script endpoints while keeping ACL/geo, client-IP throttling, and
    // `memo_script_get` page-cache presence checks live on every request.
    let script_route_memo_method_ok = (matches!(method, http::Method::GET | http::Method::HEAD)
        && hj_core::body::is_empty_incoming(req.body())
        && !req.headers().contains_key(http::header::CONTENT_LENGTH)
        && !req.headers().contains_key(http::header::TRANSFER_ENCODING))
        || (post_oncore && !req.headers().contains_key(http::header::TRANSFER_ENCODING));
    if lsapi_out.is_some()
        && script_route_memo_method_ok
        && !multi_cookie
        && !has_conditional_or_auth
        && memo_inline_ok
        && state.extensions.is_empty()
        && oncore_lsapi_enabled()
        && let Some(cookie_hash) = oncore_lsapi::cookie_fingerprint(req.headers())
    {
        let raw_path = req.uri().path();
        let raw_query = req.uri().query().unwrap_or("");
        let host_bytes = route_key.unwrap_or("").as_bytes();
        let state_ptr = std::ptr::from_ref(&**state) as usize;
        enum ScriptRouteProbe {
            Miss,
            AclBridge,
            Hit(Recycled<PreparedFastLsapi>),
        }
        let probe_for_query = |probe_query: &str, require_agnostic: bool| -> ScriptRouteProbe {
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
                probe_query,
                cookie_hash,
            );
            let slot_idx = (key_hash as usize) & (FAST_SCRIPT_ROUTE_SLOTS - 1);
            FAST_SCRIPT_ROUTE_MEMO.with(|cell| {
                let table = cell.borrow();
                let Some(entry) = table.get(slot_idx).and_then(Option::as_ref) else {
                    return ScriptRouteProbe::Miss;
                };
                if entry.state_ptr != state_ptr
                    || entry.generation != state.generation
                    || req_start >= entry.expires
                    || entry.key_hash != key_hash
                    || entry.cookie_hash != cookie_hash
                    || entry.https != effective_https
                    || (seen_ae && !entry.seen_ae)
                    || entry.trusted_proxy != trusted_proxy
                    || entry.host_src != host_src
                    || entry.method != method
                    || entry.listener.as_ref() != listener
                    || entry.vhost_name.as_ref() != vhost_name
                    || entry.host.as_ref() != host_bytes
                    || entry.raw_path.as_ref() != raw_path
                    || entry.raw_query.as_ref() != probe_query
                    || (require_agnostic && !entry.query_agnostic)
                    || !entry
                        .vary
                        .iter()
                        .all(|v| v.matches_headers_cookieless(req.headers(), &state.ua_classify))
                {
                    return ScriptRouteProbe::Miss;
                }
                if !entry.target.handler.is_admitted_fast() {
                    return ScriptRouteProbe::Miss;
                }
                if entry.has_cache_policy && method != http::Method::POST {
                    if !memo_script_get(
                        state,
                        vhost_name,
                        &entry.orig_path,
                        raw_query,
                        entry.member_cookie,
                    ) {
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
                let env_cap = usize::from(seen_ae)
                    + usize::from(effective_https)
                    + entry.extra_env.len()
                    + usize::from(entry.rewrote_query_passthrough);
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
                    forwarding_trusted: forwarding_trusted(
                        trusted_proxy,
                        client_auth_requested,
                        tls,
                    ),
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
                if entry.rewrote_query_passthrough {
                    ctx.set_env("QUERY_STRING", raw_query.to_owned());
                }
                let orig_path_override = (entry.has_orig_path_override
                    || entry.orig_path.as_ref() != raw_path)
                    .then(|| entry.orig_path.to_string());
                ScriptRouteProbe::Hit(Recycled::new(PreparedFastLsapi {
                    target: Arc::clone(&entry.target),
                    ctx,
                    proto,
                    req_start,
                    chain: Arc::clone(&entry.chain),
                    orig_path_override,
                    vhost_idx: entry.vhost_idx,
                    script: Arc::clone(&entry.script),
                    route_memo_until: None,
                    checked_route: prefix_out.is_some().then_some(route_kind),
                }))
            })
        };
        let probed = match probe_for_query(raw_query, false) {
            ScriptRouteProbe::Miss if !raw_query.is_empty() => probe_for_query("", true),
            other => other,
        };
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
        let class = match joined_cookie.as_deref() {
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
    let learned_script_get = !post_oncore
        && lsapi_out.is_some()
        && oncore_lsapi_enabled()
        && (is_script || looks_like_route(&orig_path))
        && memo_script_get(state, vhost_name, &orig_path, orig_query, member_cookie);
    let oncore_script = learned_script_get
        || (lsapi_out.is_some()
            && oncore_lsapi_enabled()
            && ((post_oncore && (is_script || looks_like_route(&orig_path)))
                || (is_script && !vhost_has_cache_policy(state, vhost_name, vhost_cfg))));
    // Probe once. A GET behind a cache policy needs full dispatch on a
    // definite miss unless the script memo allows inline LSAPI. A POST or
    // uncached script that can still execute here must keep that opportunity.
    let script_decline = if early_eligible && !post_oncore && is_script {
        early_cache_decline(state, vhost_name, &orig_path)
    } else {
        None
    };
    let route_hint = |slot: &mut Option<Recycled<crate::uring::bridge::PreparedPrefix>>,
                      why,
                      decoded| {
        if let Some(route) = super::early_route::EarlyRoute::capture(
            state, listener, proto, is_tls, req, why, route_key, vhost_name, vhost_cfg, route_kind,
        ) {
            *slot = Some(Recycled::new(crate::uring::bridge::PreparedPrefix::Route(
                route,
            )));
        } else if proto == Proto::Http2
            && let Some(path) = super::DecodedPath::capture(req.uri(), decoded)
        {
            *slot = Some(Recycled::new(
                crate::uring::bridge::PreparedPrefix::Decoded(path),
            ));
        }
    };
    if mode == early_bridge::Mode::Scripts
        && !oncore_script
        && let Some(why) = script_decline
    {
        if let Some(p) = prefix_out.as_deref_mut() {
            route_hint(p, why, orig_path_decoded);
        }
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
    let cookied_oncore_lsapi = lsapi_out.is_some() && oncore_lsapi_enabled();
    if has_cookie && !cookied_page_cache_active && !cookied_oncore_lsapi && is_script {
        return bridge(state, FastBridge::CookiedScript);
    }
    if has_cookie
        && !cookied_page_cache_active
        && !cookied_oncore_lsapi
        && looks_like_route(&orig_path)
        && matching_static_context_vhost(vhost_cfg, &orig_path).is_none()
        && !docroot_target_may_exist(state, &vhost_cfg.doc_root, &orig_path)
    {
        return bridge(state, FastBridge::CookiedNoTarget);
    }
    // Exact routes cannot be foreign. Defer both host allocation and the
    // request context until the request actually needs the on-core prefix.
    let req_host = (!route_exact)
        .then(|| lscache::request_host_from_head(req.headers(), req.uri(), vhost_name));
    let host_foreign = req_host
        .as_ref()
        .is_some_and(|h| !h.eq_ignore_ascii_case(vhost_name));
    let mut early_predicted = false;
    if matches!(mode, early_bridge::Mode::On | early_bridge::Mode::Shadow)
        && early_eligible
        && !oncore_script
    {
        // A literal script already probed the presence filter above.
        // A static miss is only a routing hint. The full dispatcher opens
        // a newly created file and still runs custom error documents.
        let decline = if host_foreign {
            Some(FastBridge::EarlyNoCache)
        } else if is_script {
            script_decline
        } else if looks_like_route(&orig_path) {
            early_cache_decline(state, vhost_name, &orig_path).filter(|_| {
                matching_static_context_vhost(vhost_cfg, &orig_path).is_none()
                    && !docroot_target_may_exist(state, &vhost_cfg.doc_root, &orig_path)
                    && !state.early_bridge.may_be_static_alias(
                        state.generation,
                        vhost_name,
                        &orig_path,
                    )
            })
        } else if !has_cookie
            && !range_request
            && method == http::Method::GET
            && state
                .early_bridge
                .recent_static_miss(state.generation, vhost_name, &orig_path)
        {
            early_cache_decline(state, vhost_name, &orig_path)
        } else {
            None
        };
        if let Some(why) = decline {
            if mode == early_bridge::Mode::On {
                if let Some(p) = prefix_out.as_deref_mut() {
                    route_hint(p, why, orig_path_decoded);
                }
                return bridge(state, why);
            }
            state.early_bridge.predict(why);
            early_predicted = true;
        }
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
    let req_host = req_host.unwrap_or_else(|| lscache::request_host(req, &ctx));

    // ---- SYNC PREFIX (shared by both branches): reproduce dispatch()'s pre-backend
    // state with the SAME helpers in the SAME order — per-dir `.htaccess` chain
    // (mtime-cached), REAL client IP, server env + SetEnvIf (`[E=no-cache]` included),
    // then the per-dir deny + accessDenyDir gates — so neither on-core branch can serve
    // content the tokio path would refuse. A deny declines (None) and dispatch() renders.
    let htaccess_enabled = ctx
        .vhost
        .overrides_enabled(ctx.vhost.rewrite.auto_load_htaccess);
    let mut orig_virtual_prefix = false;
    let (chain, mut policy_deadline) = if htaccess_enabled {
        let load_chain = || {
            state.rewrite_cache.load_shared_chain_at(
                &ctx.vhost.doc_root,
                &orig_path,
                ctx.vhost.access_file_name_or_default(),
                req_start,
            )
        };
        let virtual_first_seg = orig_path
            .strip_prefix('/')
            .and_then(|s| s.split_once('/'))
            .map(|(seg, _)| seg)
            .filter(|seg| {
                !seg.is_empty()
                    && !hj_rewrite::exceeds_chain_depth(&orig_path)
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
                    Some((entry.chain.clone(), entry.expires))
                } else {
                    None
                }
            });
            if let Some(hit) = cached {
                orig_virtual_prefix = true;
                hit
            } else {
                let (chain, deadline) = load_chain();
                if chain.files.len() <= 1 {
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
                                    chain: chain.clone(),
                                });
                            }
                        });
                    }
                    orig_virtual_prefix = true;
                }
                (chain, deadline)
            }
        } else {
            load_chain()
        }
    } else {
        (
            hj_rewrite::HtaccessChain::default(),
            req_start + std::time::Duration::from_secs(1),
        )
    };
    let chain_with_dirs = chain.with_dirs;
    let chain = chain.files;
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
    let res: Option<Response> = (|| async {
        let ae_needs_early = seen_ae
            && (!memo_chain_ok
                || chain.iter().any(|h| h.sets_per_request_env)
                || memo_inline.is_some_and(|r| r.sets_per_request_env()));
        let mut ae_env_seeded = false;
        let env_cap = if !chain.is_empty() {
            8
        } else {
            usize::from(ae_needs_early) + usize::from(ctx.is_tls)
        };
        if env_cap > 0 {
            ctx.env.reserve(env_cap);
        }
        if ae_needs_early && let Ok(ae) = std::str::from_utf8(ae_bytes) {
            ctx.set_env("HTTP_ACCEPT_ENCODING", ae.to_string());
            ae_env_seeded = true;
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
        if multi_ae && (!memo_chain_ok || !matches!(rw, RwResult::Unchanged { .. })) {
            return bridge(state, FastBridge::SpecialHeaders);
        }
        if range_request && !matches!(rw, RwResult::Unchanged { .. }) {
            return bridge(state, FastBridge::Range);
        }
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
                    && let Some(vary) =
                        memo_vary_set(state, &ctx, req, memo_inline, &chain_with_dirs)
                    && fast_memo::store_until(
                        &fast_memo::MemoKey {
                            generation: state.generation,
                            allow_page_responses,
                            allow_file_replay,
                            response_epoch: state.response_cache_epoch.as_deref(),
                            purge_epoch: memo_purge_epoch,
                            listener,
                            https: effective_https,
                            proto,
                            trusted_proxy,
                            vhost: &ctx.vhost_name,
                            host_src,
                            host: route_key.as_deref().unwrap_or("").as_bytes(),
                            path: req.uri().path(),
                            query: req.uri().query().unwrap_or(""),
                            ae: memo_ae,
                            has_cookie: false,
                            cookie_vary: "",
                        },
                        vary,
                        &resp,
                        req_start,
                        policy_deadline,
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
        let route_chain = if local_rewrite {
            rewrite_glue::governing_chain(
                &ctx.vhost.doc_root,
                &chain_with_dirs,
                &chain,
                &route_path,
            )
        } else {
            Cow::Borrowed(&*chain)
        };
        let route_query = rewritten_query.as_deref().unwrap_or(orig_query);
        let rewritten_query_changed = local_rewrite && route_query != orig_query;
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
        let page_cache_branch = !range_request
            && state.page_cache.is_some()
            && !post_oncore
            && script_decline.is_none()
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
            if seen_ae
                && !ae_env_seeded
                && let Ok(ae) = std::str::from_utf8(ae_bytes)
            {
                ctx.set_env("HTTP_ACCEPT_ENCODING", ae.to_string());
            }
            if let Some(prep) = prepare_fast_lsapi(
                state,
                ctx.clone(),
                req,
                proto,
                req_start,
                Arc::clone(&chain),
                &orig_path,
                orig_query,
                &route_path,
                route_query,
                &route_rel,
                &route_chain,
                host_foreign,
                proxy_rewrite,
                local_rewrite,
                rewrite_env_empty,
                orig_virtual_prefix.then_some((true, None)),
                None,
                Some(cached_script),
            ) {
                if !rewritten_query_changed {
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
                }
                *slot = Some(Recycled::new(prep));
                return None;
            }
            return bridge(state, FastBridge::Script);
        }
        let mut pre_split: Option<(PathBuf, String, String)> = None;
        if !page_cache_branch
            && let Some(why) = static_branch_bridge(
                state,
                &ctx,
                &route_chain,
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
            {
                if seen_ae
                    && !ae_env_seeded
                    && let Ok(ae) = std::str::from_utf8(ae_bytes)
                {
                    ctx.set_env("HTTP_ACCEPT_ENCODING", ae.to_string());
                }
                if let Some(prep) = prepare_fast_lsapi(
                    state,
                    ctx.clone(),
                    req,
                    proto,
                    req_start,
                    Arc::clone(&chain),
                    &orig_path,
                    orig_query,
                    &route_path,
                    route_query,
                    &route_rel,
                    &route_chain,
                    host_foreign,
                    proxy_rewrite,
                    local_rewrite,
                    rewrite_env_empty,
                    orig_virtual_prefix.then_some((true, None)),
                    pre_split,
                    None,
                ) {
                    if !rewritten_query_changed {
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
                    }
                    *slot = Some(Recycled::new(prep));
                    return None;
                }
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
        'page_hit: {
            if !page_cache_branch
                || (has_conditional_or_auth && lscache::origin_preconditions(req.headers()))
            {
                break 'page_hit;
            }
            set_redirect_guard(&mut ctx, req.uri(), &req_host);
            let rewritten = *route_path != *orig_path;
            // A rewritten target reached through a symlink has its own access chain,
            // which only the bridge decision judged: never memoize such a response.
            let mut rewritten_target_plain = !rewritten;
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
                    // Stored only for an unaliased target.
                    rewritten_target_plain = true;
                    true
                } else {
                    let bridges = fast_post_rewrite_bridges(
                        state,
                        &ctx,
                        &route_chain,
                        &route_path,
                        &route_rel,
                        ResourceRequest::new(req, route_query),
                        rewritten,
                        rewrite_env_empty,
                        target_policy.script.as_ref(),
                    );
                    if !bridges {
                        let lexical = ctx.vhost.doc_root.join(route_path.trim_start_matches('/'));
                        // A context with its own root maps the route elsewhere: the
                        // docroot path says nothing about the file served.
                        let unaliased = static_location_override(&ctx, &route_path).is_none()
                            && opened_target(state, &lexical)
                                .ok()
                                .is_some_and(|opened| opened == lexical);
                        rewritten_target_plain |= unaliased;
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
                    &route_chain,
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
            if (memo_store_ok || prefix_memo_key.is_some())
                && !rewritten_target_plain
                && static_location_override(&ctx, &route_path).is_none()
            {
                let index_files =
                    htaccess_index_files(&route_chain).unwrap_or(&ctx.vhost.index_files);
                rewritten_target_plain = rewritten_target_unaliased(
                    state,
                    &ctx.vhost_name,
                    &ctx.vhost.doc_root,
                    &route_path,
                    index_files,
                    req_start,
                );
            }
            let page_memo_ok = memo_store_ok && rewritten_target_plain;
            // The fast-path lookup records the hit it returns; an over-rate client must
            // not reach it, or its 429 would count as a cache hit (#838).
            if !state.client_throttle.would_allow(ctx.client_ip) {
                return bridge(state, FastBridge::Throttle);
            }
            // An ordinary asset still needs all routing and target checks above.
            // If no page for this path can be resident, skip only the uncounted
            // lookup and its key, identity and vary construction. Guest validation
            // covers every Cookie field. Keep the normal lookup for private or
            // unclassified cookies, a possible hit, or a disabled filter.
            if (!has_cookie || guest_cookie_vary.is_some())
                && !is_script
                && !local_rewrite
                && !proxy_rewrite
                && !looks_like_route(&orig_path)
                && matches!(mode, early_bridge::Mode::On | early_bridge::Mode::Scripts)
                && state.page_cache.as_ref().is_some_and(|store| {
                    !store.may_hold_path(lscache::vhost_id_hash(vhost_name), &orig_path)
                })
            {
                break 'page_hit;
            }
            let identity = cache_identity_buf(
                ctx.is_tls,
                &ctx.vhost_name,
                lscache::cache_alias_host(&ctx.vhost_name, &req_host, host_foreign),
                &orig_path,
            );
            let identity = identity.as_str();
            if seen_ae
                && !ae_env_seeded
                && let Ok(ae) = std::str::from_utf8(ae_bytes)
            {
                ctx.set_env("HTTP_ACCEPT_ENCODING", ae.to_string());
                ae_env_seeded = true;
            }
            let origin_vary = req
                .headers()
                .get(http::header::ORIGIN)
                .map(hj_core::header_value_lossy);
            let ua_class =
                rewrite_glue::page_cache_ua_class(state, &ctx, &chain_with_dirs, req.headers());
            let header_vary =
                rewrite_glue::page_cache_header_vary(state, &ctx, &chain_with_dirs, req.headers());
            if prefix_memo_mode == super::prefix_memo::Mode::Shadow
                && let Some(ref pm) = prefix_probed
                && !super::prefix_memo::shadow_matches(
                    pm,
                    &route_path,
                    &route_rel,
                    &identity,
                    ua_class.as_deref(),
                    header_vary.as_deref(),
                    joined_cookie.as_deref(),
                    cache_vary_env,
                )
            {
                state
                    .metrics
                    .prefix_memo_shadow_diff
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            let cc = lscache::CacheCtx {
                enabled: true,
                method: &method,
                host: &req_host,
                cookie: joined_cookie.as_deref(),
                identity: &identity,
                req_path: &orig_path,
                req_query: &orig_query,
                chain: &chain,
                // Only a store reads the render epoch, and this branch never stores.
                render_epoch: 0,
                // Range requests cannot enter the page-cache branch.
                has_range: false,
                host_foreign,
                // Cookieless requests know the public vary value is ""; cookied requests
                // with a precomputed `guest_cookie_vary` borrow it directly (private routes
                // ignore `vary_value` and key on `owner2`).
                vary_value: if has_cookie {
                    guest_cookie_vary.as_deref()
                } else {
                    Some("")
                },
                origin: origin_vary.as_deref(),
                ua_class: ua_class.as_deref(),
                header_vary: header_vary.as_deref(),
                env_vary: cache_vary_env,
            };
            let inm = (has_conditional_or_auth
                && req.headers().contains_key(http::header::IF_NONE_MATCH))
            .then_some(lscache::CachePrecondition {
                headers: req.headers(),
                response_chain: &chain,
                response_rel: &route_rel,
            });
            let memo_limit = (allow_page_responses
                && page_memo_ok
                && (!has_cookie || guest_cookie_vary.is_some()))
            .then(|| fast_memo::file_page_limit(proto, stream_peak));
            if let lscache::CacheOutcome::Hit(mut resp) =
                lscache::cache_lookup_fast_path_with_memo(state, &ctx, &cc, inm, memo_limit)
            {
                attach_directory_response_policy(&chain, &route_rel, None, &orig_path, &mut resp);
                stamp_bandwidth(
                    &ctx,
                    &orig_path,
                    state.serve_config.bandwidth_limit,
                    &mut resp,
                );
                // Same funnel as handle(): an Authorization request is never shared-cacheable (#414, #841).
                mark_auth_sensitive(
                    has_conditional_or_auth
                        && req.headers().contains_key(http::header::AUTHORIZATION),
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
                // Keep revalidation on the normal page-cache path for file hits.
                // Promoting their bytes speeds up full GETs, but synthesizing 304s
                // from that memo slows concurrent HTTP/3 revalidations.
                let inm_synth_ok = resp.status() == StatusCode::OK
                    && matches!(resp.body(), Body::Full(_))
                    && resp.headers().contains_key(http::header::ETAG)
                    && !chain
                        .iter()
                        .any(|h| h.response_headers_have_status_guards());
                let mut memo_candidate = allow_page_responses
                    && page_memo_ok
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
                    && lscache::public_response_memo(&resp).is_some();
                let file_page = matches!(resp.body(), Body::File(_));
                if memo_candidate && matches!(file_io, PageFiles::OnCore(..)) && file_page {
                    let allow_file_replay =
                        allow_file_replay || fast_memo::replay_small_plain_page(&resp);
                    Box::pin(fast_memo::serve_plain_page(
                        state,
                        allow_file_replay,
                        &mut resp,
                    ))
                    .await;
                    // A first read can be Full even for a file whose later
                    // replies need the HTTP/2 stream scheduler.
                    memo_candidate &= allow_file_replay;
                }
                if memo_candidate
                    && matches!(resp.body(), Body::Full(_))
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
                    && let Some(vary) =
                        memo_vary_set(state, &ctx, req, memo_inline, &chain_with_dirs)
                    && let Some(vary) = page_memo_vary(req, resp.headers(), vary)
                    && fast_memo::store_until_opts(
                        &fast_memo::MemoKey {
                            generation: state.generation,
                            allow_page_responses,
                            allow_file_replay,
                            response_epoch: state.response_cache_epoch.as_deref(),
                            purge_epoch: memo_purge_epoch,
                            listener,
                            https: effective_https,
                            proto,
                            trusted_proxy,
                            vhost: &ctx.vhost_name,
                            host_src,
                            host: route_key.as_deref().unwrap_or("").as_bytes(),
                            path: req.uri().path(),
                            query: req.uri().query().unwrap_or(""),
                            ae: memo_ae,
                            has_cookie,
                            cookie_vary: guest_cookie_vary.as_deref().unwrap_or(""),
                        },
                        vary,
                        &resp,
                        req_start,
                        policy_deadline,
                        fast_memo::ReplayOptions {
                            inm_synthesizable: inm_synth_ok,
                            promoted_file: file_page,
                            ..Default::default()
                        },
                    )
                {
                    state
                        .metrics
                        .fast_memo_stores
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
                if let Some(ref pm_key) = prefix_memo_key
                    && prefix_probed.is_none()
                    && memo_chain_ok
                    && rewrite_env_empty
                    && !rewritten_query_changed
                    // A hit skips the target's own access chain: only a target that has
                    // no address or environment rule of its own may be remembered.
                    && target_policy.memo_ok
                    && rewritten_target_plain
                    && hj_rewrite::chain_cookie_env_is_pure_suffix(&chain)
                    && let Some(full_vary) =
                        memo_vary_set(state, &ctx, req, memo_inline, &chain_with_dirs)
                {
                    let non_cookie_vary: Vec<_> = full_vary
                        .into_iter()
                        .filter(|v| {
                            !matches!(
                                v,
                                fast_memo::VaryItem::Header { name, .. }
                                    if *name == http::header::COOKIE
                            )
                        })
                        .collect();
                    let set_env_basename = set_env_scope_basename(state, &ctx, &orig_path, &chain);
                    if let Ok(non_cookie_env) = htaccess_apply::eval_non_cookie_set_env_scoped(
                        &ctx,
                        &chain,
                        req,
                        &orig_path,
                        orig_query,
                        set_env_basename.as_deref(),
                    ) {
                        let has_cookie_setenv = chain
                            .iter()
                            .any(|h| h.memo.vary_headers.iter().any(|n| n == "cookie"));
                        let hit = super::prefix_memo::PrefixMemoHit {
                            chain: Arc::clone(&chain),
                            orig_path: orig_path.as_ref().into(),
                            route_path: route_path.as_ref().into(),
                            route_rel: route_rel.as_ref().into(),
                            identity: identity.into(),
                            ua_class: ua_class.as_deref().map(Into::into),
                            non_cookie_env: non_cookie_env.into(),
                            non_cookie_header_vary: super::prefix_memo::strip_cookie_env_vary(
                                header_vary.as_deref(),
                            ),
                            has_cookie_setenv,
                            cache_vary_env,
                        };
                        if super::prefix_memo::store(
                            state,
                            pm_key,
                            non_cookie_vary,
                            hit,
                            req_start,
                            policy_deadline,
                        ) {
                            state
                                .metrics
                                .prefix_memo_stores
                                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        }
                    }
                }
                let is_public_hit = lscache::is_public_page_hit(&resp);
                let mut resp = record_fast_serve(state, &ctx, proto, req, req_start, resp);
                if proto == Proto::Http2
                    && !state.request_id_header
                    && method == http::Method::GET
                    && rewrite_env_empty
                    && is_public_hit
                    && !resp.headers().contains_key(http::header::SET_COOKIE)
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
            if seen_ae
                && !ae_env_seeded
                && let Ok(ae) = std::str::from_utf8(ae_bytes)
            {
                ctx.set_env("HTTP_ACCEPT_ENCODING", ae.to_string());
            }
            if let Some(prep) = prepare_fast_lsapi(
                state,
                ctx.clone(),
                req,
                proto,
                req_start,
                Arc::clone(&chain),
                &orig_path,
                orig_query,
                &route_path,
                route_query,
                &route_rel,
                &route_chain,
                host_foreign,
                proxy_rewrite,
                local_rewrite,
                rewrite_env_empty,
                Some((target_policy.memo_ok, target_policy.deadline)),
                None,
                Some(cached_script),
            ) {
                if !rewritten_query_changed {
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
                }
                *slot = Some(Recycled::new(prep));
                return None;
            }
            return bridge(state, FastBridge::Script);
        }
        let mut pre_split: Option<(PathBuf, String, String)> = None;
        if page_cache_branch
            && let Some(why) = static_branch_bridge(
                state,
                &ctx,
                &route_chain,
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
            {
                if seen_ae
                    && !ae_env_seeded
                    && let Ok(ae) = std::str::from_utf8(ae_bytes)
                {
                    ctx.set_env("HTTP_ACCEPT_ENCODING", ae.to_string());
                }
                if let Some(prep) = prepare_fast_lsapi(
                    state,
                    ctx.clone(),
                    req,
                    proto,
                    req_start,
                    Arc::clone(&chain),
                    &orig_path,
                    orig_query,
                    &route_path,
                    route_query,
                    &route_rel,
                    &route_chain,
                    host_foreign,
                    proxy_rewrite,
                    local_rewrite,
                    rewrite_env_empty,
                    Some((target_policy.memo_ok, target_policy.deadline)),
                    pre_split,
                    None,
                ) {
                    if !rewritten_query_changed {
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
                    }
                    *slot = Some(Recycled::new(prep));
                    return None;
                }
            }
            return bridge(state, why);
        }
        let standards_rewrite = local_rewrite
            && state
                .page_cache
                .as_ref()
                .is_some_and(|store| store.config().is_standards_vhost(&ctx.vhost_name));
        let rewritten_target = if local_rewrite {
            if is_websocket_upgrade(req.headers())
                || !state.extensions.is_empty()
                || (has_cookie && state.page_cache.is_some())
            {
                return bridge(state, FastBridge::Rewritten);
            }
            if standards_rewrite {
                // A resident/stale page and an uncached file both need dispatch.
                // Check only for a possible resident file here. The static handler
                // below still resolves the actual target and validates its version.
                let id = lscache::vhost_id_hash(&ctx.vhost_name);
                if method != http::Method::GET
                    || has_conditional_or_auth
                    || state
                        .page_cache
                        .as_ref()
                        .is_some_and(|store| store.may_hold_path(id, &orig_path))
                    || !state.static_cache.may_hold_static(
                        id,
                        &ctx.vhost.doc_root.join(route_path.trim_start_matches('/')),
                    )
                {
                    return bridge(state, FastBridge::Rewritten);
                }
                // Always reconsider response-side cache opt-ins on the next GET.
                memo_store_ok = false;
            }
            let policy = scoped_auth::target_policy(
                state,
                &ctx,
                ResourceRequest::new(req, route_query),
                &route_path,
                &route_chain,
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
        if range_request && static_filter {
            return bridge(state, FastBridge::Range);
        }
        if seen_ae
            && !ae_env_seeded
            && let Ok(ae) = std::str::from_utf8(ae_bytes)
        {
            ctx.set_env("HTTP_ACCEPT_ENCODING", ae.to_string());
        }
        let static_overrides = hj_static::StaticRequestOverrides {
            doc_root: static_location_override(&ctx, &route_path)
                .map(|(root, uri)| (root.as_path(), uri)),
            index_files: htaccess_index_files(&route_chain),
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
            let denied = resolved_static_target_denied(&ctx, &state.acl, &route_chain, &resp);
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
        // The static handler checks the selected file's validators before
        // it selects the byte slice. A matching validator needs no body.
        // Keep ignored ranges and failed If-Range on full dispatch.
        if range_request
            && !matches!(
                resp.status(),
                StatusCode::PARTIAL_CONTENT | StatusCode::NOT_MODIFIED
            )
        {
            return bridge(state, FastBridge::Range);
        }
        if !matches!(resp.status().as_u16(), 200 | 206 | 304) {
            if resp.status() == StatusCode::NOT_FOUND
                && matches!(mode, early_bridge::Mode::On | early_bridge::Mode::Shadow)
                && method == http::Method::GET
                && !has_cookie
                && !is_script
                && !local_rewrite
                && !proxy_rewrite
                && !looks_like_route(&orig_path)
                && matching_static_context_vhost(vhost_cfg, &orig_path).is_none()
            {
                state
                    .early_bridge
                    .remember_static_miss(state.generation, vhost_name, &orig_path);
            }
            return bridge(state, FastBridge::StaticStatus); // 404/403/416 → the ErrorDocument renders on tokio
        }
        if resolved_static_target_is_script(state, &ctx, &route_path, &route_chain, &resp) {
            // The shared static resolver selected the actual DirectoryIndex (or
            // direct/precompressed file). Bridge before buffering any bytes;
            // dispatch returns the fail-closed 503.
            return bridge(state, FastBridge::Script);
        }
        if let Some(extra) = &static_extra_headers {
            apply_static_context_headers(extra, &mut resp);
        }
        let index_basename = served_index_basename(&route_path, &resp);
        settle_static_preconditions(
            state,
            &ctx,
            req.headers(),
            &chain,
            &route_rel,
            index_basename.as_deref(),
            &orig_path,
            &mut resp,
        );
        if resp.status() == StatusCode::PRECONDITION_FAILED {
            return bridge(state, FastBridge::StaticStatus);
        }
        let served_precompressed_sibling = resp
            .extensions()
            .get::<hj_static::PrecompressedSiblingSelected>()
            .is_some();
        // Rewritten files reuse the bytes filled by full dispatch, and cold files
        // above 16 KiB bridge to Tokio so block-device reads never stall a pinned
        // monoio serving core. Warm hits still serve on-core via `CacheOnly`.
        let cold_large = matches!(resp.body(), Body::File(f) if f.len > 16 * 1024);
        let read_mode = if local_rewrite || range_request || cold_large {
            StaticReadMode::CacheOnly
        } else {
            StaticReadMode::Direct
        };
        // Skip the extra snapshot and response extension for identity requests.
        // This is only a retention hint. Final negotiation still runs below.
        let track_encodings = (state.compress.cf_send_zstd() && ctx.trusted_proxy)
            || (!ae_bytes.is_empty() && !ae_bytes.eq_ignore_ascii_case(b"identity"));
        let Some(mut resp) = buffer_static_file(
            state,
            lscache::vhost_id_hash(&ctx.vhost_name),
            resp,
            read_mode,
            track_encodings,
            range_connection,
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
        // Standards-mode opt-ins are evaluated after the directory rules have
        // run. An explicit Cache-Control or a login change still needs cache_store.
        if standards_rewrite
            && (resp.status() != StatusCode::OK
                || resp.headers().contains_key(http::header::CACHE_CONTROL)
                || resp.headers().contains_key(http::header::SET_COOKIE))
        {
            return bridge(state, FastBridge::Rewritten);
        }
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
        // Match the file forwarder's framing after directory header rules.
        if range_connection.is_some()
            && resp.status() == StatusCode::PARTIAL_CONTENT
            && let Body::Full(bytes) = resp.body()
        {
            let len = http::HeaderValue::from(bytes.len());
            resp.headers_mut().remove(http::header::TRANSFER_ENCODING);
            resp.headers_mut().insert(http::header::CONTENT_LENGTH, len);
        }
        stamp_bandwidth(
            &ctx,
            &orig_path,
            state.serve_config.bandwidth_limit,
            &mut resp,
        );
        let mut repeated = None;
        if resp.status() == StatusCode::OK && !resp.headers().contains_key(http::header::SET_COOKIE)
        {
            if memo_store_ok && !has_cookie {
                let inm_synth_ok = resp.headers().contains_key(http::header::ETAG)
                    && !chain
                        .iter()
                        .any(|h| h.response_headers_have_status_guards());
                if let Some(vary) = memo_vary_set(state, &ctx, req, memo_inline, &chain_with_dirs)
                    && let Some(installed) = fast_memo::install(
                        &fast_memo::MemoKey {
                            generation: state.generation,
                            allow_page_responses,
                            allow_file_replay,
                            response_epoch: state.response_cache_epoch.as_deref(),
                            purge_epoch: memo_purge_epoch,
                            listener,
                            https: effective_https,
                            proto,
                            trusted_proxy,
                            vhost: &ctx.vhost_name,
                            host_src,
                            host: route_key.as_deref().unwrap_or("").as_bytes(),
                            path: req.uri().path(),
                            query: req.uri().query().unwrap_or(""),
                            ae: memo_ae,
                            has_cookie: false,
                            cookie_vary: "",
                        },
                        vary,
                        &resp,
                        req_start,
                        policy_deadline,
                        fast_memo::ReplayOptions {
                            inm_synthesizable: inm_synth_ok,
                            precompressed_sibling: served_precompressed_sibling,
                            ..Default::default()
                        },
                    )
                {
                    repeated = installed.repeated;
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
        // The ordinary path has resolved this request, read its body and
        // applied its own response rules. Keep that body and all extensions.
        // Writers can share only the exact header list checked at install.
        let mut resp = record_fast_serve(state, &ctx, proto, req, req_start, resp);
        if let Some(fields) = repeated
            && use_shared_headers
            && !state.request_id_header
            && resp.extensions().get::<hj_core::SharedHeaders>().is_none()
        {
            let _ = std::mem::take(resp.headers_mut());
            resp.extensions_mut().insert(fields);
        }
        Some(resp)
    })()
    .await;
    if multi_ae && res.is_some() {
        state
            .telemetry
            .split_encodings(proto)
            .on_core
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }
    if res.is_none()
        && let Some(slot) = prefix_out
    {
        *slot = Some(Recycled::new(
            crate::uring::bridge::PreparedPrefix::Checked(crate::uring::bridge::CheckedPrefix {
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
            }),
        ));
    }
    res
}

pub(super) fn early_cache_decline(
    state: &ServerState,
    vhost_name: &str,
    orig_path: &str,
) -> Option<FastBridge> {
    match state.page_cache.as_ref() {
        None => Some(FastBridge::EarlyNoCache),
        Some(store) if !store.may_hold_path(lscache::vhost_id_hash(vhost_name), orig_path) => {
            Some(FastBridge::EarlyCacheAbsent)
        }
        Some(_) => None,
    }
}

const TARGET_PLAIN_SLOTS: usize = 256;

#[derive(Clone, Copy)]
struct TargetPlainEntry {
    state_ptr: usize,
    generation: u64,
    expires: std::time::Instant,
    hash_a: u64,
    hash_b: u64,
    vhost_len: u32,
    route_len: u32,
    plain: bool,
}

thread_local! {
    static TARGET_PLAIN: std::cell::RefCell<[Option<TargetPlainEntry>; TARGET_PLAIN_SLOTS]> =
        const { std::cell::RefCell::new([const { None }; TARGET_PLAIN_SLOTS]) };
}

#[inline]
fn target_plain_hashes(vhost: &str, route: &str, index_files: &[String]) -> (u64, u64) {
    use std::hash::{Hash, Hasher};
    let mut ha = rustc_hash::FxHasher::default();
    vhost.hash(&mut ha);
    0xffu8.hash(&mut ha);
    route.hash(&mut ha);
    0xfeu8.hash(&mut ha);
    index_files.hash(&mut ha);
    let mut hb = rustc_hash::FxHasher::default();
    route.hash(&mut hb);
    0xa5u8.hash(&mut hb);
    vhost.hash(&mut hb);
    0x5au8.hash(&mut hb);
    index_files.hash(&mut hb);
    (ha.finish(), hb.finish())
}

/// Whether a rewritten route's target (a regular file, a directory whose
/// `DirectoryIndex` resolves to a non-symlink regular file, or the script in
/// front of PATH_INFO) is reached without a symlink below the docroot, so its
/// access rules are the request chain's. Cached per thread for one second, like
/// the chain revalidation.
pub(super) fn rewritten_target_unaliased(
    state: &ServerState,
    vhost: &str,
    doc_root: &std::path::Path,
    route: &str,
    index_files: &[String],
    now: std::time::Instant,
) -> bool {
    let state_ptr = std::ptr::from_ref(state) as usize;
    let (hash_a, hash_b) = target_plain_hashes(vhost, route, index_files);
    let vhost_len = vhost.len() as u32;
    let route_len = route.len() as u32;
    let slot = (hash_a as usize) & (TARGET_PLAIN_SLOTS - 1);
    let cached = TARGET_PLAIN.with(|cell| {
        let table = cell.borrow();
        let entry = table.get(slot).and_then(Option::as_ref)?;
        (entry.state_ptr == state_ptr
            && entry.generation == state.generation
            && now < entry.expires
            && entry.hash_a == hash_a
            && entry.hash_b == hash_b
            && entry.vhost_len == vhost_len
            && entry.route_len == route_len)
            .then_some(entry.plain)
    });
    if let Some(plain) = cached {
        return plain;
    }
    // Fail closed: walk the components below the docroot without following links.
    // A symlink anywhere aliases the target; a regular file (alone, or in front of
    // PATH_INFO) is the request chain's own; a directory is judged plain only when
    // its first existing `DirectoryIndex` candidate is a non-symlink regular file.
    let mut plain = false;
    let mut ended_on_dir = true;
    let mut cur = doc_root.to_path_buf();
    for component in route.split('/').filter(|c| !c.is_empty()) {
        cur.push(component);
        match std::fs::symlink_metadata(&cur) {
            Ok(meta) if meta.file_type().is_symlink() => {
                ended_on_dir = false;
                break;
            }
            Ok(meta) if meta.is_file() => {
                plain = true;
                ended_on_dir = false;
                break;
            }
            Ok(meta) if meta.is_dir() => continue,
            _ => {
                ended_on_dir = false;
                break;
            }
        }
    }
    if !plain && ended_on_dir {
        for idx_name in index_files {
            if !hj_static::safe_index_name(idx_name) {
                continue; // never served
            }
            match std::fs::symlink_metadata(cur.join(idx_name)) {
                // A file in a subdirectory has that directory's access rules too.
                Ok(meta) => {
                    plain = meta.is_file() && !idx_name.contains('/');
                    break;
                }
                Err(_) => continue,
            }
        }
    }
    TARGET_PLAIN.with(|cell| {
        if let Some(entry_slot) = cell.borrow_mut().get_mut(slot) {
            *entry_slot = Some(TargetPlainEntry {
                state_ptr,
                generation: state.generation,
                expires: now + std::time::Duration::from_secs(1),
                hash_a,
                hash_b,
                vhost_len,
                route_len,
                plain,
            });
        }
    });
    plain
}
