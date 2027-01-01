use super::*;

// Regression (#239): the xf-capsule vhost allowlist is CLOSED by default — an
// empty list must disable the capsule tier everywhere, not enable it on all
// vhosts (the old fail-open default).
#[tokio::test]
async fn capsule_vhost_allowlist_is_closed_by_default() {
    let mk_state = |vhosts: std::collections::HashSet<String>| {
        let server = Arc::new(hj_core::config::ServerConfig::default());
        ServerState::new(
            server,
            None,
            None,
            None,
            Arc::new(hj_compress::PageDictRegistry::empty()),
            1,
            {
                let mut xf = crate::state::XfCapsuleConfig::disabled();
                xf.enabled = true;
                xf.vhosts = vhosts;
                xf
            },
            None,
            false,
            None,
            false,
            crate::state::RewriteTuning::default(),
        )
        .unwrap()
    };
    let server2 = Arc::new(hj_core::config::ServerConfig::default());
    let vhost = Arc::new(hj_core::config::VHostConfig {
        cache_policy: Some(hj_core::config::VhostCachePolicy {
            enable_cache: true,
            enable_public: true,
            enable_private: false,
        }),
        ..Default::default()
    });
    let loopback = std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
    let ctx = ReqCtx {
        vhost_name: "forum.example".into(),
        vhost,
        peer_ip: loopback,
        client_ip: loopback,
        is_tls: true,
        protocol: hj_core::Proto::Http2,
        trusted_proxy: false,
        forwarding_trusted: false,
        env: Vec::new(),
        local_addr: "127.0.0.1:443".parse().unwrap(),
        peer_port: 12345,
        peer_unix: false,
        request_time: std::time::SystemTime::UNIX_EPOCH,
        request_id: Default::default(),
        tls: None,
        redirect_guard: None,
        server: server2,
    };
    assert!(!capsule_vhost_allowed(&mk_state(Default::default()), &ctx));
    let mut listed = std::collections::HashSet::new();
    listed.insert("forum.example".to_string());
    assert!(capsule_vhost_allowed(&mk_state(listed), &ctx));
}

// Regression (F15): the capsule safe-GET classifier must match an UNSAFE_PREFIXES entry at
// a route boundary, not only on a trailing `/`. The old `{prefix}/`-only test let hyphen/dot
// siblings (`/admin-home`, `/account.json`) be classified safe. The new boundary check is a
// strict superset, so real capsuled public pages stay safe while siblings of an unsafe
// prefix are excluded.
#[test]
fn capsule_safe_get_prefix_boundary() {
    // Real public pages the capsule serves — must remain SAFE.
    for p in [
        "/",
        "/threads/example.1/",
        "/forums/general.5/",
        "/whats-new/",
        "/help/",
        "/tags/windows/",
        "/members/jane.42/",
        "/index.php",
    ] {
        assert!(capsule_safe_get_candidate(p, ""), "should be safe: {p}");
    }
    // Exact + slash-boundary unsafe routes — unchanged behavior.
    for p in [
        "/admin",
        "/admin/",
        "/account/upgrades",
        "/misc/contact",
        "/login/",
    ] {
        assert!(!capsule_safe_get_candidate(p, ""), "should be unsafe: {p}");
    }
    // Hyphen/dot/query siblings of an unsafe prefix — newly caught by the boundary check.
    for p in [
        "/admin-home",
        "/login-page",
        "/account-x",
        "/api.json",
        "/reports-archive",
        "/misc-tools",
    ] {
        assert!(
            !capsule_safe_get_candidate(p, ""),
            "sibling should be unsafe: {p}"
        );
    }
    // A longer DISTINCT route that merely begins with the same letters must NOT be
    // over-matched (the next byte is alphanumeric, so it is a different token).
    assert!(
        capsule_safe_get_candidate("/admins", ""),
        "/admins is a distinct route"
    );
    assert!(
        capsule_safe_get_candidate("/apidocs", ""),
        "/apidocs is a distinct route"
    );
}

#[test]
fn dict_saturation_warning_is_rate_limited_per_vhost() {
    let last = std::sync::atomic::AtomicU64::new(0);
    assert!(rate_limit_dict_saturation_warning(&last, 1_000));
    assert!(!rate_limit_dict_saturation_warning(&last, 1_059));
    assert!(rate_limit_dict_saturation_warning(&last, 1_060));
}

#[test]
fn capsule_control_requires_public_shell_and_parses_ttl() {
    assert!(parse_capsule_control(&hdrs(&[]), 600).is_none());
    assert!(parse_capsule_control(&hdrs(&[("x-wf-capsule", "hit")]), 600).is_none());
    assert!(
        parse_capsule_control(&hdrs(&[("x-wf-capsule", "public-shell, max-age=42")]), 600)
            .is_none()
    );
    let c = parse_capsule_control(
        &hdrs(&[(
            "x-wf-capsule",
            "public-shell, hydrate=account-nav-v1, max-age=42",
        )]),
        600,
    )
    .unwrap();
    assert_eq!(c.ttl_secs, 42);
    let c = parse_capsule_control(
        &hdrs(&[("x-wf-capsule", "hydrate=account-nav-v1, public-shell")]),
        600,
    )
    .unwrap();
    assert_eq!(c.ttl_secs, 600);
}

#[test]
fn capsule_control_headers_are_not_replayed_from_store() {
    let h = hdrs(&[
        ("content-type", "text/html"),
        ("content-length", "12"),
        ("set-cookie", "xf_session=abc"),
        ("x-wf-capsule", "public-shell, max-age=60"),
        ("x-wf-capsule-tags", "public, T1"),
        ("x-litespeed-cache-control", "public,max-age=60"),
    ]);
    let stored = stored_headers_from(&h);
    assert!(stored.iter().any(|(k, _)| k == CONTENT_TYPE));
    assert!(!stored.iter().any(|(k, _)| k == CONTENT_LENGTH));
    assert!(!stored.iter().any(|(k, _)| k == SET_COOKIE));
    assert!(!stored.iter().any(|(k, _)| k.as_str() == HDR_XF_CAPSULE));
    assert!(
        !stored
            .iter()
            .any(|(k, _)| k.as_str() == HDR_XF_CAPSULE_TAGS)
    );
    assert!(!stored.iter().any(|(k, _)| k.as_str() == HDR_CACHE_CONTROL));
}

#[test]
fn capsule_tags_merge_litespeed_and_capsule_tags() {
    let base: Vec<Arc<str>> = vec![Arc::from("public"), Arc::from("T1")];
    let tags = capsule_tags(&hdrs(&[("x-wf-capsule-tags", "T1, F2")]), &base);
    let tags: Vec<&str> = tags.iter().map(|t| t.as_ref()).collect();
    assert_eq!(
        tags,
        vec!["public", "T1", "F2", "xf_capsule", "xf_capsule_shell"]
    );
}

#[test]
fn capsule_reserved_path_guard() {
    // (#95) Any path under the synthetic capsule prefix is refused on the public path so its
    // key can never collide with a dedicated capsule entry's slot. A normal page is unaffected.
    assert!(is_capsule_reserved_path(CAPSULE_KEY_PREFIX));
    assert!(is_capsule_reserved_path(&format!(
        "{CAPSULE_KEY_PREFIX}/threads/1"
    )));
    assert!(!is_capsule_reserved_path("/threads/1"));
    assert!(!is_capsule_reserved_path("/"));
    // The prefix is distinctive enough that no real forum path collides with it.
    assert!(!is_capsule_reserved_path("/account-nav-v1"));
}

#[test]
fn variant_gate_ignores_dict_compressed_stored_len() {
    let mut entry = CachedResponse {
        status: 200,
        identity: "id".into(),
        headers: Vec::new(),
        prebuilt_headers: None,
        body: PageBody::InMem(Bytes::from_static(b"tiny")),
        variants: Vec::new(),
        variants_filled: false,
        dict_gen: 0,
        tags: Vec::new(),
        vary_cookie_name: String::new(),
        vary_value: String::new(),
        scope: PageScope::Public,
        stored_at: Instant::now(),
        ttl: Duration::from_secs(60),
        swr: Duration::ZERO,
        sie: Duration::ZERO,
    };
    assert_eq!(variant_eligibility_len(&entry), 4);
    entry.dict_gen = 42;
    assert_eq!(variant_eligibility_len(&entry), usize::MAX);
}

#[tokio::test]
async fn capsule_vhost_keeps_only_index_php_off_the_script_memo() {
    let mut cfg = capsule_member_config();
    cfg.vhosts = std::collections::HashSet::from(["forum.example".to_string()]);
    let (state, _ctx, _store) = cache_test_ctx_with_capsule(cfg);
    assert!(capsule_script_path(&state, "forum.example", "/index.php"));
    assert!(capsule_script_path(&state, "Forum.Example", "/index.php"));
    assert!(!capsule_script_path(&state, "forum.example", "/proxy.php"));
    assert!(!capsule_script_path(&state, "other.example", "/index.php"));
}

/// #985: a dedicated capsule shell is stored without the admission gate, so its validator
/// is still hashed eagerly; the fill carries it although the public mirror was rejected.
#[tokio::test]
async fn dedicated_capsule_store_keeps_its_eager_validator() {
    let mut capsule = capsule_member_config();
    capsule.dedicated_store = true;
    let (state, ctx, store) = cache_test_ctx_with_capsule(capsule);
    let method = Method::GET;
    let identity = "https\nforum.example\n/threads/eager.1/";
    let cc = page_cc(&method, "/threads/eager.1/", identity, store.purge_epoch());
    let before = stored_etag_hashes();
    let mut resp = opted_in_page(b"<p>shell</p>");
    resp.headers_mut().insert(
        HDR_XF_CAPSULE,
        HeaderValue::from_static("public-shell, hydrate=account-nav-v1, max-age=60"),
    );
    let fill = cache_store(&state, &ctx, &cc, resp).await;
    assert_eq!(stored_etag_hashes(), before + 1);
    assert_eq!(
        state
            .metrics
            .xf_capsule_dedicated_stores
            .load(std::sync::atomic::Ordering::Relaxed),
        1
    );
    assert_eq!(store.entry_count(), 1, "only the dedicated shell is stored");
    assert_eq!(
        fill.headers().get(ETAG).unwrap(),
        hit::weak_etag(b"<p>shell</p>").as_str()
    );
}

#[test]
fn capsule_refresh_cookie_preserves_empty_and_duplicate_vary_key_pairs() {
    let mut cfg = hj_pagecache::StoreConfig::default();
    cfg.vary_cookies = vec![
        "xf_style_id".into(),
        "xf_language_id".into(),
        "xf_user".into(),
        "xf_session".into(),
    ];
    cfg.private_user_cookie = "xf_user".into();
    cfg.private_session_cookie = "xf_session".into();
    let store = hj_pagecache::PageStore::new(cfg);
    let original = "XF_STYLE_ID=; xf_style_id=4; xf_language_id=2; \
                    xf_user=secret; xf_session=session; unrelated=x";
    let rebuilt = capsule_public_refresh_cookie(Some(&HeaderValue::from_static(original)), &store)
        .expect("public vary pairs remain");
    assert_eq!(rebuilt, "xf_style_id=4; xf_language_id=2");

    let public_vary: Vec<String> = vec!["xf_style_id".into(), "xf_language_id".into()];
    let before = hj_pagecache::compute_vary_value(Some(original), &public_vary);
    let after = hj_pagecache::compute_vary_value(rebuilt.to_str().ok(), &public_vary);
    assert_eq!(
        after, before,
        "rebuilt Cookie must target the exact stale key"
    );
}

#[test]
fn capsule_refresh_cookie_survives_a_non_ascii_crumb() {
    let mut cfg = hj_pagecache::StoreConfig::default();
    cfg.vary_cookies = vec!["xf_style_id".into(), "xf_user".into()];
    cfg.private_user_cookie = "xf_user".into();
    let store = hj_pagecache::PageStore::new(cfg);
    let original =
        HeaderValue::from_bytes(b"consent=caf\xc3\xa9; xf_style_id=4; xf_user=secret; raw=\xff")
            .unwrap();
    assert!(
        original.to_str().is_err(),
        "the header is not visible ASCII"
    );

    let rebuilt = capsule_public_refresh_cookie(Some(&original), &store)
        .expect("the public vary pair survives a non-ASCII neighbour");
    assert_eq!(rebuilt, "xf_style_id=4");

    let public_vary: Vec<String> = vec!["xf_style_id".into()];
    let lossy = hj_core::header_value_lossy(&original);
    assert_eq!(
        hj_pagecache::compute_vary_value(rebuilt.to_str().ok(), &public_vary),
        hj_pagecache::compute_vary_value(Some(&lossy), &public_vary),
        "rebuilt Cookie must target the exact stale key"
    );
}

/// Fixture for the `--page-cache-shared-paths` routing tests: private tier ON,
/// vhost allows private + public, shared paths parsed from `spec` at `canary`%.
fn shared_paths_ctx(
    spec: &str,
    canary: u8,
) -> (Arc<ServerState>, ReqCtx, Arc<hj_pagecache::PageStore>) {
    let mut cfg = hj_pagecache::StoreConfig::default();
    cfg.private_enabled = true;
    cfg.private_user_cookie = "xf_user".into();
    cfg.private_session_cookie = "xf_session".into();
    cfg.shared_public_paths = hj_pagecache::parse_shared_paths(spec).unwrap();
    cfg.shared_paths_canary_percent = canary;
    let store = Arc::new(hj_pagecache::PageStore::new(cfg));
    let mut server = hj_core::config::ServerConfig::default();
    server.server_root = std::env::temp_dir().join(format!(
        "httpjet_sharedpaths_test_{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let server = Arc::new(server);
    let vhost = Arc::new(hj_core::config::VHostConfig {
        cache_policy: Some(hj_core::config::VhostCachePolicy {
            enable_cache: true,
            enable_public: true,
            enable_private: true,
        }),
        ..Default::default()
    });
    let state = ServerState::new(
        server.clone(),
        None,
        None,
        Some(store.clone()),
        Arc::new(hj_compress::PageDictRegistry::empty()),
        1,
        crate::state::XfCapsuleConfig::disabled(),
        None,
        false,
        None,
        false,
        crate::state::RewriteTuning::default(),
    )
    .unwrap();
    let loopback = std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
    let ctx = ReqCtx {
        server,
        vhost_name: "forum.example".into(),
        vhost,
        peer_ip: loopback,
        client_ip: loopback,
        is_tls: true,
        protocol: hj_core::Proto::Http2,
        trusted_proxy: false,
        forwarding_trusted: false,
        env: Vec::new(),
        local_addr: "127.0.0.1:443".parse().unwrap(),
        peer_port: 12345,
        peer_unix: false,
        request_time: std::time::SystemTime::UNIX_EPOCH,
        request_id: Default::default(),
        tls: None,
        redirect_guard: None,
    };
    (state, ctx, store)
}

fn shared_paths_route(
    state: &ServerState,
    ctx: &ReqCtx,
    store: &hj_pagecache::PageStore,
    cookie: Option<&'static str>,
    path: &'static str,
    query: &'static str,
    count: bool,
) -> PrivateRoute {
    let method = Method::GET;
    let chain: Vec<Arc<Htaccess>> = Vec::new();
    let cc = CacheCtx {
        enabled: true,
        method: &method,
        host: "forum.example",
        cookie,
        identity: "https\nforum.example\ntest",
        req_path: path,
        req_query: query,
        chain: &chain,
        render_epoch: 0,
        has_range: false,
        host_foreign: false,
        origin: None,
        ua_class: None,
        header_vary: None,
        env_vary: false,
        vary_value: None,
    };
    private_route(state, ctx, store, &cc, count)
}

const MEMBER: Option<&str> = Some("xf_user=1%2Ctok; xf_session=sessAAAAAAAA");
const SHARED_SPEC: &str = "proxy.php?image,/wf-unfurl/image";

#[tokio::test]
async fn shared_path_member_routes_public_and_counts() {
    let (state, ctx, store) = shared_paths_ctx(SHARED_SPEC, 100);
    // Matching exact-with-param and prefix forms both route PUBLIC for a member.
    for (p, q) in [
        ("/proxy.php", "image=https%3A%2F%2Fx&hash=abc"),
        ("/wf-unfurl/image/abc.webp", ""),
    ] {
        assert!(
            matches!(
                shared_paths_route(&state, &ctx, &store, MEMBER, p, q, true),
                PrivateRoute::Public
            ),
            "{p}?{q} must route public"
        );
    }
    assert_eq!(
        state
            .metrics
            .page_cache_shared_path_public_routes
            .load(std::sync::atomic::Ordering::Relaxed),
        2
    );
    // The store-side re-derivation (count=false) must not double-count.
    let _ = shared_paths_route(&state, &ctx, &store, MEMBER, "/proxy.php", "image=x", false);
    assert_eq!(
        state
            .metrics
            .page_cache_shared_path_public_routes
            .load(std::sync::atomic::Ordering::Relaxed),
        2
    );
}

/// (2026-10-04) A session-only login (`xf_session` without the `xf_user` remember cookie)
/// is a member too. Routing it PUBLIC served the cached GUEST page with `public,
/// max-age=604800` to a logged-in visitor; now either logged-in marker leaves the public
/// tier. Guests (no marker, or an empty session value) still route public, and the
/// visitor-invariant shared paths stay public for everyone.
#[tokio::test]
async fn session_only_cookie_never_routes_public() {
    let (state, ctx, store) = shared_paths_ctx(SHARED_SPEC, 100);
    let session_only = Some("xf_csrf=abc; xf_session=sessOnlyAAAA");
    assert!(
        !matches!(
            shared_paths_route(
                &state,
                &ctx,
                &store,
                session_only,
                "/threads/x.1/",
                "",
                true
            ),
            PrivateRoute::Public
        ),
        "a session-only login must never read or store the public tier"
    );
    assert!(matches!(
        shared_paths_route(
            &state,
            &ctx,
            &store,
            Some("xf_csrf=abc"),
            "/threads/x.1/",
            "",
            true
        ),
        PrivateRoute::Public
    ));
    assert!(matches!(
        shared_paths_route(
            &state,
            &ctx,
            &store,
            Some("xf_session="),
            "/threads/x.1/",
            "",
            true
        ),
        PrivateRoute::Public
    ));
    assert!(matches!(
        shared_paths_route(
            &state,
            &ctx,
            &store,
            session_only,
            "/wf-unfurl/image/abc.webp",
            "",
            true
        ),
        PrivateRoute::Public
    ));
}

#[tokio::test]
async fn shared_path_non_matching_member_stays_private() {
    let (state, ctx, store) = shared_paths_ctx(SHARED_SPEC, 100);
    // A page URL, the link-proxy form (no image=), and a prefix near-miss all
    // keep the private-tier routing.
    for (p, q) in [
        ("/help/", ""),
        ("/proxy.php", "link=https%3A%2F%2Fx&hash=abc"),
        ("/wf-unfurl", ""),
    ] {
        assert!(
            matches!(
                shared_paths_route(&state, &ctx, &store, MEMBER, p, q, true),
                PrivateRoute::Private { .. }
            ),
            "{p}?{q} must stay private"
        );
    }
    assert_eq!(
        state
            .metrics
            .page_cache_shared_path_public_routes
            .load(std::sync::atomic::Ordering::Relaxed),
        0
    );
}

#[tokio::test]
async fn shared_path_canary_zero_stays_private_and_counts_skip() {
    let (state, ctx, store) = shared_paths_ctx(SHARED_SPEC, 0);
    assert!(matches!(
        shared_paths_route(
            &state,
            &ctx,
            &store,
            MEMBER,
            "/proxy.php",
            "image=x&hash=y",
            true
        ),
        PrivateRoute::Private { .. }
    ));
    assert_eq!(
        state
            .metrics
            .page_cache_shared_path_canary_skipped
            .load(std::sync::atomic::Ordering::Relaxed),
        1
    );
    assert_eq!(
        state
            .metrics
            .page_cache_shared_path_public_routes
            .load(std::sync::atomic::Ordering::Relaxed),
        0
    );
}

#[tokio::test]
async fn shared_path_empty_spec_is_inert() {
    let (state, ctx, store) = shared_paths_ctx("", 100);
    assert!(matches!(
        shared_paths_route(
            &state,
            &ctx,
            &store,
            MEMBER,
            "/proxy.php",
            "image=x&hash=y",
            true
        ),
        PrivateRoute::Private { .. }
    ));
}

#[tokio::test]
async fn shared_path_guest_and_sessionless_member_route_as_expected() {
    let (state, ctx, store) = shared_paths_ctx(SHARED_SPEC, 100);
    // Guests are public regardless of the allowlist (unchanged behavior).
    assert!(matches!(
        shared_paths_route(&state, &ctx, &store, None, "/help/", "", true),
        PrivateRoute::Public
    ));
    // A member WITHOUT a session cookie is unkeyable for the private tier
    // (Bypass today) — but an allowlisted visitor-invariant endpoint may
    // still route public, while a page keeps the Bypass.
    let userless = Some("xf_user=1%2Ctok");
    assert!(matches!(
        shared_paths_route(
            &state,
            &ctx,
            &store,
            userless,
            "/proxy.php",
            "image=x",
            true
        ),
        PrivateRoute::Public
    ));
    assert!(matches!(
        shared_paths_route(&state, &ctx, &store, userless, "/help/", "", true),
        PrivateRoute::Bypass
    ));
}

/// A store must dict-compress on the STORE itself, with no cache hit ever occurring. Hit-gating
/// this left the never-hit tail — which is most of what fills the capacity-bound file tier —
/// stored as full-size identity, so those bodies evicted entries that would otherwise have
/// survived.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn store_dict_compresses_without_any_hit() {
    let (state, ctx, store) = cache_test_ctx_with_dict();
    let method = Method::GET;
    let chain: Vec<Arc<Htaccess>> = Vec::new();
    let identity = "https\nforum.example\n/threads/dict.1/";
    let cc = CacheCtx {
        enabled: true,
        method: &method,
        host: "forum.example",
        cookie: None,
        identity,
        req_path: "/threads/dict.1/",
        req_query: "",
        chain: &chain,
        render_epoch: store.purge_epoch(),
        has_range: false,
        host_foreign: false,
        origin: None,
        ua_class: None,
        header_vary: None,
        env_vary: false,
        vary_value: None,
    };
    let key = build_cache_key(&ctx, &cc, &store, &PrivateRoute::Public);
    // Clear the W-TinyLFU bar the way a real second sighting would, so the entry is admitted.
    state.page_cache_admission.record(hash_key(&key));

    // A body the dictionary can actually shrink past the 12.5% savings gate.
    let body = DICT_CORPUS.repeat(8);
    let resp = http::Response::builder()
        .status(200)
        .header(CONTENT_TYPE, "text/html; charset=utf-8")
        .header(HDR_CACHE_CONTROL, "public,max-age=600")
        .body(Body::Full(Bytes::from(body.clone())))
        .unwrap();
    let _ = cache_store(&state, &ctx, &cc, resp).await;

    // The compression runs on the bounded background pool, so poll for it. NOTHING here ever
    // performs a lookup — the entry must shrink on the strength of the store alone.
    let mut compressed = None;
    for _ in 0..200 {
        if let hj_pagecache::EntryState::Fresh(e) =
            store.get_entry_uncounted(&key, identity, std::time::Instant::now())
            && e.dict_gen != 0
        {
            compressed = Some(e);
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let entry = compressed.expect("a stored entry must be dict-compressed without any hit");
    assert!(
        entry.body.len() < body.len(),
        "the stored body must be smaller than the identity it replaced ({} vs {})",
        entry.body.len(),
        body.len()
    );
    // Still losslessly serveable: the stored form decodes back to the exact identity bytes.
    let dict = state
        .page_cache_dicts
        .by_generation(entry.dict_gen)
        .expect("the entry's dict_gen must resolve to a loaded dictionary");
    let stored = store.body_bytes_cold(&entry).expect("stored body");
    assert_eq!(
        dict.decode(stored.as_ref(), hj_compress::MAX_DECODE as usize)
            .expect("stored body must decode"),
        body,
        "dict-compressed storage must round-trip to the identity body"
    );
}

/// (--page-cache-egress-at-rest-vhosts) A stored miss keeps the zstd encode it is served
/// with: one encode, written once, no background dictionary job, and the served bytes are
/// exactly what a fresh egress encode would have produced.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn egress_at_rest_stores_the_served_zstd_encode_once() {
    use hj_core::ResponseTransform;
    let n = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = std::env::temp_dir().join(format!("httpjet_egress_at_rest_{n}"));
    let (base, mut ctx, store) =
        cache_test_ctx_with(crate::state::XfCapsuleConfig::disabled(), |cfg| {
            cfg.store_path = Some(root.clone());
            cfg.max_mem_bytes = 8 * 1024 * 1024;
            cfg.max_disk_bytes = 8 * 1024 * 1024;
            cfg.max_obj_bytes = 1024 * 1024;
            cfg.egress_at_rest_vhosts = vec!["forum.example".into()];
        });
    store.load_from_disk(|_| {});
    let dict = Arc::new(
        hj_compress::PageDict::new(DICT_CORPUS.to_vec(), hj_compress::DEFAULT_DICT_LEVEL)
            .expect("non-empty dict"),
    );
    let registry = hj_compress::PageDictRegistry::new(
        std::collections::HashMap::from([("forum.example".to_string(), dict)]),
        None,
    )
    .with_plain(3);
    let state = ServerState::new(
        base.server.clone(),
        None,
        None,
        Some(store.clone()),
        Arc::new(registry),
        1,
        crate::state::XfCapsuleConfig::disabled(),
        None,
        false,
        None,
        false,
        crate::state::RewriteTuning::default(),
    )
    .unwrap();
    let method = Method::GET;
    let chain: Vec<Arc<Htaccess>> = Vec::new();
    let identity = "https\nforum.example\n/threads/egress.1/";
    let cc = CacheCtx {
        enabled: true,
        method: &method,
        host: "forum.example",
        cookie: None,
        identity,
        req_path: "/threads/egress.1/",
        req_query: "",
        chain: &chain,
        render_epoch: store.purge_epoch(),
        has_range: false,
        host_foreign: false,
        origin: None,
        ua_class: None,
        header_vary: None,
        env_vary: false,
        vary_value: None,
    };
    let key = build_cache_key(&ctx, &cc, &store, &PrivateRoute::Public);
    state.page_cache_admission.record(hash_key(&key));

    let body = DICT_CORPUS.repeat(8);
    let resp = http::Response::builder()
        .status(200)
        .header(CONTENT_TYPE, "text/html; charset=utf-8")
        .header(HDR_CACHE_CONTROL, "public,max-age=600")
        .body(Body::Full(Bytes::from(body.clone())))
        .unwrap();
    ctx.env
        .push((hj_compress::ACCEPT_ENCODING_ENV.into(), "zstd".into()));
    let mut served = cache_store(&state, &ctx, &cc, resp).await;

    let hj_pagecache::EntryState::Fresh(entry) =
        store.get_entry_uncounted(&key, identity, Instant::now())
    else {
        panic!("the miss must be stored");
    };
    assert_eq!(entry.dict_gen, hj_compress::PLAIN_GENERATION);
    assert!(
        matches!(entry.body, PageBody::File { .. }),
        "persisted at birth"
    );
    let stored = store.body_bytes_cold(&entry).expect("stored body");
    assert_eq!(zstd::decode_all(stored.as_ref()).unwrap(), body);

    state.compress.transform(&ctx, &mut served).await;
    assert_eq!(served.headers()[CONTENT_ENCODING], "zstd");
    let Body::Full(sent) = served.body() else {
        panic!("a buffered miss stays Full");
    };
    assert_eq!(
        sent.as_ref(),
        stored.as_ref(),
        "the stored encode is what went out"
    );
    let fresh = state
        .compress
        .encode_full(Encoding::Zstd, &body)
        .expect("encode");
    assert_eq!(
        sent.as_ref(),
        fresh.as_ref(),
        "byte-identical to a fresh egress encode"
    );

    tokio::time::sleep(Duration::from_millis(100)).await;
    let queued = state
        .page_cache_dict_metrics
        .get("forum.example")
        .map(|m| m.queued.load(std::sync::atomic::Ordering::Relaxed))
        .unwrap_or(0);
    assert_eq!(queued, 0, "no background dictionary re-encode");
    let hj_pagecache::EntryState::Fresh(entry) =
        store.get_entry_uncounted(&key, identity, Instant::now())
    else {
        panic!("still stored");
    };
    assert_eq!(
        entry.dict_gen,
        hj_compress::PLAIN_GENERATION,
        "never re-encoded"
    );

    let mut plain_ctx = ctx.clone();
    plain_ctx
        .env
        .retain(|(k, _)| k != hj_compress::ACCEPT_ENCODING_ENV);
    match cache_lookup(&state, &plain_ctx, &cc, None, false, None) {
        CacheOutcome::Hit(resp) => {
            assert!(!resp.headers().contains_key(CONTENT_ENCODING));
            let got = crate::uring::bridge::buffer_body(resp.into_body()).await.0;
            assert_eq!(got.as_ref(), body.as_slice(), "an identity hit decodes it");
        }
        _ => panic!("the stored entry must hit"),
    }

    // A client that is not served zstd does not wait on the encode: its miss is stored as
    // identity, and the background pool gives the entry the plain form.
    let identity2 = "https\nforum.example\n/threads/egress.2/";
    let cc2 = CacheCtx {
        identity: identity2,
        req_path: "/threads/egress.2/",
        ..cc
    };
    let key2 = build_cache_key(&plain_ctx, &cc2, &store, &PrivateRoute::Public);
    state.page_cache_admission.record(hash_key(&key2));
    let resp = http::Response::builder()
        .status(200)
        .header(CONTENT_TYPE, "text/html; charset=utf-8")
        .header(HDR_CACHE_CONTROL, "public,max-age=600")
        .body(Body::Full(Bytes::from(body.clone())))
        .unwrap();
    let served = cache_store(&state, &plain_ctx, &cc2, resp).await;
    assert!(
        served
            .extensions()
            .get::<hj_compress::PreEncoded>()
            .is_none()
    );
    let mut plain_later = false;
    for _ in 0..200 {
        if let hj_pagecache::EntryState::Fresh(e) =
            store.get_entry_uncounted(&key2, identity2, Instant::now())
            && e.dict_gen == hj_compress::PLAIN_GENERATION
        {
            plain_later = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(plain_later, "the background pool stores the plain form");

    let identity3 = "https\nforum.example\n/threads/egress.3/";
    let cc3 = CacheCtx {
        identity: identity3,
        req_path: "/threads/egress.3/",
        ..cc
    };
    let key3 = build_cache_key(&ctx, &cc3, &store, &PrivateRoute::Public);
    state.page_cache_admission.record(hash_key(&key3));
    let mut seed = 123456789_u32;
    let data = Bytes::from(
        (0..16 * 1024)
            .map(|_| {
                seed ^= seed << 13;
                seed ^= seed >> 17;
                seed ^= seed << 5;
                seed as u8
            })
            .collect::<Vec<_>>(),
    );
    let fresh = state.compress.encode_full(Encoding::Zstd, &data).unwrap();
    assert!(fresh.len() > data.len() - data.len() / 8);
    let resp = http::Response::builder()
        .status(200)
        .header(CONTENT_TYPE, "text/plain")
        .header(HDR_CACHE_CONTROL, "public,max-age=600")
        .body(Body::Full(data.clone()))
        .unwrap();
    let mut served = cache_store(&state, &ctx, &cc3, resp).await;
    let hj_pagecache::EntryState::Fresh(entry) =
        store.get_entry_uncounted(&key3, identity3, Instant::now())
    else {
        panic!("the entry stays cacheable even when zstd saves too little space");
    };
    assert_eq!(entry.dict_gen, 0);
    assert_eq!(store.body_bytes_cold(&entry).unwrap(), data);
    assert!(
        served
            .extensions()
            .get::<hj_compress::PreEncoded>()
            .is_some()
    );
    state.compress.transform(&ctx, &mut served).await;
    assert_eq!(served.headers()[CONTENT_ENCODING], "zstd");
    assert!(matches!(served.body(), Body::Full(bytes) if bytes == &fresh));
    drop(entry);

    let cc4 = CacheCtx {
        identity: "https\nforum.example\n/threads/egress.4/",
        req_path: "/threads/egress.4/",
        ..cc
    };
    let key4 = build_cache_key(&ctx, &cc4, &store, &PrivateRoute::Public);
    state.page_cache_admission.record(hash_key(&key4));
    let resp = http::Response::builder()
        .status(200)
        .header(CONTENT_TYPE, "text/plain")
        .header(HDR_CACHE_CONTROL, "public,max-age=600")
        .header(
            http::header::CACHE_CONTROL,
            "public,max-age=600,no-transform",
        )
        .body(Body::Full(data.clone()))
        .unwrap();
    let mut served = cache_store(&state, &ctx, &cc4, resp).await;
    assert!(
        served
            .extensions()
            .get::<hj_compress::PreEncoded>()
            .is_none()
    );
    state.compress.transform(&ctx, &mut served).await;
    assert!(!served.headers().contains_key(CONTENT_ENCODING));
    assert!(matches!(served.body(), Body::Full(bytes) if bytes == &data));
    drop(state);
    drop(store);
    let _ = std::fs::remove_dir_all(root);
}

/// An image never clears the 12.5% savings gate, so neither the store nor a later hit may
/// queue an encode of it: the entry stays as its identity body.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn store_skips_the_dict_encode_for_incompressible_types() {
    let (state, ctx, store) = cache_test_ctx_with_dict();
    let method = Method::GET;
    let chain: Vec<Arc<Htaccess>> = Vec::new();
    let identity = "https\nforum.example\n/proxy.php";
    let cc = CacheCtx {
        enabled: true,
        method: &method,
        host: "forum.example",
        cookie: None,
        identity,
        req_path: "/proxy.php",
        req_query: "image=x",
        chain: &chain,
        render_epoch: store.purge_epoch(),
        has_range: false,
        host_foreign: false,
        origin: None,
        ua_class: None,
        header_vary: None,
        env_vary: false,
        vary_value: None,
    };
    let key = build_cache_key(&ctx, &cc, &store, &PrivateRoute::Public);
    state.page_cache_admission.record(hash_key(&key));
    let resp = http::Response::builder()
        .status(200)
        .header(CONTENT_TYPE, "image/png")
        .header(HDR_CACHE_CONTROL, "public,max-age=600")
        .body(Body::Full(Bytes::from(DICT_CORPUS.repeat(8))))
        .unwrap();
    let _ = cache_store(&state, &ctx, &cc, resp).await;

    let hj_pagecache::EntryState::Fresh(entry) =
        store.get_entry_uncounted(&key, identity, std::time::Instant::now())
    else {
        panic!("the image must still be cached");
    };
    assert_eq!(entry.dict_gen, 0);
    assert!(!entry.dict_compression_attempted());
    maybe_spawn_finalize(&state, &ctx, &key, hash_key(&key), &entry);
    let metrics = state
        .page_cache_dict_metrics
        .get("forum.example")
        .expect("dict metrics for the vhost")
        .clone();
    let load = |c: &std::sync::atomic::AtomicU64| c.load(std::sync::atomic::Ordering::Relaxed);
    assert_eq!(load(&metrics.queued), 0);
    assert_eq!(load(&metrics.attempts), 0);
    assert_eq!(
        load(&metrics.skipped_by_reason[DictSkip::ContentType as usize]),
        1
    );
}

/// A cached canonical redirect has an empty body: an encode of it can never clear the
/// savings gate, so it must not be queued (it was the bulk of the post-L12 `savings` skips).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn store_skips_the_dict_encode_for_tiny_bodies() {
    let (state, ctx, store) = cache_test_ctx_with_dict();
    let method = Method::GET;
    let chain: Vec<Arc<Htaccess>> = Vec::new();
    let identity = "https\nforum.example\n/threads/378554/";
    let cc = CacheCtx {
        enabled: true,
        method: &method,
        host: "forum.example",
        cookie: None,
        identity,
        req_path: "/threads/378554/",
        req_query: "",
        chain: &chain,
        render_epoch: store.purge_epoch(),
        has_range: false,
        host_foreign: false,
        origin: None,
        ua_class: None,
        header_vary: None,
        env_vary: false,
        vary_value: None,
    };
    let key = build_cache_key(&ctx, &cc, &store, &PrivateRoute::Public);
    state.page_cache_admission.record(hash_key(&key));
    let resp = http::Response::builder()
        .status(301)
        .header(CONTENT_TYPE, "text/html; charset=utf-8")
        .header(
            http::header::LOCATION,
            "https://forum.example/threads/slug.378554/",
        )
        .header(HDR_CACHE_CONTROL, "public,max-age=600")
        .body(Body::Full(Bytes::new()))
        .unwrap();
    let _ = cache_store(&state, &ctx, &cc, resp).await;

    let hj_pagecache::EntryState::Fresh(entry) =
        store.get_entry_uncounted(&key, identity, std::time::Instant::now())
    else {
        panic!("the redirect must still be cached");
    };
    assert!(!entry.dict_compression_attempted());
    maybe_spawn_finalize(&state, &ctx, &key, hash_key(&key), &entry);
    let metrics = state
        .page_cache_dict_metrics
        .get("forum.example")
        .expect("dict metrics for the vhost")
        .clone();
    let load = |c: &std::sync::atomic::AtomicU64| c.load(std::sync::atomic::Ordering::Relaxed);
    assert_eq!(load(&metrics.queued), 0);
    assert_eq!(
        load(&metrics.skipped_by_reason[DictSkip::TooSmall as usize]),
        1
    );
}

/// (--page-cache-egress-at-rest-vhosts) Without dedicated capsule entries a capsule render is
/// one ordinary store, so its public shell takes the egress form inline and stays
/// shell-capable; with them, both entries share one background encode.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn capsule_shell_takes_the_egress_form_only_without_a_dedicated_entry() {
    for dedicated_store in [false, true] {
        let capsule = crate::state::XfCapsuleConfig {
            enabled: true,
            vhosts: std::collections::HashSet::from(["forum.example".to_string()]),
            path_prefixes: vec!["/threads/".into()],
            safe_get_mode: crate::state::XfCapsuleSafeGetMode::Prefixes,
            stale_secs: 86_400,
            canary_percent: 100,
            allow_members: true,
            member_canary_percent: 100,
            dedicated_store,
        };
        let (base, mut ctx, store) = cache_test_ctx_with(capsule.clone(), |cfg| {
            cfg.egress_at_rest_vhosts = vec!["forum.example".into()];
        });
        ctx.env
            .push((hj_compress::ACCEPT_ENCODING_ENV.into(), "zstd".into()));
        let dict = Arc::new(
            hj_compress::PageDict::new(DICT_CORPUS.to_vec(), hj_compress::DEFAULT_DICT_LEVEL)
                .expect("non-empty dict"),
        );
        let registry = hj_compress::PageDictRegistry::new(
            std::collections::HashMap::from([("forum.example".to_string(), dict)]),
            None,
        )
        .with_plain(3);
        let state = ServerState::new(
            base.server.clone(),
            None,
            None,
            Some(store.clone()),
            Arc::new(registry),
            1,
            capsule,
            None,
            false,
            None,
            false,
            crate::state::RewriteTuning::default(),
        )
        .unwrap();
        let method = Method::GET;
        let chain: Vec<Arc<Htaccess>> = Vec::new();
        let identity = "https\nforum.example\n/threads/egress-capsule.1/";
        let cc = CacheCtx {
            enabled: true,
            method: &method,
            host: "forum.example",
            cookie: None,
            identity,
            req_path: "/threads/egress-capsule.1/",
            req_query: "",
            chain: &chain,
            render_epoch: store.purge_epoch(),
            has_range: false,
            host_foreign: false,
            origin: None,
            ua_class: None,
            header_vary: None,
            env_vary: false,
            vary_value: None,
        };
        let public_key = build_cache_key(&ctx, &cc, &store, &PrivateRoute::Public);
        state.page_cache_admission.record(hash_key(&public_key));
        let body = DICT_CORPUS.repeat(8);
        let resp = http::Response::builder()
            .status(200)
            .header(CONTENT_TYPE, "text/html; charset=utf-8")
            .header(HDR_CACHE_CONTROL, "public,max-age=60")
            .header(HDR_TAG, "public, T1")
            .header(
                HDR_XF_CAPSULE,
                "public-shell, hydrate=account-nav-v1, max-age=60",
            )
            .header(HDR_XF_CAPSULE_TAGS, "public, T1")
            .body(Body::Full(Bytes::from(body.clone())))
            .unwrap();
        let served = cache_store(&state, &ctx, &cc, resp).await;
        let hj_pagecache::EntryState::Fresh(entry) =
            store.get_entry_uncounted(&public_key, identity, Instant::now())
        else {
            panic!("the public shell must be stored (dedicated_store={dedicated_store})");
        };
        assert!(capsule_entry_shell_capable(&entry), "still a capsule shell");
        if dedicated_store {
            // Stored as identity; the shared background re-encode, which may already have
            // run on a loaded box, uses the vhost's plain codec.
            assert!(
                [0, hj_compress::PLAIN_GENERATION].contains(&entry.dict_gen),
                "no inline egress form with a dedicated entry: {}",
                entry.dict_gen
            );
        } else {
            assert_eq!(
                entry.dict_gen,
                hj_compress::PLAIN_GENERATION,
                "the egress form, stored inline"
            );
        }
        assert_eq!(
            served
                .extensions()
                .get::<hj_compress::PreEncoded>()
                .is_some(),
            !dedicated_store
        );
        if !dedicated_store {
            assert!(matching_dict(&state, entry.dict_gen).is_some());
            let stored = store.body_bytes_cold(&entry).expect("stored body");
            assert_eq!(zstd::decode_all(stored.as_ref()).unwrap(), body);
        }
    }
}

/// A capsule render is stored twice (dedicated capsule entry + public mirror) with the SAME
/// bytes. Both must end up dict-compressed from ONE encode: two back-to-back jobs used to
/// fill the 2-slot recompress pool and push other stores out as identity bodies.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn capsule_render_is_dict_encoded_once_for_both_entries() {
    let capsule = crate::state::XfCapsuleConfig {
        enabled: true,
        vhosts: std::collections::HashSet::from(["forum.example".to_string()]),
        path_prefixes: vec!["/threads/".into()],
        safe_get_mode: crate::state::XfCapsuleSafeGetMode::Prefixes,
        stale_secs: 86_400,
        canary_percent: 100,
        allow_members: true,
        member_canary_percent: 100,
        dedicated_store: true,
    };
    let (state, ctx, store) = cache_test_ctx_with_dict_and_capsule(capsule);
    let method = Method::GET;
    let chain: Vec<Arc<Htaccess>> = Vec::new();
    let identity = "https\nforum.example\n/threads/dict-capsule.1/";
    let cc = CacheCtx {
        enabled: true,
        method: &method,
        host: "forum.example",
        cookie: None,
        identity,
        req_path: "/threads/dict-capsule.1/",
        req_query: "",
        chain: &chain,
        render_epoch: store.purge_epoch(),
        has_range: false,
        host_foreign: false,
        origin: None,
        ua_class: None,
        header_vary: None,
        env_vary: false,
        vary_value: None,
    };
    let public_key = build_cache_key(&ctx, &cc, &store, &PrivateRoute::Public);
    let capsule_key = configuration_key(&state, capsule_key(&ctx, &cc, &store));
    state.page_cache_admission.record(hash_key(&public_key));

    let body = DICT_CORPUS.repeat(8);
    let resp = http::Response::builder()
        .status(200)
        .header(CONTENT_TYPE, "text/html; charset=utf-8")
        .header(HDR_CACHE_CONTROL, "public,max-age=60")
        .header(HDR_TAG, "public, T1")
        .header(
            HDR_XF_CAPSULE,
            "public-shell, hydrate=account-nav-v1, max-age=60",
        )
        .header(HDR_XF_CAPSULE_TAGS, "public, T1")
        .body(Body::Full(Bytes::from(body.clone())))
        .unwrap();
    let _ = cache_store(&state, &ctx, &cc, resp).await;

    let compressed = |key: &hj_pagecache::PageCacheKey| {
        matches!(
            store.get_entry_uncounted(key, identity, std::time::Instant::now()),
            hj_pagecache::EntryState::Fresh(e) if e.dict_gen != 0
        )
    };
    for _ in 0..200 {
        if compressed(&public_key) && compressed(&capsule_key) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        compressed(&capsule_key),
        "the capsule entry must be dict-compressed"
    );
    assert!(
        compressed(&public_key),
        "the public mirror must be dict-compressed"
    );
    let metrics = state
        .page_cache_dict_metrics
        .get("forum.example")
        .expect("dict metrics for the vhost")
        .clone();
    let load = |c: &std::sync::atomic::AtomicU64| c.load(std::sync::atomic::Ordering::Relaxed);
    assert_eq!(load(&metrics.queued), 1, "one job per render");
    assert_eq!(load(&metrics.attempts), 1, "one encode per render");
    assert_eq!(load(&metrics.completed), 2, "both entries shrink");
    assert_eq!(load(&metrics.dropped), 0);
}

fn cache_test_ctx_with_dict() -> (Arc<ServerState>, ReqCtx, Arc<hj_pagecache::PageStore>) {
    cache_test_ctx_with_dict_and_capsule(crate::state::XfCapsuleConfig::disabled())
}

fn cache_test_ctx_with_dict_and_capsule(
    xf_capsule: crate::state::XfCapsuleConfig,
) -> (Arc<ServerState>, ReqCtx, Arc<hj_pagecache::PageStore>) {
    let (state, ctx, store) = cache_test_ctx();
    let dict = Arc::new(
        hj_compress::PageDict::new(DICT_CORPUS.to_vec(), hj_compress::DEFAULT_DICT_LEVEL)
            .expect("non-empty dict"),
    );
    let registry = hj_compress::PageDictRegistry::new(
        std::collections::HashMap::from([("forum.example".to_string(), dict)]),
        None,
    );
    let state = ServerState::new(
        state.server.clone(),
        None,
        None,
        Some(store.clone()),
        Arc::new(registry),
        1,
        xf_capsule,
        None,
        false,
        None,
        false,
        crate::state::RewriteTuning::default(),
    )
    .unwrap();
    (state, ctx, store)
}

#[tokio::test]
async fn capsule_store_then_marked_member_cookie_lookup_hits_public_shell() {
    let (state, ctx, store) = cache_test_ctx_with_capsule(crate::state::XfCapsuleConfig {
        enabled: true,
        vhosts: std::collections::HashSet::new(),
        path_prefixes: vec!["/threads/".into()],
        safe_get_mode: crate::state::XfCapsuleSafeGetMode::Prefixes,
        stale_secs: 86_400,
        canary_percent: 100,
        allow_members: true,
        member_canary_percent: 100,
        dedicated_store: false,
    });
    let method = Method::GET;
    let chain: Vec<Arc<Htaccess>> = Vec::new();
    let identity = "https\nforum.example\n/threads/example.1/";
    let guest_cc = CacheCtx {
        enabled: true,
        method: &method,
        host: "forum.example",
        cookie: None,
        identity,
        req_path: "/threads/example.1/",
        req_query: "",
        chain: &chain,
        render_epoch: store.purge_epoch(),
        has_range: false,
        host_foreign: false,
        origin: None,
        ua_class: None,
        header_vary: None,
        env_vary: false,
        vary_value: None,
    };
    let resp = http::Response::builder()
        .status(200)
        .header(CONTENT_TYPE, "text/html; charset=utf-8")
        .header(HDR_CACHE_CONTROL, "public,max-age=60")
        .header(HDR_TAG, "public, T1")
        .header(
            HDR_XF_CAPSULE,
            "public-shell, hydrate=account-nav-v1, max-age=60",
        )
        .header(HDR_XF_CAPSULE_TAGS, "public, T1")
        .body(Body::Full(Bytes::from_static(b"<html>capsule</html>")))
        .unwrap();
    // (2026-10-04) Members are served from the PUBLIC entry (dedicated capsule stores are
    // off), and the public store is admission-gated: record the sighting the guest
    // `cache_lookup` would have recorded before the render.
    state.page_cache_admission.record(hash_key(&build_cache_key(
        &ctx,
        &guest_cc,
        &store,
        &PrivateRoute::Public,
    )));
    let _ = cache_store(&state, &ctx, &guest_cc, resp).await;

    let member_cookie = "xf_user=1; xf_session=abc; xf_wf_capsule_member=1";
    let member_cc = CacheCtx {
        enabled: true,
        cookie: Some(member_cookie),
        ..guest_cc
    };
    let mut hit = match capsule_lookup(&state, &ctx, &member_cc, None, None) {
        CacheOutcome::Hit(hit) => hit,
        _ => panic!("expected capsule hit for member cookie"),
    };
    // #932: the terminal control-header settle in `handle()` keeps the status marker.
    settle_control_headers(&state, &ctx.vhost_name, hit.headers_mut());
    // (2026-10-04) Served from the shell-capable PUBLIC entry (dedicated stores off).
    assert_eq!(
        hit.headers().get(HDR_XF_CAPSULE_STATUS).unwrap(),
        "hit,public-fallback"
    );
    assert_eq!(
        hit.headers().get(http::header::CACHE_CONTROL).unwrap(),
        "private, no-store"
    );
    let mut conditioned = HeaderMap::new();
    conditioned.append(
        http::header::IF_NONE_MATCH,
        HeaderValue::from_static("\"old\""),
    );
    conditioned.append(http::header::IF_NONE_MATCH, hit.headers()[ETAG].clone());
    let CacheOutcome::Hit(revalidated) = capsule_lookup(
        &state,
        &ctx,
        &member_cc,
        Some(CachePrecondition {
            headers: &conditioned,
            response_chain: &chain,
            response_rel: "threads/example.1/",
        }),
        None,
    ) else {
        panic!("expected capsule fallback to revalidate the public entry");
    };
    assert_eq!(revalidated.status(), StatusCode::NOT_MODIFIED);
    assert_eq!(revalidated.headers()[ETAG], hit.headers()[ETAG]);
    assert_eq!(
        revalidated.headers()[http::header::CACHE_CONTROL],
        "private, no-store"
    );
    match hit.into_body() {
        Body::Full(b) => assert_eq!(&b[..], b"<html>capsule</html>"),
        _ => panic!("expected full capsule body"),
    }
}

#[tokio::test]
async fn capsule_zero_canary_stores_no_shell() {
    // (#101) With the capsule tier enabled but canary_percent==0, nothing is ever SERVED
    // from the capsule tier (capsule_canary_allows gates every lookup), so a shell must
    // never be STORED — else a 0% ramp accumulates unreadable dedicated entries that evict
    // live public entries. (member_canary 100 proves the guest canary is the master gate.)
    let (state, ctx, store) = cache_test_ctx_with_capsule(crate::state::XfCapsuleConfig {
        enabled: true,
        vhosts: std::collections::HashSet::new(),
        path_prefixes: vec!["/threads/".into()],
        safe_get_mode: crate::state::XfCapsuleSafeGetMode::Prefixes,
        stale_secs: 86_400,
        canary_percent: 0,
        allow_members: true,
        member_canary_percent: 100,
        dedicated_store: false,
    });
    let method = Method::GET;
    let chain: Vec<Arc<Htaccess>> = Vec::new();
    let identity = "https\nforum.example\n/threads/zero.1/";
    let guest_cc = CacheCtx {
        enabled: true,
        method: &method,
        host: "forum.example",
        cookie: None,
        identity,
        req_path: "/threads/zero.1/",
        req_query: "",
        chain: &chain,
        render_epoch: store.purge_epoch(),
        has_range: false,
        host_foreign: false,
        origin: None,
        ua_class: None,
        header_vary: None,
        env_vary: false,
        vary_value: None,
    };
    let resp = http::Response::builder()
        .status(200)
        .header(CONTENT_TYPE, "text/html; charset=utf-8")
        .header(HDR_CACHE_CONTROL, "public,max-age=60")
        .header(
            HDR_XF_CAPSULE,
            "public-shell, hydrate=account-nav-v1, max-age=60",
        )
        .body(Body::Full(Bytes::from_static(b"<html>capsule</html>")))
        .unwrap();
    let _ = cache_store(&state, &ctx, &guest_cc, resp).await;

    // No dedicated capsule entry may have been stored.
    let dedicated = capsule_key(&ctx, &guest_cc, &store);
    assert!(
        matches!(
            store.get_entry(&dedicated, identity, std::time::Instant::now()),
            hj_pagecache::EntryState::Miss
        ),
        "no dedicated capsule entry must be stored at canary_percent==0"
    );
}

#[tokio::test]
async fn capsule_marked_member_cookie_falls_back_to_tagged_public_shell() {
    let (state, ctx, store) = cache_test_ctx_with_capsule(crate::state::XfCapsuleConfig {
        enabled: true,
        vhosts: std::collections::HashSet::new(),
        path_prefixes: vec!["/threads/".into()],
        safe_get_mode: crate::state::XfCapsuleSafeGetMode::Prefixes,
        stale_secs: 86_400,
        canary_percent: 100,
        allow_members: true,
        member_canary_percent: 100,
        dedicated_store: false,
    });
    let method = Method::GET;
    let chain: Vec<Arc<Htaccess>> = Vec::new();
    let identity = "https\nforum.example\n/threads/fallback.1/";
    let member_cookie = "xf_user=1; xf_session=abc; xf_wf_capsule_member=1";
    let member_cc = CacheCtx {
        enabled: true,
        method: &method,
        host: "forum.example",
        cookie: Some(member_cookie),
        identity,
        req_path: "/threads/fallback.1/",
        req_query: "",
        chain: &chain,
        render_epoch: store.purge_epoch(),
        has_range: false,
        host_foreign: false,
        origin: None,
        ua_class: None,
        header_vary: None,
        env_vary: false,
        vary_value: None,
    };
    let key = capsule_public_fallback_key(&ctx, &member_cc, &store);
    assert!(store.store(
        key,
        CachedResponse {
            status: 200,
            identity: identity.into(),
            headers: vec![(
                CONTENT_TYPE,
                HeaderValue::from_static("text/html; charset=utf-8")
            )],
            prebuilt_headers: None,
            body: PageBody::InMem(Bytes::from_static(b"<html>public shell</html>")),
            variants: Vec::new(),
            variants_filled: false,
            dict_gen: 0,
            tags: vec![Arc::from(CAPSULE_SHELL_TAG)],
            vary_cookie_name: String::new(),
            vary_value: capsule_public_vary_value(Some(member_cookie), &store),
            scope: PageScope::Public,
            stored_at: Instant::now(),
            ttl: Duration::from_secs(60),
            swr: Duration::ZERO,
            sie: Duration::ZERO,
        }
    ));

    let hit = match capsule_lookup(&state, &ctx, &member_cc, None, None) {
        CacheOutcome::Hit(hit) => hit,
        _ => panic!("expected public fallback capsule hit"),
    };
    assert_eq!(
        hit.headers().get(HDR_XF_CAPSULE_STATUS).unwrap(),
        "hit,public-fallback"
    );
    assert_eq!(
        hit.headers().get(http::header::CACHE_CONTROL).unwrap(),
        "private, no-store"
    );
    match hit.into_body() {
        Body::Full(b) => assert_eq!(&b[..], b"<html>public shell</html>"),
        _ => panic!("expected full capsule body"),
    }
}

#[tokio::test]
async fn capsule_marked_member_cookie_serves_stale_public_shell() {
    let (state, ctx, store) = cache_test_ctx_with_capsule(crate::state::XfCapsuleConfig {
        enabled: true,
        vhosts: std::collections::HashSet::new(),
        path_prefixes: vec!["/threads/".into()],
        safe_get_mode: crate::state::XfCapsuleSafeGetMode::Prefixes,
        stale_secs: 86_400,
        canary_percent: 100,
        allow_members: true,
        member_canary_percent: 100,
        dedicated_store: false,
    });
    let method = Method::GET;
    let chain: Vec<Arc<Htaccess>> = Vec::new();
    let identity = "https\nforum.example\n/threads/stale-fallback.1/";
    let member_cookie = "xf_user=1; xf_session=abc; xf_wf_capsule_member=1";
    let member_cc = CacheCtx {
        enabled: true,
        method: &method,
        host: "forum.example",
        cookie: Some(member_cookie),
        identity,
        req_path: "/threads/stale-fallback.1/",
        req_query: "",
        chain: &chain,
        render_epoch: store.purge_epoch(),
        has_range: false,
        host_foreign: false,
        origin: None,
        ua_class: None,
        header_vary: None,
        env_vary: false,
        vary_value: None,
    };
    let key = capsule_public_fallback_key(&ctx, &member_cc, &store);
    assert!(store.store(
        key,
        CachedResponse {
            status: 200,
            identity: identity.into(),
            headers: vec![(
                CONTENT_TYPE,
                HeaderValue::from_static("text/html; charset=utf-8")
            )],
            prebuilt_headers: None,
            body: PageBody::InMem(Bytes::from_static(b"<html>stale public shell</html>")),
            variants: Vec::new(),
            variants_filled: false,
            dict_gen: 0,
            tags: vec![Arc::from(CAPSULE_SHELL_TAG)],
            vary_cookie_name: String::new(),
            vary_value: capsule_public_vary_value(Some(member_cookie), &store),
            scope: PageScope::Public,
            stored_at: Instant::now(),
            ttl: Duration::ZERO,
            swr: Duration::from_secs(60),
            sie: Duration::ZERO,
        }
    ));

    let hit = match capsule_lookup(&state, &ctx, &member_cc, None, None) {
        CacheOutcome::CapsuleStaleHit(hit, _) => hit,
        _ => panic!("expected stale public fallback capsule hit"),
    };
    assert_eq!(
        hit.headers().get(HDR_XF_CAPSULE_STATUS).unwrap(),
        "hit,stale-public-fallback"
    );
    assert_eq!(hit.headers().get(HDR_XF_HOT_PATH).unwrap(), "l2-stale");
    assert_eq!(
        hit.headers().get(http::header::CACHE_CONTROL).unwrap(),
        "private, no-store"
    );
    match hit.into_body() {
        Body::Full(b) => assert_eq!(&b[..], b"<html>stale public shell</html>"),
        _ => panic!("expected full capsule body"),
    }
}

#[tokio::test]
async fn capsule_public_fallback_rejects_untagged_public_entries() {
    let (state, ctx, store) = cache_test_ctx_with_capsule(crate::state::XfCapsuleConfig {
        enabled: true,
        vhosts: std::collections::HashSet::new(),
        path_prefixes: vec!["/threads/".into()],
        safe_get_mode: crate::state::XfCapsuleSafeGetMode::Prefixes,
        stale_secs: 86_400,
        canary_percent: 100,
        allow_members: true,
        member_canary_percent: 100,
        dedicated_store: false,
    });
    let method = Method::GET;
    let chain: Vec<Arc<Htaccess>> = Vec::new();
    let identity = "https\nforum.example\n/threads/untagged.1/";
    let member_cookie = "xf_user=1; xf_session=abc; xf_wf_capsule_member=1";
    let member_cc = CacheCtx {
        enabled: true,
        method: &method,
        host: "forum.example",
        cookie: Some(member_cookie),
        identity,
        req_path: "/threads/untagged.1/",
        req_query: "",
        chain: &chain,
        render_epoch: store.purge_epoch(),
        has_range: false,
        host_foreign: false,
        origin: None,
        ua_class: None,
        header_vary: None,
        env_vary: false,
        vary_value: None,
    };
    let key = capsule_public_fallback_key(&ctx, &member_cc, &store);
    assert!(store.store(
        key,
        CachedResponse {
            status: 200,
            identity: identity.into(),
            headers: vec![(
                CONTENT_TYPE,
                HeaderValue::from_static("text/html; charset=utf-8")
            )],
            prebuilt_headers: None,
            body: PageBody::InMem(Bytes::from_static(b"<html>ordinary public</html>")),
            variants: Vec::new(),
            variants_filled: false,
            dict_gen: 0,
            tags: vec![Arc::from("public")],
            vary_cookie_name: String::new(),
            vary_value: capsule_public_vary_value(Some(member_cookie), &store),
            scope: PageScope::Public,
            stored_at: Instant::now(),
            ttl: Duration::from_secs(60),
            swr: Duration::ZERO,
            sie: Duration::ZERO,
        }
    ));

    assert!(matches!(
        capsule_lookup(&state, &ctx, &member_cc, None, None),
        CacheOutcome::Miss(_)
    ));
}

fn capsule_member_config() -> crate::state::XfCapsuleConfig {
    crate::state::XfCapsuleConfig {
        enabled: true,
        vhosts: std::collections::HashSet::new(),
        path_prefixes: vec!["/threads/".into()],
        safe_get_mode: crate::state::XfCapsuleSafeGetMode::Prefixes,
        stale_secs: 86_400,
        canary_percent: 100,
        allow_members: true,
        member_canary_percent: 100,
        dedicated_store: false,
    }
}

#[tokio::test]
async fn private_cookie_aliases_block_public_and_dedicated_capsule_stores() {
    let mut capsule = capsule_member_config();
    capsule.dedicated_store = true;
    let (state, ctx, store) = cache_test_ctx_with(capsule, |cfg| {
        cfg.private_cookies = vec!["xf_session".into()];
    });
    for (number, cookie, stored) in [
        (0, "xf.session=secret", false),
        (1, "xf session=secret", false),
        (2, "analytics=ok", true),
    ] {
        let path = format!("/threads/cookie.{number}/");
        let identity = format!("https\nforum.example\n{path}");
        let cc = CacheCtx {
            enabled: true,
            method: &Method::GET,
            host: "forum.example",
            cookie: None,
            identity: &identity,
            req_path: &path,
            req_query: "",
            chain: &[],
            render_epoch: store.purge_epoch(),
            has_range: false,
            host_foreign: false,
            origin: None,
            ua_class: None,
            header_vary: None,
            env_vary: false,
            vary_value: None,
        };
        let public = build_cache_key(&ctx, &cc, &store, &PrivateRoute::Public);
        let dedicated = configuration_key(&state, capsule_key(&ctx, &cc, &store));
        state.page_cache_admission.record(hash_key(&public));
        let response = http::Response::builder()
            .status(200)
            .header(CONTENT_TYPE, "text/html")
            .header(HDR_CACHE_CONTROL, "public,max-age=60")
            .header(
                HDR_XF_CAPSULE,
                "public-shell, hydrate=account-nav-v1, max-age=60",
            )
            .header(SET_COOKIE, cookie)
            .body(Body::Full(Bytes::from_static(b"<html>shell</html>")))
            .unwrap();
        let _ = cache_store(&state, &ctx, &cc, response).await;
        for key in [&public, &dedicated] {
            assert_eq!(
                matches!(
                    store.get_entry_uncounted(key, &identity, Instant::now()),
                    hj_pagecache::EntryState::Fresh(_)
                ),
                stored,
                "cookie={cookie} key={key:?}"
            );
        }
    }
}

#[tokio::test]
async fn capsule_member_serve_refuses_non_public_dedicated_entry() {
    // (A.4 defense-in-depth) A non-Public entry occupying the dedicated capsule slot must
    // NEVER be handed to a member — the scope guard degrades it to a miss. (The slot is
    // namespaced + stored Public-scoped in prod, so this only triggers on collision/corruption.)
    let (state, ctx, store) = cache_test_ctx_with_capsule(capsule_member_config());
    let method = Method::GET;
    let chain: Vec<Arc<Htaccess>> = Vec::new();
    let identity = "https\nforum.example\n/threads/scope.1/";
    let member_cookie = "xf_user=1; xf_session=abc; xf_wf_capsule_member=1";
    let member_cc = CacheCtx {
        enabled: true,
        method: &method,
        host: "forum.example",
        cookie: Some(member_cookie),
        identity,
        req_path: "/threads/scope.1/",
        req_query: "",
        chain: &chain,
        render_epoch: store.purge_epoch(),
        has_range: false,
        host_foreign: false,
        origin: None,
        ua_class: None,
        header_vary: None,
        env_vary: false,
        vary_value: None,
    };
    // Plant a PRIVATE entry directly at the dedicated capsule key, shell-tagged so the only
    // thing standing between a member and these bytes is the Public-scope guard.
    let key = capsule_key(&ctx, &member_cc, &store);
    assert!(store.store(
        key,
        CachedResponse {
            status: 200,
            identity: identity.into(),
            headers: vec![(
                CONTENT_TYPE,
                HeaderValue::from_static("text/html; charset=utf-8")
            )],
            prebuilt_headers: None,
            body: PageBody::InMem(Bytes::from_static(b"<html>PRIVATE leak</html>")),
            variants: Vec::new(),
            variants_filled: false,
            dict_gen: 0,
            tags: vec![Arc::from(CAPSULE_SHELL_TAG)],
            vary_cookie_name: String::new(),
            vary_value: String::new(),
            scope: PageScope::Private { owner_hash: 0xDEAD },
            stored_at: Instant::now(),
            ttl: Duration::from_secs(60),
            swr: Duration::ZERO,
            sie: Duration::ZERO,
        }
    ));

    // No public-fallback entry exists, so the guard's degrade-to-fallback ends in a miss —
    // the private bytes are never served.
    assert!(
        matches!(
            capsule_lookup(&state, &ctx, &member_cc, None, None),
            CacheOutcome::Miss(_)
        ),
        "a member must not be served a non-Public dedicated entry"
    );
}

#[tokio::test]
async fn capsule_hit_class_counters_split_member_and_guest() {
    // (A.1) A guest hit bumps the guest series + a member hit bumps the member series; the
    // shell-age summary count tracks total hits. Guests serve from the public path
    // (cache_lookup), members from the dedicated capsule path (capsule_lookup) — both feed
    // record_capsule_hit, so verify the dimension at the capsule serve sites.
    use std::sync::atomic::Ordering::Relaxed;
    let (state, ctx, store) = cache_test_ctx_with_capsule(capsule_member_config());
    let method = Method::GET;
    let chain: Vec<Arc<Htaccess>> = Vec::new();
    let identity = "https\nforum.example\n/threads/classcount.1/";
    let guest_cc = CacheCtx {
        enabled: true,
        method: &method,
        host: "forum.example",
        cookie: None,
        identity,
        req_path: "/threads/classcount.1/",
        req_query: "",
        chain: &chain,
        render_epoch: store.purge_epoch(),
        has_range: false,
        host_foreign: false,
        origin: None,
        ua_class: None,
        header_vary: None,
        env_vary: false,
        vary_value: None,
    };
    let resp = http::Response::builder()
        .status(200)
        .header(CONTENT_TYPE, "text/html; charset=utf-8")
        .header(HDR_CACHE_CONTROL, "public,max-age=60")
        .header(HDR_TAG, "public, T1")
        .header(
            HDR_XF_CAPSULE,
            "public-shell, hydrate=account-nav-v1, max-age=60",
        )
        .header(HDR_XF_CAPSULE_TAGS, "public, T1")
        .body(Body::Full(Bytes::from_static(b"<html>capsule</html>")))
        .unwrap();
    // (2026-10-04) Members are served from the PUBLIC entry (dedicated capsule stores are
    // off), and the public store is admission-gated: record the sighting the guest
    // `cache_lookup` would have recorded before the render.
    state.page_cache_admission.record(hash_key(&build_cache_key(
        &ctx,
        &guest_cc,
        &store,
        &PrivateRoute::Public,
    )));
    let _ = cache_store(&state, &ctx, &guest_cc, resp).await;

    // (2026-10-04) Guests never probe the capsule tier: their page is the public entry
    // `cache_lookup` serves next, so capsule_lookup is a Bypass and the guest class is
    // never counted here.
    assert!(matches!(
        capsule_lookup(&state, &ctx, &guest_cc, None, None),
        CacheOutcome::Bypass
    ));
    assert_eq!(state.metrics.xf_capsule_hits_guest.load(Relaxed), 0);
    assert_eq!(state.metrics.xf_capsule_hits_member.load(Relaxed), 0);

    // A member serve of the same dedicated shell.
    let member_cc = CacheCtx {
        enabled: true,
        cookie: Some("xf_user=1; xf_session=abc; xf_wf_capsule_member=1"),
        ..guest_cc
    };
    assert!(matches!(
        capsule_lookup(&state, &ctx, &member_cc, None, None),
        CacheOutcome::Hit(_)
    ));
    assert_eq!(state.metrics.xf_capsule_hits_guest.load(Relaxed), 0);
    assert_eq!(state.metrics.xf_capsule_hits_member.load(Relaxed), 1);
    // One member hit => one shell-age observation.
    assert_eq!(
        state.metrics.xf_capsule_shell_age_secs_count.load(Relaxed),
        1
    );
}

/// #984: the dedicated capsule key is built only when dedicated stores are on; with them
/// off a member miss still falls back to the public shell and still counts as a miss.
#[tokio::test]
async fn capsule_member_miss_builds_the_dedicated_key_only_for_dedicated_stores() {
    use std::sync::atomic::Ordering::Relaxed;
    for dedicated_store in [false, true] {
        let mut capsule = capsule_member_config();
        capsule.dedicated_store = dedicated_store;
        let (state, ctx, store) = cache_test_ctx_with_capsule(capsule);
        let method = Method::GET;
        let identity = "https\nforum.example\n/threads/none.1/";
        let member_cc = CacheCtx {
            cookie: Some("xf_user=1; xf_session=abc; xf_wf_capsule_member=1"),
            ..page_cc(&method, "/threads/none.1/", identity, store.purge_epoch())
        };
        let before = CAPSULE_KEY_BUILDS.with(|n| n.get());
        assert!(matches!(
            capsule_lookup(&state, &ctx, &member_cc, None, None),
            CacheOutcome::Miss(_)
        ));
        assert_eq!(
            CAPSULE_KEY_BUILDS.with(|n| n.get()) - before,
            usize::from(dedicated_store),
            "dedicated_store={dedicated_store}"
        );
        let m = &state.metrics;
        assert_eq!(
            m.xf_capsule_misses_dedicated.load(Relaxed),
            u64::from(dedicated_store)
        );
        assert_eq!(m.xf_capsule_misses_public_fallback.load(Relaxed), 1);
        assert_eq!(m.xf_capsule_bypass_not_allowed.load(Relaxed), 0);
    }
}

#[tokio::test]
async fn capsule_member_cookie_bypasses_without_member_opt_in() {
    let (state, ctx, store) = cache_test_ctx_with_capsule(crate::state::XfCapsuleConfig {
        enabled: true,
        vhosts: std::collections::HashSet::new(),
        path_prefixes: vec!["/threads/".into()],
        safe_get_mode: crate::state::XfCapsuleSafeGetMode::Prefixes,
        stale_secs: 86_400,
        canary_percent: 100,
        allow_members: false,
        member_canary_percent: 0,
        dedicated_store: false,
    });
    let method = Method::GET;
    let chain: Vec<Arc<Htaccess>> = Vec::new();
    let identity = "https\nforum.example\n/threads/example.1/";
    let guest_cc = CacheCtx {
        enabled: true,
        method: &method,
        host: "forum.example",
        cookie: None,
        identity,
        req_path: "/threads/example.1/",
        req_query: "",
        chain: &chain,
        render_epoch: store.purge_epoch(),
        has_range: false,
        host_foreign: false,
        origin: None,
        ua_class: None,
        header_vary: None,
        env_vary: false,
        vary_value: None,
    };
    let resp = http::Response::builder()
        .status(200)
        .header(CONTENT_TYPE, "text/html; charset=utf-8")
        .header(HDR_CACHE_CONTROL, "public,max-age=60")
        .header(HDR_TAG, "public, T1")
        .header(
            HDR_XF_CAPSULE,
            "public-shell, hydrate=account-nav-v1, max-age=60",
        )
        .header(HDR_XF_CAPSULE_TAGS, "public, T1")
        .body(Body::Full(Bytes::from_static(b"<html>capsule</html>")))
        .unwrap();
    let _ = cache_store(&state, &ctx, &guest_cc, resp).await;

    let member_cc = CacheCtx {
        enabled: true,
        cookie: Some("xf_user=1; xf_session=abc; xf_wf_capsule_member=1"),
        ..guest_cc
    };
    assert!(matches!(
        capsule_lookup(&state, &ctx, &member_cc, None, None),
        CacheOutcome::Bypass
    ));
}

#[test]
fn capsule_stale_guard_uses_parsed_cache_control_directives() {
    let s_maxage = hdrs(&[("cache-control", "public, s-maxage=60")]);
    assert!(stored_cc_forbids_stale(&s_maxage));

    let quoted = hdrs(&[(
        "cache-control",
        "public, extension=\"ignore, no-cache, private\"",
    )]);
    assert!(!stored_cc_forbids_stale(&quoted));

    let malformed = hdrs(&[("cache-control", "public, extension=\"unterminated")]);
    assert!(stored_cc_forbids_stale(&malformed));
}

#[test]
fn stale_egress_forces_edge_revalidate() {
    // A stale serve must neutralize the backend's long edge freshness so Cloudflare
    // re-fetches within seconds (and lands on the background-refreshed entry) instead
    // of pinning the stale body for the 7-day s-maxage — the CF-poison class. A short
    // public TTL (not no-store) keeps CF request-coalescing and browser bfcache alive.
    let mut h = hdrs(&[
        (
            "cache-control",
            "public, max-age=300, s-maxage=604800, stale-while-revalidate=600",
        ),
        ("cloudflare-cdn-cache-control", "max-age=604800"),
        ("cdn-cache-control", "max-age=604800"),
        ("expires", "Wed, 21 Oct 2099 07:28:00 GMT"),
        // build_hit_response stamps this on every hit; on a STALE entry it exceeds the
        // TTL, so it must be neutralized or the 30s window is expired-on-arrival (#131).
        ("age", "7200"),
        ("content-type", "text/html"),
    ]);
    apply_stale_cf_egress(&mut h);
    let cc = h.get("cache-control").unwrap().to_str().unwrap();
    assert_eq!(
        cc, "public, max-age=30, must-revalidate",
        "stale serve must emit a short public TTL, got `{cc}`"
    );
    assert!(
        !cc.contains("no-store"),
        "no-store on the stale main resource defeats CF coalescing and bfcache"
    );
    assert_eq!(
        h.get(http::header::AGE).unwrap(),
        "0",
        "Age must be reset to 0 so the 30s window starts at this stale serve, not \
         `max-age=30` minus a 7200s Age (which arrives already expired) (#131)"
    );
    assert!(
        !h.contains_key("cloudflare-cdn-cache-control"),
        "CDN-Cache-Control overrides Cache-Control at the CF edge — must be dropped"
    );
    assert!(!h.contains_key("cdn-cache-control"));
    assert!(
        !h.contains_key(http::header::EXPIRES),
        "a far-future Expires would pin the stale body on an Expires-honoring intermediary"
    );
    assert_eq!(
        h.get(HDR_CACHE_STATUS).unwrap(),
        "stale",
        "observability marker"
    );
    // Unrelated headers (the body's content-type) survive.
    assert_eq!(h.get(CONTENT_TYPE).unwrap(), "text/html");
}
