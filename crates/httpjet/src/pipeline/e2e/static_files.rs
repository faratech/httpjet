use super::*;

#[cfg(feature = "allocount")]
#[tokio::test(flavor = "current_thread")]
#[ignore = "manual allocation probe; run this exact test alone with allocount"]
async fn static_head_allocation_probe() {
    use std::sync::atomic::Ordering::Relaxed;
    let args = std::env::args().collect::<Vec<_>>();
    assert!(args.iter().any(|arg| arg == "--exact"));
    assert!(
        args.iter().any(|arg| arg == "--test-threads=1")
            || args.windows(2).any(|pair| pair == ["--test-threads", "1"]),
        "run the allocation probe with a single test thread (--test-threads=1)"
    );
    struct MemoGuard(bool);
    impl Drop for MemoGuard {
        fn drop(&mut self) {
            super::fast_memo::ENABLED.store(self.0, Relaxed);
        }
    }
    let _memo = MemoGuard(super::fast_memo::ENABLED.swap(false, Relaxed));
    let root = temp_root("static-head-allocation-probe");
    std::fs::write(root.join("asset.txt"), b"static allocation fixture").unwrap();
    let state = build_state(root.clone());
    let mut request = get(CANON_HOST, "/asset.txt", None);
    for index in 0..256 {
        request.headers_mut().insert(
            http::header::HeaderName::from_bytes(format!("x-count-{index}").as_bytes()).unwrap(),
            http::HeaderValue::from_static("fixed-input-header"),
        );
    }
    for _ in 0..32 {
        let response = fast_serve_req(&state, &request).await.unwrap();
        assert_eq!(identity_bytes(response), b"static allocation fixture");
    }
    let before = crate::allocount::ALLOC_COUNT.load(Relaxed);
    for _ in 0..256 {
        let response = fast_serve_req(&state, &request).await.unwrap();
        assert_eq!(response.status(), http::StatusCode::OK);
        assert_eq!(identity_bytes(response), b"static allocation fixture");
    }
    let allocations = crate::allocount::ALLOC_COUNT.load(Relaxed) - before;
    assert_eq!(state.metrics.fast_memo_hits.load(Relaxed), 0);
    println!(
        "static_head_allocation_probe requests=256 headers=256 allocations={allocations} memo_hits=0 scope=fast_static_with_body_validation"
    );
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn htaccess_file_etag_applies_before_revalidation_on_both_static_paths() {
    let root = temp_root("file-etag");
    std::fs::create_dir(root.join("nested")).unwrap();
    std::fs::write(root.join(".htaccess"), "FileETag Off\n").unwrap();
    std::fs::write(
        root.join("nested/.htaccess"),
        "FileETag +Size\n<Files index.html>\nFileETag None\n</Files>\n",
    )
    .unwrap();
    for path in ["plain.txt", "nested/file.txt", "nested/index.html"] {
        std::fs::write(root.join(path), b"hello\n").unwrap();
    }
    let state = build_state_htaccess(root.clone());
    let size_etag = "\"6;;;\"";
    for (path, want, status) in [
        ("/plain.txt", None, 200),
        ("/nested/", None, 200),
        ("/nested/file.txt", Some(size_etag), 304),
    ] {
        let original = get(CANON_HOST, path, None);
        let full = run(&state, get(CANON_HOST, path, None)).await;
        let fast = fast_serve_req(&state, &original).await.expect("on-core");
        for response in [&full, &fast] {
            assert_eq!(response.status(), 200, "{path}");
            assert_eq!(header_str(response, "etag"), want, "{path}");
            assert!(response.headers().contains_key(header::LAST_MODIFIED));
        }
        let request = get(CANON_HOST, path, Some(size_etag));
        let conditional = run(&state, get(CANON_HOST, path, Some(size_etag))).await;
        let fast = fast_serve_req(&state, &request).await.expect("on-core");
        assert_eq!(conditional.status(), status, "{path}");
        assert_eq!(fast.status(), status, "{path}");
    }
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn static_get_serves_litespeed_etag_and_revalidates_to_304() {
    let root = temp_root("static");
    let path = root.join("hello.txt");
    std::fs::write(&path, b"hello\n").unwrap();
    let state = build_state(root);

    // First GET: 200, the body, and a LiteSpeed-shaped ETag "<size>-<mtime>-<inode>;;;".
    let resp = run(&state, get(CANON_HOST, "/hello.txt", None)).await;
    assert_eq!(resp.status(), 200);
    let etag = resp
        .headers()
        .get(header::ETAG)
        .expect("static 200 must carry an ETag (fileETag=28)")
        .to_str()
        .unwrap()
        .to_string();
    assert!(
        etag.starts_with('"') && etag.ends_with(";;;\""),
        "unexpected ETag shape: {etag}"
    );
    assert_eq!(
        etag.matches('-').count(),
        2,
        "ETag must be size-mtime-inode: {etag}"
    );
    assert_eq!(body_bytes(resp.into_body()).as_ref(), b"hello\n");

    // A second GET is served through the static body cache. Mutating the source
    // file must invalidate that cached body through the unified PageStore path.
    let resp = run(&state, get(CANON_HOST, "/hello.txt", None)).await;
    assert_eq!(resp.status(), 200);
    assert!(matches!(resp.body(), Body::Full(_)));
    assert_eq!(body_bytes(resp.into_body()).as_ref(), b"hello\n");

    // Conditional revalidation with that exact ETag → 304 Not Modified, no body.
    let resp = run(&state, get(CANON_HOST, "/hello.txt", Some(&etag))).await;
    assert_eq!(resp.status(), 304);

    std::fs::write(&path, b"hello after edit\n").unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    let resp = run(&state, get(CANON_HOST, "/hello.txt", None)).await;
    assert_eq!(resp.status(), 200);
    assert!(matches!(resp.body(), Body::Full(_)));
    assert_eq!(body_bytes(resp.into_body()).as_ref(), b"hello after edit\n");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn status_guard_applies_to_a_real_static_not_modified_response() {
    let root = temp_root("header-304-guard");
    std::fs::write(root.join("public.txt"), b"ordinary public response").unwrap();
    std::fs::write(
        root.join(".htaccess"),
        "CacheLookup public on\nHeader set X-LiteSpeed-Cache-Control public,max-age=60\nHeader always set X-Selected not-modified \"expr=%{REQUEST_STATUS} == 304\"\n",
    )
    .unwrap();
    let mut config = hj_pagecache::StoreConfig::default();
    config.max_static_obj_bytes = 0;
    let store = Arc::new(hj_pagecache::PageStore::new(config));
    let state = build_state_inner(
        root.clone(),
        Vec::new(),
        Vec::new(),
        true,
        Some(store.clone()),
        None,
        |_| {},
    );
    for _ in 0..3 {
        let response = run(&state, get(CANON_HOST, "/public.txt", None)).await;
        assert_eq!(response.status(), http::StatusCode::OK);
        assert!(!response.headers().contains_key("x-selected"));
    }
    let response = run(&state, get(CANON_HOST, "/public.txt", Some("*"))).await;
    assert_eq!(response.status(), http::StatusCode::NOT_MODIFIED);
    assert_eq!(response.headers()["x-selected"], "not-modified");
    assert_eq!(store.stats().entries, 0);
    std::fs::remove_dir_all(root).unwrap();
}

/// Without a free descriptor the server knows nothing about a file, a script or a
/// listing: a 5xx, never a 404 or 403 that a CDN may keep. A `.htaccess` that cannot be
/// opened still denies.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn running_out_of_descriptors_answers_a_server_error() {
    if crate::uring::tests::ran_in_child(
        "pipeline::e2e::static_files::running_out_of_descriptors_answers_a_server_error",
    ) {
        return;
    }
    let root = temp_root("no-descriptors");
    for dir in ["list", "rules"] {
        std::fs::create_dir(root.join(dir)).unwrap();
    }
    std::fs::write(
        root.join(".htaccess"),
        "RewriteEngine On\nRewriteRule ^go$ /app.php [L]\n",
    )
    .unwrap();
    std::fs::write(root.join("rules/.htaccess"), "Header set X-Rules seen\n").unwrap();
    for file in [
        "warm.txt",
        "page.txt",
        "app.php",
        "list/a.txt",
        "rules/page.txt",
    ] {
        std::fs::write(root.join(file), b"body").unwrap();
    }
    let state = build_state_inner(root.clone(), vec![], vec![], true, None, None, |server| {
        server.index_files.clear();
        let vhost = server.vhosts.get_mut(VHOST).unwrap().config.as_mut();
        let vhost = Arc::make_mut(vhost.unwrap());
        vhost.index_files.clear();
        vhost.autoindex = true;
    });
    let status = async |path: &str| run(&state, get(CANON_HOST, path, None)).await.status();

    assert_eq!(status("/warm.txt").await, 200);
    let mut answers = Vec::new();
    for (path, free) in [
        ("/page.txt", 0),
        ("/app.php", 0),
        ("/go", 0),
        ("/list/", 1),
        ("/rules/page.txt", 0),
    ] {
        let held = crate::uring::tests::leave_descriptors(free);
        let on_core = fast_serve_req(&state, &get(CANON_HOST, path, None)).await;
        let full = status(path).await;
        drop(held);
        assert!(on_core.is_none(), "{path}");
        answers.push((path, full.as_u16()));
    }
    let expected = [
        ("/page.txt", 503),
        ("/app.php", 503),
        ("/go", 503),
        ("/list/", 503),
        ("/rules/page.txt", 403),
    ];
    assert_eq!(answers, expected);
    for path in ["/page.txt", "/list/"] {
        assert_eq!(status(path).await, 200, "{path}");
    }
    std::fs::remove_dir_all(root).unwrap();
}

/// Regression (#1010): a declared vhost whose file has no `<docRoot>` (LSWS's stub
/// `default.xml`) is skipped as OLS skips it. The server still starts, the other
/// vhost serves, and the stub's mapped host answers 503.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn vhost_without_doc_root_is_skipped_and_its_host_answers_503() {
    let root = write_stub_vhost_root("stub-vhost", "<virtualHostConfig></virtualHostConfig>");
    let cfg = hj_config::load(&root).expect("a stub vhost must not fail the whole load");
    assert!(cfg.vhosts["stub"].config.is_none());
    let state = ServerState::new(
        Arc::new(cfg),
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
    .unwrap();

    let good = run(&state, get("good.test", "/page.txt", None)).await;
    assert_eq!(good.status(), http::StatusCode::OK);
    assert_eq!(&body_bytes(good.into_body())[..], b"good vhost body");
    for path in ["/page.txt", "/"] {
        let stub = run(&state, get("stub.test", path, None)).await;
        assert_eq!(
            stub.status(),
            http::StatusCode::SERVICE_UNAVAILABLE,
            "{path}"
        );
    }
    let unknown = run(&state, get("other.test", "/page.txt", None)).await;
    assert_eq!(unknown.status(), http::StatusCode::NOT_FOUND);
    remove_root(root);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn errordocument_public_static_target_keeps_original_status() {
    const CUSTOM: &[u8] = b"custom public 404";
    let root = temp_root("errordoc-static-control");
    std::fs::create_dir(root.join("errors")).unwrap();
    std::fs::write(root.join("errors/404.html"), CUSTOM).unwrap();
    std::fs::write(
        root.join(".htaccess"),
        "ErrorDocument 404 /errors/404.html\n",
    )
    .unwrap();
    let state = build_state_htaccess(root);

    let response = run(&state, get(CANON_HOST, "/missing", None)).await;
    assert_eq!(response.status(), http::StatusCode::NOT_FOUND);
    assert_eq!(body_bytes(response.into_body()).as_ref(), CUSTOM);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn compile_time_response_transform_runs_on_full_and_on_core_funnels() {
    let root = temp_root("extension-response");
    std::fs::write(root.join("visible.txt"), b"visible").unwrap();
    let mut state = build_state(root);
    let mut registry = hj_extension::ExtensionRegistry::new();
    registry
        .register_response_transform("test.header", Arc::new(ExtensionHeader))
        .unwrap();
    Arc::get_mut(&mut state).unwrap().extensions = Arc::new(registry);

    let full = run(&state, get(CANON_HOST, "/visible.txt", None)).await;
    assert_eq!(full.headers()["x-compile-extension"], "ran");

    let fast = fast_serve_get(&state, "/visible.txt")
        .await
        .expect("a response-only extension leaves the on-core path available");
    assert_eq!(fast.headers()["x-compile-extension"], "ran");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn static_context_default_charset_applies_without_other_overrides() {
    let doc_root = temp_root("context-charset");
    std::fs::create_dir_all(doc_root.join("assets")).unwrap();
    std::fs::write(doc_root.join("assets/readme.txt"), b"hello").unwrap();
    let context = Context {
        kind: ContextKind::Static,
        uri: "/assets".into(),
        location: None,
        handler: None,
        enabled: true,
        allow_browse: true,
        extra_headers: Vec::new(),
        inherit_extra_headers: true,
        add_default_charset: Some(true),
        charset: Some("ISO-8859-1".into()),
        cache_policy: None,
        bandwidth_limit: 0,
        max_body_override: None,
        timeout_override: None,
        sub_filter: None,
    };
    let state = build_state_with(doc_root, vec![context], Vec::new());

    let resp = run(&state, get(CANON_HOST, "/assets/readme.txt", None)).await;
    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.headers()[header::CONTENT_TYPE],
        "text/plain; charset=ISO-8859-1"
    );
}

/// #828: a plain nested static context inherits its parent's addDefaultCharset
/// on the dispatch, fast_serve and ErrorDocument paths.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nested_static_context_inherits_parent_default_charset() {
    let doc_root = temp_root("context-charset-nested");
    std::fs::create_dir_all(doc_root.join("assets/img/errors")).unwrap();
    std::fs::write(doc_root.join("assets/img/readme.txt"), b"hello").unwrap();
    std::fs::write(doc_root.join("assets/img/errors/404.txt"), b"nope").unwrap();
    std::fs::write(
        doc_root.join(".htaccess"),
        "ErrorDocument 404 /assets/img/errors/404.txt\n",
    )
    .unwrap();
    let contexts = vec![
        static_ctx("/assets/", None, Some(true), Some("ISO-8859-1")),
        static_ctx("/assets/img/", None, None, None),
        static_ctx("/assets/img/errors/", None, Some(false), None),
    ];
    let state = build_state_inner(doc_root, contexts, Vec::new(), true, None, None, |_| {});

    let resp = run(&state, get(CANON_HOST, "/assets/img/readme.txt", None)).await;
    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.headers()[header::CONTENT_TYPE],
        "text/plain; charset=ISO-8859-1"
    );
    let resp = fast_serve_get(&state, "/assets/img/readme.txt")
        .await
        .expect("plain static serves on-core");
    assert_eq!(
        resp.headers()[header::CONTENT_TYPE],
        "text/plain; charset=ISO-8859-1"
    );
    // An explicit `off` in the innermost context beats the inherited charset,
    // including for the ErrorDocument static subrequest.
    let resp = run(&state, get(CANON_HOST, "/assets/img/missing.txt", None)).await;
    assert_eq!(resp.status(), 404);
    assert_eq!(resp.headers()[header::CONTENT_TYPE], "text/plain");
    assert_eq!(body_bytes(resp.into_body()).as_ref(), b"nope");
}

/// #828: the ErrorDocument subrequest maps its own path's inherited charset.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn error_document_static_subrequest_inherits_context_charset() {
    let doc_root = temp_root("context-charset-errordoc");
    std::fs::create_dir_all(doc_root.join("assets/errors")).unwrap();
    std::fs::write(doc_root.join("assets/errors/404.txt"), b"nope").unwrap();
    std::fs::write(
        doc_root.join(".htaccess"),
        "ErrorDocument 404 /assets/errors/404.txt\n",
    )
    .unwrap();
    let contexts = vec![
        static_ctx("/assets/", None, Some(true), Some("ISO-8859-1")),
        static_ctx("/assets/errors/", None, None, None),
    ];
    let state = build_state_inner(doc_root, contexts, Vec::new(), true, None, None, |_| {});
    let resp = run(&state, get(CANON_HOST, "/missing.txt", None)).await;
    assert_eq!(resp.status(), 404);
    assert_eq!(
        resp.headers()[header::CONTENT_TYPE],
        "text/plain; charset=ISO-8859-1"
    );
    assert_eq!(body_bytes(resp.into_body()).as_ref(), b"nope");
}

/// #829: a static context located AT the docroot still strips its URI (OLS
/// translate), on dispatch and fast_serve alike.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn docroot_located_static_context_strips_its_uri() {
    let doc_root = temp_root("context-docroot-strip");
    std::fs::create_dir_all(doc_root.join("assets")).unwrap();
    std::fs::write(doc_root.join("x.css"), b"stripped").unwrap();
    std::fs::write(doc_root.join("assets/x.css"), b"unstripped").unwrap();
    let contexts = vec![static_ctx("/assets/", Some(doc_root.clone()), None, None)];
    let state = build_state_with(doc_root, contexts, Vec::new());

    let resp = run(&state, get(CANON_HOST, "/assets/x.css", None)).await;
    assert_eq!(resp.status(), 200);
    assert_eq!(body_bytes(resp.into_body()).as_ref(), b"stripped");
    let resp = fast_serve_get(&state, "/assets/x.css")
        .await
        .expect("plain static serves on-core");
    assert_eq!(body_bytes(resp.into_body()).as_ref(), b"stripped");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn context_bandwidth_limit_stamps_per_conn_rate_extension() {
    let doc_root = temp_root("bw-context");
    std::fs::create_dir_all(doc_root.join("dl")).unwrap();
    std::fs::write(doc_root.join("dl/big.txt"), vec![b'x'; 4096]).unwrap();
    std::fs::write(doc_root.join("index.html"), b"<html>ok</html>").unwrap();
    let throttled = Context {
        kind: ContextKind::Static,
        uri: "/dl".into(),
        location: None,
        handler: None,
        enabled: true,
        allow_browse: true,
        extra_headers: Vec::new(),
        inherit_extra_headers: true,
        add_default_charset: None,
        charset: None,
        cache_policy: None,
        bandwidth_limit: 250_000,
        max_body_override: None,
        timeout_override: None,
        sub_filter: None,
    };
    let state = build_state_with(doc_root, vec![throttled], Vec::new());

    let resp = run(&state, get(CANON_HOST, "/dl/big.txt", None)).await;
    assert_eq!(resp.status(), 200);
    assert_eq!(
        resp.extensions()
            .get::<super::PerConnBandwidth>()
            .map(|b| b.0),
        Some(250_000),
        "the matched context's bandwidthLimit must reach the transport extension"
    );

    let unthrottled = run(&state, get(CANON_HOST, "/index.html", None)).await;
    assert_eq!(unthrottled.status(), 200);
    assert!(
        unthrottled
            .extensions()
            .get::<super::PerConnBandwidth>()
            .is_none(),
        "paths outside the throttled context must not carry a rate stamp"
    );
}

/// A request with neither Host nor an absolute-form authority is routed by the full
/// pipeline (which falls back to the TLS SNI); the on-core path must not resolve it to
/// the default vhost on its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fast_serve_bridges_a_request_without_host() {
    let doc_root = temp_root("fastserve-no-host");
    std::fs::write(doc_root.join("robots.txt"), b"default vhost").unwrap();
    let state = build_state_inner(
        doc_root.clone(),
        Vec::new(),
        Vec::new(),
        false,
        None,
        None,
        |_| {},
    );
    let mut req = get(CANON_HOST, "/robots.txt", None);
    assert!(
        fast_serve(
            &state,
            LISTENER,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            SocketAddr::from(([127, 0, 0, 1], 443)),
            40000,
            true,
            false,
            false,
            Proto::Http1,
            None,
            &req,
        )
        .await
        .is_some(),
        "control: with a Host the on-core path serves"
    );
    req.headers_mut().remove(header::HOST);
    assert!(
        fast_serve(
            &state,
            LISTENER,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            SocketAddr::from(([127, 0, 0, 1], 443)),
            40000,
            true,
            false,
            false,
            Proto::Http1,
            None,
            &req,
        )
        .await
        .is_none(),
        "a Host-less request must be bridged to the SNI-aware pipeline"
    );
    let reasons: std::collections::HashMap<_, _> = state.metrics.fast_bridge.snapshot().collect();
    assert_eq!(
        reasons["no_host"], 1,
        "the bridge is counted under its gate"
    );
    assert_eq!(
        reasons.values().sum::<u64>(),
        1,
        "the served request counts no bridge"
    );
    std::fs::remove_dir_all(doc_root).unwrap();
}

/// An edited access file must change rewrite results as soon as it is parsed again,
/// not when the outcome cached for the old rules expires.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_edited_rule_set_is_not_answered_from_the_old_rules_outcome() {
    let doc_root = temp_root("outcome-edit");
    std::fs::write(doc_root.join("b.txt"), b"b").unwrap();
    std::fs::write(doc_root.join("c.txt"), b"c").unwrap();
    let access_file = doc_root.join(".htaccess");
    std::fs::write(
        &access_file,
        "RewriteEngine On\nRewriteRule ^a$ /b.txt [L]\n",
    )
    .unwrap();
    let state = build_state_opts(
        doc_root.clone(),
        TestStateOpts {
            htaccess: true,
            rewrite_tuning: crate::state::RewriteTuning {
                outcome_ttl: std::time::Duration::from_secs(60),
                ..Default::default()
            },
            ..Default::default()
        },
        |_| {},
    );
    for _ in 0..2 {
        let resp = run(&state, get(CANON_HOST, "/a", None)).await;
        assert_eq!(body_bytes(resp.into_body()).as_ref(), b"b");
    }
    std::fs::write(
        &access_file,
        "RewriteEngine On\nRewriteRule ^a$ /c.txt [L]\n",
    )
    .unwrap();
    // Past the access-file cache's one-second revalidation interval.
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    let resp = run(&state, get(CANON_HOST, "/a", None)).await;
    assert_eq!(body_bytes(resp.into_body()).as_ref(), b"c");
    std::fs::remove_dir_all(doc_root).ok();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn distinct_static_queries_can_share_headers_but_never_request_ids_or_hits() {
    use std::sync::atomic::Ordering::Relaxed;
    let root = temp_root("static-query-headers");
    std::fs::write(root.join("query.txt"), b"original bytes").unwrap();
    for request_ids in [false, true] {
        let mut state = build_state(root.clone());
        Arc::get_mut(&mut state).unwrap().request_id_header = request_ids;
        let mut ids = std::collections::HashSet::new();
        let mut repeated = 0;
        for seq in 0..16 {
            let path = format!("/query.txt?ids={request_ids}&item={seq}");
            let response = serve_file_page_as(&state, &path, Proto::Http2)
                .await
                .expect("eligible static GET");
            let response = hj_core::stamp_date(response);
            assert_eq!(response.status(), http::StatusCode::OK);
            let fields = if let Some(h) = response.extensions().get::<hj_core::SharedHeaders>() {
                assert!(!request_ids);
                assert!(response.headers().is_empty());
                repeated += 1;
                h.0.as_ref()
            } else {
                response.headers()
            };
            assert_eq!(fields.get_all(header::DATE).iter().count(), 1);
            assert!(fields.contains_key(header::ETAG));
            if request_ids {
                assert!(ids.insert(fields["x-request-id"].clone()));
            }
            assert_eq!(&body_bytes(response.into_body())[..], b"original bytes");
        }
        assert_eq!(state.metrics.fast_memo_hits.load(Relaxed), 0);
        assert_eq!(repeated != 0, !request_ids);
    }
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn recent_static_miss_keeps_error_documents_and_rechecks_changed_files_and_pages() {
    use super::early_bridge::Mode;
    let root = temp_root("recent-missing-asset");
    std::fs::write(root.join("oops.html"), b"custom missing").unwrap();
    std::fs::write(root.join(".htaccess"), "ErrorDocument 404 /oops.html\n").unwrap();
    let store = Arc::new(hj_pagecache::PageStore::new(hj_pagecache::StoreConfig {
        standard_cc_vhosts: vec![VHOST.into()],
        path_presence: true,
        ..Default::default()
    }));
    let state = build_state_full(root.clone(), vec![], vec![], Some(store.clone()), None);
    let reasons = || -> std::collections::HashMap<&'static str, u64> {
        state.metrics.fast_bridge.snapshot().collect()
    };
    let path = "/new.txt";
    state.early_bridge.set_mode(Mode::On);
    assert!(fast_serve_get(&state, path).await.is_none());
    assert_eq!(reasons()["static_status"], 1);
    assert!(fast_serve_get(&state, "/new.txt?other").await.is_none());
    assert_eq!(reasons()["early_cache_absent"], 1);
    let miss = run(&state, get(CANON_HOST, path, None)).await;
    assert_eq!(miss.status(), http::StatusCode::NOT_FOUND);
    assert_eq!(body_bytes(miss.into_body()), b"custom missing"[..]);
    for mode in [Mode::Off, Mode::Scripts] {
        state.early_bridge.set_mode(mode);
        assert!(fast_serve_get(&state, path).await.is_none());
    }
    assert_eq!(reasons()["static_status"], 3);
    state.early_bridge.set_mode(Mode::On);
    std::fs::write(root.join("new.txt"), b"present now").unwrap();
    let file = run(&state, get(CANON_HOST, path, None)).await;
    assert_eq!(file.status(), http::StatusCode::OK);
    assert_eq!(body_bytes(file.into_body()), b"present now"[..]);
    seed_public_entry(&state, &store, path, b"page here").await;
    let page = fast_serve_get(&state, path).await.unwrap();
    assert!(is_cache_hit(Some(&page)));
    assert_eq!(body_bytes(page.into_body()), b"page here"[..]);
    std::fs::remove_dir_all(root).unwrap();
}

// ─── R6: reserved cache endpoints are intercepted BEFORE the on-core fast path.
// A docroot file sitting at the reserved name must not answer a GET probe.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reserved_paths_are_intercepted_before_the_fast_path() {
    let doc_root = temp_root("reserved");
    std::fs::write(doc_root.join("__hj_cache_ready"), b"vhost imposter\n").unwrap();
    let forwarder = crate::purge::PurgeEndpoint::new();
    let state = build_state_full(
        doc_root.clone(),
        Vec::new(),
        Vec::new(),
        None,
        Some(forwarder),
    );

    // GET (the method the fast path serves) at the reserved name must return
    // the endpoint contract, not the docroot file. With no persisted store the
    // boot warm-scan is trivially complete -> 200 + ready:1.
    let resp = fast_serve_get(&state, "/__hj_cache_ready")
        .await
        .expect("reserved path intercepted on-core");
    assert_eq!(
        resp.status(),
        200,
        "endpoint contract, never the imposter file"
    );
    assert_eq!(
        resp.headers()
            .get("x-hj-cache-ready")
            .and_then(|v| v.to_str().ok()),
        Some("1")
    );
    assert_ne!(
        body_bytes(resp.into_body()).as_ref(),
        b"vhost imposter\n".as_ref(),
        "the docroot file at the reserved name must not be served"
    );

    let _ = std::fs::remove_dir_all(doc_root);
}

/// #1502: two writers on one file each rotate it, and the one that did not goes on
/// writing to the archive.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn vhosts_that_share_a_log_file_share_its_rotation() {
    let doc_root = temp_root("shared-log");
    let logs = doc_root.join("shared");
    std::fs::create_dir_all(&logs).unwrap();
    let file = |rolling_bytes| hj_core::config::VhostLogFile {
        path: logs.join("sites.log"),
        rolling_bytes,
        keep_days: 0,
        log_headers: 0,
        log_notes: Vec::new(),
    };
    let state = build_state_inner(
        doc_root.clone(),
        Vec::new(),
        Vec::new(),
        false,
        None,
        None,
        |config| {
            let first = config.vhosts.values().next().unwrap().clone();
            for name in ["a.test", "b.test"] {
                let mut decl = first.clone();
                decl.name = name.into();
                let vhost = Arc::make_mut(decl.config.as_mut().unwrap());
                vhost.access_log_file = Some(file(1000));
                vhost.error_log_file = Some(file(1000));
                config.vhosts.insert(name.into(), decl);
            }
        },
    );
    assert!(crate::state::conflicting_log_files(&state.server).is_empty());
    let mut differing = state.server.as_ref().clone();
    let vhost = differing.vhosts.get_mut("b.test").unwrap();
    let config = Arc::make_mut(vhost.config.as_mut().unwrap());
    config.access_log_file.as_mut().unwrap().keep_days = 7;
    let conflicts = crate::state::conflicting_log_files(&differing);
    assert!(
        conflicts.len() == 1 && conflicts[0].contains("those of vhost 'a.test' apply"),
        "{conflicts:?}"
    );
    let mut unified = state.server.as_ref().clone();
    let vhost = unified.vhosts.get_mut("b.test").unwrap();
    let config = Arc::make_mut(vhost.config.as_mut().unwrap());
    config.access_log_file.as_mut().unwrap().path =
        unified.server_root.join("logs/httpjet_access.log");
    let conflicts = crate::state::conflicting_log_files(&unified);
    assert!(
        conflicts.len() == 1 && conflicts[0].contains("those of the server's access log apply"),
        "{conflicts:?}"
    );

    let line = "x".repeat(99);
    state.vhost_access_logs["a.test"].logger.log_line(&line);
    state.vhost_access_logs["b.test"].logger.log_line(&line);
    state.vhost_error_logs["b.test"].log_line(&line);
    for _ in 0..8 {
        state.vhost_access_logs["a.test"].logger.log_line(&line);
    }
    for name in ["a.test", "b.test"] {
        let access = state.vhost_access_logs[name].logger.as_ref().clone();
        access.shutdown().await;
        state.vhost_error_logs[name]
            .as_ref()
            .clone()
            .shutdown()
            .await;
    }
    let mut sizes: Vec<u64> = std::fs::read_dir(&logs)
        .unwrap()
        .map(|entry| entry.unwrap().metadata().unwrap().len())
        .collect();
    sizes.sort();
    assert_eq!(sizes, [100, 1000], "one full archive and the new live file");

    // Its writer has stopped, so this line is shed.
    state.vhost_access_logs["a.test"].logger.log_line(&line);
    let metrics = crate::metrics::render(&state);
    for total in ["access", "error"] {
        let want = format!("\nhttpjet_log_{total}_dropped_lines_total 1\n");
        assert!(metrics.contains(&want), "{want}");
    }
    let _ = std::fs::remove_dir_all(doc_root);
}

// #914: a non-ASCII User-Agent / Referer is logged escaped, not as "-".
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn non_ascii_request_headers_are_logged_escaped() {
    let doc_root = temp_root("nonascii-log");
    std::fs::write(doc_root.join("n914.txt"), b"x").unwrap();
    let state = build_state(doc_root.clone());
    let mut req = get(CANON_HOST, "/n914.txt", None);
    req.headers_mut().insert(
        header::USER_AGENT,
        http::HeaderValue::from_bytes(b"caf\xc3\xa9/\xff").unwrap(),
    );
    req.headers_mut().insert(
        header::REFERER,
        http::HeaderValue::from_bytes(b"https://r.test/\xe9").unwrap(),
    );
    assert_eq!(run(&state, req).await.status(), 200);
    let line = unified_access_line(&state, "/n914.txt").await;
    if line.starts_with('{') {
        assert!(line.contains(r#""user_agent":"café/\\xff""#), "{line}");
        assert!(
            line.contains(r#""referer":"https://r.test/\\xe9""#),
            "{line}"
        );
    } else {
        assert!(
            line.contains(r#" "https://r.test/\xe9" "caf\xc3\xa9/\xff""#),
            "{line}"
        );
    }
    let _ = std::fs::remove_dir_all(doc_root);
}

// #916: a request no vhost routes (404), and the loopback purge/ready
// endpoints on both entry paths, are counted and access-logged on the unified
// log; the responses themselves are unchanged.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unrouted_and_reserved_endpoint_requests_are_counted_and_logged() {
    use crate::purge::READY_PATH;
    let doc_root = temp_root("unrouted-log");
    let state = build_state_full(
        doc_root.clone(),
        Vec::new(),
        Vec::new(),
        None,
        Some(crate::purge::PurgeEndpoint::new()),
    );
    let before = state.telemetry.requests_total();
    let unrouted = handle(
        state.clone(),
        "no-such-listener",
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        SocketAddr::from(([127, 0, 0, 1], 80)),
        40000,
        false,
        false,
        false,
        None,
        Proto::Http1,
        None,
        get("stray.test", "/unrouted-916?q=1", None),
    )
    .await;
    assert_eq!(unrouted.status(), 404);
    let line = unified_access_line(&state, "/unrouted-916?q=1").await;
    assert!(line.contains("404") && line.contains("reqid="), "{line}");

    let ready = run(&state, get(CANON_HOST, &format!("{READY_PATH}?full"), None)).await;
    assert_eq!(ready.status(), 200);
    unified_access_line(&state, &format!("{READY_PATH}?full")).await;
    let on_core = fast_serve_get(&state, &format!("{READY_PATH}?core"))
        .await
        .expect("reserved path intercepted on-core");
    assert_eq!(on_core.status(), 200);
    unified_access_line(&state, &format!("{READY_PATH}?core")).await;
    assert_eq!(
        state.telemetry.requests_total() - before,
        3,
        "unrouted 404 + both ready probes are counted"
    );
    let _ = std::fs::remove_dir_all(doc_root);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn multi_range_request_serves_framed_multipart_byteranges() {
    // (Tier 2) The full funnel: a comma-separated Range over a static file leaves
    // the pipeline as a framed multipart/byteranges 206 with an exact Content-Length
    // (the transports then carry the buffered body untouched).
    let doc_root = temp_root("multipart-e2e");
    let data: Vec<u8> = (0u32..1000).map(|i| (i % 251) as u8).collect();
    std::fs::write(doc_root.join("blob.bin"), &data).unwrap();
    let state = build_state(doc_root);

    let req = http::Request::builder()
        .method("GET")
        .uri("/blob.bin")
        .header(header::HOST, CANON_HOST)
        .header(header::RANGE, "bytes=0-9,100-109")
        .body(hj_core::empty_incoming())
        .unwrap();
    let resp = run(&state, req).await;
    assert_eq!(resp.status(), http::StatusCode::PARTIAL_CONTENT);
    let ct = resp.headers()[header::CONTENT_TYPE]
        .to_str()
        .unwrap()
        .to_owned();
    let boundary = ct
        .strip_prefix("multipart/byteranges; boundary=")
        .expect("multipart content type")
        .to_owned();
    let mut expect = Vec::new();
    for (s, e) in [(0usize, 9usize), (100usize, 109usize)] {
        expect.extend_from_slice(
            format!("\r\n--{boundary}\r\nContent-Type: application/octet-stream\r\nContent-Range: bytes {s}-{e}/1000\r\n\r\n")
                .as_bytes(),
        );
        expect.extend_from_slice(&data[s..=e]);
    }
    expect.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    match resp.into_body() {
        Body::Full(bytes) => {
            assert_eq!(
                bytes.len(),
                expect.len(),
                "Content-Length covers the whole framed entity"
            );
            assert_eq!(&bytes[..], &expect[..]);
        }
        _ => panic!("multipart must be a buffered full body"),
    }
}

/// An expires rule stamps `Cache-Control: public`. A response that sets a cookie
/// belongs to one visitor and must not get it.
#[test]
fn expires_by_type_never_marks_a_cookie_setting_response_public() {
    let transform = crate::pipeline::ExpiresTransform {
        expires: Arc::new(hj_compress::ExpiresRules::from_pairs([(
            "text/html",
            "A3600",
        )])),
        expires_enabled: true,
        vhost_expires: Default::default(),
        vhost_expires_enabled: Default::default(),
    };
    let ctx = ctx_for_transform();
    let page = |cookie: bool| {
        let mut builder = http::Response::builder()
            .status(200)
            .header(header::CONTENT_TYPE, "text/html");
        if cookie {
            builder = builder.header(header::SET_COOKIE, "sid=1; Path=/");
        }
        builder.body(Body::Empty).unwrap()
    };
    let mut plain = page(false);
    transform.apply(&ctx, &mut plain);
    assert_eq!(
        plain.headers()[header::CACHE_CONTROL],
        "public, max-age=3600"
    );
    let mut personal = page(true);
    transform.apply(&ctx, &mut personal);
    assert!(!personal.headers().contains_key(header::CACHE_CONTROL));
    assert!(!personal.headers().contains_key(header::EXPIRES));
}

/// #815/#816: a plain static context nested under a location-override context
/// serves `$DOC_ROOT + uri` (not the parent's location) on dispatch AND the
/// on-core fast path, and inherits the parent's extraHeaders before its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nested_plain_static_context_keeps_docroot_and_inherits_headers() {
    let root = temp_root("nested-static-docroot");
    let alt = temp_root("nested-static-alt");
    std::fs::create_dir_all(root.join("docs/sub")).unwrap();
    std::fs::write(root.join("docs/sub/a.txt"), b"DOCROOT").unwrap();
    std::fs::create_dir_all(alt.join("sub")).unwrap();
    std::fs::write(alt.join("sub/a.txt"), b"ALT-SUB").unwrap();
    std::fs::write(alt.join("b.txt"), b"ALT").unwrap();
    let mut parent = plain_context(ContextKind::Static, "/docs/");
    parent.location = Some(alt.clone());
    parent.extra_headers = vec![
        ("X-Parent".into(), "p".into()),
        ("Cache-Control".into(), "public, max-age=60".into()),
    ];
    let mut child = plain_context(ContextKind::Static, "/docs/sub/");
    child.extra_headers = vec![("X-Child".into(), "c".into())];
    let state = build_state_with(root.clone(), vec![parent, child], Vec::new());

    let resp = run(&state, get(CANON_HOST, "/docs/sub/a.txt", None)).await;
    assert_eq!(resp.status(), http::StatusCode::OK);
    assert_eq!(resp.headers()["x-parent"], "p");
    assert_eq!(resp.headers()["x-child"], "c");
    assert_eq!(resp.headers()["cache-control"], "public, max-age=60");
    assert_eq!(response_text(resp).await, "DOCROOT");

    {
        let resp = fast_serve_get(&state, "/docs/sub/a.txt")
            .await
            .expect("on-core");
        assert_eq!(resp.status(), http::StatusCode::OK);
        assert_eq!(resp.headers()["x-parent"], "p");
        assert_eq!(resp.headers()["x-child"], "c");
        assert_eq!(response_text(resp).await, "DOCROOT");
    }

    let resp = run(&state, get(CANON_HOST, "/docs/b.txt", None)).await;
    assert_eq!(resp.headers()["x-parent"], "p");
    assert!(resp.headers().get("x-child").is_none());
    assert_eq!(response_text(resp).await, "ALT");
    std::fs::remove_dir_all(root).ok();
    std::fs::remove_dir_all(alt).ok();
}

/// #815: a static ErrorDocument under a location-override context renders from
/// that context's root, exactly as a direct request for the page would.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn static_errordocument_under_location_context_uses_its_root() {
    let root = temp_root("errordoc-context-docroot");
    let alt = temp_root("errordoc-context-alt");
    std::fs::create_dir_all(root.join("errors")).unwrap();
    std::fs::write(root.join("errors/404.html"), b"DOCROOT-404").unwrap();
    std::fs::write(alt.join("404.html"), b"ALT-404").unwrap();
    std::fs::write(
        root.join(".htaccess"),
        "ErrorDocument 404 /errors/404.html\n",
    )
    .unwrap();
    let mut errors = plain_context(ContextKind::Static, "/errors/");
    errors.location = Some(alt.clone());
    let state = build_state_inner(
        root.clone(),
        vec![errors],
        Vec::new(),
        true,
        None,
        None,
        |_| {},
    );
    let direct = run(&state, get(CANON_HOST, "/errors/404.html", None)).await;
    assert_eq!(response_text(direct).await, "ALT-404");
    let resp = run(&state, get(CANON_HOST, "/missing", None)).await;
    assert_eq!(resp.status(), http::StatusCode::NOT_FOUND);
    assert_eq!(response_text(resp).await, "ALT-404");
    std::fs::remove_dir_all(root).ok();
    std::fs::remove_dir_all(alt).ok();
}

/// (#897) `.htaccess` `Header set X-LiteSpeed-*` on a static file: the on-core
/// path must bridge (never serve or memoize the control headers), and the full
/// pipeline strips them and executes the purge, with or without a page cache.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fast_serve_static_control_headers_bridge_and_full_pipeline_strips() {
    let root = temp_root("fast-static-control-headers");
    std::fs::write(root.join("sitemap.xml"), b"<urlset/>").unwrap();
    std::fs::write(root.join("plain.txt"), b"plain").unwrap();
    std::fs::write(root.join("tagged.txt"), b"tagged").unwrap();
    std::fs::write(
        root.join(".htaccess"),
        "<Files sitemap.xml>\n\
         Header set X-LiteSpeed-Cache-Control \"no-cache\"\n\
         Header set X-LiteSpeed-Tag \"sitemap\"\n\
         Header set X-LiteSpeed-Vary \"cookie=xf_style_id\"\n\
         Header set X-LiteSpeed-Purge \"*\"\n\
         </Files>\n\
         <Files tagged.txt>\n\
         Header set X-LiteSpeed-Cache-Control \"public, max-age=3600\"\n\
         </Files>\n",
    )
    .unwrap();
    let store = Arc::new(hj_pagecache::PageStore::new(
        hj_pagecache::StoreConfig::default(),
    ));
    let cached = build_state_inner(
        root.clone(),
        Vec::new(),
        Vec::new(),
        true,
        Some(store.clone()),
        None,
        |_| {},
    );
    let uncached = build_state_htaccess(root.clone());
    for state in [&cached, &uncached] {
        let req = get(CANON_HOST, "/sitemap.xml", None);
        for _ in 0..3 {
            assert!(
                fast_serve_from(state, IpAddr::V4(Ipv4Addr::LOCALHOST), &req)
                    .await
                    .is_none(),
                "on-core path served a response carrying control headers"
            );
        }
        let before = store.purge_epoch();
        let full = run(state, get(CANON_HOST, "/sitemap.xml", None)).await;
        assert_eq!(full.status(), http::StatusCode::OK);
        assert_no_control_headers(&full, "full pipeline static");
        assert_eq!(body_bytes(full.into_body()).as_ref(), b"<urlset/>");
        if Arc::ptr_eq(state, &cached) {
            assert!(
                store.purge_epoch() > before,
                "static Header set purge dropped"
            );
        }
        // Cache directives without a purge are stripped on-core (no bridge).
        let tagged = fast_serve_from(
            state,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            &get(CANON_HOST, "/tagged.txt", None),
        )
        .await
        .expect("a tagged static file without a purge stays on-core");
        assert_eq!(tagged.status(), http::StatusCode::OK);
        assert_no_control_headers(&tagged, "on-core tagged static");
        // An unrelated file in the same tree stays on-core.
        let plain = fast_serve_from(
            state,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            &get(CANON_HOST, "/plain.txt", None),
        )
        .await;
        assert_eq!(plain.map(|r| r.status()), Some(http::StatusCode::OK));
    }
    std::fs::remove_dir_all(root).ok();
}

/// The static handler may substitute a precompressed sibling the prediction
/// never judged; when that sibling is a symlink into a denied tree the on-core
/// path must bridge like dispatch()'s opened-target backstop.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fast_serve_checks_a_symlinked_precompressed_sibling() {
    let root = temp_root("fast-precomp-symlink");
    std::fs::create_dir(root.join("restricted")).unwrap();
    std::fs::create_dir(root.join("pub")).unwrap();
    std::fs::write(root.join("restricted/secret.txt.gz"), b"SECRET-GZ-BYTES").unwrap();
    std::fs::write(root.join("restricted/.htaccess"), "Require all denied\n").unwrap();
    std::fs::write(root.join("pub/file.txt"), b"public bytes").unwrap();
    std::os::unix::fs::symlink(
        root.join("restricted/secret.txt.gz"),
        root.join("pub/file.txt.gz"),
    )
    .unwrap();
    std::fs::write(root.join(".htaccess"), "# root\n").unwrap();
    let state = build_state_htaccess(root.clone());
    // (#941) Both paths refuse the sibling and fall back to the identity file.
    let gz = || get_with(CANON_HOST, "/pub/file.txt", &[("accept-encoding", "gzip")]);
    let slow = run(&state, gz()).await;
    let req = gz();
    let fast = fast_serve_from(&state, IpAddr::V4(Ipv4Addr::LOCALHOST), &req)
        .await
        .expect("identity primary serves on-core");
    for resp in [slow, fast] {
        assert_eq!(resp.status(), http::StatusCode::OK);
        assert_eq!(identity_bytes(resp), b"public bytes");
    }
    // The identity representation is still served on-core.
    let plain = fast_serve_get(&state, "/pub/file.txt").await;
    assert_eq!(plain.map(|r| r.status()), Some(http::StatusCode::OK));
    std::fs::remove_dir_all(root).ok();
}

/// `Header always` ops reach ErrorDocument replacements and every generated
/// 403/410, once each; `onsuccess` ops never do, even when an external
/// ErrorDocument turns the error into a 302 (Apache `ap_send_error_response`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn header_always_survives_error_documents_and_generated_errors() {
    let root = temp_root("header-always-errors");
    std::fs::create_dir(root.join("errors")).unwrap();
    std::fs::write(root.join("errors/404.html"), b"custom 404").unwrap();
    std::fs::write(root.join("ok.txt"), b"ok").unwrap();
    std::fs::write(root.join("secret.txt"), b"s").unwrap();
    std::fs::write(root.join("deny.txt"), b"d").unwrap();
    std::fs::write(
        root.join(".htaccess"),
        "Header always set X-Frame-Options DENY\n\
         Header always add X-Trial one\n\
         Header set X-Onsuccess yes\n\
         ErrorDocument 404 /errors/404.html\n\
         ErrorDocument 410 \"gone page\"\n\
         ErrorDocument 403 https://errors.example/denied\n\
         RewriteEngine On\n\
         RewriteRule ^secret - [F]\n\
         RewriteRule ^old - [G]\n\
         <Files \"deny.txt\">\nRequire all denied\n</Files>\n",
    )
    .unwrap();
    let state = build_state_htaccess(root.clone());
    let trial_count = |r: &Response| r.headers().get_all("x-trial").iter().count();

    let ok = run(&state, get(CANON_HOST, "/ok.txt", None)).await;
    assert_eq!(ok.status(), 200);
    assert_eq!(ok.headers()["x-frame-options"], "DENY");
    assert_eq!(ok.headers()["x-onsuccess"], "yes");
    assert_eq!(trial_count(&ok), 1);

    let missing = run(&state, get(CANON_HOST, "/missing", None)).await;
    assert_eq!(missing.status(), 404);
    assert_eq!(missing.headers()["x-frame-options"], "DENY");
    assert_eq!(trial_count(&missing), 1);
    assert!(missing.headers().get("x-onsuccess").is_none());
    assert_eq!(body_bytes(missing.into_body()).as_ref(), b"custom 404");

    let gone = run(&state, get(CANON_HOST, "/old", None)).await;
    assert_eq!(gone.status(), 410);
    assert_eq!(gone.headers()["x-frame-options"], "DENY");
    assert_eq!(trial_count(&gone), 1);

    for path in ["/secret.txt", "/deny.txt"] {
        let denied = run(&state, get(CANON_HOST, path, None)).await;
        assert_eq!(denied.status(), 302, "{path}");
        assert_eq!(
            denied.headers()[header::LOCATION],
            "https://errors.example/denied"
        );
        assert_eq!(denied.headers()["x-frame-options"], "DENY", "{path}");
        assert_eq!(trial_count(&denied), 1, "{path}");
        assert!(denied.headers().get("x-onsuccess").is_none(), "{path}");
    }
    std::fs::remove_dir_all(root).ok();
}

/// (#775) HEAD on a compressible static file advertises the encoded GET's
/// headers (no identity length, no Accept-Ranges), identically on both paths.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn compressible_static_head_matches_get_headers() {
    let root = temp_root("gz-head");
    std::fs::write(root.join("a.txt"), b"x".repeat(6000)).unwrap();
    std::fs::write(root.join("small.txt"), b"tiny").unwrap();
    let state = build_state(root.clone());
    let ae = ("accept-encoding", "gzip");
    let get = run(&state, get_with(CANON_HOST, "/a.txt", &[ae])).await;
    let head = run(&state, head_with("/a.txt", &[ae])).await;
    let req = head_with("/a.txt", &[ae]);
    let fast = fast_serve_req(&state, &req).await.expect("on-core HEAD");
    assert_eq!(head.status(), 200);
    assert!(matches!(head.body(), Body::Empty));
    let [ce, etag, vary, ranges, len] = encoding_headers(&head);
    assert_eq!(ce.as_deref(), Some("gzip"));
    assert_eq!(
        etag,
        get.headers()
            .get(header::ETAG)
            .map(|v| v.to_str().unwrap().to_string())
    );
    assert_eq!(vary.as_deref(), Some("Accept-Encoding"));
    assert_eq!(ranges, None);
    assert_eq!(len, None);
    assert_eq!(encoding_headers(&fast), encoding_headers(&head));

    // No shared codec, or below the minimum size: identity headers, like GET.
    for (path, headers) in [("/a.txt", &[][..]), ("/small.txt", &[ae][..])] {
        let get = run(&state, get_with(CANON_HOST, path, headers)).await;
        let head = run(&state, head_with(path, headers)).await;
        assert!(head.headers().get(header::CONTENT_ENCODING).is_none());
        assert_eq!(encoding_headers(&head), encoding_headers(&get), "{path}");
    }
    std::fs::remove_dir_all(root).ok();
}

/// Regression (#1020): OLS/LSWS honour the `no-gzip` env (`[E=no-gzip:1]`,
/// `SetEnvIf… no-gzip`; `0` or `!no-gzip` re-enables): the GET, its HEAD and
/// 304, and a precompressed sibling all stay identity, on both serve paths.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_gzip_env_serves_identity() {
    let root = temp_root("no-gzip");
    let body = b"x".repeat(6000);
    for name in [
        "page.txt", "nogz.txt", "zero.txt", "keep.txt", "data.csv", "sib.txt",
    ] {
        std::fs::write(root.join(name), &body).unwrap();
    }
    std::fs::write(root.join("sib.txt.gz"), b"\x1f\x8b-precompressed-sibling").unwrap();
    std::fs::write(
        root.join(".htaccess"),
        "SetEnvIfNoCase Request_URI \\.CSV$ no-gzip\n\
         SetEnvIf Request_URI ^/keep\\.txt$ no-gzip\n\
         RewriteEngine On\n\
         RewriteRule ^/?(nogz|sib)\\.txt$ - [E=no-gzip:1]\n\
         RewriteRule ^/?zero\\.txt$ - [E=no-gzip:0]\n\
         RewriteRule ^/?keep\\.txt$ - [E=!no-gzip]\n",
    )
    .unwrap();
    let state = build_state_inner(
        root.clone(),
        Vec::new(),
        Vec::new(),
        true,
        None,
        None,
        |server| {
            server
                .mime
                .by_suffix
                .insert("csv".to_string(), "text/csv".to_string());
        },
    );
    let ae = ("accept-encoding", "gzip");
    for (path, encoded) in [
        ("/page.txt", true),
        ("/nogz.txt", false),
        ("/data.csv", false),
        ("/sib.txt", false),
        ("/zero.txt", true),
        ("/keep.txt", true),
    ] {
        let slow = run(&state, get_with(CANON_HOST, path, &[ae])).await;
        let req = get_with(CANON_HOST, path, &[ae]);
        let fast = fast_serve_req(&state, &req).await.expect("served on-core");
        for resp in [slow, fast] {
            assert_eq!(resp.status(), 200, "{path}");
            assert_eq!(
                resp.headers().contains_key(header::CONTENT_ENCODING),
                encoded,
                "{path}"
            );
            if !encoded {
                assert!(resp.headers().get(header::VARY).is_none(), "{path}");
                assert_eq!(body_bytes(resp.into_body()), body, "{path}");
            }
        }
    }

    let head = run(&state, head_with("/nogz.txt", &[ae])).await;
    let [ce, etag, vary, _, len] = encoding_headers(&head);
    assert_eq!((ce, vary), (None, None));
    assert_eq!(len.as_deref(), Some("6000"));
    let req = head_with("/nogz.txt", &[ae]);
    let fast = fast_serve_req(&state, &req).await.expect("on-core HEAD");
    assert_eq!(encoding_headers(&fast), encoding_headers(&head));

    let etag = etag.expect("identity ETag");
    let cond = || {
        get_with(
            CANON_HOST,
            "/nogz.txt",
            &[ae, ("if-none-match", etag.as_str())],
        )
    };
    let slow = run(&state, cond()).await;
    let req = cond();
    let fast = fast_serve_req(&state, &req).await.expect("on-core 304");
    for resp in [slow, fast] {
        assert_eq!(resp.status(), 304);
        assert!(resp.headers().get(header::VARY).is_none());
    }
    std::fs::remove_dir_all(root).ok();
}

/// (#789) HEAD ignores Range, so it still describes the GET's precompressed sibling.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn head_with_range_still_describes_the_precompressed_sibling() {
    let root = temp_root("head-range-sibling");
    std::fs::write(root.join("a.txt"), b"x".repeat(6000)).unwrap();
    std::fs::write(
        root.join("a.txt.gz"),
        b"\x1f\x8b-not-really-gzip-but-a-sibling",
    )
    .unwrap();
    let state = build_state(root.clone());
    let ae = ("accept-encoding", "gzip");
    let get = run(&state, get_with(CANON_HOST, "/a.txt", &[ae])).await;
    let head = run(&state, head_with("/a.txt", &[ae, ("range", "bytes=0-9")])).await;
    assert_eq!(head.status(), 200);
    assert_eq!(encoding_headers(&head), encoding_headers(&get));
    std::fs::remove_dir_all(root).ok();
}

fn no_symlinks(cfg: &mut ServerConfig) {
    let decl = cfg.vhosts.get_mut(VHOST).unwrap();
    decl.allow_symbol_link = Some(false);
    if let Some(vhost) = decl.config.as_mut() {
        Arc::make_mut(vhost).allow_symbol_link = false;
    }
}

/// (#795) Without symlinks the on-core path still judges the file it opens:
/// a DirectoryIndex or a precompressed sibling denied by its own `<Files>`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fast_serve_judges_index_and_sibling_without_symlinks() {
    let root = temp_root("fast-nosym-target");
    std::fs::create_dir(root.join("dir")).unwrap();
    std::fs::write(root.join("dir/index.html"), b"SECRET INDEX").unwrap();
    std::fs::write(
        root.join("dir/.htaccess"),
        "<Files \"index.html\">\nRequire all denied\n</Files>\n",
    )
    .unwrap();
    std::fs::write(root.join("page.txt"), b"x".repeat(100)).unwrap();
    std::fs::write(root.join("page.txt.gz"), b"GZSECRET").unwrap();
    std::fs::write(
        root.join(".htaccess"),
        "<FilesMatch \"\\.gz$\">\nRequire all denied\n</FilesMatch>\n",
    )
    .unwrap();
    let state = build_state_inner(
        root.clone(),
        Vec::new(),
        Vec::new(),
        true,
        None,
        None,
        no_symlinks,
    );
    assert_eq!(
        run(&state, get_with(CANON_HOST, "/dir/", &[]))
            .await
            .status(),
        403
    );
    assert!(
        fast_serve_get(&state, "/dir/").await.is_none(),
        "index served on-core"
    );
    // (#941) The denied sibling never reaches the client; the allowed primary is
    // served instead, identically on both paths.
    let gz = get_with(CANON_HOST, "/page.txt", &[("accept-encoding", "gzip")]);
    let slow = run(&state, gz).await;
    let gz = get_with(CANON_HOST, "/page.txt", &[("accept-encoding", "gzip")]);
    let fast = fast_serve_from(&state, IpAddr::V4(Ipv4Addr::LOCALHOST), &gz)
        .await
        .expect("allowed primary serves on-core");
    for resp in [slow, fast] {
        assert_eq!(resp.status(), 200);
        assert_eq!(identity_bytes(resp), b"x".repeat(100));
    }
    let plain = fast_serve_get(&state, "/page.txt").await;
    assert_eq!(plain.map(|r| r.status()), Some(http::StatusCode::OK));
    std::fs::remove_dir_all(root).ok();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn directory_deflate_applies_to_matching_static_types_on_both_paths() {
    let root = temp_root("directory-deflate");
    let payload = b"feed output fixture\n".repeat(128);
    for path in ["feeds/nested", "outside"] {
        std::fs::create_dir_all(root.join(path)).unwrap();
    }
    for path in [
        "feeds/a.atom",
        "feeds/b.jsonld",
        "feeds/nested/a.atom",
        "outside/a.atom",
    ] {
        std::fs::write(root.join(path), &payload).unwrap();
    }
    std::fs::write(
        root.join(".htaccess"),
        "AddType application/atom+xml .atom\nAddType application/ld+json .jsonld\n",
    )
    .unwrap();
    std::fs::write(
        root.join("feeds/.htaccess"),
        "<IfModule mod_deflate.c>\nAddOutputFilterByType DEFLATE application/atom+xml\n\
         AddOutputFilterByType DEFLATE application/ld+json\n</IfModule>\n",
    )
    .unwrap();
    std::fs::write(
        root.join("feeds/nested/.htaccess"),
        "AddOutputFilterByType DEFLATE application/ld+json\n",
    )
    .unwrap();
    let state = build_state_htaccess(root.clone());
    let gzip = [("accept-encoding", "gzip")];
    for (path, encoded) in [
        ("/feeds/a.atom", true),
        ("/feeds/b.jsonld", true),
        ("/feeds/nested/a.atom", false),
        ("/outside/a.atom", false),
    ] {
        let fast_request = get_with(CANON_HOST, path, &gzip);
        let full = run(&state, get_with(CANON_HOST, path, &gzip)).await;
        let fast = fast_serve_req(&state, &fast_request)
            .await
            .expect("on-core");
        for response in [full, fast] {
            assert_eq!(response.status(), 200, "{path}");
            assert_eq!(
                header_str(&response, "content-encoding"),
                encoded.then_some("gzip"),
                "{path}"
            );
            assert_eq!(identity_bytes(response), payload, "{path}");
        }
    }
    let range = run(
        &state,
        get_with(
            CANON_HOST,
            "/feeds/a.atom",
            &[("accept-encoding", "gzip"), ("range", "bytes=0-15")],
        ),
    )
    .await;
    assert_eq!(range.status(), 206);
    assert!(header_str(&range, "content-encoding").is_none());
    let Body::File(file) = range.into_body() else {
        panic!("expected a ranged static file");
    };
    assert_eq!(file.cached_ranged().unwrap().as_ref(), &payload[..16]);
    std::fs::remove_dir_all(root).unwrap();
}

/// #802: a context kind httpjet does not route never falls through to static
/// serving (the parser rejects it; this is the runtime backstop).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unrouted_context_kind_never_serves_static() {
    let root = temp_root("unrouted-context-kind");
    std::fs::create_dir_all(root.join("app")).unwrap();
    std::fs::write(root.join("app/run.py"), b"SOURCE").unwrap();
    let state = build_state_inner(
        root.clone(),
        vec![plain_context(ContextKind::Other, "/app/")],
        Vec::new(),
        false,
        None,
        None,
        |_| {},
    );
    assert!(
        fast_serve_req(&state, &get(CANON_HOST, "/app/run.py", None))
            .await
            .is_none()
    );
    let resp = run(&state, get(CANON_HOST, "/app/run.py", None)).await;
    assert_eq!(resp.status(), 503);
    assert_ne!(response_text(resp).await, "SOURCE");
    std::fs::remove_dir_all(root).ok();
}

/// (#814) An ErrorDocument inside an `allowBrowse 0` context is refused like
/// any other request there; the built-in page is used instead.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn error_document_never_serves_from_an_allow_browse_off_context() {
    let root = temp_root("errdoc-allow-browse");
    std::fs::create_dir_all(root.join("private")).unwrap();
    std::fs::write(root.join("private/secret.html"), b"SECRET").unwrap();
    std::fs::write(
        root.join(".htaccess"),
        "ErrorDocument 404 /private/secret.html\nErrorDocument 403 /private/secret.html\n",
    )
    .unwrap();
    let mut private = plain_context(ContextKind::Static, "/private/");
    private.allow_browse = false;
    let state = build_state_inner(
        root.clone(),
        vec![private],
        Vec::new(),
        true,
        None,
        None,
        |_| {},
    );
    for (path, status) in [("/missing", 404), ("/private/secret.html", 403)] {
        let resp = run(&state, get_with(CANON_HOST, path, &[])).await;
        assert_eq!(resp.status(), status, "{path}");
        let body = body_bytes(resp.into_body());
        assert!(
            !body.windows(6).any(|w| w == b"SECRET"),
            "{path} leaked the denied page"
        );
    }
    std::fs::remove_dir_all(root).ok();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn xml_autoindex_respects_directory_policy() {
    let root = write_stub_vhost_root(
        "xml-autoindex",
        r#"
        <virtualHostConfig>
            <docRoot>$VH_ROOT/html</docRoot>
            <index><autoIndex>1</autoIndex></index>
            <allowSymbolLink>1</allowSymbolLink>
            <htAccess><allowOverride>31</allowOverride></htAccess>
            <contextList>
                <context><type>static</type><uri>/context-off/</uri><autoIndex>0</autoIndex></context>
                <context><type>static</type><uri>/context-denied/</uri><allowBrowse>0</allowBrowse></context>
                <context><type>static</type><uri>/mapped/</uri><location>$VH_ROOT/elsewhere/</location></context>
            </contextList>
        </virtualHostConfig>
    "#,
    );
    for name in [
        "public",
        "context-off",
        "context-denied",
        "options-off",
        "options-all-off",
        "acl-denied",
        "mapped",
        "with-index",
    ] {
        let directory = root.join("html").join(name);
        std::fs::create_dir_all(&directory).unwrap();
        std::fs::write(directory.join("entry.txt"), "entry").unwrap();
    }
    std::fs::create_dir(root.join("elsewhere")).unwrap();
    std::fs::write(root.join("html/with-index/index.html"), "index page").unwrap();
    std::fs::write(
        root.join("html/options-off/.htaccess"),
        "Options -Indexes
",
    )
    .unwrap();
    std::fs::write(
        root.join("html/options-all-off/.htaccess"),
        "Options All -Indexes\n",
    )
    .unwrap();
    std::fs::write(root.join("html/public/hidden.txt"), "hidden file").unwrap();
    std::fs::write(root.join("html/public/backup.sql"), "dump").unwrap();
    std::fs::write(root.join("html/public/notes.bak"), "old").unwrap();
    std::fs::create_dir(root.join("html/public/sealed")).unwrap();
    std::fs::write(
        root.join("html/public/sealed/.htaccess"),
        "Require all denied\n",
    )
    .unwrap();
    std::fs::create_dir(root.join("html/public/open")).unwrap();

    std::fs::write(
        root.join("html/public/.htaccess"),
        "ErrorDocument 404 /missing-fallback.html\nHeader always set Cache-Control private,no-store\nHeader set X-Listing-Status ready \"expr=%{REQUEST_STATUS} == 200\"\n<Files \"*.sql\">\nRequire all denied\n</Files>\nIndexIgnore *.bak\n",
    ).unwrap();
    std::fs::write(root.join("html/missing-fallback.html"), "missing fallback").unwrap();

    let protected = root.join("html/protected");
    std::fs::create_dir_all(protected.join("nested")).unwrap();
    std::fs::write(protected.join(".htaccess"), "Require all denied\n").unwrap();
    std::fs::write(protected.join("nested/private.txt"), "protected").unwrap();
    std::os::unix::fs::symlink(protected.join("nested"), root.join("html/alias")).unwrap();

    std::fs::create_dir(root.join("outside")).unwrap();
    std::os::unix::fs::symlink(root.join("outside"), root.join("html/outside")).unwrap();

    let mut cfg = hj_config::load(&root).unwrap();
    cfg.security.access_deny_dir = vec![
        root.join("html/acl-denied/*").display().to_string(),
        root.join("html/public/hidden.txt").display().to_string(),
    ];
    let state = ServerState::new(
        Arc::new(cfg),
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
    .unwrap();
    let response = run(&state, get("stub.test", "/public/", None)).await;
    assert_eq!(response.status(), http::StatusCode::OK);
    assert_eq!(
        response.headers()[header::CACHE_CONTROL],
        "private,no-store"
    );
    assert_eq!(response.headers()["x-listing-status"], "ready");
    let body = body_bytes(response.into_body());
    let listing = std::str::from_utf8(&body).unwrap();
    assert!(listing.contains("entry.txt"), "{listing}");
    assert!(!listing.contains("hidden.txt"), "{listing}");
    assert!(
        !listing.contains("backup.sql"),
        "refused entry listed: {listing}"
    );
    assert!(
        !listing.contains("sealed") && listing.contains("open/"),
        "a subdirectory its own access file refuses is not listed: {listing}"
    );
    assert!(
        !listing.contains("notes.bak"),
        "IndexIgnore entry listed: {listing}"
    );

    let missing = run(&state, get("stub.test", "/public/absent/", None)).await;
    assert_eq!(missing.status(), 404);
    assert_eq!(&body_bytes(missing.into_body())[..], b"missing fallback");

    let indexed = run(&state, get("stub.test", "/with-index/", None)).await;
    assert_eq!(indexed.status(), http::StatusCode::OK);
    assert_eq!(&body_bytes(indexed.into_body())[..], b"index page");

    for (path, status) in [
        ("/context-off/", http::StatusCode::NOT_FOUND),
        ("/options-off/", http::StatusCode::NOT_FOUND),
        ("/options-all-off/", http::StatusCode::NOT_FOUND),
        ("/public/backup.sql", http::StatusCode::FORBIDDEN),
        ("/mapped/", http::StatusCode::NOT_FOUND),
        ("/missing/", http::StatusCode::NOT_FOUND),
        ("/context-denied/", http::StatusCode::FORBIDDEN),
        ("/acl-denied/", http::StatusCode::FORBIDDEN),
        ("/alias/", http::StatusCode::FORBIDDEN),
        ("/outside/", http::StatusCode::FORBIDDEN),
        ("/acl-denied/entry.txt", http::StatusCode::FORBIDDEN),
    ] {
        let response = run(&state, get("stub.test", path, None)).await;
        assert_eq!(response.status(), status, "{path}");
    }
    remove_root(root);
}

/// (#943) A static 304 carries the expiresByType Cache-Control/Expires its 200
/// does, on dispatch() and on the on-core path alike.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn static_304_keeps_expires_by_type_headers() {
    let root = temp_root("expires-304");
    std::fs::write(root.join("a.txt"), b"expiring body").unwrap();
    let state = build_state_inner(
        root.clone(),
        Vec::new(),
        Vec::new(),
        false,
        None,
        None,
        |cfg| {
            cfg.expires = hj_core::config::ExpiresConfig {
                enabled: true,
                enable_declared: true,
                by_type: vec![("text/plain".into(), "A3600".into())],
            };
        },
    );
    let full = run(&state, get(CANON_HOST, "/a.txt", None)).await;
    assert_eq!(full.status(), 200);
    let cc = full.headers()[header::CACHE_CONTROL].clone();
    assert_eq!(cc, "public, max-age=3600");
    assert!(full.headers().contains_key(header::EXPIRES));
    let etag = full.headers()[header::ETAG].to_str().unwrap().to_owned();
    let lm = full.headers()[header::LAST_MODIFIED]
        .to_str()
        .unwrap()
        .to_owned();
    let revalidations = [
        get(CANON_HOST, "/a.txt", Some(&etag)),
        get_with(CANON_HOST, "/a.txt", &[("if-modified-since", &lm)]),
    ];
    for req in revalidations {
        let fast = fast_serve_from(&state, IpAddr::V4(Ipv4Addr::LOCALHOST), &req).await;
        let slow = run(&state, req).await;
        for resp in std::iter::once(slow).chain(fast) {
            assert_eq!(resp.status(), 304);
            assert_eq!(resp.headers()[header::CACHE_CONTROL], cc);
            assert!(resp.headers().contains_key(header::EXPIRES));
        }
    }
    std::fs::remove_dir_all(root).ok();
}

fn assert_expiry_headers(response: &Response, status: u16, cache_control: &str) {
    assert_eq!(response.status(), status);
    assert_eq!(response.headers()[header::CACHE_CONTROL], cache_control);
    assert!(response.headers().contains_key(header::EXPIRES));
}

async fn assert_htaccess_expiring_responses(state: Arc<ServerState>) {
    {
        let response = run(&state, get(CANON_HOST, "/robots.txt", None)).await;
        assert_expiry_headers(&response, 200, "public, max-age=172800");
    }
    {
        let response = run(&state, get(CANON_HOST, "/default.webmanifest", None)).await;
        assert_expiry_headers(&response, 200, "public, max-age=172800");
    }
    {
        let response = run(
            &state,
            get_with(
                CANON_HOST,
                "/default.webmanifest",
                &[("range", "bytes=0-1")],
            ),
        )
        .await;
        assert_expiry_headers(&response, 206, "public, max-age=172800");
    }

    let etag = {
        let response = run(&state, get(CANON_HOST, "/logo.png", None)).await;
        assert_expiry_headers(&response, 200, "public, max-age=31536000");
        response.headers()[header::ETAG]
            .to_str()
            .unwrap()
            .to_owned()
    };
    {
        let response = run(&state, get(CANON_HOST, "/logo.png", Some(&etag))).await;
        assert_expiry_headers(&response, 304, "public, max-age=31536000");
    }
    {
        let request = get(CANON_HOST, "/logo.png", Some(&etag));
        let response = fast_serve_from(&state, IpAddr::V4(Ipv4Addr::LOCALHOST), &request)
            .await
            .expect("static 304 serves on-core");
        assert_expiry_headers(&response, 304, "public, max-age=31536000");
    }
    {
        let response = run(&state, get(CANON_HOST, "/pinned.txt", None)).await;
        assert_eq!(
            response.headers()[header::CACHE_CONTROL],
            "public, max-age=7"
        );
        assert!(!response.headers().contains_key(header::EXPIRES));
    }
    {
        let response = run(
            &state,
            get_with(
                CANON_HOST,
                "/robots.txt",
                &[("authorization", "Basic eA==")],
            ),
        )
        .await;
        assert_eq!(
            response.headers()[header::CACHE_CONTROL],
            "private, no-store"
        );
        assert!(!response.headers().contains_key(header::EXPIRES));
    }
    {
        let response = run(
            &state,
            get_with(CANON_HOST, "/robots.txt", &[("range", "bytes=0-1")]),
        )
        .await;
        assert_expiry_headers(&response, 206, "public, max-age=172800");
    }
    {
        let response = run(
            &state,
            get_with(CANON_HOST, "/logo.png", &[("range", "bytes=0-1")]),
        )
        .await;
        assert_expiry_headers(&response, 206, "public, max-age=31536000");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn htaccess_expires_applies_default_type_status_and_precedence() {
    let (root, state) = htaccess_expires_fixture();
    tokio::spawn(assert_htaccess_expiring_responses(state))
        .await
        .unwrap();
    std::fs::remove_dir_all(root).ok();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn htaccess_expires_rule_inherits_native_activation() {
    // Native exact and wildcard entries are both ExpiresByType MIME settings,
    // so each outranks the lower-level context's ExpiresDefault in OLS.
    for (server_enabled, vhost_enabled, native_glob, expected_age) in [
        (true, None, None, Some(172800)),
        (true, None, Some("text/plain"), Some(60)),
        (true, None, Some("*/*"), Some(60)),
        (false, None, None, None),
        (false, Some(true), None, Some(172800)),
    ] {
        let root = temp_root("htaccess-expires-native-parent");
        std::fs::create_dir_all(root.join("child")).unwrap();
        std::fs::write(root.join("child/a.txt"), b"body").unwrap();
        std::fs::write(root.join(".htaccess"), "# parent\n").unwrap();
        std::fs::write(
            root.join("child/.htaccess"),
            "ExpiresDefault \"access 2 days\"\n",
        )
        .unwrap();
        let state = build_state_inner(
            root.clone(),
            Vec::new(),
            Vec::new(),
            true,
            None,
            None,
            |config| {
                config.expires = hj_core::config::ExpiresConfig {
                    enabled: server_enabled,
                    enable_declared: true,
                    by_type: native_glob
                        .map(|glob| (glob.to_string(), "A60".into()))
                        .into_iter()
                        .collect(),
                };
                if let Some(enabled) = vhost_enabled {
                    let vhost = config
                        .vhosts
                        .get_mut(VHOST)
                        .unwrap()
                        .config
                        .as_mut()
                        .unwrap();
                    Arc::make_mut(vhost).expires = Some(hj_core::config::ExpiresConfig {
                        enabled,
                        enable_declared: true,
                        by_type: Vec::new(),
                    });
                }
            },
        );
        let response = run(&state, get(CANON_HOST, "/child/a.txt", None)).await;
        assert_eq!(response.status(), 200);
        assert_eq!(
            response
                .headers()
                .get(header::CACHE_CONTROL)
                .and_then(|value| value.to_str().ok()),
            expected_age
                .map(|age| format!("public, max-age={age}"))
                .as_deref(),
            "server_enabled={server_enabled} vhost_enabled={vhost_enabled:?} native_glob={native_glob:?}"
        );
        assert_eq!(
            response.headers().contains_key(header::EXPIRES),
            expected_age.is_some()
        );
        std::fs::remove_dir_all(root).ok();
    }

    let root = temp_root("htaccess-expires-turns-native-on");
    std::fs::create_dir_all(root.join("child")).unwrap();
    std::fs::write(root.join("child/a.txt"), b"body").unwrap();
    std::fs::write(root.join(".htaccess"), "# parent\n").unwrap();
    std::fs::write(root.join("child/.htaccess"), "ExpiresActive On\n").unwrap();
    let state = build_state_inner(
        root.clone(),
        Vec::new(),
        Vec::new(),
        true,
        None,
        None,
        |config| {
            config.expires = hj_core::config::ExpiresConfig {
                enabled: false,
                enable_declared: true,
                by_type: vec![("text/plain".into(), "A60".into())],
            };
        },
    );
    let response = run(&state, get(CANON_HOST, "/child/a.txt", None)).await;
    assert_eq!(
        response.headers()[header::CACHE_CONTROL],
        "public, max-age=60"
    );
    std::fs::remove_dir_all(root).ok();
}

/// (#944) The mime map's `default` type reaches served responses for a file
/// with no (or an unmapped) suffix, on both paths.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn mime_default_type_serves_unknown_suffixes() {
    let root = temp_root("mime-default");
    std::fs::write(root.join("LICENSE"), b"license text").unwrap();
    let state = build_state_inner(
        root.clone(),
        Vec::new(),
        Vec::new(),
        false,
        None,
        None,
        |cfg| cfg.mime.default_type = Some("text/plain".into()),
    );
    let slow = run(&state, get(CANON_HOST, "/LICENSE", None)).await;
    let fast = fast_serve_get(&state, "/LICENSE").await;
    for resp in std::iter::once(slow).chain(fast) {
        assert_eq!(resp.status(), 200);
        assert_eq!(resp.headers()[header::CONTENT_TYPE], "text/plain");
    }
    std::fs::remove_dir_all(root).ok();
}

/// (#942) A future mtime never yields a Last-Modified past the request time,
/// and the old future date cannot pin a 304, on both paths.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn future_mtime_is_clamped_on_both_paths() {
    let root = temp_root("future-mtime");
    let path = root.join("f.txt");
    std::fs::write(&path, b"from the future").unwrap();
    let future = std::time::SystemTime::now() + std::time::Duration::from_secs(10 * 365 * 86_400);
    std::fs::File::options()
        .write(true)
        .open(&path)
        .unwrap()
        .set_modified(future)
        .unwrap();
    let state = build_state(root.clone());
    let before = std::time::SystemTime::now() - std::time::Duration::from_secs(1);
    let slow = run(&state, get(CANON_HOST, "/f.txt", None)).await;
    let fast = fast_serve_get(&state, "/f.txt").await;
    for resp in std::iter::once(slow).chain(fast) {
        assert_eq!(resp.status(), 200);
        let lm = httpdate::parse_http_date(resp.headers()[header::LAST_MODIFIED].to_str().unwrap())
            .unwrap();
        assert!(lm >= before && lm <= std::time::SystemTime::now(), "{lm:?}");
    }
    let ims = httpdate::fmt_http_date(future);
    let req = || get_with(CANON_HOST, "/f.txt", &[("if-modified-since", &ims)]);
    let fast = fast_serve_from(&state, IpAddr::V4(Ipv4Addr::LOCALHOST), &req()).await;
    let slow = run(&state, req()).await;
    for resp in std::iter::once(slow).chain(fast) {
        assert_eq!(resp.status(), 200);
    }
    std::fs::remove_dir_all(root).ok();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn trusted_zstd_still_compresses_a_primary_with_only_legacy_sidecars() {
    use hj_compress::{Encoding, decode_bytes, encode_bytes};
    let root = temp_root("zstd-sidecar-policy");
    let original = b"body { padding: 0 4px; color: black; }\n".repeat(160);
    std::fs::write(root.join("app.css"), &original).unwrap();
    for (ext, codec) in [("gz", Encoding::Gzip), ("br", Encoding::Brotli)] {
        std::fs::write(
            root.join(format!("app.css.{ext}")),
            encode_bytes(codec, &original, &Default::default()).unwrap(),
        )
        .unwrap();
    }
    let ae = [("accept-encoding", "br,gzip")];
    let mut state = build_state_inner(
        root.clone(),
        Vec::new(),
        Vec::new(),
        true,
        None,
        None,
        |cfg| {
            cfg.mime.by_suffix.insert("css".into(), "text/css".into());
            cfg.security.access_control = vec![hj_core::config::AccessRule {
                spec: "127.0.0.0/8".into(),
                trusted: true,
                allow: true,
            }];
        },
    );
    let request = || get_with(CANON_HOST, "/app.css", &ae);
    let normal = run(&state, request()).await;
    assert_eq!(normal.headers()[header::CONTENT_ENCODING], "br");
    drop(normal);
    let s = Arc::get_mut(&mut state).unwrap();
    s.static_handler = hj_static::StaticFiles::with_egress_conditions().with_cf_send_zstd(true);
    s.compress =
        Arc::new(hj_compress::Compress::from_tuning(&s.server.tuning).with_cf_send_zstd(true));
    for (peer, codec, name) in [
        (Ipv4Addr::LOCALHOST, Encoding::Zstd, "zstd"),
        (Ipv4Addr::new(192, 0, 2, 5), Encoding::Brotli, "br"),
    ] {
        let resp = run_from(&state, peer, request()).await;
        assert_eq!(
            resp.headers()
                .get(header::CONTENT_ENCODING)
                .and_then(|v| v.to_str().ok()),
            Some(name),
            "{peer} {} {:?}",
            resp.status(),
            resp.headers()
        );
        assert_eq!(
            decode_bytes(codec, &body_bytes(resp.into_body())).unwrap(),
            original
        );
        let head = run_from(&state, peer, head_req("/app.css", &ae)).await;
        assert_eq!(head.headers()[header::CONTENT_ENCODING], name);
        assert!(body_bytes(head.into_body()).is_empty());
    }
    let mut range = request();
    range
        .headers_mut()
        .insert(header::RANGE, http::HeaderValue::from_static("bytes=0-10"));
    let resp = run(&state, range).await;
    assert_eq!(resp.status(), 206);
    assert!(!resp.headers().contains_key(header::CONTENT_ENCODING));
    std::fs::remove_dir_all(root).unwrap();
}
