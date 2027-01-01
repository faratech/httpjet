use super::*;

/// A rewrite `[CO=]` cookie reaches the response of the request whose rule set it: on a
/// miss, on a page-cache hit and on a rewrite redirect, and never from the stored copy.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rewrite_cookie_flag_sets_the_cookie_per_request() {
    let root = temp_root("rewrite-cookie");
    std::fs::write(root.join("page.txt"), b"same body for every client").unwrap();
    std::fs::write(
        root.join(".htaccess"),
        "CacheLookup public on\n\
         RewriteEngine On\n\
         RewriteCond %{HTTP_USER_AGENT} Mobile\n\
         RewriteRule ^page\\.txt$ - [CO=view:mobile:.example.com:5]\n\
         RewriteRule ^go$ /page.txt [R=302,L,CO=from:go]\n\
         Header set X-LiteSpeed-Cache-Control \"public,max-age=60\"\n",
    )
    .unwrap();
    let mut config = hj_pagecache::StoreConfig::default();
    config.max_static_obj_bytes = 0;
    let store = Arc::new(hj_pagecache::PageStore::new(config));
    let state = build_state_full(
        root.clone(),
        Vec::new(),
        Vec::new(),
        Some(store.clone()),
        None,
    );
    let as_ua = |path: &str, ua: &str| {
        let mut req = get(CANON_HOST, path, None);
        req.headers_mut()
            .insert(header::USER_AGENT, ua.parse().unwrap());
        req
    };
    let cookies = |resp: &Response| -> Vec<String> {
        resp.headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .map(|v| v.to_str().unwrap().to_string())
            .collect()
    };
    let mobile = "Mozilla/5.0 (iPhone) Mobile Safari";
    let desktop = "Mozilla/5.0 (X11; Linux) Chrome/140";
    for round in 0..3 {
        let resp = run(&state, as_ua("/page.txt", mobile)).await;
        assert_eq!(resp.status(), http::StatusCode::OK);
        assert_eq!(
            cookies(&resp),
            ["view=mobile; Path=/; Domain=.example.com; Max-Age=300"],
            "round {round}"
        );
        let resp = run(&state, as_ua("/page.txt", desktop)).await;
        assert_eq!(resp.status(), http::StatusCode::OK);
        assert!(
            cookies(&resp).is_empty(),
            "round {round}: {:?}",
            cookies(&resp)
        );
    }
    assert!(store.stats().entries >= 1, "the page was stored");
    let resp = run(&state, as_ua("/go", desktop)).await;
    assert_eq!(resp.status(), http::StatusCode::FOUND);
    assert_eq!(cookies(&resp), ["from=go; Path=/"]);
    let _ = std::fs::remove_dir_all(root);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn errordocument_target_directory_rewrite_forbidden_preserves_original_error() {
    const PRIVATE: &[u8] = b"rewrite-protected error document";
    let root = temp_root("errordoc-target-rewrite-forbidden");
    std::fs::create_dir(root.join("private")).unwrap();
    std::fs::write(root.join("private/404.html"), PRIVATE).unwrap();
    std::fs::write(
        root.join("private/.htaccess"),
        "RewriteEngine On\nRewriteRule ^404\\.html$ - [F]\n",
    )
    .unwrap();
    std::fs::write(
        root.join(".htaccess"),
        "ErrorDocument 404 /private/404.html\n",
    )
    .unwrap();
    let state = build_state_htaccess(root);

    assert_builtin_404_without(
        run(&state, get(CANON_HOST, "/missing", None)).await,
        PRIVATE,
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn errordocument_target_does_not_inherit_source_setenvif() {
    const PRIVATE: &[u8] = b"env-protected error document";
    let root = temp_root("errordoc-target-env-isolation");
    std::fs::create_dir(root.join("private")).unwrap();
    std::fs::write(root.join("private/404.html"), PRIVATE).unwrap();
    std::fs::write(
        root.join(".htaccess"),
        "SetEnvIf Request_URI ^/missing$ SOURCE_PATH=1\n\
         ErrorDocument 404 /private/404.html\n",
    )
    .unwrap();
    std::fs::write(
        root.join("private/.htaccess"),
        "Order deny,allow\nDeny from all\nAllow from env=SOURCE_PATH\n",
    )
    .unwrap();
    let state = build_state_htaccess(root);

    assert_builtin_404_without(
        run(&state, get(CANON_HOST, "/missing", None)).await,
        PRIVATE,
    );
}

/// #830: a slashless request for a trailing-slash context URI is OLS's
/// `redirectDir` 301 (query kept, CDN-uncacheable) for static AND proxy contexts;
/// fast_serve bridges it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn slashless_trailing_slash_context_uri_redirects() {
    let doc_root = temp_root("context-slash-redirect");
    std::fs::create_dir_all(doc_root.join("docs-root")).unwrap();
    std::fs::write(doc_root.join("docs-root/index.html"), b"docs").unwrap();
    let mut proxy = static_ctx("/app/", None, None, None);
    proxy.kind = ContextKind::Proxy;
    proxy.handler = Some("test-upstream".into());
    let contexts = vec![
        static_ctx("/docs/", Some(doc_root.join("docs-root")), None, None),
        proxy,
    ];
    // Never dialed: the redirect is answered before proxy routing.
    let unused: SocketAddr = "127.0.0.1:9".parse().unwrap();
    let state = build_state_inner(
        doc_root,
        contexts,
        Vec::new(),
        false,
        None,
        None,
        |server| register_upstream(server, unused),
    );

    for (path, location) in [
        ("/docs?x=1&y", "/docs/?x=1&y"),
        ("/docs", "/docs/"),
        ("/app", "/app/"),
    ] {
        let resp = run(&state, get(CANON_HOST, path, None)).await;
        assert_eq!(resp.status(), 301, "{path}");
        assert_eq!(resp.headers()[header::LOCATION], location, "{path}");
        assert_eq!(
            resp.headers()[header::CACHE_CONTROL],
            "private, no-store",
            "{path}: redirects stay out of the CDN"
        );
        assert!(
            fast_serve_get(&state, path).await.is_none(),
            "{path}: fast_serve bridges the redirect"
        );
    }
    let resp = run(&state, get(CANON_HOST, "/docs/", None)).await;
    assert_eq!(resp.status(), 200);
    assert_eq!(body_bytes(resp.into_body()).as_ref(), b"docs");
    let resp = run(&state, get(CANON_HOST, "/docsx", None)).await;
    assert_eq!(resp.status(), 404, "a sibling name is not the context");
}

mod resolved_static_rewrite_e2e {
    // Full static finalization may use block_in_place. The test body remains on
    // Runtime::block_on's calling thread; memo probes are never spawned/migrated.
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn fresh_state(root: PathBuf, contexts: Vec<Context>) -> Arc<ServerState> {
        static NEXT: AtomicU64 = AtomicU64::new(0xd100_0000);
        let mut state = build_state_inner(root, contexts, Vec::new(), true, None, None, |_| {});
        Arc::get_mut(&mut state).unwrap().generation = NEXT.fetch_add(1, Ordering::Relaxed);
        state
    }

    fn request(path: &str, origin: Option<&str>) -> Request {
        let mut request = get(CANON_HOST, path, None);
        if let Some(origin) = origin {
            request
                .headers_mut()
                .insert(header::ORIGIN, origin.parse().unwrap());
        }
        request
    }

    fn assert_same_response(full: Response, fast: Response, expected: &[u8]) {
        assert_eq!(fast.status(), full.status());
        let mut full_headers = full.headers().clone();
        let mut fast_headers = fast.headers().clone();
        // Generated Date is stamped at different serving boundaries. Every other
        // header, including duplicate values, must remain identical.
        full_headers.remove(header::DATE);
        fast_headers.remove(header::DATE);
        assert_eq!(fast_headers, full_headers);
        assert_eq!(identity_bytes(full), expected);
        assert_eq!(identity_bytes(fast), expected);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn resolved_static_rewrite_same_directory_matches_pipeline_and_memoizes() {
        let root = temp_root("resolved-static-same-dir");
        std::fs::write(root.join("target.txt"), b"same directory target").unwrap();
        std::fs::write(
            root.join(".htaccess"),
            "RewriteEngine On\nRewriteRule ^alias$ target.txt [L]\n\
             <Files \"target.txt\">\nHeader set X-Resolved target\n</Files>\n",
        )
        .unwrap();
        let state = fresh_state(root.clone(), Vec::new());
        let cold = request("/alias", None);
        assert!(
            fast_serve_req(&state, &cold).await.is_none(),
            "a rewritten cache miss keeps file reads off-core"
        );
        let full = run(&state, request("/alias", None)).await;
        assert_eq!(full.status(), http::StatusCode::OK);
        let fast = fast_serve_req(&state, &request("/alias", None))
            .await
            .expect("same-directory static rewrite should serve on-core");
        assert_eq!(fast.headers()["x-resolved"], "target");
        assert_same_response(full, fast, b"same directory target");

        let hits = state.metrics.fast_memo_hits.load(Ordering::Relaxed);
        let repeated = fast_serve_req(&state, &request("/alias", None))
            .await
            .expect("a repeat remains on-core");
        assert_eq!(identity_bytes(repeated), b"same directory target");
        assert_eq!(
            state.metrics.fast_memo_hits.load(Ordering::Relaxed),
            hits + 1,
            "memo admission must use the original alias key"
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn resolved_static_rewrite_ancestor_preserves_final_scope_and_query_semantics() {
        let root = temp_root("resolved-static-ancestor");
        std::fs::create_dir(root.join("source")).unwrap();
        std::fs::write(root.join("target.txt"), b"ancestor target").unwrap();
        std::fs::write(
            root.join(".htaccess"),
            "<Files \"target.txt\">\nForceType application/x-rewritten-static\n\
             Header set X-Resolved target\n</Files>\n",
        )
        .unwrap();
        std::fs::write(
            root.join("source/.htaccess"),
            "RewriteEngine On\nRewriteRule ^alias$ /target.txt?rewritten=1 [L]\n\
             Header set X-Source source\n\
             SetEnvIf Query_String \"^original=1$\" ORIGINAL_QUERY\n\
             Header set X-Original-Query yes env=ORIGINAL_QUERY\n",
        )
        .unwrap();
        let state = fresh_state(root.clone(), Vec::new());
        let path = "/source/alias?original=1";
        let full = run(&state, request(path, None)).await;
        assert_eq!(full.status(), http::StatusCode::OK);
        let fast = fast_serve_req(&state, &request(path, None))
            .await
            .expect("the ancestor chain is already loaded");
        assert_eq!(fast.headers()["x-resolved"], "target");
        assert_eq!(fast.headers()["x-source"], "source");
        assert_eq!(
            fast.headers()[header::CONTENT_TYPE],
            "application/x-rewritten-static"
        );
        assert_same_response(full, fast, b"ancestor target");
        std::fs::remove_dir_all(root).unwrap();
    }

    /// #1484: a rewrite out of a directory leaves that directory's rules behind, as an
    /// internal redirect does, whichever path serves it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_directory_does_not_govern_the_target_of_a_rewrite_out_of_it() {
        let root = temp_root("rewrite-out-of-directory");
        std::fs::create_dir_all(root.join("sub/deep")).unwrap();
        std::fs::write(root.join("front.html"), b"front controller").unwrap();
        std::fs::write(root.join("front.php"), b"<?php // source").unwrap();
        std::fs::write(
            root.join(".htaccess"),
            "RewriteEngine On\nRewriteCond %{REQUEST_FILENAME} !-f\n\
             RewriteRule \\.asset$ /front.php [L]\n\
             RewriteCond %{REQUEST_FILENAME} !-f\nRewriteRule . /front.html [L]\n",
        )
        .unwrap();
        std::fs::write(
            root.join("sub/.htaccess"),
            "<FilesMatch \"^front\\.\">\nRequire all denied\n</FilesMatch>\n\
             <Files \"secret.txt\">\nRequire all denied\n</Files>\n\
             Header set X-Source sub\nSetHandler none\n",
        )
        .unwrap();
        std::fs::write(root.join("sub/secret.txt"), b"secret").unwrap();
        let state = build_state_inner(
            root.clone(),
            Vec::new(),
            Vec::new(),
            true,
            None,
            None,
            |config| {
                config.php_config = Some(hj_core::config::PhpConfig {
                    suffixes: vec!["php".into()],
                    ..Default::default()
                });
            },
        );
        for path in ["/sub/missing", "/sub/deep/missing"] {
            let full = run(&state, request(path, None)).await;
            assert_eq!(full.status(), http::StatusCode::OK, "{path}");
            assert_eq!(full.headers()["x-source"], "sub");
            let fast = fast_serve_req(&state, &request(path, None))
                .await
                .expect("the ancestor chain is already loaded");
            assert_same_response(full, fast, b"front controller");
        }
        // Its own files keep their rules, and so does a target inside it.
        for path in ["/sub/secret.txt", "/sub/front.html"] {
            let resp = run(&state, request(path, None)).await;
            assert_eq!(resp.status(), http::StatusCode::FORBIDDEN, "{path}");
        }
        // `SetHandler none` there must not turn the parent's script into a download.
        let script = run(&state, request("/sub/missing.asset", None)).await;
        assert_eq!(script.status(), http::StatusCode::SERVICE_UNAVAILABLE);
        assert!(!identity_bytes(script).starts_with(b"<?php"));
        assert!(
            fast_serve_req(&state, &request("/sub/missing.asset", None))
                .await
                .is_none_or(|resp| resp.status() != http::StatusCode::OK)
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn resolved_static_rewrite_memo_keeps_origin_vary_and_generation() {
        let root = temp_root("resolved-static-vary");
        std::fs::create_dir(root.join("source")).unwrap();
        std::fs::write(root.join("target.txt"), b"vary target").unwrap();
        std::fs::write(
            root.join("source/.htaccess"),
            "RewriteEngine On\nRewriteRule ^alias$ /target.txt [L]\n\
             SetEnvIf Origin \"^https://(a\\.test|b\\.test)$\" ORIGIN_ALLOWED=$0\n\
             Header set Access-Control-Allow-Origin \"%{ORIGIN_ALLOWED}e\" env=ORIGIN_ALLOWED\n",
        )
        .unwrap();
        let state = fresh_state(root.clone(), Vec::new());
        let path = "/source/alias";
        for origin in ["https://a.test", "https://b.test"] {
            let full = run(&state, request(path, Some(origin))).await;
            let before = state.metrics.fast_memo_hits.load(Ordering::Relaxed);
            let fast = fast_serve_req(&state, &request(path, Some(origin)))
                .await
                .expect("keyable Origin-vary static rewrite should serve on-core");
            assert_eq!(fast.headers()[header::ACCESS_CONTROL_ALLOW_ORIGIN], origin);
            assert_eq!(state.metrics.fast_memo_hits.load(Ordering::Relaxed), before);
            assert_same_response(full, fast, b"vary target");
            let repeated = fast_serve_req(&state, &request(path, Some(origin)))
                .await
                .unwrap();
            assert_eq!(
                repeated.headers()[header::ACCESS_CONTROL_ALLOW_ORIGIN],
                origin
            );
            assert_eq!(identity_bytes(repeated), b"vary target");
            assert_eq!(
                state.metrics.fast_memo_hits.load(Ordering::Relaxed),
                before + 1
            );
        }
        // The same request in a fresh configuration generation must populate its
        // own entry, even on the same thread with the old memo still resident.
        let next = fresh_state(root.clone(), Vec::new());
        let full = run(&next, request(path, Some("https://a.test"))).await;
        assert_eq!(identity_bytes(full), b"vary target");
        let response = fast_serve_req(&next, &request(path, Some("https://a.test")))
            .await
            .unwrap();
        assert_eq!(identity_bytes(response), b"vary target");
        assert_eq!(next.metrics.fast_memo_hits.load(Ordering::Relaxed), 0);
        assert_eq!(next.metrics.fast_memo_stores.load(Ordering::Relaxed), 1);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn resolved_static_rewrite_head_and_literal_percent_match_pipeline() {
        let root = temp_root("resolved-static-percent-head");
        const PAYLOAD: &[u8] = b"literal percent target";
        std::fs::write(root.join("percent%.txt"), PAYLOAD).unwrap();
        std::fs::write(
            root.join(".htaccess"),
            "RewriteEngine On\nRewriteRule ^alias$ /percent\\%.txt [L]\n\
             Header set X-Percent-Fixture yes\n",
        )
        .unwrap();
        let state = fresh_state(root.clone(), Vec::new());
        for method in [http::Method::GET, http::Method::HEAD] {
            let make = || {
                let mut req = request("/alias", None);
                *req.method_mut() = method.clone();
                req
            };
            let full = run(&state, make()).await;
            assert_eq!(full.status(), http::StatusCode::OK, "{method}");
            let fast = fast_serve_req(&state, &make())
                .await
                .expect("ordinary GET/HEAD rewrite remains on-core");
            assert_eq!(fast.headers()["x-percent-fixture"], "yes");
            let expected = if method == http::Method::HEAD {
                &[][..]
            } else {
                PAYLOAD
            };
            assert_same_response(full, fast, expected);
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn resolved_static_rewrite_protected_target_requires_the_full_pipeline() {
        let root = temp_root("resolved-static-protected");
        std::fs::write(root.join("protected.txt"), b"protected fixture").unwrap();
        std::fs::write(
            root.join("users"),
            "Visitor:{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g=\n",
        )
        .unwrap();
        std::fs::write(
            root.join(".htaccess"),
            "RewriteEngine On\nRewriteRule ^alias$ /protected.txt [L]\n\
             <Files \"protected.txt\">\nAuthType Basic\nAuthName Fixture\n\
             AuthUserFile users\nRequire valid-user\n</Files>\n",
        )
        .unwrap();
        let state = fresh_state(root.clone(), Vec::new());
        for path in ["/protected.txt", "/alias"] {
            assert!(fast_serve_req(&state, &request(path, None)).await.is_none());
            let full = run(&state, request(path, None)).await;
            assert_eq!(full.status(), http::StatusCode::UNAUTHORIZED, "{path}");
            assert!(full.headers().contains_key(header::WWW_AUTHENTICATE));
            assert_ne!(identity_bytes(full), b"protected fixture");
        }
        assert_eq!(state.metrics.fast_memo_stores.load(Ordering::Relaxed), 0);
        std::fs::remove_dir_all(root).unwrap();
    }

    /// A docroot whose own path contains a symlink is the operator's layout: files
    /// in it are not "reached through a symlink", and a deeper `.htaccess` (here in
    /// a symlinked directory) cannot grant the option back.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn withdrawn_symlinks_ignore_the_docroot_path_and_stay_withdrawn() {
        let real = temp_root("options-nofollow-real");
        let alias = real.with_extension("alias");
        let _ = std::fs::remove_file(&alias);
        std::os::unix::fs::symlink(&real, &alias).unwrap();
        std::fs::create_dir_all(real.join("strict")).unwrap();
        std::fs::create_dir_all(real.join("elsewhere")).unwrap();
        std::fs::write(real.join("strict/.htaccess"), "Options -FollowSymLinks\n").unwrap();
        std::fs::write(real.join("strict/plain.txt"), b"plain").unwrap();
        std::fs::write(
            real.join("elsewhere/.htaccess"),
            "Options +FollowSymLinks\n",
        )
        .unwrap();
        std::fs::write(real.join("elsewhere/real.txt"), b"real").unwrap();
        std::os::unix::fs::symlink(
            real.join("elsewhere/real.txt"),
            real.join("elsewhere/link.txt"),
        )
        .unwrap();
        std::os::unix::fs::symlink(real.join("elsewhere"), real.join("strict/linkdir")).unwrap();
        let state = fresh_state(alias.clone(), Vec::new());
        for _ in 0..2 {
            let plain = run(&state, request("/strict/plain.txt", None)).await;
            assert_eq!(
                plain.status().as_u16(),
                200,
                "a symlinked docroot is not a followed link"
            );
            let through = run(&state, request("/strict/linkdir/real.txt", None)).await;
            assert_eq!(
                through.status().as_u16(),
                403,
                "the directory link is not followed"
            );
            let regranted = run(&state, request("/strict/linkdir/link.txt", None)).await;
            assert_eq!(
                regranted.status().as_u16(),
                403,
                "a deeper grant does not lift it"
            );
            if let Some(fast) = fast_serve_req(&state, &request("/strict/plain.txt", None)).await {
                assert_eq!(fast.status().as_u16(), 200);
            }
        }
        std::fs::remove_file(&alias).unwrap();
        std::fs::remove_dir_all(real).unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn options_minus_followsymlinks_refuses_a_file_reached_through_a_symlink() {
        let root = temp_root("options-nofollow");
        std::fs::create_dir(root.join("strict")).unwrap();
        std::fs::write(root.join("real.txt"), b"real").unwrap();
        std::os::unix::fs::symlink(root.join("real.txt"), root.join("link.txt")).unwrap();
        std::os::unix::fs::symlink(root.join("real.txt"), root.join("strict/link.txt")).unwrap();
        std::fs::write(root.join("strict/plain.txt"), b"plain").unwrap();
        std::fs::write(root.join("strict/.htaccess"), "Options -FollowSymLinks\n").unwrap();
        std::fs::write(root.join("strict/real.php"), b"<?php echo 1;").unwrap();
        std::os::unix::fs::symlink(root.join("strict/real.php"), root.join("strict/link.php"))
            .unwrap();
        let state = fresh_state(root.clone(), Vec::new());
        for _ in 0..2 {
            let followed = run(&state, request("/link.txt", None)).await;
            assert_eq!(
                followed.status().as_u16(),
                200,
                "the vhost follows symlinks"
            );
            let plain = run(&state, request("/strict/plain.txt", None)).await;
            assert_eq!(plain.status().as_u16(), 200);
            let refused = run(&state, request("/strict/link.txt", None)).await;
            assert_eq!(refused.status().as_u16(), 403);
            if let Some(fast) = fast_serve_req(&state, &request("/strict/link.txt", None)).await {
                assert_eq!(fast.status().as_u16(), 403);
            }
            // A script behind a symlink is refused too; the real one reaches the
            // (absent) PHP backend.
            let script = run(&state, request("/strict/link.php", None)).await;
            assert_eq!(script.status().as_u16(), 403);
            let real = run(&state, request("/strict/real.php", None)).await;
            assert_ne!(real.status().as_u16(), 403);
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_mod_alias_redirect_answers_before_the_file_is_served() {
        let root = temp_root("alias-redirect-url");
        std::fs::create_dir(root.join("old")).unwrap();
        std::fs::write(root.join("old/page.txt"), b"old").unwrap();
        std::fs::write(root.join("keep.txt"), b"keep").unwrap();
        std::fs::write(
            root.join(".htaccess"),
            "Redirect 301 /old /new\nRedirectMatch 302 ^/legacy/(.*)$ https://archive.example/$1\n",
        )
        .unwrap();
        let state = fresh_state(root.clone(), Vec::new());
        for _ in 0..2 {
            assert!(
                fast_serve_req(&state, &request("/old/page.txt", None))
                    .await
                    .is_none_or(|resp| resp.status().as_u16() == 301)
            );
            let moved = run(&state, request("/old/page.txt", None)).await;
            assert_eq!(moved.status().as_u16(), 301);
            assert_eq!(moved.headers()["location"], "/new/page.txt");
            let archived = run(&state, request("/legacy/a%20b", None)).await;
            assert_eq!(archived.status().as_u16(), 302);
            assert_eq!(
                archived.headers()["location"],
                "https://archive.example/a%20b"
            );
            let kept = run(&state, request("/keep.txt", None)).await;
            assert_eq!(kept.status().as_u16(), 200);
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    /// mod_alias sees the URL the client asked for, so a front controller's catch-all
    /// rewrite does not swallow the redirect.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_mod_alias_redirect_fires_ahead_of_a_front_controller_rewrite() {
        let root = temp_root("alias-redirect-front-controller");
        std::fs::write(root.join("front.txt"), b"front").unwrap();
        std::fs::write(
            root.join(".htaccess"),
            "RewriteEngine On\nRewriteCond %{REQUEST_FILENAME} !-f\n\
             RewriteRule . /front.txt [L]\nRedirect 301 /old-page /new-page\n",
        )
        .unwrap();
        let state = fresh_state(root.clone(), Vec::new());
        for _ in 0..3 {
            let moved = run(&state, request("/old-page", None)).await;
            assert_eq!(moved.status().as_u16(), 301);
            assert_eq!(moved.headers()["location"], "/new-page");
            let front = run(&state, request("/anything-else", None)).await;
            assert_eq!(front.status().as_u16(), 200);
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    /// A rewrite into another directory is judged by that directory's redirects too,
    /// the same on a first request and on a cached rewrite outcome.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_rewrite_into_another_directory_meets_that_directorys_redirect() {
        let root = temp_root("alias-redirect-destination");
        std::fs::create_dir(root.join("src")).unwrap();
        std::fs::create_dir(root.join("dst")).unwrap();
        std::fs::write(root.join("dst/moved.txt"), b"moved").unwrap();
        std::fs::write(root.join("dst/kept.txt"), b"kept").unwrap();
        std::fs::write(
            root.join("src/.htaccess"),
            "RewriteEngine On\nRewriteRule ^(.*)$ /dst/$1 [L]\n",
        )
        .unwrap();
        std::fs::write(
            root.join("dst/.htaccess"),
            "Redirect 301 /dst/moved.txt /elsewhere.txt\n",
        )
        .unwrap();
        let state = fresh_state(root.clone(), Vec::new());
        for _ in 0..3 {
            let moved = run(&state, request("/src/moved.txt", None)).await;
            assert_eq!(moved.status().as_u16(), 301);
            assert_eq!(moved.headers()["location"], "/elsewhere.txt");
            let kept = run(&state, request("/src/kept.txt", None)).await;
            assert_eq!(kept.status().as_u16(), 200);
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_error_status_redirectmatch_refuses_the_file_on_every_path() {
        let root = temp_root("alias-redirect-deny");
        std::fs::create_dir(root.join("backup")).unwrap();
        std::fs::write(root.join("backup/db.sql"), b"dump").unwrap();
        std::fs::write(root.join("open.txt"), b"open").unwrap();
        std::fs::write(root.join(".htaccess"), "RedirectMatch 403 ^/backup/\n").unwrap();
        let state = fresh_state(root.clone(), Vec::new());
        for _ in 0..3 {
            if let Some(fast) = fast_serve_req(&state, &request("/backup/db.sql", None)).await {
                assert_eq!(fast.status().as_u16(), 403);
            }
            let full = run(&state, request("/backup/db.sql", None)).await;
            assert_eq!(full.status().as_u16(), 403);
            let open = run(&state, request("/open.txt", None)).await;
            assert_eq!(open.status().as_u16(), 200);
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn resolved_static_rewrite_scripts_refusals_and_new_chains_keep_full_pipeline() {
        let root = temp_root("resolved-static-fallbacks");
        std::fs::create_dir_all(root.join("source/deep")).unwrap();
        std::fs::create_dir(root.join("other")).unwrap();
        std::fs::write(root.join("entry.php"), b"<?php echo 'fixture';").unwrap();
        std::fs::write(root.join("refused.txt"), b"refused target").unwrap();
        std::fs::write(root.join("denied.txt"), b"denied target").unwrap();
        std::fs::write(root.join("other/target.txt"), b"lateral target").unwrap();
        std::fs::write(root.join("source/deep/target.txt"), b"deeper target").unwrap();
        std::fs::write(
            root.join(".htaccess"),
            "<Files \"denied.txt\">\nRequire all denied\n</Files>\n",
        )
        .unwrap();
        std::fs::write(
            root.join("source/.htaccess"),
            "RewriteEngine On\n\
             RewriteRule ^script$ /entry.php [L]\n\
             RewriteRule ^refusal$ /refused.txt [L]\n\
             RewriteRule ^denial$ /denied.txt [L]\n\
             RewriteRule ^lateral$ /other/target.txt [L]\n\
             RewriteRule ^deeper$ /source/deep/target.txt [L]\n",
        )
        .unwrap();
        std::fs::write(
            root.join("other/.htaccess"),
            "Header set X-Destination lateral\n",
        )
        .unwrap();
        let mut refused = plain_context(ContextKind::Static, "/refused.txt");
        refused.allow_browse = false;
        let state = fresh_state(root.clone(), vec![refused]);
        for (path, status) in [
            ("/source/script", 503),
            ("/source/refusal", 403),
            ("/source/denial", 403),
            ("/source/lateral", 200),
            ("/source/deeper", 200),
        ] {
            assert!(
                fast_serve_req(&state, &request(path, None)).await.is_none(),
                "{path} must retain its existing full-pipeline route"
            );
            let full = run(&state, request(path, None)).await;
            assert_eq!(full.status().as_u16(), status, "{path}");
            if path.ends_with("lateral") {
                assert_eq!(full.headers()["x-destination"], "lateral");
                assert_eq!(identity_bytes(full), b"lateral target");
            } else if path.ends_with("deeper") {
                assert_eq!(identity_bytes(full), b"deeper target");
            }
        }
        assert_eq!(state.metrics.fast_memo_stores.load(Ordering::Relaxed), 0);
        std::fs::remove_dir_all(root).unwrap();
    }
}

// ─── #360: a Cookie line carrying a non-ASCII byte is decoded the way lsphp
// decodes it (lossily), never treated as ABSENT — otherwise the cache tier and
// the rewrite engine classify a request as cookieless while PHP honors its
// `xf_*` crumbs.
#[test]
fn cookie_header_with_non_ascii_byte_is_still_classified() {
    let mut h = http::HeaderMap::new();
    h.append(
        header::COOKIE,
        http::HeaderValue::from_bytes(b"xf_user=7; x=\xc3\xa9").unwrap(),
    );
    let joined = crate::pipeline::cookie_header_joined(&h).expect("cookie must not vanish");
    assert!(joined.starts_with("xf_user=7; x="), "{joined:?}");
    // Multi-line: the non-ASCII line is joined, not dropped.
    h.append(
        header::COOKIE,
        http::HeaderValue::from_bytes(b"xf_style_id=9").unwrap(),
    );
    let joined = crate::pipeline::cookie_header_joined(&h).unwrap();
    assert!(
        joined.contains("xf_user=7") && joined.contains("xf_style_id=9"),
        "{joined:?}"
    );
    // #671: the joined view must expose the second line's crumbs to the vary key.
    assert_eq!(
        hj_pagecache::compute_vary_value(Some(&joined), &["xf_style_id"]),
        "xf_style_id=v:9"
    );
    // Raw obs-text (invalid UTF-8) is replaced, and the crumb before it survives.
    let mut h = http::HeaderMap::new();
    h.append(
        header::COOKIE,
        http::HeaderValue::from_bytes(b"xf_session=abc; y=\x80").unwrap(),
    );
    assert!(
        crate::pipeline::cookie_header_joined(&h)
            .unwrap()
            .starts_with("xf_session=abc; y=")
    );
}

// ─── R5: an unparsable REWRITTEN target must fail closed, not serve the
// pre-rewrite file. `[NE]` skips substitution escaping so a decoded capture's
// literal space reaches the static terminal's Uri construction.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rewritten_static_target_with_unparsable_query_fails_closed() {
    let doc_root = temp_root("failclosed400");
    std::fs::create_dir_all(doc_root.join("files")).unwrap();
    std::fs::write(doc_root.join("files").join("a b.txt"), b"target body\n").unwrap();
    // allow_override comes with the page-cache variant; the store itself stays idle here.
    let mut cfg = hj_pagecache::StoreConfig::default();
    cfg.standard_cc_vhosts.push(VHOST.into());
    let store = Arc::new(hj_pagecache::PageStore::new(cfg));
    let state = build_state_full(doc_root.clone(), Vec::new(), Vec::new(), Some(store), None);

    // [NE]: noescape keeps the raw space → build_uri fails → 400 (never the
    // original /q/... file or a silent fall-through).
    std::fs::write(
        doc_root.join(".htaccess"),
        "RewriteEngine On\nRewriteRule ^q/(.*)$ /files/$1.txt?v=$1 [L,NE]\n",
    )
    .unwrap();

    let resp = run(&state, get(CANON_HOST, "/q/a%20b", None)).await;
    assert_eq!(
        resp.status(),
        400,
        "an unparsable rewritten target must fail closed"
    );

    // Without [NE] the same rule encodes cleanly and serves the target file.
    std::fs::write(
        doc_root.join(".htaccess"),
        "RewriteEngine On\nRewriteRule ^q/(.*)$ /files/$1.txt?v=$1 [L]\n",
    )
    .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    let resp = run(&state, get(CANON_HOST, "/q/a%20b", None)).await;
    let status = resp.status();
    let body = body_bytes(resp.into_body());
    assert_eq!(
        (status, body.as_ref()),
        (http::StatusCode::OK, b"target body\n".as_ref()),
        "unexpected response"
    );

    let _ = std::fs::remove_dir_all(doc_root);
}

fn body_limit_context(uri: &str, max_body: u64) -> Context {
    Context {
        kind: ContextKind::Static,
        uri: uri.into(),
        location: None,
        handler: None,
        enabled: true,
        allow_browse: true,
        extra_headers: Vec::new(),
        inherit_extra_headers: true,
        add_default_charset: None,
        charset: None,
        cache_policy: None,
        max_body_override: Some(max_body),
        bandwidth_limit: 0,
        timeout_override: None,
        sub_filter: None,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn context_body_limit_enforces_original_and_rewritten_paths_without_content_length() {
    let doc_root = temp_root("context-body-limit");
    std::fs::write(doc_root.join("upload.txt"), b"upload target\n").unwrap();
    std::fs::write(
        doc_root.join(".htaccess"),
        "RewriteEngine On\nRewriteRule ^front$ /upload.txt [L]\n",
    )
    .unwrap();
    let state = build_state_inner(
        doc_root.clone(),
        vec![body_limit_context("/upload.txt", 4)],
        Vec::new(),
        true,
        None,
        None,
        |_| {},
    );

    let direct = get_with_body("/upload.txt", b"12345");
    assert!(!direct.headers().contains_key(header::CONTENT_LENGTH));
    assert_eq!(run(&state, direct).await.status(), 413);

    let rewritten = get_with_body("/front", b"12345");
    assert!(!rewritten.headers().contains_key(header::CONTENT_LENGTH));
    assert_eq!(
        run(&state, rewritten).await.status(),
        413,
        "the final rewritten context must enforce its body cap"
    );

    let allowed = run(&state, get_with_body("/front", b"1234")).await;
    assert_eq!(allowed.status(), 200);
    assert_eq!(body_bytes(allowed.into_body()), "upload target\n");
    std::fs::remove_dir_all(doc_root).ok();
}

/// A 4xx/5xx `[R=]` renders the ErrorDocument (Apache `ap_die`); a 2xx stays bare.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rewrite_error_status_applies_error_document() {
    let root = temp_root("rewrite-status-errordoc");
    std::fs::write(
        root.join(".htaccess"),
        "ErrorDocument 404 \"custom404\"\nErrorDocument 503 \"custom503\"\n\
         RewriteEngine On\nRewriteRule ^gone$ - [R=404,L]\nRewriteRule ^busy$ - [R=503,L]\n\
         RewriteRule ^ok$ - [R=204,L]\n",
    )
    .unwrap();
    let state = build_state_htaccess(root.clone());
    for (path, status, body) in [
        ("/gone", 404, &b"custom404"[..]),
        ("/busy", 503, &b"custom503"[..]),
        ("/ok", 204, &b""[..]),
    ] {
        let resp = run(&state, get(CANON_HOST, path, None)).await;
        assert_eq!(resp.status(), status, "{path}");
        assert_eq!(body_bytes(resp.into_body()).as_ref(), body, "{path}");
    }
    std::fs::remove_dir_all(root).ok();
}

/// A symlinked target's own `.htaccess` denies by an env var the request
/// chain's SetEnvIf sets: the on-core path must judge it with that env, exactly
/// as dispatch() does, not before SetEnvIf has run.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fast_serve_judges_symlink_target_chain_after_set_env() {
    let root = temp_root("fast-target-env-deny");
    std::fs::create_dir(root.join("restricted")).unwrap();
    std::fs::create_dir(root.join("pub")).unwrap();
    std::fs::write(root.join("restricted/file.txt"), b"restricted bytes").unwrap();
    std::fs::write(
        root.join("restricted/.htaccess"),
        "Order Allow,Deny\nAllow from all\nDeny from env=bad_bot\n",
    )
    .unwrap();
    std::os::unix::fs::symlink(root.join("restricted/file.txt"), root.join("pub/file.txt"))
        .unwrap();
    std::fs::write(
        root.join(".htaccess"),
        "SetEnvIf User-Agent BadBot bad_bot\n",
    )
    .unwrap();
    let state = build_state_htaccess(root.clone());
    let bad = get_with(CANON_HOST, "/pub/file.txt", &[("user-agent", "BadBot/1.0")]);
    let full = run(
        &state,
        get_with(CANON_HOST, "/pub/file.txt", &[("user-agent", "BadBot/1.0")]),
    )
    .await;
    assert_eq!(full.status(), http::StatusCode::FORBIDDEN);
    let fast = fast_serve_from(&state, IpAddr::V4(Ipv4Addr::LOCALHOST), &bad).await;
    assert!(fast.is_none(), "on-core path served what dispatch denies");
    let good = get_with(
        CANON_HOST,
        "/pub/file.txt",
        &[("user-agent", "Mozilla/5.0")],
    );
    let fast = fast_serve_from(&state, IpAddr::V4(Ipv4Addr::LOCALHOST), &good).await;
    assert_eq!(fast.map(|r| r.status()), Some(http::StatusCode::OK));
    std::fs::remove_dir_all(root).ok();
}

/// `[F]`/`[G]` keep the `[E=]` env set up to them, from their own rule and from
/// earlier rulesets: the error response's `Header always ... env=` sees it (OLS
/// expands env before the action).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forbidden_and_gone_keep_their_rewrite_env_for_header_ops() {
    let root = temp_root("forbidden-env-headers");
    std::fs::write(
        root.join(".htaccess"),
        "RewriteEngine On
         RewriteRule ^blocked$ - [F,E=BLOCKED:1]
         RewriteRule ^old$ - [G,E=RETIRED:1]
         Header always set X-Blocked yes env=BLOCKED
         Header always set X-Retired yes env=RETIRED
",
    )
    .unwrap();
    let state = build_state_htaccess(root.clone());
    let resp = run(&state, get(CANON_HOST, "/blocked", None)).await;
    assert_eq!(resp.status(), http::StatusCode::FORBIDDEN);
    assert_eq!(resp.headers().get("x-blocked").unwrap(), "yes");
    let resp = run(&state, get(CANON_HOST, "/old", None)).await;
    assert_eq!(resp.status(), http::StatusCode::GONE);
    assert_eq!(resp.headers().get("x-retired").unwrap(), "yes");
    assert!(resp.headers().get("x-blocked").is_none());
    std::fs::remove_dir_all(root).ok();
}

/// #747 follow-up: the target chain must also see the rewrite's `[E=]` env.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fast_serve_judges_symlink_target_chain_after_rewrite_env() {
    let root = temp_root("fast-target-rewrite-env-deny");
    std::fs::create_dir(root.join("restricted")).unwrap();
    std::fs::create_dir(root.join("pub")).unwrap();
    std::fs::write(root.join("restricted/file.txt"), b"restricted bytes").unwrap();
    std::fs::write(
        root.join("restricted/.htaccess"),
        "Order Allow,Deny\nAllow from all\nDeny from env=bad_bot\n",
    )
    .unwrap();
    std::os::unix::fs::symlink(root.join("restricted/file.txt"), root.join("pub/file.txt"))
        .unwrap();
    std::fs::write(
        root.join(".htaccess"),
        "RewriteEngine On\nRewriteRule ^pub/ - [E=bad_bot:1]\n",
    )
    .unwrap();
    let state = build_state_htaccess(root.clone());
    let full = run(&state, get(CANON_HOST, "/pub/file.txt", None)).await;
    assert_eq!(full.status(), http::StatusCode::FORBIDDEN);
    let fast = fast_serve_from(
        &state,
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        &get(CANON_HOST, "/pub/file.txt", None),
    )
    .await;
    assert!(fast.is_none(), "on-core path served what dispatch denies");
    std::fs::remove_dir_all(root).ok();
}

// ─── #826: a rewrite into another directory runs that directory's rules ───

fn dest_rewrite_root(tag: &str, root_rules: &str, end: bool) -> PathBuf {
    let doc_root = temp_root(tag);
    let flag = if end { "END" } else { "L" };
    std::fs::write(
        doc_root.join(".htaccess"),
        format!("RewriteEngine On\nRewriteRule ^blog/(.*)$ /wp/$1 [{flag}]\n{root_rules}"),
    )
    .unwrap();
    std::fs::create_dir_all(doc_root.join("wp")).unwrap();
    std::fs::write(
        doc_root.join("wp/.htaccess"),
        "RewriteEngine On\nRewriteCond %{REQUEST_FILENAME} !-f\nRewriteRule . /wp/front.html [L]\n",
    )
    .unwrap();
    std::fs::write(doc_root.join("wp/front.html"), b"wp front controller").unwrap();
    doc_root
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cross_directory_rewrite_runs_the_destination_front_controller() {
    let doc_root = dest_rewrite_root("dest-rewrite-fc", "", false);
    let state = build_state_htaccess(doc_root.clone());
    for path in ["/wp/post", "/blog/post"] {
        let resp = run(&state, get(CANON_HOST, path, None)).await;
        assert_eq!(resp.status(), http::StatusCode::OK, "{path}");
        assert_eq!(
            &body_bytes(resp.into_body())[..],
            b"wp front controller",
            "{path}"
        );
    }
    // The on-core path cannot key on the wp chain it did not load: it bridges.
    assert!(fast_serve_get(&state, "/blog/post").await.is_none());
    std::fs::remove_dir_all(doc_root).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn end_rewrite_skips_the_destination_front_controller() {
    let doc_root = dest_rewrite_root("dest-rewrite-end", "", true);
    let state = build_state_htaccess(doc_root.clone());
    let resp = run(&state, get(CANON_HOST, "/blog/post", None)).await;
    assert_eq!(resp.status(), http::StatusCode::NOT_FOUND);
    std::fs::remove_dir_all(doc_root).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn inline_rewrite_runs_the_docroot_front_controller() {
    let doc_root = temp_root("dest-rewrite-inline");
    std::fs::write(
        doc_root.join(".htaccess"),
        "RewriteEngine On\nRewriteCond %{REQUEST_FILENAME} !-f\nRewriteRule ^ /front.html [L]\n",
    )
    .unwrap();
    std::fs::write(doc_root.join("front.html"), b"docroot front controller").unwrap();
    let mut state = build_state_htaccess(doc_root.clone());
    Arc::get_mut(&mut state).unwrap().inline_rules.insert(
        VHOST.into(),
        Arc::new(
            hj_rewrite::RuleSet::parse("RewriteEngine On\nRewriteRule ^/old/(.*)$ /new/$1 [L]\n")
                .unwrap(),
        ),
    );
    let resp = run(&state, get(CANON_HOST, "/old/x", None)).await;
    assert_eq!(resp.status(), http::StatusCode::OK);
    assert_eq!(
        &body_bytes(resp.into_body())[..],
        b"docroot front controller"
    );
    std::fs::remove_dir_all(doc_root).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cross_directory_rewrite_loop_is_a_500() {
    let doc_root = temp_root("dest-rewrite-loop");
    for (dir, to) in [("a", "b"), ("b", "a")] {
        std::fs::create_dir_all(doc_root.join(dir)).unwrap();
        std::fs::write(
            doc_root.join(dir).join(".htaccess"),
            format!("RewriteEngine On\nRewriteRule ^(.*)$ /{to}/$1 [L]\n"),
        )
        .unwrap();
    }
    let state = build_state_htaccess(doc_root.clone());
    let resp = run(&state, get(CANON_HOST, "/a/x", None)).await;
    assert_eq!(resp.status(), http::StatusCode::INTERNAL_SERVER_ERROR);
    assert!(fast_serve_get(&state, "/a/x").await.is_none());
    std::fs::remove_dir_all(doc_root).unwrap();
}

/// (#979) A `SetEnvIf`/`SetEnv` inside `<If "%{REQUEST_URI} …">` sees the
/// trailing `/` of the request path, on both the full pipeline and fast_serve:
/// the `Deny from env=` fed by it no longer fails open for `/private/`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn if_scoped_set_env_sees_trailing_slash() {
    let root = temp_root("if-setenvif-slash");
    for dir in ["private", "sealed"] {
        std::fs::create_dir(root.join(dir)).unwrap();
        std::fs::write(root.join(dir).join("index.html"), b"INDEX").unwrap();
    }
    std::fs::write(
        root.join(".htaccess"),
        "<If \"%{REQUEST_URI} =~ m#^/private/$#\">\n  SetEnvIf Request_URI . BLOCK\n</If>\n\
         <If \"%{REQUEST_URI} =~ m#^/sealed/$#\">\n  SetEnv BLOCK 1\n</If>\n\
         Order Allow,Deny\nAllow from all\nDeny from env=BLOCK\n",
    )
    .unwrap();
    let state = build_state_htaccess(root.clone());
    for dir in ["/private/", "/sealed/"] {
        assert_eq!(
            run(&state, get(CANON_HOST, dir, None)).await.status(),
            403,
            "{dir}"
        );
        assert!(
            fast_serve_get(&state, dir).await.is_none(),
            "{dir} served on-core"
        );
        // The expression does not match the index file itself.
        let file = format!("{dir}index.html");
        assert_eq!(
            run(&state, get(CANON_HOST, &file, None)).await.status(),
            200,
            "{file}"
        );
    }
    std::fs::remove_dir_all(root).ok();
}

/// (#978) `SetEnvIf` reads `\<` as a literal `<`, as PCRE does, so the
/// `Deny from env=` it feeds denies a `<?php` User-Agent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn set_env_if_pcre_literal_bracket_feeds_deny() {
    let root = temp_root("setenvif-pcre-lt");
    std::fs::write(root.join("page.txt"), b"page").unwrap();
    std::fs::write(
        root.join(".htaccess"),
        "SetEnvIf User-Agent \"^\\<\\?php\" bad\n\
         Order Allow,Deny\nAllow from all\nDeny from env=bad\n",
    )
    .unwrap();
    let state = build_state_htaccess(root.clone());
    let loopback = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let bad = || {
        get_with(
            CANON_HOST,
            "/page.txt",
            &[("user-agent", "<?php echo 1; ?>")],
        )
    };
    assert_eq!(run(&state, bad()).await.status(), 403);
    assert!(fast_serve_from(&state, loopback, &bad()).await.is_none());
    let good = get_with(CANON_HOST, "/page.txt", &[("user-agent", "Mozilla/5.0")]);
    assert_eq!(run(&state, good).await.status(), 200);
    std::fs::remove_dir_all(root).ok();
}

/// #907: `<Files*>`-scoped `Header` and `SetEnvIf` match the DirectoryIndex
/// file served for a directory request, on both the full and on-core paths.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r14_files_scoped_header_and_setenvif_apply_to_directory_index() {
    let root = temp_root("r14-index-scope");
    std::fs::create_dir(root.join("docs")).unwrap();
    std::fs::write(root.join("index.html"), "<h1>home</h1>\n").unwrap();
    std::fs::write(root.join("docs/index.html"), "<h1>docs</h1>\n").unwrap();
    std::fs::write(
        root.join(".htaccess"),
        "<FilesMatch \"\\.html$\">\n  Header set X-Html yes\n</FilesMatch>\n\
         <Files \"index.html\">\n  SetEnvIf Request_URI . IDX=1\n</Files>\n\
         Header set X-Idx yes env=IDX\n",
    )
    .unwrap();
    let state = build_state_htaccess(root.clone());
    for path in ["/", "/docs/", "/index.html"] {
        let full = run(&state, get(CANON_HOST, path, None)).await;
        assert_eq!(full.status(), 200, "{path}");
        assert_eq!(header_str(&full, "x-html"), Some("yes"), "full {path}");
        assert_eq!(header_str(&full, "x-idx"), Some("yes"), "full {path}");
        let fast = fast_serve_get(&state, path).await.expect("served on-core");
        assert_eq!(header_str(&fast, "x-html"), Some("yes"), "fast {path}");
        assert_eq!(header_str(&fast, "x-idx"), Some("yes"), "fast {path}");
    }
    std::fs::remove_dir_all(root).ok();
}

/// #908: a quoted ErrorDocument path renders the file, a quoted URL redirects,
/// and a deeper `default` restores the built-in page.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r14_quoted_error_document_targets_are_classified_after_unquoting() {
    let root = temp_root("r14-errordoc");
    std::fs::create_dir_all(root.join("errors")).unwrap();
    std::fs::create_dir_all(root.join("plain")).unwrap();
    std::fs::create_dir_all(root.join("away")).unwrap();
    std::fs::write(root.join("errors/404.html"), "custom not found\n").unwrap();
    std::fs::write(
        root.join(".htaccess"),
        "ErrorDocument 404 \"/errors/404.html\"\n",
    )
    .unwrap();
    std::fs::write(root.join("plain/.htaccess"), "ErrorDocument 404 default\n").unwrap();
    std::fs::write(
        root.join("away/.htaccess"),
        "ErrorDocument 404 'https://errors.example/404'\n",
    )
    .unwrap();
    let state = build_state_htaccess(root.clone());

    let resp = run(&state, get(CANON_HOST, "/missing", None)).await;
    assert_eq!(resp.status(), 404);
    assert_eq!(body_bytes(resp.into_body()).as_ref(), b"custom not found\n");

    let resp = run(&state, get(CANON_HOST, "/plain/missing", None)).await;
    assert_eq!(resp.status(), 404);
    let body = body_bytes(resp.into_body());
    assert!(
        !body.starts_with(b"custom not found") && !body.starts_with(b"/errors"),
        "{body:?}"
    );

    let resp = run(&state, get(CANON_HOST, "/away/missing", None)).await;
    assert_eq!(resp.status(), 302);
    assert_eq!(
        header_str(&resp, "location"),
        Some("https://errors.example/404")
    );
    std::fs::remove_dir_all(root).ok();
}

/// #909/#910: Header ops fold in Apache merge order and `env=` matches env
/// names case-insensitively, on the full and on-core paths alike.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r14_header_merge_order_and_case_insensitive_env_guards() {
    let root = temp_root("r14-merge");
    std::fs::write(root.join("a.txt"), "a\n").unwrap();
    std::fs::write(
        root.join(".htaccess"),
        "<Files a.txt>\n  Header set X-Order files\n</Files>\n\
         Header set X-Order dir\n\
         SetEnvIf Request_URI . Lower=1\n\
         Header set X-Env on env=LOWER\n\
         Header set X-Val \"%{LOWER}e\"\n",
    )
    .unwrap();
    let state = build_state_htaccess(root.clone());
    let full = run(&state, get(CANON_HOST, "/a.txt", None)).await;
    let fast = fast_serve_get(&state, "/a.txt")
        .await
        .expect("served on-core");
    for resp in [&full, &fast] {
        assert_eq!(header_str(resp, "x-order"), Some("files"));
        assert_eq!(header_str(resp, "x-env"), Some("on"));
        assert_eq!(header_str(resp, "x-val"), Some("1"));
    }
    std::fs::remove_dir_all(root).ok();
}

/// #911: SetEnv reaches `%{VAR}e`/`env=`; AddType/ForceType set the served
/// static Content-Type; AddDefaultCharset completes text/html / text/plain.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r14_setenv_addtype_forcetype_and_default_charset_apply() {
    let root = temp_root("r14-mod-mime-env");
    std::fs::create_dir_all(root.join("media")).unwrap();
    std::fs::create_dir_all(root.join("feed")).unwrap();
    std::fs::write(root.join("site.webmanifest"), "{}\n").unwrap();
    std::fs::write(root.join("media/clip.webm"), "webm\n").unwrap();
    std::fs::write(root.join("page.html"), "<p>x</p>\n").unwrap();
    std::fs::write(root.join("notes.txt"), "n\n").unwrap();
    std::fs::write(root.join("feed/index.html"), "<rss/>\n").unwrap();
    std::fs::write(
        root.join(".htaccess"),
        "SetEnv FOO bar\n\
         SetEnv DROPPED 1\n\
         UnsetEnv DROPPED\n\
         Header set X-Foo \"%{FOO}e\" env=foo\n\
         Header set X-Dropped 1 env=DROPPED\n\
         <IfModule mod_mime.c>\n  AddType application/manifest+json .webmanifest\n</IfModule>\n\
         AddDefaultCharset UTF-8\n",
    )
    .unwrap();
    std::fs::write(root.join("media/.htaccess"), "AddType video/webm .webm\n").unwrap();
    std::fs::write(
        root.join("feed/.htaccess"),
        "<Files index.html>\n  ForceType application/rss+xml\n</Files>\n",
    )
    .unwrap();
    let state = build_state_htaccess(root.clone());
    let cases = [
        ("/site.webmanifest", "application/manifest+json"),
        ("/media/clip.webm", "video/webm"),
        ("/page.html", "text/html; charset=UTF-8"),
        ("/notes.txt", "text/plain; charset=UTF-8"),
        ("/feed/", "application/rss+xml"),
    ];
    for (path, want) in cases {
        let full = run(&state, get(CANON_HOST, path, None)).await;
        assert_eq!(full.status(), 200, "{path}");
        let fast = fast_serve_get(&state, path).await.expect("served on-core");
        for resp in [&full, &fast] {
            assert_eq!(header_str(resp, "content-type"), Some(want), "{path}");
            assert_eq!(header_str(resp, "x-foo"), Some("bar"), "{path}");
            assert_eq!(header_str(resp, "x-dropped"), None, "{path}");
        }
    }
    // A 304 revalidation describes the same representation.
    let full = run(&state, get(CANON_HOST, "/site.webmanifest", None)).await;
    let etag = header_str(&full, "etag").expect("etag").to_owned();
    let revalidated = run(&state, get(CANON_HOST, "/site.webmanifest", Some(&etag))).await;
    assert_eq!(revalidated.status(), 304);
    assert_eq!(
        header_str(&revalidated, "content-type"),
        Some("application/manifest+json")
    );
    std::fs::remove_dir_all(root).ok();
}

/// #911: SetEnv is visible to `%{ENV:}` rewrite conditions; the reserved `HJ_`
/// namespace stays out of config reach.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn r14_setenv_is_visible_to_rewrite_env_conditions() {
    let root = temp_root("r14-setenv-rewrite");
    std::fs::write(root.join("on.txt"), "on\n").unwrap();
    std::fs::write(root.join("off.txt"), "off\n").unwrap();
    std::fs::write(
        root.join(".htaccess"),
        "SetEnv SWITCH on\n\
         SetEnv HJ_PROBE 1\n\
         Header set X-Probe 1 env=HJ_PROBE\n\
         RewriteEngine On\n\
         RewriteCond %{ENV:SWITCH} =on\n\
         RewriteRule ^off\\.txt$ /on.txt [L]\n",
    )
    .unwrap();
    let state = build_state_htaccess(root.clone());
    let resp = run(&state, get(CANON_HOST, "/off.txt", None)).await;
    assert_eq!(resp.status(), 200);
    assert_eq!(header_str(&resp, "x-probe"), None);
    assert_eq!(body_bytes(resp.into_body()).as_ref(), b"on\n");
    std::fs::remove_dir_all(root).ok();
}

/// The usual front controller sends everything that is not a file to one page. A file that
/// the server could not look at (a failing disk, a mount that went away, no memory) is not
/// "not a file": its visitors must not get the front page, and a cache must not keep it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_file_that_cannot_be_looked_at_is_not_an_absent_one() {
    use std::sync::atomic::{AtomicI32, Ordering};
    static ERRNO: AtomicI32 = AtomicI32::new(0);
    let root = temp_root("rewrite-unreadable");
    std::fs::write(root.join("page.txt"), b"page").unwrap();
    std::fs::write(root.join("front.txt"), b"front").unwrap();
    std::fs::write(
        root.join(".htaccess"),
        // Rules that read the query keep every outcome in the memo, errors too.
        "RewriteEngine On\n\
         RewriteCond %{QUERY_STRING} ^never$\n\
         RewriteRule . - [F]\n\
         RewriteCond %{REQUEST_FILENAME} !-f\n\
         RewriteRule . /front.txt [L]\n",
    )
    .unwrap();
    let mut state = build_state_htaccess(root.clone());
    let mut stats = crate::statcache::StatCache::new(std::time::Duration::from_secs(60));
    stats.look = |path| match ERRNO.load(Ordering::Relaxed) {
        errno if errno != 0 && path.ends_with("page.txt") => {
            Err(std::io::Error::from_raw_os_error(errno))
        }
        _ => crate::statcache::StatCache::look(path),
    };
    Arc::get_mut(&mut state).unwrap().stat_cache = Arc::new(stats);
    let answer = async |path: &str| {
        let response = run(&state, get(CANON_HOST, path, None)).await;
        (response.status().as_u16(), body_bytes(response.into_body()))
    };
    for (errno, status) in [(12, 503), (5, 500), (107, 500)] {
        ERRNO.store(errno, Ordering::Relaxed);
        for _ in 0..3 {
            let request = get(CANON_HOST, "/page.txt", None);
            assert!(fast_serve_req(&state, &request).await.is_none(), "{errno}");
            assert_eq!(answer("/page.txt").await.0, status, "{errno}");
        }
    }
    assert_eq!(answer("/none.txt").await, (200, "front".into()));
    ERRNO.store(0, Ordering::Relaxed);
    assert_eq!(answer("/page.txt").await, (200, "page".into()));
    remove_root(root);
}

/// Kept on purpose: a `RewriteRule` inside `<Files>`, `<FilesMatch>` or `<If>` runs for
/// every URL of the folder. Apache calls such rules unsupported, and sites were set up with
/// what happens here. `<IfModule>` has nothing to do with the URL.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rewrite_rule_inside_a_section_runs_for_the_whole_folder() {
    for section in [
        "<Files \"a.bak\">",
        "<FilesMatch \"\\.bak$\">",
        "<If \"%{REQUEST_URI} =~ /\\.bak$/\">",
        "<IfModule mod_rewrite.c>",
    ] {
        let root = temp_root("rewrite-in-section");
        std::fs::write(root.join("page.txt"), b"page").unwrap();
        std::fs::write(root.join("a.bak"), b"old").unwrap();
        let name = section[1..].split([' ', '>']).next().unwrap();
        std::fs::write(
            root.join(".htaccess"),
            format!("RewriteEngine On\n{section}\nRewriteRule .* - [F]\n</{name}>\n"),
        )
        .unwrap();
        let state = build_state_htaccess(root.clone());
        for path in ["/a.bak", "/page.txt"] {
            let response = run(&state, get(CANON_HOST, path, None)).await;
            assert_eq!(response.status(), 403, "{section} {path}");
        }
        remove_root(root);
    }
}
