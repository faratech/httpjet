use super::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn errordocument_target_directory_deny_preserves_original_error() {
    const PRIVATE: &[u8] = b"private error document";
    let root = temp_root("errordoc-target-deny");
    std::fs::create_dir(root.join("private")).unwrap();
    std::fs::write(root.join("private/404.html"), PRIVATE).unwrap();
    std::fs::write(root.join("private/.htaccess"), "Require all denied\n").unwrap();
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
async fn waf_runs_before_static_cache_and_can_block_a_previously_allowed_path() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let sidecar = tokio::spawn(async move {
        for status in ["204 No Content", "403 Forbidden"] {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            let mut buf = [0_u8; 1024];
            let header_end = loop {
                let read = stream.read(&mut buf).await.unwrap();
                assert_ne!(read, 0);
                request.extend_from_slice(&buf[..read]);
                if let Some(end) = request.windows(4).position(|w| w == b"\r\n\r\n") {
                    break end + 4;
                }
            };
            let head = std::str::from_utf8(&request[..header_end]).unwrap();
            let length: usize = head
                .lines()
                .find_map(|line| {
                    line.to_ascii_lowercase()
                        .strip_prefix("content-length:")
                        .map(|value| value.trim().parse().unwrap())
                })
                .unwrap();
            while request.len() < header_end + length {
                let read = stream.read(&mut buf).await.unwrap();
                assert_ne!(read, 0);
                request.extend_from_slice(&buf[..read]);
            }
            let payload: serde_json::Value =
                serde_json::from_slice(&request[header_end..header_end + length]).unwrap();
            assert_eq!(payload["path"], "/cached.txt");
            stream
                .write_all(
                    format!("HTTP/1.1 {status}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        .as_bytes(),
                )
                .await
                .unwrap();
        }
    });

    let root = temp_root("waf-before-cache");
    std::fs::write(root.join("cached.txt"), b"allowed once").unwrap();
    let mut state = build_state(root);
    Arc::get_mut(&mut state).unwrap().waf = Some(Arc::new(
        crate::waf::Sidecar::new(
            address,
            None,
            "/inspect".into(),
            std::time::Duration::from_secs(1),
            1024,
            2,
            crate::waf::FailurePolicy::Closed,
        )
        .unwrap()
        .into(),
    ));
    let allowed = run(&state, get(CANON_HOST, "/cached.txt", None)).await;
    assert_eq!(allowed.status(), 200);
    assert_eq!(body_bytes(allowed.into_body()), "allowed once");
    assert!(
        fast_serve_get(&state, "/cached.txt").await.is_none(),
        "WAF must disable the on-core cache path that bypasses dispatch"
    );
    let blocked = run(&state, get(CANON_HOST, "/cached.txt", None)).await;
    assert_eq!(blocked.status(), 403);
    sidecar.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn waf_sidecar_failure_policy_is_closed_unless_explicitly_opened() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let unavailable = listener.local_addr().unwrap();
    drop(listener);
    let root = temp_root("waf-failure-policy");
    std::fs::write(root.join("visible.txt"), b"visible").unwrap();

    for (policy, expected) in [
        (crate::waf::FailurePolicy::Closed, 503),
        (crate::waf::FailurePolicy::Open, 200),
    ] {
        let mut state = build_state(root.clone());
        Arc::get_mut(&mut state).unwrap().waf = Some(Arc::new(
            crate::waf::Sidecar::new(
                unavailable,
                None,
                "/inspect".into(),
                std::time::Duration::from_millis(100),
                1024,
                1,
                policy,
            )
            .unwrap()
            .into(),
        ));
        let response = run(&state, get(CANON_HOST, "/visible.txt", None)).await;
        assert_eq!(response.status(), expected);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn compile_time_pre_handler_short_circuits_before_static_and_forces_the_full_funnel() {
    let root = temp_root("extension-pre-handler");
    std::fs::write(root.join("blocked.txt"), b"must not be served").unwrap();
    let mut state = build_state(root);
    let mut registry = hj_extension::ExtensionRegistry::new();
    registry
        .register_pre_handler("test.block", Arc::new(BlockingExtension))
        .unwrap();
    Arc::get_mut(&mut state).unwrap().extensions = Arc::new(registry);

    let request = get(CANON_HOST, "/blocked.txt", None);
    assert!(
        fast_serve_req(&state, &request).await.is_none(),
        "a pre-handler must prevent the on-core path from bypassing it"
    );
    let response = run(&state, request).await;
    assert_eq!(response.status(), http::StatusCode::IM_A_TEAPOT);
    assert_eq!(body_bytes(response.into_body()), "extension blocked");
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn static_symlink_into_access_deny_dir_is_forbidden() {
    use std::os::unix::fs::symlink;

    let root = temp_root("deny-symlink-docroot");
    let denied = temp_root("deny-symlink-target");
    std::fs::write(denied.join("secret.txt"), b"must not be served").unwrap();
    symlink(&denied, root.join("alias")).unwrap();
    let state = build_state_with(root, Vec::new(), vec![format!("{}/*", denied.display())]);

    let resp = run(&state, get(CANON_HOST, "/alias/secret.txt", None)).await;
    assert_eq!(resp.status(), 403);
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lsapi_script_symlink_into_access_deny_dir_is_forbidden_before_dispatch() {
    use std::os::unix::fs::symlink;
    use std::sync::atomic::Ordering;

    let root = temp_root("deny-script-docroot");
    let denied = temp_root("deny-script-target");
    let target = denied.join("index.php");
    std::fs::write(&target, b"<?php echo 'secret';").unwrap();
    symlink(&target, root.join("index.php")).unwrap();
    let state = build_state_with(root, Vec::new(), vec![format!("{}/*", denied.display())]);

    let resp = run(&state, get(CANON_HOST, "/index.php", None)).await;
    assert_eq!(resp.status(), 403);
    assert_eq!(
        state
            .telemetry
            .shard()
            .served_static
            .load(Ordering::Relaxed),
        0,
        "the denied PHP target must be rejected before static fallback"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn static_context_resolved_location_in_access_deny_dir_is_forbidden() {
    let doc_root = temp_root("deny-context-docroot");
    let context_root = temp_root("deny-context-target");
    // `/assets/x` maps to `<location>/x` (OLS translate(), #673).
    let target_dir = context_root.join("files");
    std::fs::create_dir_all(&target_dir).unwrap();
    std::fs::write(target_dir.join("secret.txt"), b"must not be served").unwrap();
    let context = Context {
        cache_policy: None,
        bandwidth_limit: 0,
        max_body_override: None,
        timeout_override: None,
        sub_filter: None,
        kind: ContextKind::Static,
        uri: "/assets".into(),
        location: Some(context_root.join("files")),
        handler: None,
        enabled: true,
        allow_browse: true,
        extra_headers: Vec::new(),
        inherit_extra_headers: true,
        add_default_charset: None,
        charset: None,
    };
    let state = build_state_with(
        doc_root,
        vec![context],
        vec![format!("{}/*", target_dir.display())],
    );

    let resp = run(&state, get(CANON_HOST, "/assets/secret.txt", None)).await;
    assert_eq!(resp.status(), 403);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn geo_acl_denies_by_resolved_client_ip() {
    // (Tier 2) A country-labelled CIDR list + `geoDeny` must 403 a request whose
    // RESOLVED client IP (CF-Connecting-IP from a trusted peer) falls in the
    // denied range — while the same request without the header (client_ip ==
    // loopback peer) passes. This is the real-IP trust boundary the geo gate
    // depends on.
    let doc_root = temp_root("geo-e2e");
    std::fs::write(doc_root.join("page.html"), b"<html>ok</html>").unwrap();
    let db = doc_root.join("geo.db");
    std::fs::write(
        &db,
        "country US 203.0.113.0/24\ncountry DE 198.51.100.0/24\n",
    )
    .unwrap();
    let state = build_state_inner(doc_root, Vec::new(), Vec::new(), false, None, None, |cfg| {
        cfg.security.geo_db_file = Some(db);
        cfg.security.geo_deny = vec!["US".into()];
        // Mode 2 + a trusted loopback rule: CF-Connecting-IP is honored from
        // the (loopback) peer, exactly like the production CF path.
        cfg.use_ip_in_proxy_header = 2;
        cfg.security.access_control = vec![hj_core::config::AccessRule {
            spec: "127.0.0.0/8".into(),
            trusted: true,
            allow: true,
        }];
    });

    // Mode-2 real-IP resolution only honors forwarded headers on the TLS path
    // (run_tls sets is_tls=true, client_auth_requested=false — the CF-over-TLS shape).
    let denied = get_with(
        CANON_HOST,
        "/page.html",
        &[("CF-Connecting-IP", "203.0.113.9")],
    );
    let resp = run_tls(&state, denied).await;
    assert_eq!(
        resp.status(),
        http::StatusCode::FORBIDDEN,
        "a denied-country visitor must be rejected"
    );

    let allowed = get_with(CANON_HOST, "/page.html", &[("CF-Connecting-IP", "8.8.8.8")]);
    let resp = run_tls(&state, allowed).await;
    assert_eq!(resp.status(), http::StatusCode::OK, "other countries pass");

    let no_header = get(CANON_HOST, "/page.html", None);
    let resp = run_tls(&state, no_header).await;
    assert_eq!(
        resp.status(),
        http::StatusCode::OK,
        "loopback (the peer) is not in any denied range"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn client_throttle_uses_resolved_forwarded_identity() {
    let doc_root = temp_root("client-throttle-e2e");
    std::fs::write(doc_root.join("page.html"), b"<html>ok</html>").unwrap();
    let state = build_state_inner(doc_root, Vec::new(), Vec::new(), false, None, None, |cfg| {
        cfg.tuning.per_ip_rate = 1;
        cfg.tuning.per_ip_rate_window = std::time::Duration::from_secs(60);
        cfg.use_ip_in_proxy_header = 2;
        cfg.security.access_control = vec![hj_core::config::AccessRule {
            spec: "127.0.0.0/8".into(),
            trusted: true,
            allow: true,
        }];
    });

    let first = get_with(
        CANON_HOST,
        "/page.html",
        &[("CF-Connecting-IP", "203.0.113.10")],
    );
    assert_eq!(run_tls(&state, first).await.status(), http::StatusCode::OK);

    let repeated = get_with(
        CANON_HOST,
        "/page.html",
        &[("CF-Connecting-IP", "203.0.113.10")],
    );
    assert_eq!(
        run_tls(&state, repeated).await.status(),
        http::StatusCode::TOO_MANY_REQUESTS
    );

    let independent = get_with(
        CANON_HOST,
        "/page.html",
        &[("CF-Connecting-IP", "203.0.113.11")],
    );
    assert_eq!(
        run_tls(&state, independent).await.status(),
        http::StatusCode::OK,
        "clients behind one trusted proxy must have independent rate windows"
    );
}

/// #1405: an on-core script request is charged before PHP runs. When it is then
/// handed to the pipeline (a response dispatch must finish), the pipeline must not
/// charge it again, or a client at its rate would get a 429 for a script that ran.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_charged_on_core_is_not_charged_again_by_the_pipeline() {
    let doc_root = temp_root("client-throttle-oncore");
    std::fs::write(doc_root.join("page.html"), b"<html>ok</html>").unwrap();
    let state = build_state_inner(doc_root, Vec::new(), Vec::new(), false, None, None, |cfg| {
        cfg.tuning.per_ip_rate = 1;
        cfg.tuning.per_ip_rate_window = std::time::Duration::from_secs(60);
    });
    let peer: IpAddr = "127.0.0.1".parse().unwrap();
    assert!(state.client_throttle.allow_deferring_rejection(peer));
    let mut charged = get(CANON_HOST, "/page.html", None);
    charged
        .extensions_mut()
        .insert(super::oncore_lsapi::ThrottleCharged);
    assert_eq!(
        run_tls(&state, charged).await.status(),
        http::StatusCode::OK,
        "the on-core charge is this request's only one"
    );
    let mut next = get(CANON_HOST, "/page.html", None);
    assert!(!super::oncore_lsapi::admit_to_php(&state, &mut next, peer));
    assert_eq!(
        run_tls(&state, next).await.status(),
        http::StatusCode::TOO_MANY_REQUESTS
    );

    let other: IpAddr = "192.0.2.7".parse().unwrap();
    let mut twice = get(CANON_HOST, "/page.html", None);
    for attempt in ["on the core", "again from the pipeline"] {
        let admitted = super::oncore_lsapi::admit_to_php(&state, &mut twice, other);
        assert!(admitted, "{attempt}");
    }
}

/// #776: the server allow/deny list judges the resolved forwarded client, not
/// only the trusted proxy peer (OLS `updateClientInfoFromProxyHeader` → `checkAccess`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn server_acl_denies_by_resolved_forwarded_client_ip() {
    let (doc_root, state) = forwarded_deny_state("acl-forwarded-e2e");

    let denied = get_with(
        CANON_HOST,
        "/page.html",
        &[("CF-Connecting-IP", "203.0.113.9")],
    );
    assert_eq!(
        run_tls(&state, denied).await.status(),
        http::StatusCode::FORBIDDEN,
        "a denied forwarded client must be rejected behind an allowed proxy"
    );

    let allowed = get_with(CANON_HOST, "/page.html", &[("CF-Connecting-IP", "8.8.8.8")]);
    assert_eq!(
        run_tls(&state, allowed).await.status(),
        http::StatusCode::OK
    );

    let direct = get(CANON_HOST, "/page.html", None);
    assert_eq!(
        run_tls(&state, direct).await.status(),
        http::StatusCode::OK,
        "the allowed proxy itself is still served"
    );
    std::fs::remove_dir_all(doc_root).ok();
}

/// The production shape (`ALL` + trusted Cloudflare ranges, allow-only) keeps
/// serving every forwarded visitor.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn server_acl_allow_only_trusted_ranges_keep_forwarded_clients_allowed() {
    let doc_root = temp_root("acl-forwarded-prod-shape");
    std::fs::write(doc_root.join("page.html"), b"<html>ok</html>").unwrap();
    let state = build_state_inner(
        doc_root.clone(),
        Vec::new(),
        Vec::new(),
        false,
        None,
        None,
        |cfg| {
            cfg.use_ip_in_proxy_header = 2;
            cfg.security.access_control = vec![
                hj_core::config::AccessRule {
                    spec: "ALL".into(),
                    trusted: false,
                    allow: true,
                },
                hj_core::config::AccessRule {
                    spec: "127.0.0.0/8".into(),
                    trusted: true,
                    allow: true,
                },
                hj_core::config::AccessRule {
                    spec: "173.245.48.0/20".into(),
                    trusted: true,
                    allow: true,
                },
            ];
        },
    );
    for client in ["203.0.113.9", "173.245.48.5", "2001:db8::1"] {
        let req = get_with(CANON_HOST, "/page.html", &[("CF-Connecting-IP", client)]);
        assert_eq!(
            run_tls(&state, req).await.status(),
            http::StatusCode::OK,
            "{client}"
        );
    }
    std::fs::remove_dir_all(doc_root).ok();
}

/// #776 on-core parity: both the memo-hit path and the main fast path must bridge
/// a denied forwarded client so the full pipeline renders the identical 403.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fast_serve_bridges_a_denied_forwarded_client() {
    let (doc_root, state) = forwarded_deny_state("acl-forwarded-fast");
    let denied_hdr = [("CF-Connecting-IP", "203.0.113.9")];

    // Main path: a URL never served before (no memo entry).
    let req = get_with(CANON_HOST, "/other.html", &denied_hdr);
    assert!(
        fast_serve_tls(&state, &req).await.is_none(),
        "main fast path served a denied forwarded client"
    );

    // Memo path: warm the finished-response memo with an allowed request.
    let warm = get(CANON_HOST, "/page.html", None);
    for _ in 0..2 {
        let served = fast_serve_tls(&state, &warm).await;
        assert_eq!(served.map(|r| r.status()), Some(http::StatusCode::OK));
    }
    let hits_before = state
        .metrics
        .fast_memo_hits
        .load(std::sync::atomic::Ordering::Relaxed);
    assert!(hits_before > 0, "the memo was not exercised");
    let req = get_with(CANON_HOST, "/page.html", &denied_hdr);
    assert!(
        fast_serve_tls(&state, &req).await.is_none(),
        "memo hit replayed to a denied forwarded client"
    );
    // The warmed entry shares this request's memo key (CF-Connecting-IP is not a
    // vary), so the probe hit and was refused; a refused probe is not counted as a
    // memo hit (#824).
    assert_eq!(
        state
            .metrics
            .fast_memo_hits
            .load(std::sync::atomic::Ordering::Relaxed),
        hits_before,
        "a refused memo probe must not count as a hit"
    );
    let req = get_with(CANON_HOST, "/page.html", &[("CF-Connecting-IP", "8.8.8.8")]);
    assert_eq!(
        fast_serve_tls(&state, &req).await.map(|r| r.status()),
        Some(http::StatusCode::OK)
    );
    let full = run_tls(&state, get_with(CANON_HOST, "/page.html", &denied_hdr)).await;
    assert_eq!(full.status(), http::StatusCode::FORBIDDEN);
    std::fs::remove_dir_all(doc_root).ok();
}

/// [`run`] over a TLS-shaped connection (`is_tls=true`, no client-cert
/// requirement): forwarded client-IP headers are honored from a trusted peer.
async fn run_tls(state: &Arc<ServerState>, req: Request) -> Response {
    handle(
        state.clone(),
        LISTENER,
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        SocketAddr::from(([127, 0, 0, 1], 443)),
        40000,
        true,  // is_tls
        false, // peer_unix
        false, // client_auth_requested
        None,  // tls
        Proto::Http1,
        None, // sni
        req,
    )
    .await
}

/// The on-core cache hit must authenticate a REWRITTEN target like dispatch() does: an
/// auth-free original chain says nothing about a symlink into an auth-protected directory.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fast_path_cache_hit_bridges_when_rewritten_target_requires_auth() {
    let root = temp_root("auth-rewritten-target");
    std::fs::create_dir_all(root.join("private")).unwrap();
    std::fs::write(root.join("private/secret.txt"), b"secret").unwrap();
    std::fs::write(
        root.join("users"),
        "Admin:{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g=\n",
    )
    .unwrap();
    std::fs::write(
        root.join("private/.htaccess"),
        format!(
            "AuthType Basic\nAuthName \"p\"\nAuthUserFile {}/users\nRequire valid-user\n",
            root.display()
        ),
    )
    .unwrap();
    std::os::unix::fs::symlink(root.join("private/secret.txt"), root.join("alias.txt")).unwrap();
    std::fs::write(
        root.join(".htaccess"),
        "RewriteEngine On\nRewriteRule ^app/ /alias.txt [L]\n\
         Header set Cache-Control \"public, max-age=600\"\n",
    )
    .unwrap();
    let mut cfg = hj_pagecache::StoreConfig::default();
    cfg.standard_cc_vhosts.push(VHOST.into());
    let store = Arc::new(hj_pagecache::PageStore::new(cfg));
    let state = build_state_full(root.clone(), Vec::new(), Vec::new(), Some(store), None);

    assert_eq!(
        run(&state, get(CANON_HOST, "/app/x", None)).await.status(),
        401
    );
    let mut stored = false;
    for _ in 0..3 {
        let mut authed = get(CANON_HOST, "/app/x", None);
        authed.headers_mut().insert(
            header::AUTHORIZATION,
            "Basic QWRtaW46cGFzc3dvcmQ=".parse().unwrap(),
        );
        let resp = run(&state, authed).await;
        assert_eq!(resp.status(), 200);
        stored |= resp
            .headers()
            .get("x-litespeed-cache")
            .map(|v| v.as_bytes())
            == Some(b"hit");
    }
    assert!(
        stored,
        "precondition: the authenticated render is publicly cached"
    );
    let fast = fast_serve_get(&state, "/app/x").await;
    assert!(
        fast.is_none(),
        "on-core path served an auth-protected target without credentials: {:?}",
        fast.map(|r| r.status())
    );
    assert_eq!(
        run(&state, get(CANON_HOST, "/app/x", None)).await.status(),
        401
    );
    std::fs::remove_dir_all(root).ok();
}

fn mtls_required_state(root: PathBuf) -> Arc<ServerState> {
    build_state_inner(root, Vec::new(), Vec::new(), true, None, None, |server| {
        server.listeners.push(Listener {
            name: "mtls".into(),
            address: "127.0.0.1:0".into(),
            secure: true,
            proxy_protocol: false,
            proxy_protocol_peers: vec![],
            uds_path: None,
            vhost_map: vec![VhostMap {
                vhost: VHOST.into(),
                domains: vec![CANON_HOST.into()],
            }],
            tls: Some(hj_core::config::ListenerTls {
                key_file: PathBuf::new(),
                cert_file: PathBuf::new(),
                cert_chain: false,
                ca_cert_file: None,
                client_verify: 2,
                verify_depth: 1,
                enable_stapling: false,
                crl_file: None,
            }),
        });
    })
}

/// A direct (non-internal) cleartext :80 request.
async fn run_direct_plaintext(state: &Arc<ServerState>, path: &str) -> Response {
    handle(
        state.clone(),
        LISTENER,
        IpAddr::V4(Ipv4Addr::new(198, 51, 100, 20)),
        SocketAddr::from(([127, 0, 0, 1], 80)),
        40000,
        false,
        false,
        false,
        None,
        Proto::Http1,
        None,
        get(CANON_HOST, path, None),
    )
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_warm_static_path_rechecks_the_forwarded_acl_and_plaintext_mtls() {
    let (root, state) = forwarded_deny_state("warm-access");
    let allowed = get(CANON_HOST, "/page.html", None);
    let denied = || {
        get_with(
            CANON_HOST,
            "/page.html",
            &[("CF-Connecting-IP", "203.0.113.9")],
        )
    };
    assert_eq!(
        run_tls(&state, get(CANON_HOST, "/page.html", None))
            .await
            .status(),
        200
    );
    assert_eq!(
        fast_serve_tls(&state, &allowed).await.unwrap().status(),
        200
    );
    assert!(fast_serve_tls(&state, &denied()).await.is_none());
    assert_eq!(run_tls(&state, denied()).await.status(), 403);
    assert_eq!(
        fast_serve_tls(&state, &allowed).await.unwrap().status(),
        200
    );

    let mtls = mtls_required_state(root.clone());
    let path = "/other.html";
    assert_eq!(run(&mtls, get(CANON_HOST, path, None)).await.status(), 200);
    assert_eq!(fast_serve_get(&mtls, path).await.unwrap().status(), 200);
    assert!(
        fast_serve(
            &mtls,
            LISTENER,
            "198.51.100.20".parse().unwrap(),
            "127.0.0.1:80".parse().unwrap(),
            40000,
            false,
            false,
            false,
            Proto::Http1,
            None,
            &get(CANON_HOST, path, None),
        )
        .await
        .is_none()
    );
    assert_eq!(run_direct_plaintext(&mtls, path).await.status(), 301);
    std::fs::remove_dir_all(root).unwrap();
}

/// The cleartext ACME http-01 exemption on an mTLS-required vhost serves only a
/// static token file: a missing token never reaches the front controller, the
/// path's own deny still applies, and every other path is still redirected.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn acme_plaintext_exemption_serves_only_static_token_files() {
    const TOKEN: &str = "/.well-known/acme-challenge/tok-123_A";
    let setup = |tag: &str, deny: bool| {
        let root = temp_root(tag);
        std::fs::create_dir_all(root.join(".well-known/acme-challenge")).unwrap();
        std::fs::write(root.join(TOKEN.trim_start_matches('/')), b"token-bytes").unwrap();
        std::fs::write(root.join("index.html"), b"front controller").unwrap();
        std::fs::write(
            root.join(".htaccess"),
            "RewriteEngine On\nRewriteCond %{REQUEST_FILENAME} !-f\nRewriteRule ^ index.html [L]\n",
        )
        .unwrap();
        if deny {
            std::fs::write(root.join(".well-known/.htaccess"), "Require all denied\n").unwrap();
        }
        root
    };
    let root = setup("acme-plaintext", false);
    let state = mtls_required_state(root.clone());
    assert!(state.mtls_required_vhosts.contains(VHOST));
    let token = run_direct_plaintext(&state, TOKEN).await;
    assert_eq!(token.status(), 200);
    assert_eq!(body_bytes(token.into_body()).as_ref(), b"token-bytes");
    let missing = run_direct_plaintext(&state, "/.well-known/acme-challenge/absent").await;
    assert_eq!(missing.status(), 404, "a missing token reached the rewrite");
    let other = run_direct_plaintext(&state, "/index.html").await;
    assert_eq!(other.status(), 301);
    std::fs::remove_dir_all(root).ok();

    let root = setup("acme-plaintext-deny", true);
    let state = mtls_required_state(root.clone());
    let denied = run_direct_plaintext(&state, TOKEN).await;
    assert_eq!(denied.status(), 403, "the exemption must not bypass a deny");
    std::fs::remove_dir_all(root).ok();
}

/// (#785) A Basic-auth 401 gets `Header always` ops once and the local
/// ErrorDocument body, keeping the challenge.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auth_refusals_get_header_always_and_error_document() {
    let root = temp_root("auth-always");
    std::fs::create_dir_all(root.join("private")).unwrap();
    std::fs::write(root.join("private/secret.txt"), b"secret").unwrap();
    std::fs::create_dir(root.join("errors")).unwrap();
    std::fs::write(root.join("errors/401.html"), b"custom 401").unwrap();
    std::fs::write(
        root.join("users"),
        "Admin:{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g=\n",
    )
    .unwrap();
    std::fs::write(
        root.join(".htaccess"),
        "Header always add X-Trial one\nHeader set X-Onsuccess yes\n\
         ErrorDocument 401 /errors/401.html\n",
    )
    .unwrap();
    std::fs::write(
        root.join("private/.htaccess"),
        format!(
            "AuthType Basic\nAuthName \"p\"\nAuthUserFile {}/users\nRequire valid-user\n",
            root.display()
        ),
    )
    .unwrap();
    let state = build_state_htaccess(root.clone());
    let resp = run(&state, get(CANON_HOST, "/private/secret.txt", None)).await;
    assert_eq!(resp.status(), 401);
    assert_eq!(resp.headers().get_all("x-trial").iter().count(), 1);
    assert!(resp.headers().get("x-onsuccess").is_none());
    assert!(
        resp.headers()[header::WWW_AUTHENTICATE]
            .to_str()
            .unwrap()
            .starts_with("Basic ")
    );
    assert_eq!(body_bytes(resp.into_body()).as_ref(), b"custom 401");
    std::fs::remove_dir_all(root).ok();
}

/// (#785) An external ErrorDocument cannot carry a challenge, so a 401 stays
/// a 401 (Apache ignores a URL there) while still getting `Header always`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auth_challenge_ignores_external_error_document() {
    let root = temp_root("auth-external");
    std::fs::create_dir_all(root.join("private")).unwrap();
    std::fs::write(root.join("private/secret.txt"), b"secret").unwrap();
    std::fs::write(
        root.join("users"),
        "Admin:{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g=\n",
    )
    .unwrap();
    std::fs::write(
        root.join(".htaccess"),
        "Header always add X-Trial one\nErrorDocument 401 https://errors.example/login\n",
    )
    .unwrap();
    std::fs::write(
        root.join("private/.htaccess"),
        format!(
            "AuthType Basic\nAuthName \"p\"\nAuthUserFile {}/users\nRequire valid-user\n",
            root.display()
        ),
    )
    .unwrap();
    let state = build_state_htaccess(root.clone());
    let resp = run(&state, get(CANON_HOST, "/private/secret.txt", None)).await;
    assert_eq!(resp.status(), 401);
    assert!(resp.headers().get(header::LOCATION).is_none());
    assert!(resp.headers().get(header::WWW_AUTHENTICATE).is_some());
    assert_eq!(resp.headers().get_all("x-trial").iter().count(), 1);
    std::fs::remove_dir_all(root).ok();
}

/// (#941) A sibling denied by its own `<FilesMatch>` (br and gzip) falls back to the
/// identity primary on both paths, while a denied PRIMARY still refuses.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn denied_precompressed_sibling_falls_back_to_identity() {
    let root = temp_root("sibling-fallback");
    std::fs::write(root.join("style.css"), b"body{}".repeat(50)).unwrap();
    std::fs::write(root.join("style.css.gz"), b"GZSECRET").unwrap();
    std::fs::write(root.join("style.css.br"), b"BRSECRET").unwrap();
    std::fs::write(root.join("secret.css"), b"PRIMARY SECRET").unwrap();
    std::fs::write(root.join("secret.css.gz"), b"GZSECRET").unwrap();
    std::fs::write(
        root.join(".htaccess"),
        "<FilesMatch \"\\.(gz|br|sql)$\">\nRequire all denied\n</FilesMatch>\n\
         <Files \"secret.css\">\nRequire all denied\n</Files>\n",
    )
    .unwrap();
    let state = build_state_htaccess(root.clone());
    for ae in ["gzip", "br", "br, gzip"] {
        let req = || get_with(CANON_HOST, "/style.css", &[("accept-encoding", ae)]);
        let slow = run(&state, req()).await;
        let fast = fast_serve_from(&state, IpAddr::V4(Ipv4Addr::LOCALHOST), &req())
            .await
            .expect("allowed primary serves on-core");
        for resp in [slow, fast] {
            assert_eq!(resp.status(), 200, "AE {ae}");
            assert_ne!(
                resp.headers()
                    .get(header::CONTENT_ENCODING)
                    .map(|v| v.as_bytes()),
                Some(&b"br"[..]),
                "AE {ae}: the denied .br sibling was served"
            );
            assert_eq!(identity_bytes(resp), b"body{}".repeat(50), "AE {ae}");
        }
    }
    let req = || get_with(CANON_HOST, "/secret.css", &[("accept-encoding", "gzip")]);
    assert_eq!(run(&state, req()).await.status(), 403);
    assert!(
        fast_serve_from(&state, IpAddr::V4(Ipv4Addr::LOCALHOST), &req())
            .await
            .is_none_or(|r| r.status() == 403)
    );
    std::fs::remove_dir_all(root).ok();
}

/// #803: OLS answers every request resolved to a static context with
/// `<allowBrowse>0</allowBrowse>` with a 403, on both serving paths and for a
/// rewrite into the context; a more specific context below it is unaffected.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn static_context_allow_browse_off_is_forbidden_on_every_path() {
    let root = temp_root("allow-browse-off");
    std::fs::create_dir_all(root.join("private/open")).unwrap();
    std::fs::write(root.join("private/secret.txt"), b"SECRET").unwrap();
    std::fs::write(root.join("private/open/ok.txt"), b"NESTED").unwrap();
    std::fs::write(root.join("public.txt"), b"PUBLIC").unwrap();
    std::fs::write(
        root.join(".htaccess"),
        "RewriteEngine On\nRewriteRule ^alias$ /private/secret.txt [L]\n",
    )
    .unwrap();
    let mut private = plain_context(ContextKind::Static, "/private/");
    private.allow_browse = false;
    let open = plain_context(ContextKind::Static, "/private/open/");
    let state = build_state_inner(
        root.clone(),
        vec![private, open],
        Vec::new(),
        true,
        None,
        None,
        |_| {},
    );

    for path in [
        "/private/secret.txt",
        "/private/",
        "/private/missing",
        "/alias",
    ] {
        assert!(
            fast_serve_req(&state, &get(CANON_HOST, path, None))
                .await
                .is_none(),
            "{path}: the on-core path must bridge so dispatch renders the 403"
        );
        let resp = run(&state, get(CANON_HOST, path, None)).await;
        assert_eq!(resp.status(), 403, "{path}");
        assert_ne!(response_text(resp).await, "SECRET", "{path}");
    }
    let resp = run(&state, get(CANON_HOST, "/private/open/ok.txt", None)).await;
    assert_eq!(response_text(resp).await, "NESTED");
    let fast = fast_serve_req(&state, &get(CANON_HOST, "/public.txt", None))
        .await
        .expect("an unrelated path still serves on-core");
    assert_eq!(response_text(fast).await, "PUBLIC");
    std::fs::remove_dir_all(root).ok();
}

// ─── #836: a hop into another chain passes that chain's access phase ───

/// An upstream that answers every request `200 BACKEND`.
async fn backend_upstream() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut buf = [0_u8; 1024];
                while !head.windows(4).any(|window| window == b"\r\n\r\n") {
                    let Ok(read) = stream.read(&mut buf).await else {
                        return;
                    };
                    if read == 0 {
                        return;
                    }
                    head.extend_from_slice(&buf[..read]);
                }
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\nBACKEND",
                    )
                    .await;
            });
        }
    });
    (address, task)
}

fn hop_proxy_state(doc_root: PathBuf, address: SocketAddr) -> Arc<ServerState> {
    build_state_inner(
        doc_root,
        Vec::new(),
        Vec::new(),
        true,
        None,
        None,
        |server| register_upstream(server, address),
    )
}

fn write_priv_proxy(doc_root: &std::path::Path, access: &str, address: SocketAddr) {
    std::fs::create_dir_all(doc_root.join("priv")).unwrap();
    std::fs::write(
        doc_root.join("priv/.htaccess"),
        format!("{access}RewriteEngine On\nRewriteRule ^(.*)$ http://{address}/$1 [P,L]\n"),
    )
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hop_proxy_into_denied_directory_is_forbidden() {
    let (address, upstream) = backend_upstream().await;
    let doc_root = temp_root("hop-deny-proxy");
    std::fs::write(
        doc_root.join(".htaccess"),
        "RewriteEngine On\nRewriteRule ^pub/(.*)$ /priv/$1 [L]\n",
    )
    .unwrap();
    write_priv_proxy(
        &doc_root,
        "<Files \"secret\">\nRequire all denied\n</Files>\n",
        address,
    );
    let state = hop_proxy_state(doc_root.clone(), address);
    // Control: an allowed hop reaches the backend.
    let resp = run(&state, get(CANON_HOST, "/pub/open", None)).await;
    assert_eq!(resp.status(), http::StatusCode::OK);
    assert_eq!(hop_body(resp.into_body()).await, b"BACKEND");
    for path in ["/priv/secret", "/pub/secret"] {
        let resp = run(&state, get(CANON_HOST, path, None)).await;
        assert_eq!(resp.status(), http::StatusCode::FORBIDDEN, "{path}");
        assert!(
            !hop_body(resp.into_body())
                .await
                .windows(7)
                .any(|w| w == b"BACKEND"),
            "{path} reached the backend"
        );
    }
    assert!(fast_serve_get(&state, "/pub/secret").await.is_none());
    upstream.abort();
    std::fs::remove_dir_all(doc_root).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hop_proxy_into_auth_directory_challenges() {
    let (address, upstream) = backend_upstream().await;
    let doc_root = temp_root("hop-auth-proxy");
    std::fs::write(
        doc_root.join(".htaccess"),
        "RewriteEngine On\nRewriteRule ^pub/(.*)$ /priv/$1 [L]\n",
    )
    .unwrap();
    std::fs::write(
        doc_root.join("users"),
        "Admin:{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g=\n",
    )
    .unwrap();
    write_priv_proxy(
        &doc_root,
        &format!(
            "AuthType Basic\nAuthName \"p\"\nAuthUserFile {}/users\nRequire valid-user\n",
            doc_root.display()
        ),
        address,
    );
    let state = hop_proxy_state(doc_root.clone(), address);
    let resp = run(&state, get(CANON_HOST, "/pub/x", None)).await;
    assert_eq!(resp.status(), http::StatusCode::UNAUTHORIZED);
    assert!(resp.headers().contains_key(header::WWW_AUTHENTICATE));
    let mut authed = get(CANON_HOST, "/pub/x", None);
    authed.headers_mut().insert(
        header::AUTHORIZATION,
        "Basic QWRtaW46cGFzc3dvcmQ=".parse().unwrap(),
    );
    let resp = run(&state, authed).await;
    assert_eq!(resp.status(), http::StatusCode::OK);
    assert_eq!(hop_body(resp.into_body()).await, b"BACKEND");
    upstream.abort();
    std::fs::remove_dir_all(doc_root).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn intermediate_hop_deny_is_enforced() {
    let doc_root = temp_root("hop-deny-intermediate");
    std::fs::write(doc_root.join("index.html"), b"front").unwrap();
    std::fs::create_dir_all(doc_root.join("a")).unwrap();
    std::fs::write(
        doc_root.join("a/.htaccess"),
        "RewriteEngine On\nRewriteRule ^(.*)$ /b/$1 [L]\n",
    )
    .unwrap();
    std::fs::create_dir_all(doc_root.join("b")).unwrap();
    std::fs::write(
        doc_root.join("b/.htaccess"),
        "Require all denied\nRewriteEngine On\nRewriteRule ^(.*)$ /index.html [L]\n",
    )
    .unwrap();
    let state = build_state_htaccess(doc_root.clone());
    let resp = run(&state, get(CANON_HOST, "/a/x", None)).await;
    assert_eq!(resp.status(), http::StatusCode::FORBIDDEN);
    assert!(fast_serve_get(&state, "/a/x").await.is_none());
    std::fs::remove_dir_all(doc_root).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn inline_rewrite_into_denied_proxy_directory_is_forbidden() {
    let (address, upstream) = backend_upstream().await;
    let doc_root = temp_root("hop-inline-deny-proxy");
    write_priv_proxy(&doc_root, "Require all denied\n", address);
    let mut state = hop_proxy_state(doc_root.clone(), address);
    Arc::get_mut(&mut state).unwrap().inline_rules.insert(
        VHOST.into(),
        Arc::new(
            hj_rewrite::RuleSet::parse("RewriteEngine On\nRewriteRule ^/pub/(.*)$ /priv/$1 [L]\n")
                .unwrap(),
        ),
    );
    let resp = run(&state, get(CANON_HOST, "/pub/x", None)).await;
    assert_eq!(resp.status(), http::StatusCode::FORBIDDEN);
    upstream.abort();
    std::fs::remove_dir_all(doc_root).unwrap();
}

/// #868: the SSRF screen still guards a ws `[P]` upgrade.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rewrite_proxy_ws_upgrade_keeps_the_ssrf_screen() {
    let root = temp_root("rewrite-proxy-ws-screen");
    std::fs::write(
        root.join(".htaccess"),
        "RewriteEngine On\nRewriteRule ^chat/(.*)$ ws://127.0.0.1:9/$1 [P,L]\n",
    )
    .unwrap();
    let state = build_state_inner(
        root.clone(),
        Vec::new(),
        Vec::new(),
        true,
        None,
        None,
        |_| {},
    );
    let resp = run(&state, websocket_get("/chat/r1")).await;
    assert_eq!(resp.status(), http::StatusCode::FORBIDDEN);
    std::fs::remove_dir_all(root).ok();
}

/// (#890) `Allow/Deny from env=` read the env table ASCII-case-insensitively
/// like Apache's `apr_table_get`, on both the full pipeline and fast_serve.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn access_env_operand_matches_env_name_case_insensitively() {
    let root = temp_root("access-env-nocase");
    std::fs::create_dir(root.join("deny")).unwrap();
    std::fs::write(root.join("deny/page.txt"), b"page").unwrap();
    std::fs::write(
        root.join("deny/.htaccess"),
        "SetEnvIfNoCase User-Agent evilbot BadBot\n\
         Order Allow,Deny\nAllow from all\nDeny from env=badbot\n",
    )
    .unwrap();
    std::fs::create_dir(root.join("allow")).unwrap();
    std::fs::write(root.join("allow/page.txt"), b"page").unwrap();
    std::fs::write(
        root.join("allow/.htaccess"),
        "SetEnvIfNoCase User-Agent evilbot BadBot\n\
         Order Deny,Allow\nDeny from all\nAllow from env=!badbot\n",
    )
    .unwrap();
    let state = build_state_inner(
        root.clone(),
        Vec::new(),
        Vec::new(),
        true,
        None,
        None,
        |_| {},
    );
    let loopback = IpAddr::V4(Ipv4Addr::LOCALHOST);
    for path in ["/deny/page.txt", "/allow/page.txt"] {
        let bad = || get_with(CANON_HOST, path, &[("user-agent", "EvilBot/1.0")]);
        assert_eq!(run(&state, bad()).await.status(), 403, "{path}");
        assert!(
            fast_serve_from(&state, loopback, &bad()).await.is_none(),
            "{path} served on-core"
        );
        let good = || get_with(CANON_HOST, path, &[("user-agent", "Mozilla/5.0")]);
        assert_eq!(run(&state, good()).await.status(), 200, "{path}");
        let fast = fast_serve_from(&state, loopback, &good()).await;
        assert_eq!(
            fast.map(|r| r.status()),
            Some(http::StatusCode::OK),
            "{path}"
        );
    }
    std::fs::remove_dir_all(root).ok();
}

/// (#891) `<If "%{REQUEST_URI} …">` access rules see the trailing `/` of the
/// request path, on both the full pipeline and fast_serve.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn access_if_request_uri_sees_trailing_slash() {
    let root = temp_root("access-if-slash");
    std::fs::create_dir(root.join("admin")).unwrap();
    std::fs::write(root.join("admin/index.html"), b"ADMIN").unwrap();
    std::fs::write(
        root.join(".htaccess"),
        "<If \"%{REQUEST_URI} =~ m#^/admin/$#\">\nRequire all denied\n</If>\n",
    )
    .unwrap();
    let state = build_state_inner(
        root.clone(),
        Vec::new(),
        Vec::new(),
        true,
        None,
        None,
        |_| {},
    );
    assert_eq!(
        run(&state, get_with(CANON_HOST, "/admin/", &[]))
            .await
            .status(),
        403
    );
    assert!(
        fast_serve_get(&state, "/admin/").await.is_none(),
        "/admin/ served on-core"
    );
    // Control: a URI the expression does not match is still served.
    assert_eq!(
        run(&state, get_with(CANON_HOST, "/admin/index.html", &[]))
            .await
            .status(),
        200
    );
    let fast = fast_serve_get(&state, "/admin/index.html").await;
    assert_eq!(fast.map(|r| r.status()), Some(http::StatusCode::OK));
    std::fs::remove_dir_all(root).ok();
}

#[test]
fn rewritten_target_symlink_verdict_fails_closed() {
    let real = temp_root("target-plain");
    std::fs::write(real.join("index.php"), b"<?php\n").unwrap();
    std::fs::create_dir(real.join("dir")).unwrap();
    std::fs::create_dir(real.join("elsewhere")).unwrap();
    std::fs::write(real.join("elsewhere/t.php"), b"<?php\n").unwrap();
    std::os::unix::fs::symlink(real.join("elsewhere/t.php"), real.join("alias.php")).unwrap();
    std::os::unix::fs::symlink(real.join("nowhere.php"), real.join("dangling.php")).unwrap();
    let linked_root = real.with_extension("link");
    std::os::unix::fs::symlink(&real, &linked_root).unwrap();
    let state = build_state_htaccess(real.clone());
    let now = std::time::Instant::now();
    for root in [&real, &linked_root] {
        let index_files = [String::from("index.php")];
        let check = |route: &str| {
            crate::pipeline::fast_serve::rewritten_target_unaliased(
                &state,
                &format!("v-{}", root.display()),
                root,
                route,
                &index_files,
                now,
            )
        };
        assert!(check("/index.php"), "{root:?}: plain file");
        assert!(
            check("/index.php/extra/path"),
            "{root:?}: script before PATH_INFO"
        );
        assert!(!check("/alias.php"), "{root:?}: symlinked target");
        assert!(
            !check("/alias.php/x"),
            "{root:?}: symlinked script before PATH_INFO"
        );
        assert!(
            !check("/dir/"),
            "{root:?}: a directory's index may be a link"
        );
        assert!(
            !check("/missing.php"),
            "{root:?}: a missing target is not judged"
        );
        assert!(
            !check("/dangling.php"),
            "{root:?}: a dangling link is not judged"
        );
    }
    // A `DirectoryIndex` may name a file in a subdirectory, which has access rules of its own.
    std::fs::write(real.join("dir/index.php"), b"<?php\n").unwrap();
    std::fs::create_dir(real.join("dir/sub")).unwrap();
    let nested = |index_files: &[&str]| {
        let index_files: Vec<String> = index_files.iter().map(|name| name.to_string()).collect();
        crate::pipeline::fast_serve::rewritten_target_unaliased(
            &state,
            "nested",
            &real,
            "/dir/",
            &index_files,
            now,
        )
    };
    assert!(nested(&["sub/missing.php", "index.php"]), "absent: skipped");
    std::fs::write(real.join("dir/sub/first.php"), b"<?php\n").unwrap();
    assert!(!nested(&["sub/first.php", "index.php"]), "served first");
    assert!(
        nested(&["../elsewhere/t.php", "index.php"]),
        "never served, so skipped"
    );
    let _ = std::fs::remove_file(&linked_root);
    let _ = std::fs::remove_dir_all(real);
}
