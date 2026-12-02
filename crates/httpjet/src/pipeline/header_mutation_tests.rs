//! Request fixups must execute after authentication and reach the real HTTP backend.

use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn request_fixups_follow_auth_and_response_edits_preserve_privacy() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let upstream = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut head = Vec::new();
        let mut buffer = [0; 1024];
        while !head.windows(4).any(|window| window == b"\r\n\r\n") {
            let read = stream.read(&mut buffer).await.unwrap();
            assert_ne!(read, 0);
            head.extend_from_slice(&buffer[..read]);
            assert!(head.len() < 16380);
        }
        let head = String::from_utf8(head).unwrap().to_ascii_lowercase();
        assert!(!head.contains("\r\nauthorization:"));
        assert!(head.contains("\r\nx-fixed: after-auth\r\n"));
        stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nCache-Control: public, max-age=600\r\nX-Upstream: insecure,insecure\r\nConnection: close\r\n\r\nOK").await.unwrap();
    });
    let root = temp_root("request-header-fixups");
    let passwords = root.join(".passwords");
    std::fs::write(&passwords, "user:{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g=\n").unwrap();
    std::fs::write(
        root.join(".htaccess"),
        format!(
            "AuthType Basic\nAuthName Protected\nAuthUserFile \"{}\"\nRequire valid-user\n\
         RequestHeader unset Authorization\nRequestHeader set X-Fixed after-auth\n\
         RewriteEngine On\nRewriteRule ^/route$ http://{address}/upstream [P,L]\n\
         Header edit* X-Upstream insecure secure\nHeader setifempty X-Default fallback\n",
            passwords.display(),
        ),
    )
    .unwrap();
    let state = build_state_inner(root, Vec::new(), Vec::new(), true, None, None, |server| {
        server.ext_processors.push(hj_core::config::ExtProcessor {
            name: "header-fixture".into(),
            kind: hj_core::config::ExtKind::Proxy,
            address: hj_core::config::ExtAddress::Tcp(address),
            extra_addresses: Vec::new(),
            load_balance: Default::default(),
            client_cert_file: None,
            client_key_file: None,
            max_conns: 2,
            init_timeout: std::time::Duration::from_secs(1),
            retry_timeout: std::time::Duration::ZERO,
            pc_keep_alive_timeout: std::time::Duration::from_secs(1),
            resp_buffer: false,
            env: Vec::new(),
            auto_start: 0,
            path: None,
            backlog: 0,
            instances: 0,
            run_on_startup: 0,
        });
    });
    let denied = run(&state, get(CANON_HOST, "/route", None)).await;
    assert_eq!(denied.status(), 401);
    let mut request = get(CANON_HOST, "/route", None);
    request.headers_mut().insert(
        header::AUTHORIZATION,
        "Basic dXNlcjpwYXNzd29yZA==".parse().unwrap(),
    );
    let response = run(&state, request).await;
    assert_eq!(response.status(), 200);
    assert_eq!(response.headers()["x-upstream"], "secure,secure");
    assert_eq!(response.headers()["x-default"], "fallback");
    let cache_control = response.headers()[header::CACHE_CONTROL].to_str().unwrap();
    assert!(cache_control.contains("no-store"));
    assert!(
        !response
            .headers()
            .contains_key("cloudflare-cdn-cache-control")
    );
    upstream.await.unwrap();
}

#[test]
fn request_conditioned_response_headers_are_private_on_both_branches() {
    let h = hj_rewrite::Htaccess::parse(
        r#"Header add X-Guest yes "expr=-z %{req:Cookie} && %{REQUEST_STATUS} == 200""#,
    )
    .unwrap();
    assert!(!h.page_cache_keyed());
    let chain = [std::sync::Arc::new(h)];
    let ctx = crate::pipeline::tests::bare_ctx_for_headers();
    for cookie in [None, Some("fixture=1")] {
        let mut request_headers = http::HeaderMap::new();
        if let Some(cookie) = cookie {
            request_headers.insert(http::header::COOKIE, http::HeaderValue::from_static(cookie));
        }
        let snapshot = crate::pipeline::htaccess_apply::snapshot_response_request_headers(
            &chain,
            &request_headers,
        );
        assert!(snapshot.is_some());
        let mut response = hj_core::Response::new(hj_core::Body::Empty);
        response.headers_mut().insert(
            http::header::CACHE_CONTROL,
            http::HeaderValue::from_static("public"),
        );
        crate::pipeline::htaccess_apply::apply_response_headers_for_request(
            &ctx,
            &chain,
            "/",
            "/",
            snapshot.as_ref(),
            &mut response,
        );
        assert_eq!(response.headers().contains_key("x-guest"), cookie.is_none());
        assert_eq!(
            response.headers()[http::header::CACHE_CONTROL],
            "private, no-store"
        );
    }
}
