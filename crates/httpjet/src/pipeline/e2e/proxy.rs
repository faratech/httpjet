use super::*;

/// A literal `[P]` upstream receives the visitor's Cookie and Authorization. A
/// `[P]` whose upstream host the request chose (a substitution in the authority)
/// may not reach a loopback backend, even one the operator declared: that
/// exemption is for a backend the rule's author named.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn substituted_proxy_authority_withholds_credentials() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let upstream = tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut head = Vec::new();
            let mut buf = [0_u8; 1024];
            while !head.windows(4).any(|window| window == b"\r\n\r\n") {
                let read = stream.read(&mut buf).await.unwrap();
                if read == 0 {
                    break;
                }
                head.extend_from_slice(&buf[..read]);
            }
            let echo = String::from_utf8_lossy(&head).to_ascii_lowercase();
            let reply = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{echo}",
                echo.len()
            );
            stream.write_all(reply.as_bytes()).await.unwrap();
        }
    });

    let root = temp_root("p-substituted-authority");
    std::fs::write(
        root.join(".htaccess"),
        format!(
            "RewriteEngine On\n\
             RewriteRule ^lit$ http://{address}/lit [P,L]\n\
             RewriteCond %{{HTTP:X-Up}} (.+)\n\
             RewriteRule ^dyn$ http://%1/dyn [P,L]\n"
        ),
    )
    .unwrap();
    let state = build_state_inner(root, Vec::new(), Vec::new(), true, None, None, |server| {
        register_upstream(server, address)
    });
    let upstream_host = address.to_string();
    let dyn_request = get_with(CANON_HOST, "/dyn", &[("X-Up", &upstream_host)]);
    assert_eq!(
        run(&state, dyn_request).await.status(),
        http::StatusCode::FORBIDDEN,
        "a request-chosen authority reached a declared loopback backend"
    );
    for (path, forwarded) in [("/lit", true)] {
        let request = get_with(
            CANON_HOST,
            path,
            &[
                ("Cookie", "sid=secret"),
                ("Authorization", "Basic dXNlcjpwYXNz"),
                ("Proxy-Authorization", "Basic dXNlcjpwYXNz"),
                ("X-Up", &upstream_host),
            ],
        );
        let response = run(&state, request).await;
        assert_eq!(response.status(), http::StatusCode::OK, "{path}");
        let echo = response_text(response).await;
        assert!(echo.starts_with(&format!("get {path} ")), "{echo}");
        assert_eq!(echo.contains("sid=secret"), forwarded, "{path}: {echo}");
        assert_eq!(
            echo.contains("\r\nauthorization:"),
            forwarded,
            "{path}: {echo}"
        );
        assert!(!echo.contains("proxy-authorization"), "{path}: {echo}");
    }
    upstream.abort();
}

async fn spawn_fixed_upstream(head: &'static str, body: &'static str) -> SocketAddr {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut req = Vec::new();
                let mut buf = [0_u8; 1024];
                while !req.windows(4).any(|w| w == b"\r\n\r\n") {
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    req.extend_from_slice(&buf[..n]);
                }
                let reply = format!(
                    "{head}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(reply.as_bytes()).await;
            });
        }
    });
    address
}

/// OLS resolves the single most specific context of any kind, so a static context nested
/// under a proxy root serves the local file.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn static_context_nested_under_proxy_root_serves_locally() {
    let address = spawn_fixed_upstream("HTTP/1.1 200 OK", "UPSTREAM").await;
    let root = temp_root("nested-static-under-proxy");
    std::fs::create_dir_all(root.join("assets")).unwrap();
    std::fs::write(root.join("assets/app.txt"), b"LOCAL").unwrap();
    std::fs::write(root.join("other.txt"), b"LOCAL-OTHER").unwrap();
    let mut proxy = plain_context(ContextKind::Proxy, "/");
    proxy.handler = Some("test-upstream".into());
    let mut assets = plain_context(ContextKind::Static, "/assets/");
    assets.location = Some(root.join("assets"));
    let state = build_state_inner(
        root.clone(),
        vec![proxy, assets],
        Vec::new(),
        false,
        None,
        None,
        |server| register_upstream(server, address),
    );
    let resp = run(&state, get(CANON_HOST, "/assets/app.txt", None)).await;
    assert_eq!(response_text(resp).await, "LOCAL");
    let resp = run(&state, get(CANON_HOST, "/other.txt", None)).await;
    assert_eq!(response_text(resp).await, "UPSTREAM");
    std::fs::remove_dir_all(root).ok();
}

/// The most specific `websocketList` map wins, as with OLS `bestMatch`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn websocket_map_selection_prefers_the_longest_uri() {
    let a = spawn_fixed_upstream("HTTP/1.1 403 Forbidden\r\nX-Backend: root", "").await;
    let b = spawn_fixed_upstream("HTTP/1.1 403 Forbidden\r\nX-Backend: chat", "").await;
    let root = temp_root("ws-longest");
    let state = build_state_inner(
        root.clone(),
        Vec::new(),
        Vec::new(),
        false,
        None,
        None,
        |config| {
            let vhost = config
                .vhosts
                .get_mut(VHOST)
                .unwrap()
                .config
                .as_mut()
                .unwrap();
            let v = Arc::make_mut(vhost);
            for (uri, address) in [("/", a), ("/chat", b)] {
                v.websockets.push(hj_core::config::WebSocketMap {
                    uri: uri.into(),
                    address: address.to_string(),
                    upstream_ca_file: None,
                });
            }
        },
    );
    for (path, backend) in [("/chat/room", "chat"), ("/lobby", "root")] {
        let resp = run(&state, websocket_get(path)).await;
        assert_eq!(
            resp.headers().get("x-backend").map(|v| v.as_bytes()),
            Some(backend.as_bytes()),
            "{path}"
        );
    }
    std::fs::remove_dir_all(root).ok();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hop_redirect_carries_the_hop_chain_headers() {
    let doc_root = temp_root("hop-redirect-headers");
    std::fs::write(
        doc_root.join(".htaccess"),
        "RewriteEngine On\nRewriteRule ^r/(.*)$ /hdr/$1 [L]\nHeader always set X-Root root\n",
    )
    .unwrap();
    std::fs::create_dir_all(doc_root.join("hdr")).unwrap();
    std::fs::write(
        doc_root.join("hdr/.htaccess"),
        "RewriteEngine On\nRewriteRule ^(.*)$ /elsewhere/$1 [R=302,L]\n\
         Header always set X-Hop hdr\n",
    )
    .unwrap();
    let state = build_state_htaccess(doc_root.clone());
    let resp = run(&state, get(CANON_HOST, "/r/x", None)).await;
    assert_eq!(resp.status(), http::StatusCode::FOUND);
    assert_eq!(resp.headers().get("x-hop").unwrap(), "hdr");
    assert_eq!(resp.headers().get("x-root").unwrap(), "root");
    std::fs::remove_dir_all(doc_root).unwrap();
}

/// #867: an internal rewrite into a proxy context forwards the REWRITTEN path and
/// query (OLS `encodeReqLine`); an unrewritten request keeps its raw target.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rewrite_into_proxy_context_forwards_the_rewritten_uri() {
    let address = spawn_head_echo_upstream("HTTP/1.1 200 OK").await;
    let root = temp_root("rewrite-into-proxy-context");
    std::fs::write(
        root.join(".htaccess"),
        "RewriteEngine On\n\
         RewriteRule ^old/(.*)$ /api/$1?x=2 [L]\n\
         RewriteRule ^keep/(.*)$ /api/$1 [L]\n",
    )
    .unwrap();
    let mut proxy = plain_context(ContextKind::Proxy, "/api/");
    proxy.handler = Some("test-upstream".into());
    let state = build_state_inner(
        root.clone(),
        vec![proxy],
        Vec::new(),
        true,
        None,
        None,
        |server| register_upstream(server, address),
    );
    let echo = response_text(run(&state, get(CANON_HOST, "/old/echo?q=1", None)).await).await;
    assert_eq!(request_line(&echo), "get /api/echo?x=2 http/1.1", "{echo}");
    let echo = response_text(run(&state, get(CANON_HOST, "/keep/a%20b?q=1", None)).await).await;
    assert_eq!(request_line(&echo), "get /api/a%20b?q=1 http/1.1", "{echo}");
    let echo = response_text(run(&state, get(CANON_HOST, "/api/a%7Eb?q=1", None)).await).await;
    assert_eq!(
        request_line(&echo),
        "get /api/a%7eb?q=1 http/1.1",
        "an unrewritten request keeps its raw target: {echo}"
    );
    std::fs::remove_dir_all(root).ok();
}

/// #867: the websocket-map arm forwards the rewritten URI too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rewrite_into_websocket_map_forwards_the_rewritten_uri() {
    let address = spawn_head_echo_upstream("HTTP/1.1 403 Forbidden").await;
    let root = temp_root("rewrite-into-ws-map");
    std::fs::write(
        root.join(".htaccess"),
        "RewriteEngine On\nRewriteRule ^legacy/(.*)$ /ws/$1 [L]\n",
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
            let vhost = config
                .vhosts
                .get_mut(VHOST)
                .unwrap()
                .config
                .as_mut()
                .unwrap();
            Arc::make_mut(vhost)
                .websockets
                .push(hj_core::config::WebSocketMap {
                    uri: "/ws/".into(),
                    address: address.to_string(),
                    upstream_ca_file: None,
                });
        },
    );
    let echo = response_text(run(&state, websocket_get("/legacy/room")).await).await;
    assert_eq!(request_line(&echo), "get /ws/room http/1.1", "{echo}");
    std::fs::remove_dir_all(root).ok();
}

/// #868: `[P]` to a `ws://` target on an upgrade request goes to the WebSocket relay
/// (the upgrade reaches the upstream) with the screened target; a plain request to the
/// same rule stays an ordinary forward with Upgrade stripped.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rewrite_proxy_to_ws_target_relays_the_upgrade() {
    let address = spawn_head_echo_upstream("HTTP/1.1 403 Forbidden").await;
    let root = temp_root("rewrite-proxy-ws");
    std::fs::write(
        root.join(".htaccess"),
        format!("RewriteEngine On\nRewriteRule ^chat/(.*)$ ws://{address}/socket/$1 [P,L]\n"),
    )
    .unwrap();
    let state = build_state_inner(
        root.clone(),
        Vec::new(),
        Vec::new(),
        true,
        None,
        None,
        |server| register_upstream(server, address),
    );
    let echo = response_text(run(&state, websocket_get("/chat/r1")).await).await;
    assert_eq!(request_line(&echo), "get /socket/r1 http/1.1", "{echo}");
    assert!(echo.contains("\r\nupgrade: websocket\r\n"), "{echo}");
    assert!(echo.contains("sec-websocket-key:"), "{echo}");
    let echo = response_text(run(&state, get(CANON_HOST, "/chat/r1", None)).await).await;
    assert!(!echo.contains("upgrade:"), "{echo}");
    std::fs::remove_dir_all(root).ok();
}

/// A handshake that came without a connection to hand over cannot be relayed: it is refused
/// before the upstream is dialled, not answered with a 101 that leads nowhere.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upgrade_without_an_upgradable_connection_is_refused_before_dialling() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let dialled = Arc::new(AtomicUsize::new(0));
    let accepted = dialled.clone();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            accepted.fetch_add(1, Ordering::SeqCst);
            let _ = stream.read(&mut [0; 4096]).await;
            let _ = stream
                .write_all(
                    b"HTTP/1.1 101 Switching Protocols\r\n\
                      Upgrade: websocket\r\nConnection: Upgrade\r\n\
                      Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n",
                )
                .await;
        }
    });
    let root = temp_root("upgrade-without-connection");
    std::fs::write(
        root.join(".htaccess"),
        format!("RewriteEngine On\nRewriteRule ^chat$ ws://{address}/chat [P,L]\n"),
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
            register_upstream(server, address);
            let vhost = server.vhosts.get_mut(VHOST).unwrap();
            Arc::make_mut(vhost.config.as_mut().unwrap())
                .websockets
                .push(hj_core::config::WebSocketMap {
                    uri: "/ws".into(),
                    address: address.to_string(),
                    upstream_ca_file: None,
                });
        },
    );
    for path in ["/ws", "/chat"] {
        let mut req = websocket_get(path);
        req.extensions_mut()
            .remove::<crate::uring::bridge::UringUpgradeRequest>();
        let resp = run(&state, req).await;
        assert_eq!(resp.status(), http::StatusCode::BAD_GATEWAY, "{path}");
        assert_eq!(
            dialled.load(Ordering::SeqCst),
            0,
            "{path} reached the upstream"
        );
    }
    std::fs::remove_dir_all(root).ok();
}

/// #870: `[P,E=Proxy-Host:value]` replaces the upstream Host (OLS `setNewHost`);
/// X-Forwarded-Host keeps the client's.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rewrite_proxy_host_overrides_the_upstream_host() {
    let address = spawn_head_echo_upstream("HTTP/1.1 200 OK").await;
    let root = temp_root("rewrite-proxy-host");
    std::fs::write(
        root.join(".htaccess"),
        format!(
            "RewriteEngine On\n\
             RewriteRule ^preview/([^/]*)/(.*)$ http://{address}/$2 [P,E=Proxy-Host:$1,L]\n\
             RewriteRule ^plain/(.*)$ http://{address}/$1 [P,L]\n"
        ),
    )
    .unwrap();
    let state = build_state_inner(
        root.clone(),
        Vec::new(),
        Vec::new(),
        true,
        None,
        None,
        |server| register_upstream(server, address),
    );
    let echo =
        response_text(run(&state, get(CANON_HOST, "/preview/app.example/x", None)).await).await;
    assert_eq!(request_line(&echo), "get /x http/1.1", "{echo}");
    assert!(echo.contains("\r\nhost: app.example\r\n"), "{echo}");
    assert!(
        echo.contains(&format!("\r\nx-forwarded-host: {CANON_HOST}\r\n")),
        "{echo}"
    );
    let echo = response_text(run(&state, get(CANON_HOST, "/plain/x", None)).await).await;
    assert!(
        echo.contains(&format!("\r\nhost: {CANON_HOST}\r\n")),
        "{echo}"
    );
    let resp = run(&state, get(CANON_HOST, "/preview/bad%20host/x", None)).await;
    assert_eq!(resp.status(), http::StatusCode::BAD_GATEWAY);
    std::fs::remove_dir_all(root).ok();
}

/// #871: an upstream 101 to an ordinary (non-upgrade) forward is a 502, never a
/// 101 the downstream (notably H2/H3) cannot frame.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upstream_101_on_a_non_upgrade_forward_is_bad_gateway() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut buf = [0_u8; 1024];
                while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    head.extend_from_slice(&buf[..n]);
                }
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 101 Switching Protocols\r\n\
                          Upgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
                    )
                    .await;
                tokio::time::sleep(std::time::Duration::from_secs(2)).await;
            });
        }
    });
    let root = temp_root("upstream-101-non-upgrade");
    let mut proxy = plain_context(ContextKind::Proxy, "/");
    proxy.handler = Some("test-upstream".into());
    let state = build_state_inner(
        root.clone(),
        vec![proxy],
        Vec::new(),
        false,
        None,
        None,
        |server| register_upstream(server, address),
    );
    let resp = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        run(&state, get(CANON_HOST, "/x", None)),
    )
    .await
    .expect("a 101 to a plain forward is answered promptly");
    assert_eq!(resp.status(), http::StatusCode::BAD_GATEWAY);
    std::fs::remove_dir_all(root).ok();
}

/// #866: hj-proxy marks an unsized (chunked) or `X-Accel-Buffering: no` upstream
/// body so the transport bridge streams it; a sized body stays unmarked (buffered).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn proxied_response_marker_follows_the_upstream_framing() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let chunked = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut buf = [0_u8; 1024];
                while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    head.extend_from_slice(&buf[..n]);
                }
                let _ = stream
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\
                          Connection: close\r\n\r\n4\r\nOGG!\r\n0\r\n\r\n",
                    )
                    .await;
            });
        }
    });
    let sized = spawn_fixed_upstream("HTTP/1.1 200 OK", "UPSTREAM").await;
    let accel = spawn_fixed_upstream("HTTP/1.1 200 OK\r\nX-Accel-Buffering: no", "UPSTREAM").await;
    for (address, marked) in [(chunked, true), (sized, false), (accel, true)] {
        let root = temp_root("proxied-body-marker");
        let mut proxy = plain_context(ContextKind::Proxy, "/");
        proxy.handler = Some("test-upstream".into());
        let state = build_state_inner(
            root.clone(),
            vec![proxy],
            Vec::new(),
            false,
            None,
            None,
            |server| register_upstream(server, address),
        );
        let resp = run(&state, get(CANON_HOST, "/x", None)).await;
        assert_eq!(
            resp.extensions().get::<hj_core::ProxiedBody>().is_some(),
            marked,
            "{address}"
        );
        assert!(!response_text(resp).await.is_empty());
        std::fs::remove_dir_all(root).ok();
    }
}
