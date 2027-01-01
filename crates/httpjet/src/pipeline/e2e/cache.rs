use super::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_cache_safe_header_guards_can_populate_the_public_page_cache() {
    for (expression, supported, cacheable) in [
        ("%{HTTP_COOKIE} == ''", false, false),
        (
            "%{REQUEST_URI} =~ m#^/# && %{REQUEST_STATUS} == invalid",
            false,
            false,
        ),
        (
            "%{REQUEST_URI} =~ m#^/# && %{REQUEST_STATUS} == 200",
            true,
            false,
        ),
        ("%{REQUEST_URI} =~ m#^/public#", true, true),
        ("-z %{req:Cookie}", true, false),
    ] {
        let root = temp_root("header-cache-guard");
        std::fs::write(root.join("public.txt"), b"ordinary public response").unwrap();
        std::fs::write(root.join(".htaccess"), format!(
            "CacheLookup public on\nHeader set X-LiteSpeed-Cache-Control public,max-age=60 \"expr={expression}\"\n"
        )).unwrap();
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
            assert_eq!(
                response.status(),
                if supported {
                    http::StatusCode::OK
                } else {
                    http::StatusCode::FORBIDDEN
                }
            );
            if !supported {
                assert!(!response.headers().contains_key("x-litespeed-cache-control"));
            }
        }
        assert_eq!(store.stats().entries, u64::from(cacheable));
        std::fs::remove_dir_all(root).unwrap();
    }
}

/// Regression (#1000): a disabled/suspended vhost answers 403 to every request (OLS
/// `processNewReqData`). Its page-cache entries are neither served nor refreshed, nothing
/// new is stored, and the on-core fast path bridges instead of replaying the entry.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn disabled_vhost_answers_403_without_touching_the_page_cache() {
    let root = temp_root("disabled-vhost");
    std::fs::write(root.join("page.txt"), b"cached public body").unwrap();
    std::fs::write(root.join("fresh.txt"), b"never cached body").unwrap();
    std::fs::write(
        root.join(".htaccess"),
        "CacheLookup public on\nHeader set X-LiteSpeed-Cache-Control public,max-age=60\n",
    )
    .unwrap();
    let mut config = hj_pagecache::StoreConfig::default();
    config.max_static_obj_bytes = 0;
    let store = Arc::new(hj_pagecache::PageStore::new(config));
    let state_for = |disabled: bool| {
        build_state_inner(
            root.clone(),
            Vec::new(),
            Vec::new(),
            true,
            Some(store.clone()),
            None,
            move |server| {
                let vhost = server.vhosts.get_mut(VHOST).unwrap();
                Arc::make_mut(vhost.config.as_mut().unwrap()).disabled = disabled;
            },
        )
    };

    let enabled = state_for(false);
    for _ in 0..2 {
        let response = run(&enabled, get(CANON_HOST, "/page.txt", None)).await;
        assert_eq!(response.status(), http::StatusCode::OK);
    }
    assert_eq!(store.stats().entries, 1);
    assert!(
        fast_serve_get(&enabled, "/page.txt").await.is_some(),
        "the stored entry serves on-core while the vhost is enabled"
    );

    let disabled = state_for(true);
    let before = store.stats();
    for path in ["/page.txt", "/fresh.txt", "/fresh.txt", "/missing", "/"] {
        let response = run(&disabled, get(CANON_HOST, path, None)).await;
        assert_eq!(response.status(), http::StatusCode::FORBIDDEN, "{path}");
        assert!(
            !response.headers().contains_key("x-litespeed-cache"),
            "{path}"
        );
        let body = body_bytes(response.into_body());
        assert!(!body.as_ref().ends_with(b" body"), "{path}: {body:?}");
    }
    let foreign = run(&disabled, get("other.test", "/page.txt", None)).await;
    assert_eq!(foreign.status(), http::StatusCode::FORBIDDEN);
    assert!(fast_serve_get(&disabled, "/page.txt").await.is_none());
    let reasons: std::collections::HashMap<_, _> =
        disabled.metrics.fast_bridge.snapshot().collect();
    assert_eq!(reasons["vhost_disabled"], 1);
    let after = store.stats();
    assert_eq!(
        (after.entries, after.hits, after.misses, after.stores),
        (before.entries, before.hits, before.misses, before.stores),
        "a disabled vhost never looks up or stores page-cache entries"
    );
    std::fs::remove_dir_all(root).unwrap();
}

/// Regression (#603): `.htaccess` headers set only for crawlers (KNOWN_CRAWLER via a
/// User-Agent RewriteCond, as on the live forum) must not be replayed to browsers from a
/// crawler-primed public entry, and browsers must not hand crawlers their entry either.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn crawler_conditional_headers_are_not_served_across_ua_classes() {
    let root = temp_root("ua-class-cache");
    std::fs::write(root.join("page.txt"), b"same body for every client").unwrap();
    std::fs::write(
        root.join(".htaccess"),
        "CacheLookup public on\n\
         RewriteEngine On\n\
         RewriteCond %{HTTP_USER_AGENT} (Googlebot|Bingbot)\n\
         RewriteRule .* - [E=KNOWN_CRAWLER:1]\n\
         Header set X-LiteSpeed-Cache-Control \"public,max-age=60\"\n\
         Header set X-Crawler-Detected \"true\" env=KNOWN_CRAWLER\n",
    )
    .unwrap();
    let mut config = hj_pagecache::StoreConfig::default();
    config.max_static_obj_bytes = 0;
    let store = Arc::new(hj_pagecache::PageStore::new(config));
    let state = build_state_opts(
        root.clone(),
        TestStateOpts {
            htaccess: true,
            page_cache: Some(store.clone()),
            rewrite_tuning: crate::state::RewriteTuning {
                ua_classify: true,
                ..Default::default()
            },
            ..Default::default()
        },
        |_| {},
    );
    let as_ua = |ua: &str| {
        let mut req = get(CANON_HOST, "/page.txt", None);
        req.headers_mut()
            .insert(header::USER_AGENT, ua.parse().unwrap());
        req
    };
    let crawler_header = |resp: &Response| resp.headers().contains_key("x-crawler-detected");
    let googlebot = "Mozilla/5.0 (compatible; Googlebot/2.1)";
    let chrome = "Mozilla/5.0 (X11; Linux) Chrome/140";
    for _ in 0..3 {
        let resp = run(&state, as_ua(googlebot)).await;
        assert_eq!(resp.status(), http::StatusCode::OK);
        assert!(crawler_header(&resp), "a crawler gets the crawler headers");
    }
    assert_eq!(store.stats().entries, 1, "the crawler render was stored");
    for _ in 0..3 {
        let resp = run(&state, as_ua(chrome)).await;
        assert_eq!(resp.status(), http::StatusCode::OK);
        assert!(
            !crawler_header(&resp),
            "a browser never gets the crawler's headers"
        );
    }
    assert_eq!(store.stats().entries, 2, "browsers got their own entry");
    let resp = run(&state, as_ua("Mozilla/5.0 (compatible; Bingbot/2.0)")).await;
    assert!(
        crawler_header(&resp),
        "another crawler shares the crawler class"
    );

    // The on-core fast path (the first lookup for cookieless traffic in prod) must
    // key by the same class: each UA gets its own entry's headers from a hit.
    for (ua, crawler) in [(chrome, false), (googlebot, true)] {
        let req = as_ua(ua);
        let resp = fast_serve(
            &state,
            LISTENER,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            SocketAddr::from(([127, 0, 0, 1], 80)),
            40000,
            false,
            false,
            false,
            Proto::Http1,
            None,
            &req,
        )
        .await
        .expect("a cookieless warm entry is served on-core");
        assert_eq!(crawler_header(&resp), crawler, "{ua}");
    }
    std::fs::remove_dir_all(root).unwrap();
}

/// Regression (#658): a cached redirect is never answered 304 (RFC 9110 §13.2.1), and an
/// empty-body redirect gets no synthesized body-hash ETag that every redirect would share.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cached_redirect_ignores_if_none_match() {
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
            let etag = if head.windows(8).any(|w| w == b"/tagged ") {
                "ETag: \"r1\"\r\n"
            } else {
                ""
            };
            let reply = format!(
                "HTTP/1.1 301 Moved Permanently\r\n\
                 Location: /new\r\n\
                 {etag}Content-Length: 0\r\n\
                 X-LiteSpeed-Cache-Control: public,max-age=60\r\n\
                 Connection: close\r\n\r\n"
            );
            stream.write_all(reply.as_bytes()).await.unwrap();
        }
    });

    let root = temp_root("redirect-inm");
    std::fs::write(
        root.join(".htaccess"),
        format!(
            "CacheLookup public on\n\
             RewriteEngine On\n\
             RewriteRule ^/(plain|tagged)$ http://{address}/$1 [P,L]\n\
             Header set X-LiteSpeed-Cache-Control public,max-age=60\n"
        ),
    )
    .unwrap();
    let store = Arc::new(hj_pagecache::PageStore::new(
        hj_pagecache::StoreConfig::default(),
    ));
    let state = build_state_inner(
        root,
        Vec::new(),
        Vec::new(),
        true,
        Some(store.clone()),
        None,
        |server| register_upstream(server, address),
    );
    for _ in 0..3 {
        let response = run(&state, get(CANON_HOST, "/plain", None)).await;
        assert_eq!(response.status(), http::StatusCode::MOVED_PERMANENTLY);
        assert!(!response.headers().contains_key(header::ETAG));
        run(&state, get(CANON_HOST, "/tagged", None)).await;
    }
    assert!(store.entry_count() >= 2, "redirects were not cached");
    let response = run(&state, get(CANON_HOST, "/tagged", Some("\"r1\""))).await;
    assert_eq!(response.headers().get("x-litespeed-cache").unwrap(), "hit");
    assert_eq!(response.status(), http::StatusCode::MOVED_PERMANENTLY);
    let response = run(&state, get(CANON_HOST, "/plain", Some("*"))).await;
    assert_eq!(response.status(), http::StatusCode::MOVED_PERMANENTLY);
    upstream.abort();
}

/// An Origin whose vary digest collides with a legitimate one must render its own entry: under
/// the former unkeyed FNV-1a-64 fold the victim Origin was a HIT on the attacker's render and
/// received the attacker's reflected `Access-Control-Allow-Origin`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn colliding_origins_never_share_a_page_cache_entry() {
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
            let head = String::from_utf8_lossy(&head).into_owned();
            let origin = head
                .lines()
                .find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    name.eq_ignore_ascii_case("origin")
                        .then(|| value.trim().to_owned())
                })
                .unwrap_or_default();
            let body = format!("render for {origin}");
            let reply = format!(
                "HTTP/1.1 200 OK\r\n\
                 Content-Type: text/html\r\n\
                 Content-Length: {}\r\n\
                 Connection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(reply.as_bytes()).await.unwrap();
        }
    });
    let root = temp_root("pc-origin-collision");
    std::fs::write(
        root.join(".htaccess"),
        format!(
            "CacheLookup public on\n\
             SetEnvIf Origin \"^https://(windowsforum\\.com|.*\\.windowsforum\\.com|www\\.google\\.com)$\" ORIGIN_ALLOWED=$0\n\
             Header set Access-Control-Allow-Origin \"%{{ORIGIN_ALLOWED}}e\" env=ORIGIN_ALLOWED\n\
             RewriteEngine On\n\
             RewriteRule ^/?(.*)$ http://{address}/$1 [P,L]\n\
             Header set X-LiteSpeed-Cache-Control public,max-age=60\n"
        ),
    )
    .unwrap();
    let store = Arc::new(hj_pagecache::PageStore::new(
        hj_pagecache::StoreConfig::default(),
    ));
    let state = build_state_inner(
        root.clone(),
        Vec::new(),
        Vec::new(),
        true,
        Some(store.clone()),
        None,
        |server| register_upstream(server, address),
    );
    let fetch = |path: &'static str, origin: &'static str| {
        let state = state.clone();
        async move {
            let response = run(&state, get_with(CANON_HOST, path, &[("origin", origin)])).await;
            assert_eq!(response.status(), http::StatusCode::OK, "{origin}");
            let header = |name: &str| {
                response
                    .headers()
                    .get(name)
                    .and_then(|v| v.to_str().ok())
                    .map(str::to_owned)
            };
            let (cache, acao) = (
                header("x-litespeed-cache"),
                header("access-control-allow-origin"),
            );
            let body = String::from_utf8(hop_body(response.into_body()).await).unwrap();
            (cache, acao, body)
        }
    };
    for (path, (attacker, victim)) in ["/a", "/b"]
        .into_iter()
        .zip(crate::lscache::FNV_COLLIDING_ORIGINS)
    {
        for _ in 0..2 {
            let (_, acao, body) = fetch(path, attacker).await;
            assert_eq!(acao.as_deref(), Some(attacker));
            assert_eq!(body, format!("render for {attacker}"));
        }
        let (cache, _, _) = fetch(path, attacker).await;
        assert_eq!(
            cache.as_deref(),
            Some("hit"),
            "the attacker render is stored"
        );
        let (cache, acao, body) = fetch(path, victim).await;
        assert_ne!(
            cache.as_deref(),
            Some("hit"),
            "{victim} hit {attacker}'s entry"
        );
        assert_eq!(acao.as_deref(), Some(victim));
        assert_eq!(body, format!("render for {victim}"));
    }
    upstream.abort();
    std::fs::remove_dir_all(root).ok();
}

/// Regression (#938): two exact vhostMap aliases of one vhost whose backend renders the request
/// Host into the canonical link must each get their own entry — a `www.` render served as a
/// HIT to the apex is the cross-served canonical. Tag purges still reach every alias entry.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn exact_aliases_get_their_own_page_cache_entries() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const APEX: &str = "alias.test";
    const WWW: &str = "www.alias.test";

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let renders = Arc::new(AtomicUsize::new(0));
    let upstream_renders = renders.clone();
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
            upstream_renders.fetch_add(1, Ordering::SeqCst);
            let head = String::from_utf8_lossy(&head).into_owned();
            let host = head
                .lines()
                .find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    name.eq_ignore_ascii_case("host")
                        .then(|| value.trim().to_owned())
                })
                .unwrap_or_default();
            let body = format!("<link rel=\"canonical\" href=\"https://{host}/page\">");
            let reply = format!(
                "HTTP/1.1 200 OK\r\n\
                 Content-Type: text/html\r\n\
                 Content-Length: {}\r\n\
                 X-LiteSpeed-Cache-Control: public,max-age=60\r\n\
                 X-LiteSpeed-Tag: T1\r\n\
                 Connection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(reply.as_bytes()).await.unwrap();
        }
    });

    let root = temp_root("exact-alias-cache");
    std::fs::write(
        root.join(".htaccess"),
        format!(
            "CacheLookup public on\n\
             RewriteEngine On\n\
             RewriteRule ^/page$ http://{address}/page [P,L]\n\
             Header set X-LiteSpeed-Cache-Control public,max-age=60\n\
             Header set X-LiteSpeed-Tag T1\n"
        ),
    )
    .unwrap();
    let store = Arc::new(hj_pagecache::PageStore::new(
        hj_pagecache::StoreConfig::default(),
    ));
    let state = build_state_inner(
        root,
        Vec::new(),
        Vec::new(),
        true,
        Some(store.clone()),
        None,
        |server| {
            register_upstream(server, address);
            // The vhost is NAMED after its apex; www. is an exact alias.
            let mut decl = server.vhosts.remove(VHOST).unwrap();
            decl.name = APEX.into();
            server.vhosts.insert(APEX.into(), decl);
            server.vhost_order = vec![APEX.into()];
            server.listeners[0].vhost_map = vec![VhostMap {
                vhost: APEX.into(),
                domains: vec![APEX.into(), WWW.into(), "*".into()],
            }];
        },
    );
    let fetch = |host: &'static str| {
        let state = state.clone();
        async move {
            let response = run(&state, get(host, "/page", None)).await;
            assert_eq!(response.status(), http::StatusCode::OK, "{host}");
            let status = response
                .headers()
                .get("x-litespeed-cache")
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            let body = String::from_utf8(hop_body(response.into_body()).await).unwrap();
            (status, body)
        }
    };
    let canonical = |host: &str| format!("<link rel=\"canonical\" href=\"https://{host}/page\">");

    // The www. render is stored first; the apex must render its own, never hit the www. copy.
    let (_, body) = fetch(WWW).await;
    assert_eq!(body, canonical(WWW));
    let (status, body) = fetch(APEX).await;
    assert_ne!(status.as_deref(), Some("hit"), "apex served the www. entry");
    assert_eq!(body, canonical(APEX));
    assert_eq!(renders.load(Ordering::SeqCst), 2);
    // Both now hit, each with its own Host's canonical link.
    for host in [WWW, APEX, WWW, APEX] {
        let (status, body) = fetch(host).await;
        assert_eq!(status.as_deref(), Some("hit"), "{host}");
        assert_eq!(body, canonical(host));
    }
    assert_eq!(renders.load(Ordering::SeqCst), 2);
    assert_eq!(store.entry_count(), 2);

    // A tag purge invalidates the alias entry as well as the canonical one.
    store.purge_tags(&["T1"]);
    for host in [WWW, APEX] {
        let (status, body) = fetch(host).await;
        assert_ne!(
            status.as_deref(),
            Some("hit"),
            "{host} survived the tag purge"
        );
        assert_eq!(body, canonical(host));
    }
    assert_eq!(renders.load(Ordering::SeqCst), 4);
    // Even though the routed authority is normalized, the raw Host guard
    // bypasses the cache when the backend can render a different spelling.
    let (status, body) = fetch("WWW.ALIAS.TEST").await;
    assert_eq!(status, None);
    assert_eq!(body, canonical("WWW.ALIAS.TEST"));
    assert_eq!(renders.load(Ordering::SeqCst), 5);
    upstream.abort();
}

/// Regression (#657): a HEAD miss can never store, so it must not become the single-flight
/// leader that concurrent GETs of the same page park behind.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn head_miss_does_not_lead_page_cache_single_flight() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let (seen_tx, seen_rx) = tokio::sync::oneshot::channel();
    let (release_tx, release_rx) = tokio::sync::oneshot::channel::<()>();
    let upstream = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut head = Vec::new();
        let mut buf = [0_u8; 1024];
        while !head.windows(4).any(|window| window == b"\r\n\r\n") {
            let read = stream.read(&mut buf).await.unwrap();
            assert_ne!(read, 0);
            head.extend_from_slice(&buf[..read]);
        }
        seen_tx.send(()).unwrap();
        release_rx.await.unwrap();
        stream
            .write_all(
                b"HTTP/1.1 200 OK\r\n\
                  Content-Length: 2\r\n\
                  X-LiteSpeed-Cache-Control: public,max-age=60\r\n\
                  Connection: close\r\n\r\nOK",
            )
            .await
            .unwrap();
    });

    let root = temp_root("head-single-flight");
    std::fs::write(
        root.join(".htaccess"),
        "CacheLookup public on\nHeader set X-LiteSpeed-Cache-Control public,max-age=60\n",
    )
    .unwrap();
    let store = Arc::new(hj_pagecache::PageStore::new(
        hj_pagecache::StoreConfig::default(),
    ));
    let context = Context {
        kind: ContextKind::Proxy,
        uri: "/page".into(),
        location: None,
        handler: Some("test-upstream".into()),
        enabled: true,
        allow_browse: true,
        extra_headers: Vec::new(),
        inherit_extra_headers: true,
        add_default_charset: None,
        charset: None,
        cache_policy: None,
        max_body_override: None,
        bandwidth_limit: 0,
        timeout_override: None,
        sub_filter: None,
    };
    let state = build_state_inner(
        root,
        vec![context],
        Vec::new(),
        true,
        Some(store),
        None,
        |server| register_upstream(server, address),
    );
    let head_state = state.clone();
    let head = tokio::spawn(async move {
        let mut req = get(CANON_HOST, "/page", None);
        *req.method_mut() = http::Method::HEAD;
        run(&head_state, req).await
    });
    let mut head = head;
    tokio::select! {
        seen = seen_rx => seen.unwrap(),
        done = &mut head => panic!("HEAD finished without reaching upstream: {:?}", done.unwrap().status()),
    }
    assert_eq!(
        state.page_cache_inflight.len(),
        0,
        "HEAD miss registered as single-flight leader"
    );
    release_tx.send(()).unwrap();
    assert_eq!(head.await.unwrap().status(), http::StatusCode::OK);
    upstream.await.unwrap();
}

/// Regression (#983): a cookied POST computes none of the page-cache key inputs (it can
/// never look up or store an entry), yet its `X-LiteSpeed-Purge` still purges, its control
/// headers are still stripped, and a member POST is not counted as a capsule
/// `not_allowed` miss. GET and HEAD stay keyed: HEAD hits the GET-stored entry.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cookied_post_skips_cache_key_inputs_but_still_purges() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let renders = Arc::new(AtomicUsize::new(0));
    let upstream_renders = renders.clone();
    let upstream = tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut head = Vec::new();
            let mut buf = [0_u8; 1024];
            while !head.windows(4).any(|window| window == b"\r\n\r\n") {
                let read = stream.read(&mut buf).await.unwrap();
                assert_ne!(read, 0);
                head.extend_from_slice(&buf[..read]);
            }
            upstream_renders.fetch_add(1, Ordering::SeqCst);
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nOK")
                .await
                .unwrap();
        }
    });

    let root = temp_root("cookied-post-unkeyed");
    std::fs::write(
        root.join(".htaccess"),
        "CacheLookup public on\n\
         SetEnvIf Cookie \"xf_style_id=(\\d+)\" STYLE=$1\n\
         Header set X-LiteSpeed-Cache-Control \"public,max-age=60\"\n\
         Header set X-LiteSpeed-Tag \"T1\"\n",
    )
    .unwrap();
    std::fs::create_dir_all(root.join("act")).unwrap();
    std::fs::write(
        root.join("act/.htaccess"),
        "Header set X-LiteSpeed-Purge \"tag=T1\"\n",
    )
    .unwrap();
    let store = Arc::new(hj_pagecache::PageStore::new(hj_pagecache::StoreConfig {
        vary_cookies: vec!["xf_style_id".into()],
        private_user_cookie: "xf_user".into(),
        private_session_cookie: "xf_session".into(),
        ..hj_pagecache::StoreConfig::default()
    }));
    let context = Context {
        kind: ContextKind::Proxy,
        uri: "/".into(),
        location: None,
        handler: Some("test-upstream".into()),
        enabled: true,
        allow_browse: true,
        extra_headers: Vec::new(),
        inherit_extra_headers: true,
        add_default_charset: None,
        charset: None,
        cache_policy: None,
        max_body_override: None,
        bandwidth_limit: 0,
        timeout_override: None,
        sub_filter: None,
    };
    let state = build_state_inner(
        root,
        vec![context],
        Vec::new(),
        true,
        Some(store.clone()),
        None,
        |server| register_upstream(server, address),
    );
    let request = |method: http::Method, path: &str, cookie: &str| {
        let mut req = get(CANON_HOST, path, None);
        *req.method_mut() = method;
        req.headers_mut()
            .insert(header::COOKIE, cookie.parse().unwrap());
        req
    };
    let header_vary_calls = || super::rewrite_glue::HEADER_VARY_CALLS.with(|calls| calls.get());
    let cache_status = |resp: &Response| {
        resp.headers()
            .get("x-litespeed-cache")
            .map(|v| v.to_str().unwrap().to_string())
    };

    let before = header_vary_calls();
    let fill = run(&state, request(http::Method::GET, "/page", "xf_style_id=2")).await;
    assert_eq!(fill.status(), http::StatusCode::OK);
    assert_eq!(cache_status(&fill).as_deref(), Some("miss"));
    assert_eq!(header_vary_calls() - before, 1, "a GET is keyed once");
    assert_eq!(store.entry_count(), 1);

    let before = header_vary_calls();
    let head = run(
        &state,
        request(http::Method::HEAD, "/page", "xf_style_id=2"),
    )
    .await;
    assert_eq!(cache_status(&head).as_deref(), Some("hit"));
    assert_eq!(header_vary_calls() - before, 1, "a HEAD is keyed");
    assert_eq!(
        renders.load(Ordering::SeqCst),
        1,
        "the HEAD was served from cache"
    );

    let not_allowed = || {
        state
            .metrics
            .xf_capsule_bypass_not_allowed
            .load(Ordering::Relaxed)
    };
    let not_allowed_before = not_allowed();
    let before = header_vary_calls();
    let post = run(
        &state,
        request(
            http::Method::POST,
            "/act/save",
            "xf_style_id=2; xf_user=1; xf_session=abc",
        ),
    )
    .await;
    assert_eq!(
        not_allowed(),
        not_allowed_before,
        "no capsule miss for a POST"
    );
    assert_eq!(
        header_vary_calls() - before,
        0,
        "a POST computes no key inputs"
    );
    assert_eq!(post.status(), http::StatusCode::OK);
    assert_eq!(renders.load(Ordering::SeqCst), 2);
    for name in [
        "x-litespeed-purge",
        "x-litespeed-cache-control",
        "x-litespeed-tag",
        "x-litespeed-cache",
    ] {
        assert!(!post.headers().contains_key(name), "{name} on the POST");
    }
    let post_body = match post.into_body() {
        Body::Full(b) => b.to_vec(),
        Body::Stream(mut s) => {
            use http_body_util::BodyExt;
            let mut out = Vec::new();
            while let Some(frame) = s.frame().await {
                if let Ok(data) = frame.expect("frame").into_data() {
                    out.extend_from_slice(&data);
                }
            }
            out
        }
        _ => panic!("unexpected POST body variant"),
    };
    assert_eq!(post_body, b"OK");
    assert_eq!(
        store.entry_count(),
        0,
        "the POST's purge dropped the T1 entry"
    );

    let refill = run(&state, request(http::Method::GET, "/page", "xf_style_id=2")).await;
    assert_eq!(cache_status(&refill).as_deref(), Some("miss"));
    assert_eq!(renders.load(Ordering::SeqCst), 3);
    upstream.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn foreign_host_response_is_decached_end_to_end() {
    // A Host that is NOT the exact map domain resolves to the vhost via the `*`
    // catch-all, so it is foreign: the response must be forced uncacheable by any
    // shared/CDN cache (the publisher.example cross-zone poisoning class), even for a
    // plain static 200 — asserted through the full funnel, not just the helper.
    let root = temp_root("foreign");
    std::fs::write(root.join("hello.txt"), b"hello\n").unwrap();
    let state = build_state(root);

    let resp = run(&state, get("evil.example", "/hello.txt", None)).await;
    assert_eq!(resp.status(), 200);
    let cc = resp
        .headers()
        .get(header::CACHE_CONTROL)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert_eq!(cc, "private, no-store", "foreign host must be de-cached");

    // The canonical host, same asset, must NOT be force-decached.
    let resp = run(&state, get(CANON_HOST, "/hello.txt", None)).await;
    assert_eq!(resp.status(), 200);
    let cc = resp
        .headers()
        .get(header::CACHE_CONTROL)
        .and_then(|v| v.to_str().ok());
    assert!(
        cc != Some("private, no-store"),
        "canonical host must not be force-decached"
    );
}

/// A cookied request can only be served on-core from a file at its unrewritten path; a
/// front-controller URL names none, so it bridges before the prefix runs (the rewrite
/// engine is never consulted) while a cookied static file still serves on-core.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cookied_request_for_a_missing_path_bridges_before_the_prefix() {
    let doc_root = temp_root("fastserve-cookied");
    std::fs::write(doc_root.join("real.txt"), b"real").unwrap();
    std::fs::write(doc_root.join("index.php"), b"<?php").unwrap();
    std::fs::write(
        doc_root.join(".htaccess"),
        "RewriteEngine On\nRewriteCond %{REQUEST_FILENAME} !-f\nRewriteRule ^ index.php [L]\n",
    )
    .unwrap();
    let state = build_state_inner(
        doc_root.clone(),
        Vec::new(),
        Vec::new(),
        true,
        None,
        None,
        |_| {},
    );
    let rewrites = |state: &ServerState| {
        let m = &state.metrics;
        m.rewrite_outcome_hits
            .load(std::sync::atomic::Ordering::Relaxed)
            + m.rewrite_outcome_misses
                .load(std::sync::atomic::Ordering::Relaxed)
            + m.rewrite_outcome_uncacheable
                .load(std::sync::atomic::Ordering::Relaxed)
    };
    assert!(
        fast_serve_cookied(&state, "/real.txt").await.is_some(),
        "cookied static stays on-core"
    );
    let before = rewrites(&state);
    assert!(
        fast_serve_cookied(&state, "/threads/a-thread.123/")
            .await
            .is_none()
    );
    assert!(
        fast_serve_cookied(&state, "/real.txt/extra")
            .await
            .is_none(),
        "file as a directory"
    );
    assert_eq!(
        rewrites(&state),
        before,
        "the prefix (rewrite) never ran for them"
    );
    // An extension-bearing path is never pre-judged: it takes the normal prefix.
    assert!(fast_serve_cookied(&state, "/missing.css").await.is_none());
    assert!(
        rewrites(&state) > before,
        "the extension-bearing miss ran the prefix"
    );
    let reasons: std::collections::HashMap<_, _> = state.metrics.fast_bridge.snapshot().collect();
    assert_eq!(reasons["cookied_no_target"], 2);
    // Cookieless, the same URL still runs the prefix (it may be a page-cache hit).
    assert!(
        fast_serve_get(&state, "/threads/a-thread.123/")
            .await
            .is_none()
    );
    let reasons: std::collections::HashMap<_, _> = state.metrics.fast_bridge.snapshot().collect();
    assert_eq!(reasons["cookied_no_target"], 2);
    // Both routes resolved to index.php and stayed on the script pipeline.
    assert_eq!(reasons["script"], 2);
    std::fs::remove_dir_all(doc_root).unwrap();
}

#[tokio::test]
async fn h2_early_miss_hands_off_decoded_bytes_and_still_runs_the_rewrite_chain() {
    use crate::uring::bridge::PreparedPrefix;
    let doc_root = temp_root("decoded-early-miss");
    std::fs::write(
        doc_root.join(".htaccess"),
        "RewriteEngine On\nRewriteRule ^threads/item/$ /article/ [R=302,L]\n",
    )
    .unwrap();
    let store = Arc::new(hj_pagecache::PageStore::new(hj_pagecache::StoreConfig {
        standard_cc_vhosts: vec![VHOST.into()],
        path_presence: true,
        ..Default::default()
    }));
    let state = build_state_full(doc_root.clone(), vec![], vec![], Some(store), None);
    state.early_bridge.set_mode(super::early_bridge::Mode::On);
    let req = get(CANON_HOST, "/threads/%69tem/", None);
    let local = SocketAddr::from(([127, 0, 0, 1], 80));
    let mut prefix = None;
    assert!(
        super::fast_serve_inner(
            &state,
            LISTENER,
            local.ip(),
            local,
            40001,
            false,
            false,
            false,
            Proto::Http2,
            None,
            &req,
            false,
            false,
            None,
            Some(&mut prefix),
            super::fast_serve::PageFiles::Forward,
        )
        .await
        .is_none()
    );
    assert!(matches!(
        prefix.as_deref(),
        Some(PreparedPrefix::Decoded(_))
    ));
    let response = super::handle_inner(
        state,
        LISTENER,
        local.ip(),
        local,
        40001,
        false,
        false,
        false,
        None,
        Proto::Http2,
        None,
        req,
        prefix,
    )
    .await;
    assert_eq!(response.status(), http::StatusCode::FOUND);
    assert!(
        response.headers()[header::LOCATION]
            .to_str()
            .unwrap()
            .ends_with("/article/")
    );
    std::fs::remove_dir_all(doc_root).unwrap();
}

/// (--fast-early-bridge) With the private tier on, a request whose cookies name no member
/// session bridges before the prefix like a cookieless one; a member's request, and a path
/// that may be resident, keep the prefix.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn harmless_cookies_bridge_before_the_prefix_like_no_cookies() {
    let doc_root = temp_root("fastserve-early-cookied");
    std::fs::write(doc_root.join("index.php"), b"<?php").unwrap();
    std::fs::write(
        doc_root.join(".htaccess"),
        "RewriteEngine On\nRewriteCond %{REQUEST_FILENAME} !-f\nRewriteRule ^ index.php [L]\n",
    )
    .unwrap();
    let mut config = hj_pagecache::StoreConfig::default();
    config.path_presence = true;
    config.private_enabled = true;
    config.private_session_cookie = "xf_session".into();
    config.private_user_cookie = "xf_user".into();
    config.standard_cc_vhosts = vec![VHOST.to_string()];
    let store = Arc::new(hj_pagecache::PageStore::new(config));
    let state = build_state_inner(
        doc_root.clone(),
        Vec::new(),
        Vec::new(),
        true,
        Some(store.clone()),
        None,
        |_| {},
    );
    state
        .early_bridge
        .set_mode(crate::pipeline::early_bridge::Mode::On);
    let rewrites = |state: &ServerState| {
        let m = &state.metrics;
        m.rewrite_outcome_hits
            .load(std::sync::atomic::Ordering::Relaxed)
            + m.rewrite_outcome_misses
                .load(std::sync::atomic::Ordering::Relaxed)
            + m.rewrite_outcome_uncacheable
                .load(std::sync::atomic::Ordering::Relaxed)
    };
    let early = |state: &ServerState| -> u64 {
        state
            .metrics
            .fast_bridge
            .snapshot()
            .find(|(name, _)| *name == "early_cache_absent")
            .map_or(0, |(_, n)| n)
    };
    let with_cookie = |path: &str, cookie: &'static str| {
        let mut req = get(CANON_HOST, path, None);
        req.headers_mut()
            .insert(header::COOKIE, http::HeaderValue::from_static(cookie));
        req
    };
    let serve = |req: Request| {
        let state = state.clone();
        async move {
            fast_serve(
                &state,
                LISTENER,
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                SocketAddr::from(([127, 0, 0, 1], 80)),
                40000,
                false,
                false,
                false,
                Proto::Http1,
                None,
                &req,
            )
            .await
        }
    };

    let before = rewrites(&state);
    assert!(
        serve(with_cookie("/threads/a.1/", "xf_csrf=abc; _ga=GA1.2"))
            .await
            .is_none()
    );
    assert_eq!(rewrites(&state), before, "the prefix never ran");
    assert_eq!(early(&state), 1);

    // A member session may have private pages under the path: not pre-judged here.
    let before = rewrites(&state);
    assert!(
        serve(with_cookie(
            "/threads/a.2/",
            "xf_user=1%2Cabc; xf_session=s1"
        ))
        .await
        .is_none()
    );
    assert!(
        rewrites(&state) > before,
        "a member request runs the prefix"
    );
    assert_eq!(early(&state), 1);

    // A path that may be resident keeps the prefix for the harmless-cookie request too.
    let key = hj_pagecache::PageCacheKey::public(
        crate::lscache::vhost_id_hash(VHOST),
        false,
        CANON_HOST,
        "/threads/a.3/",
        "",
    );
    assert!(store.store(
        key,
        hj_pagecache::CachedResponse {
            status: 200,
            identity: "unrelated".into(),
            headers: Vec::new(),
            prebuilt_headers: None,
            body: hj_pagecache::PageBody::InMem(bytes::Bytes::from_static(b"x")),
            variants: Vec::new(),
            variants_filled: true,
            dict_gen: 0,
            tags: Vec::new(),
            vary_cookie_name: String::new(),
            vary_value: String::new(),
            scope: hj_pagecache::PageScope::Public,
            stored_at: std::time::Instant::now(),
            ttl: std::time::Duration::from_secs(60),
            swr: std::time::Duration::ZERO,
            sie: std::time::Duration::ZERO,
        }
    ));
    let before = rewrites(&state);
    assert!(
        serve(with_cookie("/threads/a.3/", "xf_csrf=abc"))
            .await
            .is_none()
    );
    assert!(
        rewrites(&state) > before,
        "a possibly cached path runs the prefix"
    );
    assert_eq!(early(&state), 1);
    std::fs::remove_dir_all(doc_root).unwrap();
}

/// (--fast-early-bridge) A cookieless front-controller URL the page cache holds nothing for
/// bridges before the prefix; the same URL with an entry resident, an extension-bearing path,
/// and a real file all keep the on-core path. Off is exactly today's behavior.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cookieless_route_the_cache_cannot_hold_bridges_before_the_prefix() {
    let doc_root = temp_root("fastserve-early");
    std::fs::write(doc_root.join("real.txt"), b"real").unwrap();
    std::fs::write(doc_root.join("index.php"), b"<?php").unwrap();
    std::fs::write(
        doc_root.join(".htaccess"),
        "RewriteEngine On\nRewriteCond %{REQUEST_FILENAME} !-f\nRewriteRule ^ index.php [L]\n",
    )
    .unwrap();
    let mut config = hj_pagecache::StoreConfig::default();
    config.path_presence = true;
    config.standard_cc_vhosts = vec![VHOST.to_string()];
    let store = Arc::new(hj_pagecache::PageStore::new(config));
    let state = build_state_inner(
        doc_root.clone(),
        Vec::new(),
        Vec::new(),
        true,
        Some(store.clone()),
        None,
        |_| {},
    );
    let rewrites = |state: &ServerState| {
        let m = &state.metrics;
        m.rewrite_outcome_hits
            .load(std::sync::atomic::Ordering::Relaxed)
            + m.rewrite_outcome_misses
                .load(std::sync::atomic::Ordering::Relaxed)
            + m.rewrite_outcome_uncacheable
                .load(std::sync::atomic::Ordering::Relaxed)
    };
    let reasons = |state: &ServerState| -> std::collections::HashMap<&'static str, u64> {
        state.metrics.fast_bridge.snapshot().collect()
    };

    // Off: the route runs the prefix and bridges as a rewrite.
    let before = rewrites(&state);
    assert!(fast_serve_get(&state, "/threads/a.1/").await.is_none());
    assert!(rewrites(&state) > before, "off runs the prefix");
    assert_eq!(reasons(&state)["early_cache_absent"], 0);

    // On: nothing on-core can serve it, so it bridges without running the prefix.
    state
        .early_bridge
        .set_mode(crate::pipeline::early_bridge::Mode::On);
    let before = rewrites(&state);
    assert!(fast_serve_get(&state, "/threads/a.3/").await.is_none());
    assert_eq!(rewrites(&state), before, "the prefix never ran");
    assert_eq!(reasons(&state)["early_cache_absent"], 1);

    // An entry that may be resident for the path keeps the prefix (it may be an on-core hit).
    let key = hj_pagecache::PageCacheKey::public(
        crate::lscache::vhost_id_hash(VHOST),
        false,
        CANON_HOST,
        "/threads/a.4/",
        "",
    );
    assert!(store.store(
        key,
        hj_pagecache::CachedResponse {
            status: 200,
            identity: "unrelated".into(),
            headers: Vec::new(),
            prebuilt_headers: None,
            body: hj_pagecache::PageBody::InMem(bytes::Bytes::from_static(b"x")),
            variants: Vec::new(),
            variants_filled: true,
            dict_gen: 0,
            tags: Vec::new(),
            vary_cookie_name: String::new(),
            vary_value: String::new(),
            scope: hj_pagecache::PageScope::Public,
            stored_at: std::time::Instant::now(),
            ttl: std::time::Duration::from_secs(60),
            swr: std::time::Duration::ZERO,
            sie: std::time::Duration::ZERO,
        }
    ));
    let before = rewrites(&state);
    assert!(fast_serve_get(&state, "/threads/a.4/").await.is_none());
    assert!(
        rewrites(&state) > before,
        "a possibly cached path runs the prefix"
    );
    assert_eq!(reasons(&state)["early_cache_absent"], 1);

    // Paths the static branch could serve are never pre-judged.
    assert!(
        fast_serve_get(&state, "/real.txt").await.is_some(),
        "file serves on-core"
    );
    let before = rewrites(&state);
    assert!(fast_serve_get(&state, "/missing.css").await.is_none());
    assert!(
        rewrites(&state) > before,
        "an extension-bearing path runs the prefix"
    );
    assert_eq!(reasons(&state)["early_cache_absent"], 1);
    std::fs::remove_dir_all(doc_root).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn asset_presence_skips_only_a_definite_public_page_miss() {
    for (filter, response_memo) in [(false, true), (true, false), (true, true)] {
        let root = temp_root(if filter {
            "presence-on"
        } else {
            "presence-off"
        });
        for name in ["cold.txt", "present.txt", "guest.txt"] {
            std::fs::write(root.join(name), b"static file").unwrap();
        }
        std::fs::write(root.join(".htaccess"), "CacheLookup public on\n").unwrap();
        let store = Arc::new(hj_pagecache::PageStore::new(hj_pagecache::StoreConfig {
            standard_cc_vhosts: vec![VHOST.into()],
            path_presence: filter,
            response_memo,
            private_enabled: true,
            private_session_cookie: "xf_session".into(),
            private_user_cookie: "xf_user".into(),
            private_cookies: vec!["private".into()],
            ..Default::default()
        }));
        let state = build_state_full(root.clone(), vec![], vec![], Some(store.clone()), None);
        state.early_bridge.set_mode(super::early_bridge::Mode::On);
        let probes = || {
            state
                .metrics
                .pagecache_lookup
                .snapshot()
                .filter(|(caller, _, _)| *caller == "on_core")
                .map(|(_, _, n)| n)
                .sum::<u64>()
        };
        let cold = fast_serve_get(&state, "/cold.txt?rev=17").await.unwrap();
        assert_eq!(body_bytes(cold.into_body()), b"static file"[..]);
        assert_eq!(probes(), u64::from(!filter));
        let before = probes();
        let guest = fast_serve_cookied(&state, "/guest.txt").await.unwrap();
        assert_eq!(body_bytes(guest.into_body()), b"static file"[..]);
        assert_eq!(probes(), before + u64::from(!filter || !response_memo));
        for extra in ["xf_session=member", "xf.user=7", "private=1"] {
            let mut request = get(CANON_HOST, "/guest.txt", None);
            request
                .headers_mut()
                .append(header::COOKIE, "a=1".parse().unwrap());
            request
                .headers_mut()
                .append(header::COOKIE, extra.parse().unwrap());
            let before = probes();
            let file = fast_serve_req(&state, &request).await.unwrap();
            assert_eq!(body_bytes(file.into_body()), b"static file"[..]);
            assert_eq!(probes(), before + 1);
        }
        seed_public_entry(&state, &store, "/guest.txt", b"new page").await;
        let guest = fast_serve_cookied(&state, "/guest.txt").await.unwrap();
        assert_eq!(guest.headers()["x-litespeed-cache"], "hit");
        assert_eq!(body_bytes(guest.into_body()), b"new page"[..]);
        seed_public_entry(&state, &store, "/present.txt", b"public response").await;
        let hit = fast_serve_get(&state, "/present.txt").await.unwrap();
        assert_eq!(hit.headers()["x-litespeed-cache"], "hit");
        assert_eq!(body_bytes(hit.into_body()), b"public response"[..]);
        std::fs::remove_dir_all(root).unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn standards_rewrites_require_a_resident_file_and_preserve_response_opt_ins() {
    let root = temp_root("standards-rewritten-file");
    std::fs::write(root.join("target.txt"), b"rewritten bytes").unwrap();
    std::fs::write(root.join(".htaccess"),
        "CacheLookup public on\nRewriteEngine On\nRewriteRule ^(view|optin)$ target.txt [L]\nSetEnvIf Request_URI ^/optin$ WANTS_CACHE\nHeader set Cache-Control \"public,max-age=600\" env=WANTS_CACHE\n"
    ).unwrap();
    let store = Arc::new(hj_pagecache::PageStore::new(hj_pagecache::StoreConfig {
        standard_cc_vhosts: vec![VHOST.into()],
        path_presence: true,
        ..Default::default()
    }));
    let state = build_state_full(root.clone(), vec![], vec![], Some(store.clone()), None);
    state.early_bridge.set_mode(super::early_bridge::Mode::On);
    assert!(fast_serve_get(&state, "/view").await.is_none());
    let full = run(&state, get(CANON_HOST, "/view", None)).await;
    assert_eq!(body_bytes(full.into_body()), b"rewritten bytes"[..]);
    let warm = fast_serve_get(&state, "/view")
        .await
        .expect("resident alias");
    assert_eq!(body_bytes(warm.into_body()), b"rewritten bytes"[..]);
    state
        .early_bridge
        .set_mode(super::early_bridge::Mode::Scripts);
    let warm = fast_serve_get(&state, "/view").await.expect("scripts mode");
    assert_eq!(body_bytes(warm.into_body()), b"rewritten bytes"[..]);
    state.early_bridge.set_mode(super::early_bridge::Mode::On);
    // Even a stale hint cannot override the current response policy.
    state
        .early_bridge
        .remember_static_alias(state.generation, VHOST, "/optin");
    assert!(fast_serve_get(&state, "/optin").await.is_none());
    let explicit = run(&state, get(CANON_HOST, "/optin", None)).await;
    assert_eq!(
        explicit.headers()[header::CACHE_CONTROL],
        "public,max-age=600"
    );
    assert!(fast_serve_cookied(&state, "/view").await.is_none());
    let replacement = root.join("new.txt");
    std::fs::write(&replacement, b"new target data").unwrap();
    std::fs::rename(replacement, root.join("target.txt")).unwrap();
    assert!(fast_serve_get(&state, "/view").await.is_none());
    std::fs::remove_dir_all(root).unwrap();
}

/// (#986) Without the page-cache branch only the static branch can serve, so its own
/// bridges are decided before the target policy is paid for: a directory index whose
/// script is symlinked into an auth-protected tree bridges as `script` (it used to
/// open and judge the target first, as `auth`), and dispatch() still challenges.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn static_branch_bridges_precede_the_target_policy_without_a_page_cache() {
    let root = temp_root("fastserve-bridge-order");
    std::fs::create_dir_all(root.join("private")).unwrap();
    std::fs::create_dir_all(root.join("d")).unwrap();
    std::fs::write(
        root.join("users"),
        "Admin:{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g=\n",
    )
    .unwrap();
    std::fs::write(
        root.join("private/.htaccess"),
        "AuthType Basic\nAuthUserFile users\nRequire user Admin\n",
    )
    .unwrap();
    std::fs::write(root.join("private/real.php"), b"<?php echo 'private';").unwrap();
    std::os::unix::fs::symlink(root.join("private/real.php"), root.join("d/index.php")).unwrap();
    std::fs::write(root.join(".htaccess"), "DirectoryIndex index.php\n").unwrap();
    let state = build_state_htaccess(root.clone());
    assert!(fast_serve_get(&state, "/d/").await.is_none());
    let reasons: std::collections::HashMap<_, _> = state.metrics.fast_bridge.snapshot().collect();
    assert_eq!(reasons["script"], 1);
    assert_eq!(reasons["auth"], 0);
    assert_eq!(
        run(&state, get(CANON_HOST, "/d/", None)).await.status(),
        401
    );
    std::fs::remove_dir_all(root).ok();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fast_serve_bridges_stale_hit_when_htaccess_disables_cache_or_denies() {
    let doc_root = temp_root("fastserve");
    std::fs::create_dir_all(doc_root.join("admin")).unwrap();
    std::fs::write(doc_root.join("admin/index.html"), "<h1>admin</h1>\n").unwrap();

    let mut cfg = hj_pagecache::StoreConfig::default();
    // Standards-mode default-cache policy for this vhost (the prod posture):
    // unspecified CacheLookup defaults ON, explicit off/CacheDisable still wins.
    cfg.standard_cc_vhosts.push(VHOST.into());
    let store = Arc::new(hj_pagecache::PageStore::new(cfg));
    let state = build_state_full(
        doc_root.clone(),
        Vec::new(),
        Vec::new(),
        Some(store.clone()),
        None,
    );

    // Populate exactly as a store-side render would (no .htaccess yet ⇒ empty chain).
    let method = http::Method::GET;
    let identity = seeded_identity("/admin/index.html");
    let chain: Vec<std::sync::Arc<hj_rewrite::Htaccess>> = Vec::new();
    let resolved = state.router.resolve(LISTENER, Some(CANON_HOST)).unwrap();
    let loopback = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let rctx = hj_core::ReqCtx {
        server: state.server.clone(),
        vhost_name: resolved.name.clone(),
        vhost: resolved.config,
        peer_ip: loopback,
        client_ip: loopback,
        is_tls: false,
        protocol: Proto::Http1,
        trusted_proxy: false,
        forwarding_trusted: false,
        env: Vec::new(),
        local_addr: SocketAddr::from(([127, 0, 0, 1], 80)),
        peer_port: 40000,
        peer_unix: false,
        tls: None,
        redirect_guard: None,
        request_time: std::time::SystemTime::UNIX_EPOCH,
        request_id: Default::default(),
    };
    let cc = crate::lscache::CacheCtx {
        enabled: true,
        method: &method,
        host: CANON_HOST,
        cookie: None,
        identity: &identity,
        req_path: "/admin/index.html",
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
    let key =
        crate::lscache::build_cache_key(&rctx, &cc, &store, &crate::lscache::PrivateRoute::Public);
    state
        .page_cache_admission
        .record(crate::lscache::hash_key(&key));
    let resp = http::Response::builder()
        .status(200)
        .header(header::CONTENT_TYPE, "text/html")
        .header(header::CACHE_CONTROL, "public,max-age=600")
        .body(Body::Full(bytes::Bytes::from_static(b"<h1>admin</h1>\n")))
        .unwrap();
    crate::lscache::cache_store(&state, &rctx, &cc, resp).await;

    // Baseline: the cookieless GET is served ON-CORE from the stored entry.
    let hit = fast_serve_get(&state, "/admin/index.html")
        .await
        .expect("baseline cookieless request must serve from the page cache");
    assert_eq!(
        hit.headers()
            .get("x-litespeed-cache")
            .map(|v| v.to_str().unwrap()),
        Some("hit"),
        "expected a Branch-1 cache hit"
    );

    // An .htaccess added AFTER storing must gate the on-core hit: the lookup
    // bypasses (no `x-litespeed-cache: hit`); this static fixture then serves
    // fresh from disk on-core, while a PHP-rendered entry would bridge to
    // dispatch() at the script-suffix check. Either way: no stale cached serve.
    std::fs::write(
        doc_root.join("admin/.htaccess"),
        "CacheDisable public /admin\n",
    )
    .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await; // outlast the 1s HtaccessCache revalidate window
    let served = fast_serve_get(&state, "/admin/index.html").await;
    assert_ne!(
        served
            .as_ref()
            .and_then(|r| r.headers().get("x-litespeed-cache"))
            .map(|v| v.to_str().unwrap()),
        Some("hit"),
        "CacheDisable public must stop the stale entry being served on-core"
    );

    // A directory ACL deny must likewise never serve the stale hit on-core.
    std::fs::write(doc_root.join("admin/.htaccess"), "Require all denied\n").unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await; // outlast the 1s HtaccessCache revalidate window
    assert!(
        fast_serve_get(&state, "/admin/index.html").await.is_none(),
        "Require all denied must bridge instead of serving the stale entry"
    );

    let _ = std::fs::remove_dir_all(doc_root);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn page_cache_precondition_validates_the_selected_coding() {
    let root = temp_root("page-cache-coding-validator");
    std::fs::write(root.join("index.php"), b"<?php").unwrap();
    std::fs::write(
        root.join(".htaccess"),
        "RewriteEngine On\nRewriteCond %{REQUEST_FILENAME} !-f\nRewriteRule ^ index.php [L]\n         AddOutputFilterByType DEFLATE text/html\n",
    )
    .unwrap();
    let mut config = hj_pagecache::StoreConfig::default();
    config.path_presence = true;
    config.standard_cc_vhosts.push(VHOST.into());
    let store = Arc::new(hj_pagecache::PageStore::new(config));
    let state = build_state_inner(
        root.clone(),
        Vec::new(),
        Vec::new(),
        true,
        Some(store.clone()),
        None,
        |server| server.tuning.compressible_types = vec!["text/css".into()],
    );
    let path = "/tagged/";
    let identity_tag = "\"test;;;\"";
    let gzip_tag = "\"test;gz\"";
    seed_public_entry_for_headers(
        &state,
        &store,
        path,
        &[b'x'; 4096],
        &Default::default(),
        Some(identity_tag),
    )
    .await;

    for (coding, request_tag, status, response_tag) in [
        ("gzip", gzip_tag, 304, gzip_tag),
        ("gzip", identity_tag, 200, gzip_tag),
        ("identity", gzip_tag, 200, identity_tag),
        ("identity", identity_tag, 304, identity_tag),
    ] {
        let req = || {
            get_with(
                CANON_HOST,
                path,
                &[("accept-encoding", coding), ("if-none-match", request_tag)],
            )
        };
        let bridged = run(&state, req()).await;
        let on_core = fast_serve_req(&state, &req()).await.unwrap();
        for response in [bridged, on_core] {
            assert!(
                is_cache_hit(Some(&response)),
                "{coding} {request_tag}: {} {:?}",
                response.status(),
                response.headers()
            );
            assert_eq!(response.status(), status, "{coding} {request_tag}");
            assert_eq!(response.headers()[header::ETAG], response_tag);
        }
    }
    let repeated = || {
        let mut request = get_with(
            CANON_HOST,
            path,
            &[("accept-encoding", "gzip"), ("if-none-match", "\"old\"")],
        );
        request.headers_mut().append(
            header::IF_NONE_MATCH,
            header::HeaderValue::from_static(gzip_tag),
        );
        request
    };
    for response in [
        run(&state, repeated()).await,
        fast_serve_req(&state, &repeated()).await.unwrap(),
    ] {
        assert!(is_cache_hit(Some(&response)));
        assert_eq!(response.status(), 304);
        assert_eq!(response.headers()[header::ETAG], gzip_tag);
    }

    let file = "/conditional.txt";
    std::fs::write(root.join("conditional.txt"), "origin body").unwrap();
    seed_public_entry(&state, &store, file, b"cached body").await;
    let conflict = get_with(
        CANON_HOST,
        file,
        &[("if-none-match", "*"), ("if-match", "\"nope\"")],
    );
    assert!(fast_serve_req(&state, &conflict).await.is_none());
    let response = run(&state, conflict).await;
    assert_eq!(response.status(), 412);
    assert!(!is_cache_hit(Some(&response)));

    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fast_serve_runs_rewrite_before_serving_a_cache_hit() {
    let doc_root = temp_root("fastserve_rw");
    std::fs::create_dir_all(doc_root.join("pages")).unwrap();
    std::fs::write(doc_root.join("pages/index.html"), "<h1>page</h1>\n").unwrap();
    std::fs::write(
        doc_root.join(".htaccess"),
        "RewriteEngine On\n\
         RewriteCond %{HTTP_USER_AGENT} BadBot\n\
         RewriteRule .* - [F]\n\
         RewriteCond %{HTTP_USER_AGENT} NoCache\n\
         RewriteRule .* - [E=Cache-Control:no-cache]\n",
    )
    .unwrap();

    let mut cfg = hj_pagecache::StoreConfig::default();
    cfg.response_memo = true;
    cfg.private_enabled = true;
    cfg.private_user_cookie = "xf_user".into();
    cfg.private_session_cookie = "xf_session".into();
    cfg.standard_cc_vhosts.push(VHOST.into());
    let store = Arc::new(hj_pagecache::PageStore::new(cfg));
    let state = build_state_full(
        doc_root.clone(),
        Vec::new(),
        Vec::new(),
        Some(store.clone()),
        None,
    );
    seed_public_entry_for_headers(
        &state,
        &store,
        "/pages/index.html",
        b"<h1>page</h1>\n",
        get_with_ua("/pages/index.html", "Mozilla/5.0").headers(),
        None,
    )
    .await;

    // Baseline: an unbanned UA is served on-core from the entry.
    let ok = fast_serve_req(&state, &get_with_ua("/pages/index.html", "Mozilla/5.0")).await;
    assert!(is_cache_hit(ok.as_ref()), "baseline must be a Branch-1 hit");
    // The memo keeps a page on its second recent hit, so the third is the first replay.
    let second = fast_serve_req(&state, &get_with_ua("/pages/index.html", "Mozilla/5.0")).await;
    assert!(is_cache_hit(second.as_ref()));

    let memo_before = state
        .metrics
        .fast_memo_hits
        .load(std::sync::atomic::Ordering::Relaxed);
    let again = fast_serve_req(&state, &get_with_ua("/pages/index.html", "Mozilla/5.0")).await;
    assert!(is_cache_hit(again.as_ref()));
    assert_eq!(
        state
            .metrics
            .fast_memo_hits
            .load(std::sync::atomic::Ordering::Relaxed),
        memo_before + 1,
        "a fresh public response should use the finalized-response memo"
    );
    assert_eq!(
        state
            .metrics
            .pagecache_lookup
            .snapshot()
            .find(|(path, result, _)| *path == "response_memo" && *result == "hit")
            .unwrap()
            .2,
        1
    );

    let mut cookied = get_with_ua("/pages/index.html", "Mozilla/5.0");
    cookied.headers_mut().insert(
        header::COOKIE,
        http::HeaderValue::from_static("xf_user=7; xf_session=member"),
    );
    assert!(
        !is_cache_hit(fast_serve_req(&state, &cookied).await.as_ref()),
        "a member request cannot consume the public response memo"
    );

    // The RewriteCond-gated [F] must bridge (dispatch renders the 403), never serve the hit.
    let banned = get_with_ua("/pages/index.html", "BadBot/1.0");
    assert!(
        fast_serve_req(&state, &banned).await.is_none(),
        "a rewrite [F] must bridge instead of serving the warm entry"
    );
    let full = run(&state, banned).await;
    assert_eq!(
        full.status(),
        403,
        "dispatch() parity: the banned UA is forbidden"
    );

    // A rewrite-set `[E=Cache-Control:no-cache]` must reach the lookup (bypass), like
    // dispatch()'s merge_rewrite_env → cache_lookup ordering.
    let bypass = fast_serve_req(&state, &get_with_ua("/pages/index.html", "NoCache/1.0")).await;
    assert!(
        !is_cache_hit(bypass.as_ref()),
        "a rewrite-set no-cache env must bypass the on-core hit"
    );

    store.purge_all();
    let purged = fast_serve_req(&state, &get_with_ua("/pages/index.html", "Mozilla/5.0")).await;
    assert!(
        !is_cache_hit(purged.as_ref()),
        "purge acknowledgement must revoke the response memo"
    );

    let _ = std::fs::remove_dir_all(doc_root);
}

/// The on-core page-cache path reads the same cookies: one non-ASCII byte in another
/// crumb must not turn a member into a guest who may be served the public page.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_non_ascii_cookie_byte_never_serves_a_member_the_public_page() {
    let doc_root = temp_root("member-non-ascii-cookie");
    let mut cfg = hj_pagecache::StoreConfig::default();
    cfg.private_enabled = true;
    cfg.private_user_cookie = "xf_user".into();
    cfg.private_session_cookie = "xf_session".into();
    cfg.standard_cc_vhosts.push(VHOST.into());
    let store = Arc::new(hj_pagecache::PageStore::new(cfg));
    let state = build_state_full(
        doc_root.clone(),
        Vec::new(),
        Vec::new(),
        Some(store.clone()),
        None,
    );
    seed_public_entry(&state, &store, "/page", b"guest page").await;
    let with_cookie = |cookie: &'static [u8]| {
        let mut req = get(CANON_HOST, "/page", None);
        req.headers_mut().insert(
            header::COOKIE,
            http::HeaderValue::from_bytes(cookie).unwrap(),
        );
        req
    };
    let guest = fast_serve_req(&state, &with_cookie(b"x=\xc3\xa9")).await;
    assert!(is_cache_hit(guest.as_ref()), "a guest is served on-core");
    for member in [
        &b"xf_user=7; xf_session=member; x=\xc3\xa9"[..],
        &b"x=\x80; xf_user=7; xf_session=member"[..],
    ] {
        let served = fast_serve_req(&state, &with_cookie(member)).await;
        assert!(
            !is_cache_hit(served.as_ref()),
            "a member was served the public page"
        );
    }
    std::fs::remove_dir_all(doc_root).ok();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rewrite_cond_on_cookie_sees_a_non_ascii_cookie_line() {
    let doc_root = temp_root("cookie_rw");
    std::fs::write(doc_root.join("index.html"), "<h1>home</h1>\n").unwrap();
    std::fs::write(
        doc_root.join(".htaccess"),
        "RewriteEngine On\nRewriteCond %{HTTP_COOKIE} xf_user=\nRewriteRule .* - [F]\n",
    )
    .unwrap();
    let mut cfg = hj_pagecache::StoreConfig::default();
    cfg.standard_cc_vhosts.push(VHOST.into());
    let store = Arc::new(hj_pagecache::PageStore::new(cfg));
    let state = build_state_full(doc_root.clone(), Vec::new(), Vec::new(), Some(store), None);

    let req = http::Request::builder()
        .method("GET")
        .uri("/index.html")
        .header(header::HOST, CANON_HOST)
        .header(
            header::COOKIE,
            http::HeaderValue::from_bytes(b"xf_user=7; x=\xc3\xa9").unwrap(),
        )
        .body(hj_core::empty_incoming())
        .unwrap();
    let resp = run(&state, req).await;
    assert_eq!(
        resp.status(),
        403,
        "a non-ASCII crumb must not hide the cookie from %{{HTTP_COOKIE}}"
    );
    let _ = std::fs::remove_dir_all(doc_root);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn purge_endpoint_rejects_non_post_on_both_entry_paths() {
    use crate::purge::{PURGE_PATH, READY_PATH};
    let doc_root = temp_root("purge-method");
    let state = build_state_full(
        doc_root.clone(),
        Vec::new(),
        Vec::new(),
        None,
        Some(crate::purge::PurgeEndpoint::new()),
    );
    let on_core = fast_serve_get(&state, PURGE_PATH)
        .await
        .expect("reserved path intercepted on-core");
    assert_eq!(on_core.status(), 405);
    assert_eq!(on_core.headers().get(header::ALLOW).unwrap(), "POST");
    let full = run(&state, get(CANON_HOST, PURGE_PATH, None)).await;
    assert_eq!(full.status(), 405);

    let post = |path: &str| {
        http::Request::builder()
            .method("POST")
            .uri(path)
            .header(header::HOST, CANON_HOST)
            .header("x-litespeed-purge", "*")
            .body(hj_core::empty_incoming())
            .unwrap()
    };
    assert_eq!(run(&state, post(PURGE_PATH)).await.status(), 204);
    let ready = run(&state, post(READY_PATH)).await;
    assert_eq!(ready.status(), 405);
    assert_eq!(ready.headers().get(header::ALLOW).unwrap(), "GET, HEAD");
    let _ = std::fs::remove_dir_all(doc_root);
}

/// A browser on the host (a page fetching 127.0.0.1, DNS rebinding) sends `Origin`:
/// the reserved endpoints must not exist for it, so nothing is purged.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn purge_endpoint_ignores_browser_requests_with_origin() {
    use crate::purge::{PURGE_PATH, READY_PATH};
    let doc_root = temp_root("purge-origin");
    let state = build_state_full(
        doc_root.clone(),
        Vec::new(),
        Vec::new(),
        None,
        Some(crate::purge::PurgeEndpoint::new()),
    );
    let with_origin = |method: &str, path: &str| {
        http::Request::builder()
            .method(method)
            .uri(path)
            .header(header::HOST, "rebound.example")
            .header(header::ORIGIN, "http://rebound.example")
            .header("x-litespeed-purge", "*")
            .body(hj_core::empty_incoming())
            .unwrap()
    };
    let purged = run(&state, with_origin("POST", PURGE_PATH)).await;
    assert_ne!(purged.status(), 204, "a browser request purged the cache");
    let ready = run(&state, with_origin("GET", READY_PATH)).await;
    assert!(ready.headers().get("x-hj-cache-ready").is_none());
    let _ = std::fs::remove_dir_all(doc_root);
}

/// Under vhost purge isolation the loopback endpoint does not exist: whatever Host
/// a local caller names, the request is an ordinary 404 and nothing is purged.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn purge_endpoint_does_not_exist_under_isolation() {
    use crate::purge::PURGE_PATH;
    let doc_root = temp_root("purge-isolated");
    let store = Arc::new(hj_pagecache::PageStore::new(hj_pagecache::StoreConfig {
        isolate_vhost_purges: true,
        ..Default::default()
    }));
    let epoch = store.purge_epoch();
    let state = build_state_full(
        doc_root.clone(),
        Vec::new(),
        Vec::new(),
        Some(store.clone()),
        Some(crate::purge::PurgeEndpoint::new()),
    );
    for (host, directive) in [
        (CANON_HOST, "tag=T1"),
        (CANON_HOST, "*"),
        ("127.0.0.1", "*"),
    ] {
        let req = http::Request::builder()
            .method("POST")
            .uri(PURGE_PATH)
            .header(header::HOST, host)
            .header("x-litespeed-purge", directive)
            .body(hj_core::empty_incoming())
            .unwrap();
        assert_ne!(run(&state, req).await.status(), 204, "{host} {directive}");
    }
    assert_eq!(store.purge_epoch(), epoch, "nothing was purged");
    let _ = std::fs::remove_dir_all(doc_root);
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn resident_range_rechecks_each_request_and_keeps_both_body_leases() {
    use crate::uring::bridge::{BridgeBody, BridgeCtx, forward_response};
    let root = temp_root("resident-range");
    let state = build_state(root.clone());
    let size = state.static_cache.config().max_static_obj_bytes + 1;
    let write_file = |name: &str, bytes: &[u8]| {
        let path = root.join(name);
        std::fs::write(&path, bytes).unwrap();
        std::fs::OpenOptions::new()
            .write(true)
            .open(path)
            .unwrap()
            .set_len(size)
            .unwrap();
    };
    write_file("movie.bin", b"0123456789");
    let request = |value: &str| get_with(CANON_HOST, "/movie.bin", &[("range", value)]);
    let conn = BridgeCtx::plain(
        "127.0.0.1:40000".parse().unwrap(),
        "127.0.0.1:80".parse().unwrap(),
        Proto::Http2,
    );
    let serve = async |value: &str| serve_on_core(&state, &conn, request(value)).await;
    let range = "bytes=2-5";
    assert!(serve(range).await.is_none());
    let first = run(&state, request("bytes=0-3")).await;
    assert_eq!(first.status(), 206);
    let etag = first.headers()[header::ETAG].clone();
    assert!(serve(range).await.is_none(), "no successful read yet");
    let (tx, rx) = crate::uring::bridge::reply_channel();
    forward_response(first, tx, false).await;
    let first = rx.await.unwrap();
    if !matches!(first.body, BridgeBody::Full(_)) {
        // A filesystem without RWF_NOWAIT must leave dispatch unchanged.
        assert!(serve(range).await.is_none());
        std::fs::remove_dir_all(root).unwrap();
        return;
    }
    let response = serve(range).await.unwrap();
    assert_eq!(response.status(), 206);
    assert_eq!(response.headers()[header::ETAG], etag);
    assert_eq!(response.headers()[header::CONTENT_LENGTH], "4");
    assert_eq!(
        response.headers()[header::CONTENT_RANGE],
        format!("bytes 2-5/{size}")
    );
    let Body::Full(bytes) = response.into_body() else {
        panic!("expected just the requested slice");
    };
    assert_eq!(bytes.as_ref(), b"2345");
    let held = bytes.slice(1..);
    drop(bytes);
    assert_eq!(conn.response_budget.in_flight(), 4);
    assert_eq!(state.body_budget.in_flight(), 4);
    drop(held);
    assert_eq!(conn.response_budget.in_flight(), 0);
    assert_eq!(state.body_budget.in_flight(), 0);
    let mut direct = conn.clone();
    direct.direct_file_egress = true;
    direct.proto = Proto::Http1;
    assert!(
        serve_on_core(&state, &direct, request(range))
            .await
            .is_none()
    );
    let mut busy = conn.clone();
    busy.response_budget = Arc::new(hj_core::budget::BodyBufferBudget::new(3));
    assert!(serve_on_core(&state, &busy, request(range)).await.is_none());
    assert_eq!(busy.response_budget.rejected(), 0);
    assert_eq!(state.body_budget.in_flight(), 0);
    for value in ["bytes=0-65536", "bytes=0-1,4-6", "bytes=1-0"] {
        assert!(serve(value).await.is_none());
    }
    write_file("new.bin", b"abcdefghijk");
    std::fs::rename(root.join("new.bin"), root.join("movie.bin")).unwrap();
    let mut old = request("bytes=2-5");
    old.headers_mut().insert(header::IF_RANGE, etag);
    assert!(serve_on_core(&state, &conn, old).await.is_none());
    assert_eq!(
        body_bytes(serve(range).await.unwrap().into_body()),
        b"cdef"[..]
    );
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn single_range_uses_only_a_fresh_identity_after_policy_checks() {
    use http::{HeaderValue, StatusCode};
    let root = temp_root("inline-static-range");
    let path = root.join("video.txt");
    std::fs::write(&path, b"0123456789").unwrap();
    let state = build_state(root.clone());
    let range = |value: &str| {
        get_with(
            CANON_HOST,
            "/video.txt",
            &[("range", value), ("accept-encoding", "gzip")],
        )
    };
    assert!(fast_serve_req(&state, &range("bytes=2-5")).await.is_none());
    let full = fast_serve_get(&state, "/video.txt").await.unwrap();
    let etag = full.headers()[header::ETAG].clone();
    assert_eq!(body_bytes(full.into_body()), b"0123456789"[..]);
    for (value, expected) in [
        ("bytes=2-5", "2345"),
        ("bytes=-2", "89"),
        ("bytes=3-", "3456789"),
    ] {
        let response = fast_serve_req(&state, &range(value))
            .await
            .expect("warm single range");
        assert_eq!(response.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(
            response.headers()[header::CONTENT_LENGTH],
            expected.len().to_string()
        );
        assert!(!response.headers().contains_key(header::CONTENT_ENCODING));
        let Body::File(file) = response.into_body() else {
            panic!("range remains a file")
        };
        assert_eq!(file.cached_ranged().unwrap(), expected.as_bytes());
    }
    for value in ["bytes=1-2,4-6", "bytes=99-100", "bad-range"] {
        assert!(fast_serve_req(&state, &range(value)).await.is_none());
    }
    let mut revalidate = range("bytes=1-3");
    revalidate
        .headers_mut()
        .insert(header::IF_NONE_MATCH, etag.clone());
    let not_modified = fast_serve_req(&state, &revalidate).await.unwrap();
    assert_eq!(not_modified.status(), StatusCode::NOT_MODIFIED);
    assert_eq!(not_modified.headers()[header::ETAG], etag);
    assert!(!not_modified.headers().contains_key(header::CONTENT_RANGE));
    assert!(
        !not_modified
            .headers()
            .contains_key(header::CONTENT_ENCODING)
    );
    assert!(matches!(not_modified.body(), Body::Empty));
    revalidate
        .headers_mut()
        .insert(header::IF_NONE_MATCH, HeaderValue::from_static("\"old\""));
    let changed = fast_serve_req(&state, &revalidate).await.unwrap();
    assert_eq!(changed.status(), StatusCode::PARTIAL_CONTENT);
    let Body::File(file) = changed.into_body() else {
        panic!("conditional range remains a file")
    };
    assert_eq!(file.cached_ranged().unwrap(), b"123"[..]);
    revalidate
        .headers_mut()
        .insert(header::IF_MATCH, HeaderValue::from_static("\"old\""));
    assert!(fast_serve_req(&state, &revalidate).await.is_none());
    let mut resume = range("bytes=3-");
    resume.headers_mut().insert(header::IF_RANGE, etag);
    let resumed = fast_serve_req(&state, &resume).await.unwrap();
    assert_eq!(resumed.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(resumed.headers()[header::CONTENT_RANGE], "bytes 3-9/10");
    let mut guarded = range("bytes=1-3");
    guarded
        .headers_mut()
        .insert(header::IF_RANGE, HeaderValue::from_static("\"old\""));
    assert!(fast_serve_req(&state, &guarded).await.is_none());
    let replacement = root.join("new.txt");
    std::fs::write(&replacement, b"abcdefghij").unwrap();
    std::fs::rename(replacement, &path).unwrap();
    assert!(fast_serve_req(&state, &range("bytes=2-5")).await.is_none());
    let direct = run(&state, range("bytes=2-5")).await;
    assert_eq!(direct.status(), StatusCode::PARTIAL_CONTENT);
    let Body::File(f) = direct.into_body() else {
        panic!("ranged file")
    };
    assert_eq!(f.cached_ranged().unwrap(), b"cdef"[..]);
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn static_cache_promotion_reads_the_selected_descriptor_for_full_range_and_fast_paths() {
    fn file_response(
        path: PathBuf,
        file: std::fs::File,
        len: u64,
        range: Option<(u64, u64)>,
    ) -> Response {
        http::Response::builder()
            .status(if range.is_some() { 206 } else { 200 })
            .header(header::CONTENT_TYPE, "text/plain")
            .header(header::ETAG, "\"selected-version\"")
            .header(header::LAST_MODIFIED, "Thu, 01 Jan 1970 00:00:00 GMT")
            .body(Body::File(hj_core::FileBody {
                path,
                file: Some(file),
                len,
                range,
                cached: None,
            }))
            .unwrap()
    }

    let root = temp_root("static-selected-fd");
    let state = build_state(root.clone());

    let ordinary_path = root.join("ordinary.txt");
    let selected = b"OLD-FULL";
    std::fs::write(&ordinary_path, selected).unwrap();
    let ordinary_fd = std::fs::File::open(&ordinary_path).unwrap();
    let range_fd = ordinary_fd.try_clone().unwrap();
    let replacement = root.join("ordinary-replacement.txt");
    std::fs::write(&replacement, b"NEW-FULL").unwrap();
    std::fs::rename(replacement, &ordinary_path).unwrap();

    let mut full = file_response(
        ordinary_path.clone(),
        ordinary_fd,
        selected.len() as u64,
        None,
    );
    super::maybe_cache_static(&state.static_cache, 7, &mut full);
    assert_eq!(
        body_bytes(full.into_body()),
        bytes::Bytes::from_static(selected),
        "ordinary promotion must not mix replacement bytes with selected-file validators"
    );

    let mut ranged = file_response(ordinary_path, range_fd, selected.len() as u64, Some((1, 3)));
    super::maybe_cache_static(&state.static_cache, 7, &mut ranged);
    let Body::File(ranged) = ranged.into_body() else {
        panic!("a ranged response stays a file body");
    };
    assert!(
        ranged.file.is_some(),
        "the selected descriptor remains pinned"
    );
    assert_eq!(
        ranged.cached_ranged().unwrap(),
        bytes::Bytes::from_static(b"LD-"),
        "range promotion must attach the selected file's whole cached body"
    );

    let fast_path = root.join("fast.txt");
    std::fs::write(&fast_path, b"OLD-FAST").unwrap();
    let fast_fd = std::fs::File::open(&fast_path).unwrap();
    let fast_replacement = root.join("fast-replacement.txt");
    std::fs::write(&fast_replacement, b"NEW-FAST").unwrap();
    std::fs::rename(fast_replacement, &fast_path).unwrap();
    let fast = file_response(fast_path, fast_fd, 8, None);
    let fast =
        super::buffer_static_file(&state, 8, fast, super::StaticReadMode::Direct, false, None)
            .expect("small file buffers in fast path");
    assert_eq!(
        body_bytes(fast.into_body()),
        bytes::Bytes::from_static(b"OLD-FAST"),
        "fast promotion must read the same selected descriptor as the ordinary funnel"
    );

    std::fs::remove_dir_all(root).ok();
}

/// A static file is kept in the static store, not in the page cache or its file tier.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_static_file_never_enters_the_page_cache() {
    let root = temp_root("static-own-store");
    std::fs::write(root.join("app.css"), vec![b'a'; 4096]).unwrap();
    let tier = temp_root("static-own-store-tier");
    let store = Arc::new(hj_pagecache::PageStore::new(hj_pagecache::StoreConfig {
        store_path: Some(tier.clone()),
        max_disk_bytes: 8 << 20,
        hot_mem_bytes: 8 << 20,
        ..Default::default()
    }));
    store.load_from_disk(|_| {});
    let state = build_state_inner(
        root.clone(),
        Vec::new(),
        Vec::new(),
        true,
        Some(store.clone()),
        None,
        |_| {},
    );
    for _ in 0..2 {
        let response = run(&state, get(CANON_HOST, "/app.css", None)).await;
        assert_eq!(response.status(), http::StatusCode::OK);
        assert_eq!(body_bytes(response.into_body()).len(), 4096);
    }
    assert_eq!(state.static_cache.stats().entries, 1);
    let pages = store.stats();
    assert_eq!((pages.entries, pages.disk_bytes), (0, 0));
    std::fs::remove_dir_all(root).unwrap();
    std::fs::remove_dir_all(tier).unwrap();
}

/// Upstream that renders the RAW request-target it received, cacheable for 60 s — the shape of
/// a front controller that routes `REQUEST_URI` (XenForo 404s `/./` while `/` is the homepage).
async fn spawn_raw_echo_upstream() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut head = Vec::new();
            let mut buf = [0_u8; 1024];
            while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                let read = stream.read(&mut buf).await.unwrap();
                if read == 0 {
                    break;
                }
                head.extend_from_slice(&buf[..read]);
            }
            let line = String::from_utf8_lossy(&head);
            let target = line.split(' ').nth(1).unwrap_or("").to_string();
            let body = format!("raw={target}");
            let reply = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\
                 Connection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(reply.as_bytes()).await;
        }
    });
    (address, task)
}

fn raw_echo_proxy_state(tag: &str, address: SocketAddr) -> Arc<ServerState> {
    let root = temp_root(tag);
    std::fs::write(
        root.join(".htaccess"),
        "CacheLookup public on\nHeader set X-LiteSpeed-Cache-Control public,max-age=60\n",
    )
    .unwrap();
    let store = Arc::new(hj_pagecache::PageStore::new(
        hj_pagecache::StoreConfig::default(),
    ));
    let context = Context {
        kind: ContextKind::Proxy,
        uri: "/".into(),
        location: None,
        handler: Some("test-upstream".into()),
        enabled: true,
        allow_browse: true,
        extra_headers: Vec::new(),
        inherit_extra_headers: true,
        add_default_charset: None,
        charset: None,
        cache_policy: None,
        max_body_override: None,
        bandwidth_limit: 0,
        timeout_override: None,
        sub_filter: None,
    };
    build_state_inner(
        root,
        vec![context],
        Vec::new(),
        true,
        Some(store),
        None,
        |server| register_upstream(server, address),
    )
}

/// The page cache keys by the decoded, dot-normalized path but the backend routes the raw
/// URI: a non-canonical spelling (`/./`, `/x/../`, `//`, `%2F`) must neither populate nor read
/// the canonical URL's entry, or one request poisons the homepage for every visitor.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dot_segment_spelling_cannot_poison_or_read_the_canonical_page_cache_entry() {
    let (address, upstream) = spawn_raw_echo_upstream().await;
    let state = raw_echo_proxy_state("dot-poison", address);

    for (attack, victim) in [
        ("/./", "/"),
        ("/zzz/..", "/"),
        ("/zzz/%2e%2e/target/", "/target/"),
        ("//target/", "/target/"),
        ("/a%2Fb", "/a/b"),
    ] {
        for _ in 0..3 {
            let resp = run(&state, get(CANON_HOST, attack, None)).await;
            assert_ne!(
                resp.headers()
                    .get("x-litespeed-cache")
                    .map(|v| v.as_bytes()),
                Some(&b"hit"[..]),
                "{attack} must bypass the page cache"
            );
            assert_eq!(response_text(resp).await, format!("raw={attack}"));
        }
        let resp = run(&state, get(CANON_HOST, victim, None)).await;
        assert_eq!(
            response_text(resp).await,
            format!("raw={victim}"),
            "{attack} poisoned the entry for {victim}"
        );
    }

    // The canonical spelling still caches; any other spelling, including an escaped
    // unreserved byte (XenForo strips SCRIPT_NAME from the RAW URI, so `/index%2Ephp/x`
    // routes differently), never reads it — neither on the full pipeline nor on-core.
    for _ in 0..3 {
        run(&state, get(CANON_HOST, "/target/", None)).await;
    }
    let hit = run(&state, get(CANON_HOST, "/target/", None)).await;
    assert_eq!(hit.headers().get("x-litespeed-cache").unwrap(), "hit");
    let escaped = run(&state, get(CANON_HOST, "/t%61rget/", None)).await;
    assert_ne!(
        escaped
            .headers()
            .get("x-litespeed-cache")
            .map(|v| v.as_bytes()),
        Some(&b"hit"[..]),
        "an escaped unreserved byte must not read the canonical entry"
    );
    assert!(is_cache_hit(
        fast_serve_req(&state, &get(CANON_HOST, "/target/", None))
            .await
            .as_ref()
    ));
    for spelling in ["/./target/", "//target/", "/x/../target/"] {
        assert!(
            !is_cache_hit(
                fast_serve_req(&state, &get(CANON_HOST, spelling, None))
                    .await
                    .as_ref()
            ),
            "{spelling} read the canonical entry on-core"
        );
        let resp = run(&state, get(CANON_HOST, spelling, None)).await;
        assert_eq!(response_text(resp).await, format!("raw={spelling}"));
    }
    upstream.abort();
}

/// A WebSocket handshake is routed to the upgrade relay, never answered from the page cache.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn websocket_upgrade_is_never_served_from_page_cache() {
    let root = temp_root("ws-page-cache");
    let mut cfg = hj_pagecache::StoreConfig::default();
    cfg.standard_cc_vhosts.push(VHOST.into());
    let store = Arc::new(hj_pagecache::PageStore::new(cfg));
    let state = build_state_inner(
        root.clone(),
        Vec::new(),
        Vec::new(),
        true,
        Some(store.clone()),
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
                    uri: "/ws".into(),
                    address: "127.0.0.1:1".into(),
                    upstream_ca_file: None,
                });
        },
    );
    seed_public_entry(&state, &store, "/ws", b"<h1>cached page</h1>").await;
    let plain = run(&state, get(CANON_HOST, "/ws", None)).await;
    assert_eq!(plain.headers().get("x-litespeed-cache").unwrap(), "hit");
    let resp = run(&state, websocket_get("/ws")).await;
    assert_ne!(
        resp.headers()
            .get("x-litespeed-cache")
            .map(|v| v.as_bytes()),
        Some(&b"hit"[..]),
        "a WebSocket handshake was answered from the page cache"
    );
    std::fs::remove_dir_all(root).ok();
}

/// (#898) A rewrite `[F]` 403 with `Header always set X-LiteSpeed-*` never
/// reaches `cache_store`: the generated error page must still execute the purge
/// and must never egress the control headers.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forbidden_error_page_executes_purge_and_strips_control_headers() {
    let root = temp_root("forbidden-control-headers");
    std::fs::write(
        root.join(".htaccess"),
        "RewriteEngine On\nRewriteRule ^blocked$ - [F,L]\n\
         Header always set X-LiteSpeed-Purge \"*\"\n\
         Header always set X-LiteSpeed-Cache-Control \"public,max-age=60\"\n\
         Header always set X-LiteSpeed-Tag \"t1\"\n\
         Header always set X-WF-Capsule \"max-age=60\"\n",
    )
    .unwrap();
    let store = Arc::new(hj_pagecache::PageStore::new(
        hj_pagecache::StoreConfig::default(),
    ));
    let state = build_state_inner(
        root.clone(),
        Vec::new(),
        Vec::new(),
        true,
        Some(store.clone()),
        None,
        |_| {},
    );
    let before = store.purge_epoch();
    let resp = run(&state, get(CANON_HOST, "/blocked", None)).await;
    assert_eq!(resp.status(), http::StatusCode::FORBIDDEN);
    assert_no_control_headers(&resp, "[F] 403");
    assert!(store.purge_epoch() > before, "[F] 403 purge dropped");

    let uncached = build_state_htaccess(root.clone());
    let resp = run(&uncached, get(CANON_HOST, "/blocked", None)).await;
    assert_eq!(resp.status(), http::StatusCode::FORBIDDEN);
    assert_no_control_headers(&resp, "[F] 403 without page cache");
    std::fs::remove_dir_all(root).ok();
}

/// (#774) A conditional GET that matched a dynamically gzipped file's `;gz`
/// tag answers 304 with that tag and the 200's `Vary`, on both serve paths.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn compressed_static_304_echoes_variant_etag_and_vary() {
    let root = temp_root("gz-304");
    std::fs::write(root.join("a.txt"), b"x".repeat(6000)).unwrap();
    let state = build_state(root.clone());
    let ae = ("accept-encoding", "gzip");
    let ok = run(&state, get_with(CANON_HOST, "/a.txt", &[ae])).await;
    assert_eq!(ok.status(), 200);
    assert_eq!(ok.headers()[header::CONTENT_ENCODING], "gzip");
    let tag = ok.headers()[header::ETAG].to_str().unwrap().to_string();
    assert!(tag.ends_with(";gz\""), "{tag}");

    let cond = || get_with(CANON_HOST, "/a.txt", &[ae, ("if-none-match", tag.as_str())]);
    let bridged = run(&state, cond()).await;
    let req = cond();
    let fast = fast_serve_req(&state, &req).await.expect("on-core 304");
    for resp in [&bridged, &fast] {
        assert_eq!(resp.status(), 304);
        assert_eq!(resp.headers()[header::ETAG], tag.as_str());
        assert_eq!(resp.headers()[header::VARY], "Accept-Encoding");
    }

    // A client holding the identity copy keeps its own validator and no Vary.
    let base = format!("{};;;\"", tag.strip_suffix(";gz\"").unwrap());
    let plain = run(
        &state,
        get_with(CANON_HOST, "/a.txt", &[("if-none-match", base.as_str())]),
    )
    .await;
    assert_eq!(plain.status(), 304);
    assert_eq!(plain.headers()[header::ETAG], base.as_str());
    assert!(plain.headers().get(header::VARY).is_none());
    // A tag for another coding must not validate these bytes, including when
    // a previous unconditional request has populated the finalized memo.
    for (ae_value, validator, expected_match, expected_none) in [
        ("identity", tag.as_str(), 412, 200),
        ("gzip", base.as_str(), 412, 200),
        ("gzip", tag.as_str(), 200, 304),
        ("identity", base.as_str(), 200, 304),
    ] {
        for (name, expected) in [
            ("if-match", expected_match),
            ("if-none-match", expected_none),
        ] {
            let headers = [("accept-encoding", ae_value), (name, validator)];
            for method in [http::Method::GET, http::Method::HEAD] {
                let mut req = get_with(CANON_HOST, "/a.txt", &headers);
                *req.method_mut() = method.clone();
                if let Some(fast) = fast_serve_req(&state, &req).await {
                    assert_eq!(
                        fast.status().as_u16(),
                        expected,
                        "fast {method} {headers:?}"
                    );
                }
                let served = run(&state, req).await;
                assert_eq!(served.status().as_u16(), expected, "{method} {headers:?}");
            }
        }
    }
    for (validator, status) in [(tag.as_str(), 412), (base.as_str(), 206)] {
        let headers = [ae, ("if-match", validator), ("range", "bytes=1-3")];
        assert_eq!(
            run(&state, get_with(CANON_HOST, "/a.txt", &headers))
                .await
                .status()
                .as_u16(),
            status
        );
    }
    std::fs::remove_dir_all(root).ok();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn directory_deflate_keeps_proxy_cache_misses_and_hits_equivalent() {
    let (address, upstream) = cacheable_html_upstream().await;
    let (state, root) = page_cache_proxy_state("pc-directory-deflate", address, |_| {});
    let access = root.join(".htaccess");
    let original = std::fs::read_to_string(&access).unwrap();
    std::fs::write(
        &access,
        format!(
            "{original}\nHeader set Content-Type application/atom+xml\n\
                 AddOutputFilterByType DEFLATE application/atom+xml\n"
        ),
    )
    .unwrap();
    let gzip = [("accept-encoding", "gzip")];
    let mut saw_hit = false;
    for _ in 0..5 {
        let response = run(&state, get_with(CANON_HOST, "/tagged", &gzip)).await;
        assert_eq!(response.status(), 200);
        saw_hit |= header_str(&response, "x-litespeed-cache") == Some("hit");
        assert_eq!(header_str(&response, "content-encoding"), Some("gzip"));
        assert_eq!(
            identity_bytes(response),
            "<p>cacheable page body</p>"
                .repeat(PC_BODY_REPEAT)
                .as_bytes(),
        );
        if saw_hit {
            break;
        }
    }
    assert!(saw_hit);
    let encoded_tag = "\"1-2-3;gz\"";
    let revalidated = run(
        &state,
        get_with(
            CANON_HOST,
            "/tagged",
            &[gzip[0], ("if-none-match", encoded_tag)],
        ),
    )
    .await;
    assert_eq!(revalidated.status(), 304);
    assert_eq!(revalidated.headers()[header::ETAG], encoded_tag);
    assert_eq!(revalidated.headers()[header::VARY], "Accept-Encoding");

    let mismatched = run(
        &state,
        get_with(
            CANON_HOST,
            "/tagged",
            &[gzip[0], ("if-none-match", "\"1-2-3;;;\"")],
        ),
    )
    .await;
    assert_eq!(mismatched.status(), 200);
    assert_eq!(mismatched.headers()[header::ETAG], encoded_tag);
    upstream.abort();
    std::fs::remove_dir_all(root).unwrap();
}

// ─── #796 / #797: page-cache hits negotiate exactly like the compress transform ───

const PC_BODY_REPEAT: usize = 400;

/// An upstream answering every request with a cacheable `text/html` page. `/nt*`
/// adds `Cache-Control: no-transform`; `/tagged*` carries a LiteSpeed-shape strong ETag.
async fn cacheable_html_upstream() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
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
            let line = String::from_utf8_lossy(&head);
            let path = line.split(' ').nth(1).unwrap_or("/").to_string();
            let mut extra = String::new();
            if path.starts_with("/nt") {
                extra.push_str("Cache-Control: public, no-transform\r\n");
            }
            if path.starts_with("/tagged") {
                extra.push_str("ETag: \"1-2-3;;;\"\r\n");
            }
            let body = "<p>cacheable page body</p>".repeat(PC_BODY_REPEAT);
            let reply = format!(
                "HTTP/1.1 200 OK\r\n\
                 Content-Type: text/html\r\n\
                 {extra}Content-Length: {}\r\n\
                 X-LiteSpeed-Cache-Control: public,max-age=60\r\n\
                 Connection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(reply.as_bytes()).await.unwrap();
        }
    });
    (address, task)
}

fn page_cache_proxy_state(
    tag: &str,
    address: SocketAddr,
    tweak: impl FnOnce(&mut ServerConfig),
) -> (Arc<ServerState>, PathBuf) {
    let root = temp_root(tag);
    std::fs::write(
        root.join(".htaccess"),
        format!(
            "CacheLookup public on\n\
             RewriteEngine On\n\
             RewriteRule ^/?(.*)$ http://{address}/$1 [P,L]\n\
             Header set X-LiteSpeed-Cache-Control public,max-age=60\n"
        ),
    )
    .unwrap();
    let store = Arc::new(hj_pagecache::PageStore::new(
        hj_pagecache::StoreConfig::default(),
    ));
    let state = build_state_inner(
        root.clone(),
        Vec::new(),
        Vec::new(),
        true,
        Some(store),
        None,
        |server| {
            register_upstream(server, address);
            tweak(server);
        },
    );
    (state, root)
}

/// A fragment stored for a page that is still being assembled must not wait for that page's
/// reply: the page may include it again, and would wait for itself.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_page_may_include_the_same_stored_fragment_twice() {
    use crate::lscache::after_reply;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let rendered = Arc::new(AtomicUsize::new(0));
    let upstream = tokio::spawn({
        let rendered = rendered.clone();
        async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut head = [0_u8; 4096];
                let read = stream.read(&mut head).await.unwrap();
                let body = if head[..read].starts_with(b"GET /fragment ") {
                    rendered.fetch_add(1, Ordering::Relaxed);
                    "[fragment]".to_owned()
                } else {
                    let include = r#"<esi:include src="/fragment" cache-control="public"/>"#;
                    format!("{include}-{include}")
                };
                let reply = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\
                     Connection: close\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(reply.as_bytes()).await.unwrap();
            }
        }
    });
    let root = temp_root("esi-same-fragment-twice");
    std::fs::write(
        root.join(".htaccess"),
        "CacheLookup public on\n\
         SetEnvIf Request_URI ^/fragment$ FRAGMENT=1\n\
         Header set X-LiteSpeed-Cache-Control no-cache,esi=on env=!FRAGMENT\n\
         Header set X-LiteSpeed-Cache-Control public,max-age=60 env=FRAGMENT\n",
    )
    .unwrap();
    let store = Arc::new(hj_pagecache::PageStore::new(hj_pagecache::StoreConfig {
        store_path: Some(root.join("disk")),
        ..Default::default()
    }));
    store.load_from_disk(|_| {});
    let mut context = plain_context(ContextKind::Proxy, "/");
    context.handler = Some("test-upstream".into());
    let mut state = build_state_inner(
        root.clone(),
        vec![context],
        Vec::new(),
        true,
        Some(store.clone()),
        None,
        |server| register_upstream(server, address),
    );
    Arc::get_mut(&mut state).unwrap().esi_vhosts = Arc::new([VHOST.to_owned()].into());

    let page = {
        let mut request = std::pin::pin!(after_reply::scope(run(
            &state,
            get(CANON_HOST, "/page", None)
        )));
        let page = request.as_mut().await;
        after_reply::take(request).run();
        page
    };
    assert_eq!(page.status(), http::StatusCode::OK);
    assert_eq!(response_text(page).await, "[fragment]-[fragment]");
    assert_eq!(rendered.load(Ordering::Relaxed), 1);
    assert_eq!(store.entry_count(), 1);
    upstream.abort();
    std::fs::remove_dir_all(root).unwrap();
}

fn variant_serves(state: &ServerState) -> u64 {
    state
        .metrics
        .pagecache_variant_serves
        .iter()
        .map(|c| c.load(std::sync::atomic::Ordering::Relaxed))
        .sum()
}

/// GET `path` until a hit is served from a stored variant (the first hit only
/// spawns the background fill), returning every response seen on the way.
async fn get_until_variant_hit(
    state: &Arc<ServerState>,
    path: &str,
    headers: &[(&str, &str)],
) -> Vec<Response> {
    let mut seen = Vec::new();
    for _ in 0..200 {
        let before = variant_serves(state);
        let resp = run(state, get_with(CANON_HOST, path, headers)).await;
        let hit = resp
            .headers()
            .get("x-litespeed-cache")
            .is_some_and(|v| v == "hit");
        seen.push(resp);
        if hit && variant_serves(state) > before {
            return seen;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    panic!("no variant hit for {path}");
}

/// #796: with brotli disabled a `br, gzip` client is never handed br from a cache
/// hit (the variant fill stores gzip, the transform's choice), and a
/// `no-transform` page is identity on every hit and never gets a variant.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn page_cache_hits_honor_disabled_codecs_and_no_transform() {
    let (address, upstream) = cacheable_html_upstream().await;
    let (state, root) = page_cache_proxy_state("pc-no-br", address, |server| {
        server.tuning.enable_brotli = false;
    });
    let ae = [("accept-encoding", "br, gzip")];
    let seen = get_until_variant_hit(&state, "/page", &ae).await;
    for resp in &seen {
        assert_eq!(resp.status(), 200);
        assert_eq!(resp.headers()[header::CONTENT_ENCODING], "gzip");
    }
    for _ in 0..3 {
        let resp = run(&state, get_with(CANON_HOST, "/page", &ae)).await;
        assert_eq!(resp.headers()["x-litespeed-cache"], "hit");
        assert_eq!(resp.headers()[header::CONTENT_ENCODING], "gzip");
    }

    let before = variant_serves(&state);
    for _ in 0..6 {
        let resp = run(&state, get_with(CANON_HOST, "/nt", &ae)).await;
        assert_eq!(resp.status(), 200);
        assert!(
            resp.headers().get(header::CONTENT_ENCODING).is_none(),
            "no-transform page was encoded"
        );
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    let resp = run(&state, get_with(CANON_HOST, "/nt", &ae)).await;
    assert_eq!(resp.headers()["x-litespeed-cache"], "hit");
    assert!(resp.headers().get(header::CONTENT_ENCODING).is_none());
    assert_eq!(variant_serves(&state), before, "no-transform got a variant");
    upstream.abort();
    std::fs::remove_dir_all(root).ok();
}

/// #796: compression switched off entirely ⇒ hits are identity and no fill runs.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn page_cache_hits_stay_identity_when_compression_is_disabled() {
    let (address, upstream) = cacheable_html_upstream().await;
    let (state, root) = page_cache_proxy_state("pc-no-compress", address, |server| {
        server.tuning.enable_brotli = false;
        server.tuning.enable_gzip = false;
        server.tuning.enable_zstd = false;
    });
    let ae = [("accept-encoding", "zstd, br, gzip")];
    for _ in 0..6 {
        let resp = run(&state, get_with(CANON_HOST, "/page", &ae)).await;
        assert!(resp.headers().get(header::CONTENT_ENCODING).is_none());
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert_eq!(variant_serves(&state), 0);
    upstream.abort();
    std::fs::remove_dir_all(root).ok();
}

/// Regression (#1020): a `no-gzip` request is served identity from a cache hit,
/// even when the entry holds a variant its Accept-Encoding takes, and its HEAD
/// and 304 follow; it never spawns a variant fill of its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn page_cache_hits_honor_no_gzip_env() {
    let (address, upstream) = cacheable_html_upstream().await;
    let (mut state, root) = page_cache_proxy_state("pc-no-gzip", address, |_| {});
    // Prod's zstd egress: every fill also computes zstd, whatever the hitter accepts.
    let compress = hj_compress::Compress::from_tuning(&state.server.tuning).with_cf_send_zstd(true);
    Arc::get_mut(&mut state).expect("sole owner").compress = Arc::new(compress);
    let gz = [("accept-encoding", "gzip")];
    let seen = get_until_variant_hit(&state, "/page", &gz).await;
    assert_eq!(
        seen.last().unwrap().headers()[header::CONTENT_ENCODING],
        "gzip"
    );

    // The rule lands while the variant entry is cached; SetEnvIf is not a key input.
    let htaccess = root.join(".htaccess");
    let rules = std::fs::read_to_string(&htaccess).unwrap();
    std::fs::write(
        &htaccess,
        format!("SetEnvIfNoCase Request_URI ^/(page|fresh)$ no-gzip\n{rules}"),
    )
    .unwrap();
    let mut honored = None;
    for _ in 0..300 {
        let resp = run(&state, get_with(CANON_HOST, "/page", &gz)).await;
        if resp.headers().get(header::CONTENT_ENCODING).is_none() {
            honored = Some(resp);
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    let resp = honored.expect("the no-gzip rule took effect");
    assert_eq!(resp.headers()["x-litespeed-cache"], "hit");
    assert!(resp.headers().get(header::VARY).is_none());
    let identity = "<p>cacheable page body</p>".repeat(PC_BODY_REPEAT);
    assert_eq!(body_bytes(resp.into_body()), identity.as_bytes());

    let before = variant_serves(&state);
    let head = run(&state, head_req("/page", &gz)).await;
    assert_eq!(head.headers()["x-litespeed-cache"], "hit");
    assert!(head.headers().get(header::CONTENT_ENCODING).is_none());
    assert_eq!(
        head.headers().get(header::CONTENT_LENGTH).unwrap(),
        identity.len().to_string().as_str()
    );
    let tag = head.headers()[header::ETAG].to_str().unwrap().to_string();
    let cond = run(
        &state,
        get_with(
            CANON_HOST,
            "/page",
            &[gz[0], ("if-none-match", tag.as_str())],
        ),
    )
    .await;
    assert_eq!(cond.status(), 304);
    assert!(cond.headers().get(header::VARY).is_none());

    let fills = || -> u64 {
        state
            .metrics
            .pagecache_variant_fills
            .iter()
            .map(|c| c.load(std::sync::atomic::Ordering::Relaxed))
            .sum()
    };
    let fills_before = fills();
    for _ in 0..6 {
        let resp = run(&state, get_with(CANON_HOST, "/fresh", &gz)).await;
        assert!(resp.headers().get(header::CONTENT_ENCODING).is_none());
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    let resp = run(&state, get_with(CANON_HOST, "/fresh", &gz)).await;
    assert_eq!(resp.headers()["x-litespeed-cache"], "hit");
    assert_eq!(
        variant_serves(&state),
        before,
        "a no-gzip request got a variant"
    );
    assert_eq!(fills(), fills_before, "a no-gzip hit filled a variant");
    upstream.abort();
    std::fs::remove_dir_all(root).ok();
}

fn pc_encoding_headers(resp: &Response) -> [Option<String>; 4] {
    [
        header::CONTENT_ENCODING,
        header::ETAG,
        header::VARY,
        header::ACCEPT_RANGES,
    ]
    .map(|name| {
        resp.headers()
            .get(name)
            .map(|v| v.to_str().unwrap().to_string())
    })
}

/// #797: a HEAD hit carries the GET hit's encoding headers, both when the GET is
/// encoded per-serve (no stored variant for this client) and when it is served
/// from a stored variant; and an identity-only HEAD stays identity.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn page_cache_head_hit_matches_get_headers() {
    let (address, upstream) = cacheable_html_upstream().await;
    let (state, root) = page_cache_proxy_state("pc-head", address, |_| {});
    for path in ["/page", "/tagged"] {
        // The fill stores only the gzip variant (cf_send_zstd off).
        get_until_variant_hit(&state, path, &[("accept-encoding", "gzip")]).await;

        // Per-serve: no br variant is stored, so the GET identity hit is br-encoded.
        let br = [("accept-encoding", "br")];
        let get = run(&state, get_with(CANON_HOST, path, &br)).await;
        let head = run(&state, head_req(path, &br)).await;
        assert_eq!(get.headers()["x-litespeed-cache"], "hit");
        assert_eq!(head.headers()["x-litespeed-cache"], "hit");
        assert_eq!(get.headers()[header::CONTENT_ENCODING], "br");
        assert_eq!(
            pc_encoding_headers(&head),
            pc_encoding_headers(&get),
            "{path}"
        );
        assert!(matches!(head.body(), Body::Empty));
        assert!(head.headers().get(header::CONTENT_LENGTH).is_none());

        // Variant: both are served from the stored gzip copy.
        let gz = [("accept-encoding", "gzip")];
        let get = run(&state, get_with(CANON_HOST, path, &gz)).await;
        let head = run(&state, head_req(path, &gz)).await;
        assert_eq!(get.headers()[header::CONTENT_ENCODING], "gzip");
        assert_eq!(pc_encoding_headers(&head), pc_encoding_headers(&get));
        assert_eq!(
            head.headers().get(header::CONTENT_LENGTH),
            get.headers().get(header::CONTENT_LENGTH)
        );

        // Identity client: neither is encoded.
        let get = run(&state, get_with(CANON_HOST, path, &[])).await;
        let head = run(&state, head_req(path, &[])).await;
        assert!(get.headers().get(header::CONTENT_ENCODING).is_none());
        assert_eq!(pc_encoding_headers(&head), pc_encoding_headers(&get));
        assert_eq!(
            head.headers().get(header::CONTENT_LENGTH),
            get.headers().get(header::CONTENT_LENGTH)
        );
    }
    let get = run(
        &state,
        get_with(CANON_HOST, "/tagged", &[("accept-encoding", "br")]),
    )
    .await;
    assert_eq!(get.headers()[header::ETAG], "\"1-2-3;br\"");
    upstream.abort();
    std::fs::remove_dir_all(root).ok();
}

/// #797: a page-cache 304 carries the `Vary` its encoded 200 carries and echoes
/// the encoded ETag variant the client revalidates; an identity client's 304
/// keeps the base validator and no `Vary`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn page_cache_304_carries_vary_and_variant_etag() {
    let (address, upstream) = cacheable_html_upstream().await;
    let (state, root) = page_cache_proxy_state("pc-304", address, |_| {});
    let gz = ("accept-encoding", "gzip");
    let seen = get_until_variant_hit(&state, "/tagged", &[gz]).await;
    let ok = seen.last().unwrap();
    assert_eq!(ok.headers()[header::CONTENT_ENCODING], "gzip");
    assert_eq!(ok.headers()[header::ETAG], "\"1-2-3;gz\"");
    let vary = ok.headers()[header::VARY].to_str().unwrap().to_string();

    let cond = run(
        &state,
        get_with(
            CANON_HOST,
            "/tagged",
            &[gz, ("if-none-match", "\"1-2-3;gz\"")],
        ),
    )
    .await;
    assert_eq!(cond.status(), 304);
    assert_eq!(cond.headers()["x-litespeed-cache"], "hit");
    assert_eq!(cond.headers()[header::ETAG], "\"1-2-3;gz\"");
    assert_eq!(cond.headers()[header::VARY], vary.as_str());

    // Per-serve encoded 200 (no br variant): the 304 still varies.
    let cond = run(
        &state,
        get_with(
            CANON_HOST,
            "/tagged",
            &[("accept-encoding", "br"), ("if-none-match", "\"1-2-3;br\"")],
        ),
    )
    .await;
    assert_eq!(cond.status(), 304);
    assert_eq!(cond.headers()[header::ETAG], "\"1-2-3;br\"");
    assert_eq!(cond.headers()[header::VARY], "Accept-Encoding");

    // A matching opaque tag from another coding cannot revalidate this response.
    for (ae, old_tag, current_tag) in [
        ("gzip", "\"1-2-3;;;\"", "\"1-2-3;gz\""),
        ("gzip", "\"1-2-3;br\"", "\"1-2-3;gz\""),
        ("identity", "\"1-2-3;gz\"", "\"1-2-3;;;\""),
    ] {
        let response = run(
            &state,
            get_with(
                CANON_HOST,
                "/tagged",
                &[("accept-encoding", ae), ("if-none-match", old_tag)],
            ),
        )
        .await;
        assert_eq!(response.status(), 200, "{ae} {old_tag}");
        assert_eq!(response.headers()["x-litespeed-cache"], "hit");
        assert_eq!(response.headers()[header::ETAG], current_tag);
    }

    // Synthesized weak validator: same tag, Vary present for an encoding client.
    let page = get_until_variant_hit(&state, "/page", &[gz]).await;
    let weak = page.last().unwrap().headers()[header::ETAG]
        .to_str()
        .unwrap()
        .to_string();
    assert!(weak.starts_with("W/\"pc"), "{weak}");
    let cond = run(
        &state,
        get_with(CANON_HOST, "/page", &[gz, ("if-none-match", weak.as_str())]),
    )
    .await;
    assert_eq!(cond.status(), 304);
    assert_eq!(cond.headers()[header::ETAG], weak.as_str());
    assert_eq!(cond.headers()[header::VARY], "Accept-Encoding");

    // Identity client holding the base validator: base tag, no Vary.
    let cond = run(
        &state,
        get_with(CANON_HOST, "/tagged", &[("if-none-match", "\"1-2-3;;;\"")]),
    )
    .await;
    assert_eq!(cond.status(), 304);
    assert_eq!(cond.headers()[header::ETAG], "\"1-2-3;;;\"");
    assert!(cond.headers().get(header::VARY).is_none());
    upstream.abort();
    std::fs::remove_dir_all(root).ok();
}

/// A cacheable upstream that names the path it was asked for in `x-upstream-path`.
async fn spawn_path_echo_upstream() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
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
            let line = String::from_utf8_lossy(&head);
            let path = line.split(' ').nth(1).unwrap_or("").to_string();
            let reply = format!(
                "HTTP/1.1 200 OK\r\n\
                 Content-Type: text/html\r\n\
                 X-Upstream-Path: {path}\r\n\
                 X-LiteSpeed-Cache-Control: public,max-age=60\r\n\
                 Content-Length: 2\r\n\
                 Connection: close\r\n\r\nOK"
            );
            let _ = stream.write_all(reply.as_bytes()).await;
        }
    });
    (address, task)
}

fn upstream_path(resp: &Response) -> Option<&str> {
    resp.headers()
        .get("x-upstream-path")
        .and_then(|v| v.to_str().ok())
}

/// Regression (#857): an admin-IP rewrite plus a `SetEnvIf Remote_Addr` feeding
/// `Header … env=` were stored by the page cache and replayed to every later
/// client. The client address is not in the key, so such a chain must neither
/// populate nor serve the cache.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn page_cache_bypasses_chains_reading_the_client_address() {
    const ADMIN: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 7);
    const VISITOR: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 1);
    let (address, upstream) = spawn_path_echo_upstream().await;
    for (tag, htaccess) in [
        (
            "rewrite",
            format!(
                "CacheLookup public on\nHeader set X-LiteSpeed-Cache-Control public,max-age=60\n\
                 RewriteEngine On\n\
                 RewriteCond %{{REMOTE_ADDR}} ^203\\.0\\.113\\.7$\n\
                 RewriteRule ^/page$ http://{address}/admin [P,L]\n\
                 RewriteRule ^/page$ http://{address}/public [P,L]\n"
            ),
        ),
        (
            "setenvif",
            format!(
                "CacheLookup public on\nHeader set X-LiteSpeed-Cache-Control public,max-age=60\n\
                 SetEnvIf Remote_Addr ^203\\.0\\.113\\.7$ IS_ADMIN=1\n\
                 Header set X-Admin yes env=IS_ADMIN\n\
                 RewriteEngine On\n\
                 RewriteRule ^/page$ http://{address}/public [P,L]\n"
            ),
        ),
    ] {
        let root = temp_root(&format!("pc-unkeyed-{tag}"));
        std::fs::write(root.join(".htaccess"), htaccess).unwrap();
        let store = Arc::new(hj_pagecache::PageStore::new(
            hj_pagecache::StoreConfig::default(),
        ));
        let state = build_state_inner(
            root.clone(),
            Vec::new(),
            Vec::new(),
            true,
            Some(store.clone()),
            None,
            |server| register_upstream(server, address),
        );
        for _ in 0..2 {
            let admin = run_from(&state, ADMIN, get(CANON_HOST, "/page", None)).await;
            assert_eq!(admin.status(), http::StatusCode::OK, "{tag}");
            if tag == "rewrite" {
                assert_eq!(upstream_path(&admin), Some("/admin"), "{tag}");
            } else {
                assert_eq!(admin.headers().get("x-admin").unwrap(), "yes", "{tag}");
            }
            let visitor = run_from(&state, VISITOR, get(CANON_HOST, "/page", None)).await;
            assert_eq!(visitor.status(), http::StatusCode::OK, "{tag}");
            assert_eq!(upstream_path(&visitor), Some("/public"), "{tag}");
            assert!(
                !visitor.headers().contains_key("x-admin"),
                "{tag}: the admin's header was replayed to another client"
            );
            assert_ne!(
                visitor
                    .headers()
                    .get("x-litespeed-cache")
                    .and_then(|v| v.to_str().ok()),
                Some("hit"),
                "{tag}"
            );
        }
        assert_eq!(store.entry_count(), 0, "{tag}: an unkeyed chain was stored");
        std::fs::remove_dir_all(root).unwrap();
    }

    // Control: the same proxied page under a chain with only keyed inputs caches.
    let root = temp_root("pc-unkeyed-control");
    std::fs::write(
        root.join(".htaccess"),
        format!(
            "CacheLookup public on\nHeader set X-LiteSpeed-Cache-Control public,max-age=60\n\
             SetEnvIf Request_URI ^/page$ IS_PAGE=1\n\
             Header set X-Page yes env=IS_PAGE\n\
             Order allow,deny\nAllow from all\n\
             RewriteEngine On\n\
             RewriteCond %{{HTTP_USER_AGENT}} !bot\n\
             RewriteRule ^/page$ http://{address}/public [P,L]\n"
        ),
    )
    .unwrap();
    let store = Arc::new(hj_pagecache::PageStore::new(
        hj_pagecache::StoreConfig::default(),
    ));
    let state = build_state_inner(
        root.clone(),
        Vec::new(),
        Vec::new(),
        true,
        Some(store.clone()),
        None,
        |server| register_upstream(server, address),
    );
    let first = run_from(&state, ADMIN, get(CANON_HOST, "/page", None)).await;
    assert_eq!(first.headers().get("x-litespeed-cache").unwrap(), "miss");
    let visitor = run_from(&state, VISITOR, get(CANON_HOST, "/page", None)).await;
    assert_eq!(
        visitor.headers().get("x-litespeed-cache").unwrap(),
        "hit",
        "a keyed chain must stay cacheable"
    );
    // #1521: only the hits of a `[P]` route were counted.
    let metrics = crate::metrics::render(&state);
    for counter in ["hits", "misses"] {
        let want = format!("httpjet_cache_{counter}_by_vhost{{vhost=\"{VHOST}\"}} 1\n");
        assert!(metrics.contains(&want), "{want}");
    }
    upstream.abort();
    std::fs::remove_dir_all(root).unwrap();
}

/// (#857) The on-core Branch-1 lookup must refuse a stored entry once the chain
/// reads an unkeyed input, as dispatch() does.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fast_serve_does_not_serve_page_cache_under_unkeyed_chain() {
    let doc_root = temp_root("fastserve-unkeyed");
    std::fs::write(doc_root.join("page.html"), "<h1>public</h1>\n").unwrap();
    let mut cfg = hj_pagecache::StoreConfig::default();
    cfg.standard_cc_vhosts.push(VHOST.into());
    let store = Arc::new(hj_pagecache::PageStore::new(cfg));
    let state = build_state_full(
        doc_root.clone(),
        Vec::new(),
        Vec::new(),
        Some(store.clone()),
        None,
    );
    let method = http::Method::GET;
    let identity = seeded_identity("/page.html");
    let chain: Vec<std::sync::Arc<hj_rewrite::Htaccess>> = Vec::new();
    let resolved = state.router.resolve(LISTENER, Some(CANON_HOST)).unwrap();
    let loopback = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let rctx = hj_core::ReqCtx {
        server: state.server.clone(),
        vhost_name: resolved.name.clone(),
        vhost: resolved.config,
        peer_ip: loopback,
        client_ip: loopback,
        is_tls: false,
        protocol: Proto::Http1,
        trusted_proxy: false,
        forwarding_trusted: false,
        env: Vec::new(),
        local_addr: SocketAddr::from(([127, 0, 0, 1], 80)),
        peer_port: 40000,
        peer_unix: false,
        tls: None,
        redirect_guard: None,
        request_time: std::time::SystemTime::UNIX_EPOCH,
        request_id: Default::default(),
    };
    let cc = crate::lscache::CacheCtx {
        enabled: true,
        method: &method,
        host: CANON_HOST,
        cookie: None,
        identity: &identity,
        req_path: "/page.html",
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
    let key =
        crate::lscache::build_cache_key(&rctx, &cc, &store, &crate::lscache::PrivateRoute::Public);
    state
        .page_cache_admission
        .record(crate::lscache::hash_key(&key));
    let resp = http::Response::builder()
        .status(200)
        .header(header::CONTENT_TYPE, "text/html")
        .header(header::CACHE_CONTROL, "public,max-age=600")
        .header("x-admin", "yes")
        .body(Body::Full(bytes::Bytes::from_static(b"<h1>admin</h1>\n")))
        .unwrap();
    crate::lscache::cache_store(&state, &rctx, &cc, resp).await;
    let is_hit = |r: &Option<Response>| {
        r.as_ref()
            .and_then(|r| r.headers().get("x-litespeed-cache"))
            .is_some_and(|v| v == "hit")
    };
    assert!(
        is_hit(&fast_serve_get(&state, "/page.html").await),
        "baseline: the stored entry serves on-core"
    );

    // A keyed-only .htaccess keeps the hit.
    std::fs::write(
        doc_root.join(".htaccess"),
        "SetEnvIf Request_URI ^/page IS_PAGE=1\nHeader set X-Page yes env=IS_PAGE\n",
    )
    .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    assert!(
        is_hit(&fast_serve_get(&state, "/page.html").await),
        "a keyed chain keeps the on-core hit"
    );

    for htaccess in [
        "SetEnvIf Remote_Addr ^203\\.0\\.113\\.7$ IS_ADMIN=1\nHeader set X-Admin yes env=IS_ADMIN\n",
        "RewriteEngine On\nRewriteCond %{REMOTE_ADDR} ^203\\.0\\.113\\.7$\nRewriteRule ^ - [E=IS_ADMIN:1]\n",
    ] {
        std::fs::write(doc_root.join(".htaccess"), htaccess).unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
        assert!(
            !is_hit(&fast_serve_get(&state, "/page.html").await),
            "an unkeyed chain must not serve the shared entry on-core: {htaccess}"
        );
    }
    std::fs::remove_dir_all(doc_root).unwrap();
}

/// LSWS per-URL cookie vary through the full pipeline: `/` declares `X-LiteSpeed-Vary:
/// cookie=tz_date`, so each tz_date value (and its absence) gets its own entry and body;
/// `/plain` declares nothing and is shared across tz_date values; `/env` varies through the
/// rewrite env (`[E=Cache-Vary:tz_date]`). The on-core fast path agrees with dispatch, and
/// tag / global purges clear the variants.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn per_url_cookie_vary_keeps_variants_apart_end_to_end() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let renders = Arc::new(AtomicUsize::new(0));
    let upstream_renders = renders.clone();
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
            upstream_renders.fetch_add(1, Ordering::SeqCst);
            let head = String::from_utf8_lossy(&head).into_owned();
            let path = head.split_whitespace().nth(1).unwrap_or("").to_owned();
            let date = head
                .lines()
                .filter_map(|line| line.split_once(':'))
                .filter(|(name, _)| name.eq_ignore_ascii_case("cookie"))
                .flat_map(|(_, value)| value.split(';'))
                .find_map(|pair| pair.trim().strip_prefix("tz_date="))
                .unwrap_or("none")
                .to_owned();
            let body = format!("{path} date={date}");
            let reply = format!(
                "HTTP/1.1 200 OK\r\n\
                 Content-Type: text/html\r\n\
                 Content-Length: {}\r\n\
                 Connection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(reply.as_bytes()).await.unwrap();
        }
    });

    let root = temp_root("per-url-vary");
    std::fs::write(
        root.join(".htaccess"),
        format!(
            "CacheLookup public on\n\
             RewriteEngine On\n\
             RewriteRule ^/$ http://{address}/home [P,L,E=VARY_HOME:1]\n\
             RewriteRule ^/plain$ http://{address}/plain [P,L]\n\
             RewriteRule ^/env$ http://{address}/env [P,L,E=Cache-Vary:tz_date]\n\
             Header set X-LiteSpeed-Cache-Control public,max-age=60\n\
             Header set X-LiteSpeed-Tag home\n\
             Header set X-LiteSpeed-Vary cookie=tz_date env=VARY_HOME\n"
        ),
    )
    .unwrap();
    let store = Arc::new(hj_pagecache::PageStore::new(
        hj_pagecache::StoreConfig::default(),
    ));
    let state = build_state_inner(
        root.clone(),
        Vec::new(),
        Vec::new(),
        true,
        Some(store.clone()),
        None,
        |server| register_upstream(server, address),
    );
    let request = |path: &str, date: Option<&str>| {
        let mut req = get(CANON_HOST, path, None);
        if let Some(d) = date {
            req.headers_mut().insert(
                header::COOKIE,
                format!("xf_csrf=x; tz_date={d}").parse().unwrap(),
            );
        }
        req
    };
    let fetch = |path: &'static str, date: Option<&'static str>| {
        let state = state.clone();
        async move {
            let response = run(&state, request(path, date)).await;
            assert_eq!(response.status(), http::StatusCode::OK);
            assert!(!response.headers().contains_key("x-litespeed-vary"));
            let status = response
                .headers()
                .get("x-litespeed-cache")
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            let body = String::from_utf8(hop_body(response.into_body()).await).unwrap();
            (status, body)
        }
    };

    let dates = [Some("10-17"), Some("10-18"), None];
    for date in dates {
        let (status, body) = fetch("/", date).await;
        assert_ne!(
            status.as_deref(),
            Some("hit"),
            "{date:?} served another's entry"
        );
        assert_eq!(body, format!("/home date={}", date.unwrap_or("none")));
    }
    assert_eq!(renders.load(Ordering::SeqCst), 3);
    assert_eq!(store.url_vary_spec_count(), 1);
    for _ in 0..2 {
        for date in dates {
            let (status, body) = fetch("/", date).await;
            assert_eq!(status.as_deref(), Some("hit"), "{date:?}");
            assert_eq!(body, format!("/home date={}", date.unwrap_or("none")));
        }
    }
    assert_eq!(renders.load(Ordering::SeqCst), 3);

    // The on-core fast path (cookieless) serves the absent-date variant, as dispatch does.
    let fast = fast_serve_req(&state, &request("/", None))
        .await
        .expect("cookieless warm variant is served on-core");
    assert_eq!(
        String::from_utf8(hop_body(fast.into_body()).await).unwrap(),
        "/home date=none"
    );

    // A URL that never declares the vary keeps one shared entry.
    let (_, body) = fetch("/plain", Some("10-17")).await;
    assert_eq!(body, "/plain date=10-17");
    let (status, body) = fetch("/plain", Some("10-18")).await;
    assert_eq!(status.as_deref(), Some("hit"));
    assert_eq!(body, "/plain date=10-17");
    let (status, _) = fetch("/plain", None).await;
    assert_eq!(status.as_deref(), Some("hit"));

    // The rewrite env route varies the same way.
    for date in [Some("10-17"), Some("10-18")] {
        let (status, body) = fetch("/env", date).await;
        assert_ne!(status.as_deref(), Some("hit"));
        assert_eq!(body, format!("/env date={}", date.unwrap()));
    }
    for date in [Some("10-17"), Some("10-18")] {
        let (status, body) = fetch("/env", date).await;
        assert_eq!(status.as_deref(), Some("hit"));
        assert_eq!(body, format!("/env date={}", date.unwrap()));
    }

    // A tag purge clears every variant; purge-all clears the specs too.
    store.purge_tags(&["home"]);
    let before = renders.load(Ordering::SeqCst);
    let (status, body) = fetch("/", Some("10-18")).await;
    assert_ne!(status.as_deref(), Some("hit"));
    assert_eq!(body, "/home date=10-18");
    assert_eq!(renders.load(Ordering::SeqCst), before + 1);
    store.purge_all();
    assert_eq!(store.url_vary_spec_count(), 0);
    let (status, _) = fetch("/", Some("10-18")).await;
    assert_ne!(status.as_deref(), Some("hit"));
    let (status, body) = fetch("/", Some("10-17")).await;
    assert_ne!(status.as_deref(), Some("hit"));
    assert_eq!(body, "/home date=10-17");

    upstream.abort();
    std::fs::remove_dir_all(root).ok();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fast_serve_handles_oncore_redirects_inm_304_and_virtual_prefix_cache_hits() {
    let doc_root = temp_root("phase13-fastpaths");
    std::fs::write(doc_root.join("index.php"), b"<?php").unwrap();
    std::fs::write(doc_root.join("app.js"), b"console.log('phase13');").unwrap();
    std::fs::write(
        doc_root.join(".htaccess"),
        "RewriteEngine On\nRewriteRule ^legacy$ https://canon.test/modern [R=301,L]\nRewriteCond %{REQUEST_FILENAME} !-f\nRewriteRule ^ index.php [L]\n",
    )
    .unwrap();
    let mut config = hj_pagecache::StoreConfig::default();
    config.path_presence = true;
    config.response_memo = true;
    config.standard_cc_vhosts.push(VHOST.into());
    let store = Arc::new(hj_pagecache::PageStore::new(config));
    let mut state = build_state_full(
        doc_root.clone(),
        Vec::new(),
        Vec::new(),
        Some(store.clone()),
        None,
    );
    Arc::get_mut(&mut state).unwrap().generation = 0xd130_0001;

    // 1. On-core .htaccess 301 redirect + fast_memo store & replay.
    let r1 = fast_serve_get(&state, "/legacy")
        .await
        .expect(".htaccess 301 must serve on-core");
    assert_eq!(r1.status(), http::StatusCode::MOVED_PERMANENTLY);
    assert_eq!(r1.headers()[header::LOCATION], "https://canon.test/modern");
    let memo_before = state
        .metrics
        .fast_memo_hits
        .load(std::sync::atomic::Ordering::Relaxed);
    let r2 = fast_serve_get(&state, "/legacy")
        .await
        .expect("repeat 301 must replay from fast_memo");
    assert_eq!(r2.status(), http::StatusCode::MOVED_PERMANENTLY);
    assert_eq!(
        state
            .metrics
            .fast_memo_hits
            .load(std::sync::atomic::Ordering::Relaxed),
        memo_before + 1
    );

    // 2. Conditional If-None-Match 304 synthesis directly from warm static fast_memo.
    let s200 = fast_serve_get(&state, "/app.js")
        .await
        .expect("static 200 warms fast_memo");
    assert_eq!(s200.status(), http::StatusCode::OK);
    let etag = s200.headers()[header::ETAG].to_str().unwrap().to_owned();
    let hits_before = state
        .metrics
        .fast_memo_hits
        .load(std::sync::atomic::Ordering::Relaxed);
    let inm_req = get(CANON_HOST, "/app.js", Some(&etag));
    let s304 = fast_serve(
        &state,
        LISTENER,
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        SocketAddr::from(([127, 0, 0, 1], 80)),
        40000,
        false,
        false,
        false,
        Proto::Http1,
        None,
        &inm_req,
    )
    .await
    .expect("If-None-Match on warm memo must synthesize 304 on-core");
    assert_eq!(s304.status(), http::StatusCode::NOT_MODIFIED);
    assert_eq!(s304.headers()[header::ETAG], etag);
    assert!(body_bytes(s304.into_body()).is_empty());
    assert_eq!(
        state
            .metrics
            .fast_memo_hits
            .load(std::sync::atomic::Ordering::Relaxed),
        hits_before + 1
    );

    // 3. Long-tail virtual prefix (/threads/slug-1/, /threads/slug-2/) page-cache hits.
    seed_public_entry(&state, &store, "/threads/slug-1/", b"thread-one").await;
    seed_public_entry(&state, &store, "/threads/slug-2/", b"thread-two").await;
    let t1 = fast_serve_get(&state, "/threads/slug-1/")
        .await
        .expect("first virtual-prefix thread hits on-core");
    assert_eq!(t1.status(), http::StatusCode::OK);
    assert_eq!(&body_bytes(t1.into_body())[..], b"thread-one");
    let t2 = fast_serve_get(&state, "/threads/slug-2/")
        .await
        .expect("distinct virtual-prefix thread hits on-core via cached prefix chain");
    assert_eq!(t2.status(), http::StatusCode::OK);
    assert_eq!(&body_bytes(t2.into_body())[..], b"thread-two");

    std::fs::remove_dir_all(doc_root).ok();
}

/// A rewrite into an ancestor directory runs SetEnvIf again for the target URI;
/// a `Deny from env=` it feeds must hold on every request, not only on the one
/// that missed the rewrite outcome cache (Apache: 403 both times).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cached_rewrite_into_an_ancestor_reruns_env_fed_access() {
    let root = temp_root("hop-env-access");
    std::fs::write(root.join("index.html"), b"front").unwrap();
    std::fs::create_dir(root.join("sub")).unwrap();
    std::fs::write(root.join("sub/.htaccess"), "# present\n").unwrap();
    std::fs::write(
        root.join(".htaccess"),
        "RewriteEngine On\n\
         RewriteCond %{REQUEST_FILENAME} !-f\n\
         RewriteRule ^ /index.html [L]\n\
         SetEnvIf Request_URI \"^/index\\.html$\" front\n\
         Order allow,deny\n\
         Allow from all\n\
         Deny from env=front\n",
    )
    .unwrap();
    let state = build_state_htaccess(root.clone());
    let first = run(&state, get(CANON_HOST, "/sub/x", None)).await.status();
    for round in 0..3 {
        let again = run(&state, get(CANON_HOST, "/sub/x", None)).await.status();
        assert_eq!(
            again, first,
            "round {round}: verdict changed once the outcome was cached"
        );
    }
    assert_eq!(first, http::StatusCode::FORBIDDEN);
    let _ = std::fs::remove_dir_all(root);
}

#[tokio::test(flavor = "current_thread")]
async fn concurrent_fast_serve_declines_do_not_cross_contaminate_prefix_out() {
    let root = temp_root("b1-prefix-isolation");
    std::fs::write(root.join("index.php"), b"<?php echo 1;\n").unwrap();
    let state = build_state_htaccess(root.clone());
    let local: std::net::SocketAddr = "127.0.0.1:8080".parse().unwrap();
    let ip_a: std::net::IpAddr = "198.51.100.10".parse().unwrap();
    let ip_b: std::net::IpAddr = "198.51.100.20".parse().unwrap();

    // POST to /index.php declines from fast_serve_inner after ACL + vhost resolution,
    // populating `prefix_out` for the bridged full pipeline. Driving two tasks
    // concurrently on a single thread proves no thread-local cross-contamination.
    let req_a = http::Request::builder()
        .method(http::Method::POST)
        .uri("/index.php")
        .header(http::header::HOST, CANON_HOST)
        .body(hj_core::empty_incoming())
        .unwrap();
    let req_b = http::Request::builder()
        .method(http::Method::POST)
        .uri("/index.php")
        .header(http::header::HOST, CANON_HOST)
        .body(hj_core::empty_incoming())
        .unwrap();

    let mut prefix_a = None;
    let mut prefix_b = None;
    let (res_a, res_b) = tokio::join!(
        crate::pipeline::fast_serve::fast_serve_inner(
            &state,
            LISTENER,
            ip_a,
            local,
            40001,
            false,
            false,
            false,
            crate::pipeline::Proto::Http1,
            None,
            &req_a,
            false,
            false,
            None,
            Some(&mut prefix_a),
            crate::pipeline::fast_serve::PageFiles::Forward,
        ),
        crate::pipeline::fast_serve::fast_serve_inner(
            &state,
            LISTENER,
            ip_b,
            local,
            40002,
            true,
            false,
            false,
            crate::pipeline::Proto::Http2,
            None,
            &req_b,
            false,
            false,
            None,
            Some(&mut prefix_b),
            crate::pipeline::fast_serve::PageFiles::Forward,
        ),
    );
    assert!(res_a.is_none());
    assert!(res_b.is_none());
    if let Some(pa) = prefix_a {
        let crate::uring::bridge::PreparedPrefix::Checked(pa) = pa.into_inner() else {
            panic!("a POST must not use the GET route hint")
        };
        assert_eq!(pa.client_ip, ip_a);
        assert!(!pa.effective_https);
    }
    if let Some(pb) = prefix_b {
        let crate::uring::bridge::PreparedPrefix::Checked(pb) = pb.into_inner() else {
            panic!("a POST must not use the GET route hint")
        };
        assert_eq!(pb.client_ip, ip_b);
        assert!(pb.effective_https);
    }
    let _ = std::fs::remove_dir_all(root);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn standards_proxy_hit_includes_age_and_body_transit() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let root = temp_root("standard-aged-proxy");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let peer = listener.local_addr().unwrap();
    let requests = Arc::new(AtomicUsize::new(0));
    let upstream = tokio::spawn({
        let requests = requests.clone();
        async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let mut request = Vec::new();
                while !request.ends_with(b"\r\n\r\n") {
                    request.push(socket.read_u8().await.unwrap());
                    assert!(request.len() < 8192);
                }
                requests.fetch_add(1, Ordering::Relaxed);
                let age = if request.starts_with(b"GET /expired ") {
                    60
                } else {
                    55
                };
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\
                    Cache-Control: public, s-maxage=60\r\nAge: {age}\r\n\
                    Connection: close\r\nContent-Length: 5\r\n\r\nhe"
                );
                socket.write_all(head.as_bytes()).await.unwrap();
                if age == 55 {
                    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
                }
                socket.write_all(b"llo").await.unwrap();
            }
        }
    });
    std::fs::write(
        root.join(".htaccess"),
        format!(
            "CacheLookup public on\n\
        RewriteEngine On\nRewriteRule ^/?(.*)$ http://{peer}/$1 [P,L]\n"
        ),
    )
    .unwrap();
    let cfg = hj_pagecache::StoreConfig {
        standard_cc_vhosts: vec![VHOST.into()],
        ..Default::default()
    };
    let store = Arc::new(hj_pagecache::PageStore::new(cfg));
    let state = build_state_inner(
        root.clone(),
        Vec::new(),
        Vec::new(),
        true,
        Some(store.clone()),
        None,
        |cfg| register_upstream(cfg, peer),
    );
    let first = run(&state, get(CANON_HOST, "/aged", None)).await;
    assert_eq!(first.status(), 200);
    assert_eq!(hop_body(first.into_body()).await, b"hello");
    for _ in 0..50 {
        if store.entry_count() != 0 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert_eq!(store.entry_count(), 1);
    let mut previous = 56;
    for method in [http::Method::GET, http::Method::HEAD, http::Method::GET] {
        let mut request = get(CANON_HOST, "/aged", None);
        *request.method_mut() = method.clone();
        let hit = run(&state, request).await;
        assert_eq!(hit.headers()["x-litespeed-cache"], "hit");
        let age = hit.headers()[header::AGE]
            .to_str()
            .unwrap()
            .parse::<u64>()
            .unwrap();
        assert!((previous..60).contains(&age), "age {age} after {previous}");
        previous = age;
        let data = hop_body(hit.into_body()).await;
        if method == http::Method::HEAD {
            assert!(data.is_empty());
        } else {
            assert_eq!(data, b"hello");
        }
    }
    assert_eq!(requests.load(Ordering::Relaxed), 1);
    for _ in 0..2 {
        let response = run(&state, get(CANON_HOST, "/expired", None)).await;
        assert_eq!(hop_body(response.into_body()).await, b"hello");
    }
    assert_eq!(requests.load(Ordering::Relaxed), 3);
    assert_eq!(store.entry_count(), 1);
    upstream.abort();
    let _ = upstream.await;
    std::fs::remove_dir_all(root).unwrap();
}
