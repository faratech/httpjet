use super::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cgi_route_summary_reloads_and_missing_processor_fails_closed() {
    let root = temp_root("cgi-route-summary");
    const SOURCE: &[u8] = b"<?php echo 'must never be served';";
    std::fs::write(root.join("app.fcgi"), SOURCE).unwrap();

    let initial = build_state(root);
    assert!(!initial.has_cgi_script_routes);
    assert!(initial.fastcgi.is_empty());

    // A declared CGI suffix is security-significant even when its named
    // processor is absent: the script must resolve as executable and return
    // 503, never fall through to static source serving. The summary is rebuilt
    // from config on reload rather than inferred from the handler map.
    let mut with_route = (*initial.server).clone();
    let vhost = with_route
        .vhosts
        .get_mut(VHOST)
        .unwrap()
        .config
        .as_mut()
        .unwrap();
    Arc::make_mut(vhost).script_handlers.push(ScriptHandler {
        suffix: "fcgi".into(),
        kind: ContextKind::Cgi,
        handler: "missing-fastcgi".into(),
        path_prefix: String::new(),
    });
    let routed = ServerState::reload(&initial, Arc::new(with_route)).unwrap();
    assert!(routed.has_cgi_script_routes);
    assert!(routed.fastcgi.is_empty());

    let response = run(&routed, get(CANON_HOST, "/app.fcgi", None)).await;
    assert_eq!(response.status(), http::StatusCode::SERVICE_UNAVAILABLE);
    assert_ne!(body_bytes(response.into_body()).as_ref(), SOURCE);

    let mut without_route = (*routed.server).clone();
    let vhost = without_route
        .vhosts
        .get_mut(VHOST)
        .unwrap()
        .config
        .as_mut()
        .unwrap();
    Arc::make_mut(vhost)
        .script_handlers
        .retain(|handler| handler.kind != ContextKind::Cgi);
    let restored = ServerState::reload(&routed, Arc::new(without_route)).unwrap();
    assert!(!restored.has_cgi_script_routes);
}

/// #928: a suffix mapped only by the SERVER-level `<scriptHandlerList>` is an
/// executable route in every vhost; it must never be served as static source.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn server_level_script_handler_is_executable_not_source() {
    let root = temp_root("server-script-handler");
    const SOURCE: &[u8] = b"<?php echo 'server-level handler source';";
    std::fs::write(root.join("app.php74"), SOURCE).unwrap();

    let server_xml = format!(
        "<httpServerConfig><scriptHandlerList><scriptHandler><suffix>php74</suffix>\
         <type>lsapi</type><handler>lsphp74</handler></scriptHandler></scriptHandlerList>\
         <virtualHostList><virtualHost><name>{VHOST}</name><vhRoot>{}</vhRoot>\
         <configFile>v.xml</configFile></virtualHost></virtualHostList></httpServerConfig>",
        root.display()
    );
    let vhost_xml = format!(
        "<virtualHostConfig><docRoot>{}</docRoot></virtualHostConfig>",
        root.display()
    );
    let documents = std::collections::BTreeMap::from([(VHOST.to_string(), vhost_xml)]);
    let parsed = hj_config::parse_bundle(&root, &server_xml, &documents, "").unwrap();
    let merged = parsed.vhosts[VHOST]
        .config
        .as_ref()
        .unwrap()
        .script_handlers
        .clone();
    assert!(
        merged
            .iter()
            .any(|h| h.suffix == "php74" && h.kind == ContextKind::Lsapi && h.handler == "lsphp74"),
        "{merged:?}"
    );

    let initial = build_state(root);
    let mut next = (*initial.server).clone();
    let vhost = next.vhosts.get_mut(VHOST).unwrap().config.as_mut().unwrap();
    Arc::make_mut(vhost).script_handlers.extend(merged);
    let state = ServerState::reload(&initial, Arc::new(next)).unwrap();

    let response = run(&state, get(CANON_HOST, "/app.php74", None)).await;
    assert_ne!(response.status(), http::StatusCode::OK);
    assert_ne!(body_bytes(response.into_body()).as_ref(), SOURCE);
}

/// #1027: LSWS treats a `<phpHandler>` id as a handled suffix, so the live
/// config's `<id>php8</id>` routes `*.php8` to PHP (here: no pool, 503) instead
/// of publishing the source, while `.php` keeps its route.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn php_handler_id_is_an_executable_suffix_not_source() {
    let root = temp_root("php-handler-id");
    const SOURCE: &[u8] = b"<?php echo 'php8 handler source';";
    std::fs::write(root.join("app.php8"), SOURCE).unwrap();
    std::fs::write(root.join("app.php"), SOURCE).unwrap();

    let server_xml = format!(
        "<httpServerConfig><phpConfig><phpHandler><id>php8</id>\
         <command>/usr/local/lsws/lsphp8/bin/lsphp</command><suffixes>php, html</suffixes>\
         </phpHandler></phpConfig>\
         <virtualHostList><virtualHost><name>{VHOST}</name><vhRoot>{}</vhRoot>\
         <configFile>v.xml</configFile></virtualHost></virtualHostList></httpServerConfig>",
        root.display()
    );
    let vhost_xml = format!(
        "<virtualHostConfig><docRoot>{}</docRoot></virtualHostConfig>",
        root.display()
    );
    let documents = std::collections::BTreeMap::from([(VHOST.to_string(), vhost_xml)]);
    let parsed = hj_config::parse_bundle(&root, &server_xml, &documents, "").unwrap();
    let php = parsed.php_config.clone().unwrap();
    assert_eq!(php.suffixes, ["php", "html", "php8"]);

    let state = build_state_inner(root, Vec::new(), Vec::new(), false, None, None, |server| {
        server.php_config = Some(php);
    });
    for path in ["/app.php8", "/app.php"] {
        let response = run(&state, get(CANON_HOST, path, None)).await;
        assert_eq!(
            response.status(),
            http::StatusCode::SERVICE_UNAVAILABLE,
            "{path}"
        );
        assert_ne!(body_bytes(response.into_body()).as_ref(), SOURCE, "{path}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn errordocument_script_source_is_not_served_when_php_is_unavailable_or_disabled() {
    const SOURCE: &[u8] = b"<?php echo 'error document secret';";
    for enabled in [true, false] {
        let root = temp_root(if enabled {
            "errordoc-no-php"
        } else {
            "errordoc-script-disabled"
        });
        std::fs::create_dir(root.join("errors")).unwrap();
        std::fs::write(root.join("errors/404.php"), SOURCE).unwrap();
        std::fs::write(
            root.join(".htaccess"),
            "ErrorDocument 404 /errors/404.php\n",
        )
        .unwrap();
        let state = build_state_inner(
            root,
            Vec::new(),
            Vec::new(),
            true,
            None,
            None,
            move |server| {
                server.vhosts.get_mut(VHOST).unwrap().enable_script = enabled;
            },
        );

        assert_builtin_404_without(run(&state, get(CANON_HOST, "/missing", None)).await, SOURCE);
        let direct = run(&state, get(CANON_HOST, "/errors/404.php", None)).await;
        assert_eq!(direct.status(), http::StatusCode::SERVICE_UNAVAILABLE);
        assert_ne!(body_bytes(direct.into_body()).as_ref(), SOURCE);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn disabled_scripts_preserve_static_directory_index_selection() {
    const STATIC_INDEX: &[u8] = b"static index remains available";
    let root = temp_root("disabled-script-static-index");
    std::fs::write(root.join("index.html"), STATIC_INDEX).unwrap();
    let state = build_state_inner(root, Vec::new(), Vec::new(), true, None, None, |server| {
        let declaration = server.vhosts.get_mut(VHOST).unwrap();
        declaration.enable_script = false;
        Arc::make_mut(declaration.config.as_mut().unwrap()).index_files =
            vec!["index.php".into(), "index.html".into()];
    });

    let response = run(&state, get(CANON_HOST, "/", None)).await;
    assert_eq!(response.status(), http::StatusCode::OK);
    assert_eq!(body_bytes(response.into_body()).as_ref(), STATIC_INDEX);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn disabled_scripts_allow_static_children_of_dotted_directories() {
    const STATIC_FILE: &[u8] = b"ordinary static child";
    let root = temp_root("disabled-script-dotted-directory");
    std::fs::create_dir(root.join("assets.php")).unwrap();
    std::fs::write(root.join("assets.php/logo.png"), STATIC_FILE).unwrap();
    let state = build_state_inner(root, Vec::new(), Vec::new(), true, None, None, |server| {
        server.vhosts.get_mut(VHOST).unwrap().enable_script = false;
    });

    let response = run(&state, get(CANON_HOST, "/assets.php/logo.png", None)).await;
    assert_eq!(response.status(), http::StatusCode::OK);
    assert_eq!(body_bytes(response.into_body()).as_ref(), STATIC_FILE);

    let response = run(&state, get(CANON_HOST, "/assets.php", None)).await;
    assert_eq!(response.status(), http::StatusCode::MOVED_PERMANENTLY);
    assert_eq!(response.headers()[http::header::LOCATION], "/assets.php/");

    let response = run(&state, get(CANON_HOST, "/missing.php", None)).await;
    assert_eq!(response.status(), http::StatusCode::NOT_FOUND);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn disabled_script_directory_candidate_cannot_populate_page_cache() {
    const STATIC_INDEX: &[u8] = b"cacheable static fallback";
    let root = temp_root("disabled-script-page-cache");
    std::fs::write(root.join("index.html"), STATIC_INDEX).unwrap();
    std::fs::write(
        root.join(".htaccess"),
        "CacheLookup public on\n\
         Header set X-LiteSpeed-Cache-Control \"public,max-age=60\"\n",
    )
    .unwrap();

    let new_store = || {
        let mut cfg = hj_pagecache::StoreConfig::default();
        // Keep the count specific to origin-page entries; the unified static
        // body cache is unrelated to the route gate exercised here.
        cfg.max_static_obj_bytes = 0;
        Arc::new(hj_pagecache::PageStore::new(cfg))
    };

    // Positive control: the same cacheable static fallback populates normally
    // when script execution is allowed and the missing index.php is skipped.
    let enabled_store = new_store();
    let enabled_state = build_state_inner(
        root.clone(),
        Vec::new(),
        Vec::new(),
        true,
        Some(enabled_store.clone()),
        None,
        |server| {
            Arc::make_mut(
                server
                    .vhosts
                    .get_mut(VHOST)
                    .unwrap()
                    .config
                    .as_mut()
                    .unwrap(),
            )
            .index_files = vec!["index.php".into(), "index.html".into()];
        },
    );
    let response = run(&enabled_state, get(CANON_HOST, "/", None)).await;
    assert_eq!(response.status(), http::StatusCode::OK);
    assert_eq!(body_bytes(response.into_body()).as_ref(), STATIC_INDEX);
    assert_eq!(
        enabled_store.entry_count(),
        1,
        "positive control must store"
    );

    let disabled_store = new_store();
    let disabled_state = build_state_inner(
        root,
        Vec::new(),
        Vec::new(),
        true,
        Some(disabled_store.clone()),
        None,
        |server| {
            let declaration = server.vhosts.get_mut(VHOST).unwrap();
            declaration.enable_script = false;
            Arc::make_mut(declaration.config.as_mut().unwrap()).index_files =
                vec!["index.php".into(), "index.html".into()];
        },
    );
    let response = run(&disabled_state, get(CANON_HOST, "/", None)).await;
    assert_eq!(response.status(), http::StatusCode::OK);
    assert_eq!(body_bytes(response.into_body()).as_ref(), STATIC_INDEX);
    assert_eq!(
        disabled_store.entry_count(),
        0,
        "the disabled route must not populate an origin-page entry"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn disabled_scripts_reject_precompressed_directory_index_source() {
    const SOURCE: &[u8] = b"<?php echo 'logical script source';";
    const COMPRESSED_SOURCE: &[u8] = b"precompressed-script-source";
    let root = temp_root("disabled-script-precompressed-index");
    std::fs::write(root.join("index.php"), SOURCE).unwrap();
    std::fs::write(root.join("index.php.br"), COMPRESSED_SOURCE).unwrap();
    let state = build_state_inner(
        root.clone(),
        Vec::new(),
        Vec::new(),
        true,
        None,
        None,
        |server| {
            let declaration = server.vhosts.get_mut(VHOST).unwrap();
            declaration.enable_script = false;
            Arc::make_mut(declaration.config.as_mut().unwrap()).index_files =
                vec!["index.php".into()];
        },
    );
    let mut request = get(CANON_HOST, "/", None);
    request.headers_mut().insert(
        http::header::ACCEPT_ENCODING,
        http::HeaderValue::from_static("br"),
    );

    let response = run(&state, request).await;
    assert_eq!(response.status(), http::StatusCode::SERVICE_UNAVAILABLE);
    let body = body_bytes(response.into_body());
    assert_ne!(body.as_ref(), SOURCE);
    assert_ne!(body.as_ref(), COMPRESSED_SOURCE);

    // The conditional static path used to omit Content-Encoding on its 304,
    // which hid the logical `.php` suffix from the resolved-target backstop.
    // `If-None-Match: *` exercises that path without first exposing a 200.
    let mut conditional = get(CANON_HOST, "/", Some("*"));
    conditional.headers_mut().insert(
        http::header::ACCEPT_ENCODING,
        http::HeaderValue::from_static("br"),
    );
    let response = run(&state, conditional).await;
    assert_eq!(response.status(), http::StatusCode::SERVICE_UNAVAILABLE);
    assert_ne!(response.status(), http::StatusCode::NOT_MODIFIED);

    // A direct representation request has no Content-Encoding metadata, but
    // the `.br` wrapper must not hide the executable suffix.
    let response = run(&state, get(CANON_HOST, "/index.php.br", None)).await;
    assert_eq!(response.status(), http::StatusCode::SERVICE_UNAVAILABLE);
    assert_ne!(body_bytes(response.into_body()).as_ref(), COMPRESSED_SOURCE);

    // Script routing being enabled does not make compressed PHP source an
    // executable request; the static fallback must reject it just the same.
    let enabled = build_state_inner(
        root.clone(),
        Vec::new(),
        Vec::new(),
        true,
        None,
        None,
        |_| {},
    );
    let response = run(&enabled, get(CANON_HOST, "/index.php.br", None)).await;
    assert_eq!(response.status(), http::StatusCode::SERVICE_UNAVAILABLE);
    assert_ne!(body_bytes(response.into_body()).as_ref(), COMPRESSED_SOURCE);

    // A file-tier entry can survive a deploy. Seed the vulnerable URL exactly
    // as an older binary could have stored it, then prove both the on-core and
    // full lookup paths bypass the hit before exact static-target validation.
    let mut cache_cfg = hj_pagecache::StoreConfig::default();
    cache_cfg.standard_cc_vhosts.push(VHOST.into());
    let store = Arc::new(hj_pagecache::PageStore::new(cache_cfg));
    let cached = build_state_full(
        root.clone(),
        Vec::new(),
        Vec::new(),
        Some(store.clone()),
        None,
    );
    seed_public_entry(&cached, &store, "/index.php.br", COMPRESSED_SOURCE).await;
    assert_eq!(store.entry_count(), 1, "precondition: stale entry stored");
    assert!(
        fast_serve_get(&cached, "/index.php.br").await.is_none(),
        "on-core lookup replayed the persisted source entry"
    );
    let response = run(&cached, get(CANON_HOST, "/index.php.br", None)).await;
    assert_eq!(response.status(), http::StatusCode::SERVICE_UNAVAILABLE);
    assert_ne!(
        response
            .headers()
            .get("x-litespeed-cache")
            .and_then(|value| value.to_str().ok()),
        Some("hit")
    );
    assert_ne!(body_bytes(response.into_body()).as_ref(), COMPRESSED_SOURCE);

    let mut dir_cache_cfg = hj_pagecache::StoreConfig::default();
    dir_cache_cfg.standard_cc_vhosts.push(VHOST.into());
    let dir_store = Arc::new(hj_pagecache::PageStore::new(dir_cache_cfg));
    let cached_directory = build_state_inner(
        root,
        Vec::new(),
        Vec::new(),
        true,
        Some(dir_store.clone()),
        None,
        |server| {
            Arc::make_mut(
                server
                    .vhosts
                    .get_mut(VHOST)
                    .unwrap()
                    .config
                    .as_mut()
                    .unwrap(),
            )
            .index_files = vec!["index.php.br".into()];
        },
    );
    seed_public_entry(&cached_directory, &dir_store, "/", COMPRESSED_SOURCE).await;
    assert_eq!(
        dir_store.entry_count(),
        1,
        "precondition: stale directory entry stored"
    );
    assert!(
        fast_serve_get(&cached_directory, "/").await.is_none(),
        "on-core lookup replayed a wrapped DirectoryIndex entry"
    );
    let response = run(&cached_directory, get(CANON_HOST, "/", None)).await;
    assert_eq!(response.status(), http::StatusCode::SERVICE_UNAVAILABLE);
    assert_ne!(
        response
            .headers()
            .get("x-litespeed-cache")
            .and_then(|value| value.to_str().ok()),
        Some("hit")
    );
    assert_ne!(body_bytes(response.into_body()).as_ref(), COMPRESSED_SOURCE);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn disabled_script_rewrite_proxy_strips_untrusted_cache_control_headers() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let upstream = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut head = Vec::new();
        let mut buf = [0_u8; 1024];
        while !head.windows(4).any(|window| window == b"\r\n\r\n") {
            let read = stream.read(&mut buf).await.unwrap();
            assert_ne!(read, 0);
            head.extend_from_slice(&buf[..read]);
            assert!(head.len() < 8192);
        }
        stream
            .write_all(
                b"HTTP/1.1 200 OK\r\n\
                  Content-Length: 2\r\n\
                  X-LiteSpeed-Purge: *\r\n\
                  X-LiteSpeed-Cache-Control: public,max-age=60\r\n\
                  X-LiteSpeed-Tag: T1\r\n\
                  X-WF-Capsule: max-age=60\r\n\
                  X-WF-Capsule-Tags: T1\r\n\
                  Connection: close\r\n\r\nOK",
            )
            .await
            .unwrap();
    });

    let root = temp_root("disabled-script-rewrite-proxy-cache-control");
    std::fs::write(
        root.join(".htaccess"),
        format!(
            "RewriteEngine On\n\
             RewriteRule ^/route\\.php$ http://{address}/upstream [P,L]\n\
             Header set X-LiteSpeed-Purge \"*\"\n\
             Header set X-LiteSpeed-Cache-Control \"public,max-age=60\"\n\
             Header set X-LiteSpeed-Tag \"T-local\"\n\
             Header set X-LiteSpeed-Vary \"cookie=xf_style_id\"\n"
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
            server.vhosts.get_mut(VHOST).unwrap().enable_script = false;
            server.ext_processors.push(hj_core::config::ExtProcessor {
                name: "rewrite-upstream".into(),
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
        },
    );
    let before = store.purge_epoch();
    let response = run(&state, get(CANON_HOST, "/route.php", None)).await;
    assert_eq!(response.status(), http::StatusCode::OK);
    for name in [
        "x-litespeed-purge",
        "x-litespeed-cache-control",
        "x-litespeed-tag",
        "x-litespeed-vary",
        "x-wf-capsule",
        "x-wf-capsule-tags",
    ] {
        assert!(
            !response.headers().contains_key(name),
            "internal cache header leaked: {name}"
        );
    }
    assert!(
        store.purge_epoch() > before,
        "trusted local purge directive was ignored"
    );
    assert_eq!(store.entry_count(), 0, "disabled route must not be stored");
    drop(response);
    upstream.await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn errordocument_handler_overrides_are_classified_before_static_serving() {
    const SOURCE: &[u8] = b"<?php echo 'handler-forced secret';";
    for (tag, directive) in [
        ("sethandler", "SetHandler application/x-httpd-php\n"),
        ("addhandler", "AddHandler application/x-httpd-php .html\n"),
        ("addtype", "AddType application/x-httpd-php .html\n"),
        ("forcetype", "ForceType application/x-httpd-php\n"),
        ("quoted", "SetHandler \"application/x-httpd-php\"\n"),
    ] {
        let root = temp_root(tag);
        std::fs::create_dir(root.join("errors")).unwrap();
        std::fs::write(root.join("errors/404.html"), SOURCE).unwrap();
        std::fs::write(root.join("errors/.htaccess"), directive).unwrap();
        std::fs::write(
            root.join(".htaccess"),
            "ErrorDocument 404 /errors/404.html\n",
        )
        .unwrap();
        let state = build_state_htaccess(root);

        assert_builtin_404_without(run(&state, get(CANON_HOST, "/missing", None)).await, SOURCE);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn errordocument_declared_cgi_with_missing_processor_never_serves_source() {
    const SOURCE: &[u8] = b"#!/bin/sh\necho 'cgi error document secret'\n";
    let root = temp_root("errordoc-missing-fastcgi");
    std::fs::create_dir(root.join("errors")).unwrap();
    std::fs::write(root.join("errors/404.fcgi"), SOURCE).unwrap();
    std::fs::write(
        root.join(".htaccess"),
        "ErrorDocument 404 /errors/404.fcgi\n",
    )
    .unwrap();
    let initial = build_state_htaccess(root);
    let mut with_route = (*initial.server).clone();
    let vhost = with_route
        .vhosts
        .get_mut(VHOST)
        .unwrap()
        .config
        .as_mut()
        .unwrap();
    Arc::make_mut(vhost).script_handlers.push(ScriptHandler {
        suffix: "fcgi".into(),
        kind: ContextKind::Cgi,
        handler: "missing-fastcgi".into(),
        path_prefix: String::new(),
    });
    let state = ServerState::reload(&initial, Arc::new(with_route)).unwrap();

    assert_builtin_404_without(run(&state, get(CANON_HOST, "/missing", None)).await, SOURCE);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unsupported_normalized_script_handler_fails_closed() {
    let root = temp_root("unsupported-script-handler");
    const SOURCE: &[u8] = b"<?php echo 'must never be served';";
    std::fs::create_dir(root.join("errors")).unwrap();
    std::fs::write(root.join("app.tmpl"), SOURCE).unwrap();
    std::fs::write(root.join("errors/404.tmpl"), SOURCE).unwrap();
    std::fs::write(
        root.join(".htaccess"),
        "ErrorDocument 404 /errors/404.tmpl\n",
    )
    .unwrap();

    // Parser-built configurations reject this kind. Construct the normalized
    // model directly to exercise the runtime defense independently.
    let initial = build_state_htaccess(root);
    let mut next = (*initial.server).clone();
    let vhost = next.vhosts.get_mut(VHOST).unwrap().config.as_mut().unwrap();
    Arc::make_mut(vhost).script_handlers.push(ScriptHandler {
        suffix: "tmpl".into(),
        kind: ContextKind::Other,
        handler: "misspelled-type".into(),
        path_prefix: String::new(),
    });
    let routed = ServerState::reload(&initial, Arc::new(next)).unwrap();

    let response = run(&routed, get(CANON_HOST, "/app.tmpl", None)).await;
    assert_eq!(response.status(), http::StatusCode::SERVICE_UNAVAILABLE);
    assert_ne!(body_bytes(response.into_body()).as_ref(), SOURCE);

    let mut disabled = (*routed.server).clone();
    disabled.vhosts.get_mut(VHOST).unwrap().enable_script = false;
    let disabled = ServerState::reload(&routed, Arc::new(disabled)).unwrap();
    let response = run(&disabled, get(CANON_HOST, "/app.tmpl", None)).await;
    assert_eq!(response.status(), http::StatusCode::SERVICE_UNAVAILABLE);
    assert_ne!(body_bytes(response.into_body()).as_ref(), SOURCE);

    assert_builtin_404_without(
        run(&disabled, get(CANON_HOST, "/missing", None)).await,
        SOURCE,
    );
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn static_context_alternate_root_never_serves_or_replays_script_source() {
    use std::os::unix::fs::symlink;

    const SOURCE: &[u8] = b"<?php echo 'alternate-root secret';";
    let doc_root = temp_root("alternate-script-docroot");
    let context_root = temp_root("alternate-script-context");
    std::fs::write(
        doc_root.join(".htaccess"),
        "DirectoryIndex index.php\n\
         <Files \"forced.html\">\n\
         SetHandler application/x-httpd-php\n\
         </Files>\n",
    )
    .unwrap();
    std::fs::write(context_root.join("secret.php"), SOURCE).unwrap();
    std::fs::write(context_root.join("public.txt"), b"public").unwrap();
    std::fs::write(context_root.join("payload.txt"), SOURCE).unwrap();
    symlink("payload.txt", context_root.join("linked.php")).unwrap();
    symlink("payload.txt", context_root.join("forced.html")).unwrap();
    std::fs::create_dir_all(context_root.join("dir")).unwrap();
    std::fs::write(context_root.join("dir/payload.txt"), SOURCE).unwrap();
    symlink("payload.txt", context_root.join("dir/index.php")).unwrap();
    let context = Context {
        cache_policy: None,
        bandwidth_limit: 0,
        max_body_override: None,
        timeout_override: None,
        sub_filter: None,
        kind: ContextKind::Static,
        uri: "/assets".into(),
        location: Some(context_root),
        handler: None,
        enabled: true,
        allow_browse: true,
        extra_headers: Vec::new(),
        inherit_extra_headers: true,
        add_default_charset: None,
        charset: None,
    };
    let mut cache_cfg = hj_pagecache::StoreConfig::default();
    cache_cfg.standard_cc_vhosts.push(VHOST.into());
    cache_cfg.max_static_obj_bytes = 0;
    let store = Arc::new(hj_pagecache::PageStore::new(cache_cfg));
    let state = build_state_full(
        doc_root.clone(),
        vec![context],
        // A nonmatching rule forces canonical target collection and covers the
        // exact policy shape that previously lost the declared symlink name.
        vec![format!("{}/*", doc_root.join("unrelated-deny").display())],
        Some(store.clone()),
        None,
    );

    let public = run(&state, get(CANON_HOST, "/assets/public.txt", None)).await;
    assert_eq!(public.status(), http::StatusCode::OK);
    assert_eq!(body_bytes(public.into_body()), "public");

    for path in [
        "/assets/secret.php",
        "/assets/linked.php",
        "/assets/forced.html",
        "/assets/dir/",
    ] {
        let entries_before = store.entry_count();
        seed_public_entry(&state, &store, path, SOURCE).await;
        assert_eq!(
            store.entry_count(),
            entries_before + 1,
            "precondition: seeded cache entry missing for {path}"
        );
        assert!(
            fast_serve_get(&state, path).await.is_none(),
            "on-core lookup replayed alternate-root script source for {path}"
        );
        let response = run(&state, get(CANON_HOST, path, None)).await;
        assert_eq!(
            response.status(),
            http::StatusCode::SERVICE_UNAVAILABLE,
            "static fallback was not denied for {path}"
        );
        assert_ne!(
            response
                .headers()
                .get("x-litespeed-cache")
                .and_then(|value| value.to_str().ok()),
            Some("hit"),
            "stale script source was replayed for {path}"
        );
        assert_ne!(body_bytes(response.into_body()).as_ref(), SOURCE, "{path}");
    }
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn symlink_alias_to_script_never_serves_any_static_response_shape() {
    use std::os::unix::fs::symlink;

    const SOURCE: &[u8] = b"<?php echo 'symlink secret';";
    let root = temp_root("symlink-script-target");
    std::fs::write(root.join("real.php"), SOURCE).unwrap();
    symlink("real.php", root.join("alias.txt")).unwrap();
    let state = build_state_with(root, Vec::new(), Vec::new());

    assert!(
        fast_serve_get(&state, "/alias.txt").await.is_none(),
        "on-core static path served a symlinked script target"
    );

    let ordinary = run(&state, get(CANON_HOST, "/alias.txt", None)).await;
    assert_eq!(ordinary.status(), http::StatusCode::SERVICE_UNAVAILABLE);
    assert_ne!(body_bytes(ordinary.into_body()).as_ref(), SOURCE);

    let conditional = run(&state, get(CANON_HOST, "/alias.txt", Some("*"))).await;
    assert_eq!(
        conditional.status(),
        http::StatusCode::SERVICE_UNAVAILABLE,
        "the 304 branch bypassed script-target classification"
    );

    let ranged = http::Request::builder()
        .method("GET")
        .uri("/alias.txt")
        .header(header::HOST, CANON_HOST)
        .header(header::RANGE, "bytes=0-3")
        .body(hj_core::empty_incoming())
        .unwrap();
    let ranged = run(&state, ranged).await;
    assert_eq!(
        ranged.status(),
        http::StatusCode::SERVICE_UNAVAILABLE,
        "the 206 branch bypassed script-target classification"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn scripts_mode_bridges_a_cold_php_path_and_serves_its_resident_page() {
    let doc_root = temp_root("fastserve-script-cache");
    std::fs::write(doc_root.join("index.php"), b"<?php").unwrap();
    std::fs::write(doc_root.join(".htaccess"), "CacheLookup public on\n").unwrap();
    let mut config = hj_pagecache::StoreConfig::default();
    config.path_presence = true;
    config.standard_cc_vhosts.push(VHOST.into());
    let store = Arc::new(hj_pagecache::PageStore::new(config));
    let state = build_state_full(
        doc_root.clone(),
        Vec::new(),
        Vec::new(),
        Some(store.clone()),
        None,
    );
    state
        .early_bridge
        .set_mode(super::early_bridge::Mode::Scripts);
    let early_misses = || {
        state
            .metrics
            .fast_bridge
            .snapshot()
            .find(|(name, _)| *name == "early_cache_absent")
            .unwrap()
            .1
    };
    assert!(fast_serve_get(&state, "/index.php").await.is_none());
    assert_eq!(early_misses(), 1);
    // H1/H2 supply an inline LSAPI slot, but a cold, unlearned GET on a
    // standards-mode vhost still needs the dispatcher's full cache handling.
    let mut script_slot = None;
    let request = get(CANON_HOST, "/index.php", None);
    assert!(
        super::fast_serve_inner(
            &state,
            LISTENER,
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            SocketAddr::from(([127, 0, 0, 1], 80)),
            40000,
            false,
            false,
            false,
            hj_core::Proto::Http2,
            None,
            &request,
            false,
            false,
            Some(&mut script_slot),
            None,
            super::fast_serve::PageFiles::Forward,
        )
        .await
        .is_none()
    );
    assert!(script_slot.is_none());
    assert_eq!(early_misses(), 2);
    seed_public_entry(&state, &store, "/index.php", b"rendered page").await;
    let hit = fast_serve_get(&state, "/index.php").await.unwrap();
    assert_eq!(hit.status(), 200);
    assert_eq!(hit.headers()["x-litespeed-cache"], "hit");
    assert_eq!(&body_bytes(hit.into_body())[..], b"rendered page");
    assert_eq!(early_misses(), 2);
    std::fs::remove_dir_all(doc_root).unwrap();
}

/// A cookied request for a script path can never serve on-core (no page-cache branch for
/// cookies, and scripts never serve static), so it bridges before the prefix runs.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cookied_script_request_bridges_before_the_prefix() {
    let doc_root = temp_root("fastserve-cookied-script");
    std::fs::write(doc_root.join("index.php"), b"<?php").unwrap();
    std::fs::write(doc_root.join("real.txt"), b"real").unwrap();
    std::fs::write(doc_root.join(".htaccess"), "RewriteEngine On\n").unwrap();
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
    let before = rewrites(&state);
    assert!(fast_serve_cookied(&state, "/index.php").await.is_none());
    assert_eq!(rewrites(&state), before, "the prefix (rewrite) never ran");
    let reasons: std::collections::HashMap<_, _> = state.metrics.fast_bridge.snapshot().collect();
    assert_eq!(reasons["cookied_script"], 1);
    assert!(
        fast_serve_cookied(&state, "/real.txt").await.is_some(),
        "a cookied non-script file still serves on-core"
    );
    std::fs::remove_dir_all(doc_root).unwrap();
}

/// A rewrite to a script remains on the full pipeline even when ordinary
/// same-chain static rewrites can now be served on-core.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fast_serve_keeps_a_rewritten_script_on_the_bridge() {
    let doc_root = temp_root("fastserve-rewritten");
    std::fs::write(doc_root.join("real.txt"), b"real").unwrap();
    std::fs::write(doc_root.join("entry.php"), b"<?php echo 'fixture';").unwrap();
    std::fs::write(
        doc_root.join(".htaccess"),
        "RewriteEngine On\nRewriteRule ^alias$ entry.php [L]\n",
    )
    .unwrap();
    let mut state = build_state_inner(
        doc_root.clone(),
        Vec::new(),
        Vec::new(),
        true,
        None,
        None,
        |_| {},
    );
    Arc::get_mut(&mut state).unwrap().generation = 0xd001_0000;
    assert!(
        fast_serve_get(&state, "/real.txt").await.is_some(),
        "control: on-core"
    );
    assert!(fast_serve_get(&state, "/alias").await.is_none());
    let reasons: std::collections::HashMap<_, _> = state.metrics.fast_bridge.snapshot().collect();
    assert_eq!(reasons.values().sum::<u64>(), 1);
    assert_eq!(
        run(&state, get(CANON_HOST, "/alias", None)).await.status(),
        http::StatusCode::SERVICE_UNAVAILABLE,
        "the isolated fixture has no PHP backend; the full pipeline decides"
    );
    std::fs::remove_dir_all(doc_root).unwrap();
}

/// (#986) A cookieless directory-index cache hit judges the index script the target
/// policy already opened: one symlinked into an accessDenyDir tree still bridges
/// (dispatch renders the 403), while an allowed one serves the hit on-core.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fast_serve_dir_index_hit_judges_the_opened_index_script() {
    use std::os::unix::fs::symlink;
    for denied in [true, false] {
        let root = temp_root("fast-index-script");
        let elsewhere = temp_root("fast-index-script-target");
        std::fs::write(elsewhere.join("index.php"), b"<?php echo 'x';").unwrap();
        symlink(elsewhere.join("index.php"), root.join("index.php")).unwrap();
        std::fs::write(root.join(".htaccess"), "DirectoryIndex index.php\n").unwrap();
        let deny = if denied {
            vec![format!("{}/*", elsewhere.display())]
        } else {
            Vec::new()
        };
        let mut cfg = hj_pagecache::StoreConfig::default();
        cfg.standard_cc_vhosts.push(VHOST.into());
        let store = Arc::new(hj_pagecache::PageStore::new(cfg));
        let state = build_state_full(root.clone(), Vec::new(), deny, Some(store.clone()), None);
        seed_public_entry(&state, &store, "/", b"cached index").await;
        let fast = fast_serve_get(&state, "/").await;
        if denied {
            assert!(fast.is_none(), "a denied index script must bridge");
            assert_eq!(run(&state, get(CANON_HOST, "/", None)).await.status(), 403);
        } else {
            assert!(is_cache_hit(fast.as_ref()), "the allowed index hit serves");
        }
        std::fs::remove_dir_all(root).ok();
        std::fs::remove_dir_all(elsewhere).ok();
    }
}

// ─── #850-#853/#856: `.htaccess` handler + DirectoryIndex routing ───────────

fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// Dispatch must route `path` to the (absent) PHP pool and the on-core fast path
/// must bridge it: neither may return the file's source.
async fn assert_routed_to_php(state: &Arc<ServerState>, path: &str, source: &[u8]) {
    let resp = run(state, get(CANON_HOST, path, None)).await;
    assert_eq!(
        resp.status(),
        http::StatusCode::SERVICE_UNAVAILABLE,
        "dispatch did not route {path} to PHP"
    );
    assert!(!contains_bytes(&body_bytes(resp.into_body()), source));
    assert!(
        fast_serve_get(state, path).await.is_none(),
        "on-core fast path served {path} instead of bridging it to PHP"
    );
}

async fn assert_served_static(state: &Arc<ServerState>, path: &str, body: &[u8]) {
    let resp = run(state, get(CANON_HOST, path, None)).await;
    assert_eq!(resp.status(), http::StatusCode::OK, "dispatch {path}");
    assert_eq!(
        body_bytes(resp.into_body()).as_ref(),
        body,
        "dispatch {path}"
    );
    let fast = fast_serve_get(state, path)
        .await
        .unwrap_or_else(|| panic!("on-core fast path bridged static {path}"));
    assert_eq!(fast.status(), http::StatusCode::OK, "fast_serve {path}");
    assert_eq!(
        body_bytes(fast.into_body()).as_ref(),
        body,
        "fast_serve {path}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn force_type_php_routes_extensionless_file_to_php() {
    // #850.
    const SOURCE: &[u8] = b"<?php echo 'forcetype secret';";
    let root = temp_root("forcetype-php");
    std::fs::write(root.join("api"), SOURCE).unwrap();
    std::fs::write(root.join("other"), b"plain other").unwrap();
    std::fs::write(
        root.join(".htaccess"),
        "<Files api>\nForceType application/x-httpd-php\n</Files>\n",
    )
    .unwrap();
    let state = build_state_htaccess(root.clone());
    assert_routed_to_php(&state, "/api", SOURCE).await;
    assert_routed_to_php(&state, "/api/extra/path", SOURCE).await;
    assert_served_static(&state, "/other", b"plain other").await;
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn quoted_set_handler_routes_to_php() {
    // #851.
    const SOURCE: &[u8] = b"<?php echo 'quoted handler secret';";
    let root = temp_root("quoted-sethandler");
    std::fs::create_dir(root.join("app")).unwrap();
    std::fs::write(root.join("app/page.html"), SOURCE).unwrap();
    std::fs::write(
        root.join("app/.htaccess"),
        "SetHandler \"application/x-httpd-php\"\n",
    )
    .unwrap();
    std::fs::write(root.join("public.html"), b"public page").unwrap();
    let state = build_state_htaccess(root.clone());
    assert_routed_to_php(&state, "/app/page.html", SOURCE).await;
    assert_served_static(&state, "/public.html", b"public page").await;
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn handler_inside_unevaluable_if_fails_closed() {
    // #852: `SetHandler none` under a host test we cannot evaluate must not
    // disable the directory's PHP mapping for every host.
    const SOURCE: &[u8] = b"<?php echo 'if-guarded secret';";
    let root = temp_root("unevaluable-if-handler");
    std::fs::write(root.join("page.html"), SOURCE).unwrap();
    std::fs::write(
        root.join(".htaccess"),
        "AddHandler application/x-httpd-php .html\n\
         <If \"%{HTTP_HOST} == 'static.example'\">\nSetHandler none\n</If>\n",
    )
    .unwrap();
    let state = build_state_htaccess(root.clone());
    let resp = run(&state, get(CANON_HOST, "/page.html", None)).await;
    assert!(
        !resp.status().is_success(),
        "malformed handler scope must fail closed, got {}",
        resp.status()
    );
    assert!(!contains_bytes(&body_bytes(resp.into_body()), SOURCE));
    if let Some(fast) = fast_serve_get(&state, "/page.html").await {
        assert!(!fast.status().is_success());
        assert!(!contains_bytes(&body_bytes(fast.into_body()), SOURCE));
    }
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn remove_handler_undoes_an_inherited_php_mapping() {
    // #853: uploads/ opts out of the docroot's `.html` PHP mapping.
    const SOURCE: &[u8] = b"<?php echo 'docroot html script';";
    const UPLOAD: &[u8] = b"<?php echo 'uploaded html';";
    for (root_directive, child_directive) in [
        (
            "AddHandler application/x-httpd-php .html\n",
            "RemoveHandler .html\n",
        ),
        (
            "AddType application/x-httpd-php .html\n",
            "RemoveType .html\n",
        ),
        (
            "AddType application/x-httpd-php .html\n",
            "AddType text/html .html\n",
        ),
    ] {
        let root = temp_root("removehandler");
        std::fs::create_dir(root.join("uploads")).unwrap();
        std::fs::write(root.join("page.html"), SOURCE).unwrap();
        std::fs::write(root.join("uploads/evil.html"), UPLOAD).unwrap();
        std::fs::write(root.join(".htaccess"), root_directive).unwrap();
        std::fs::write(root.join("uploads/.htaccess"), child_directive).unwrap();
        let state = build_state_htaccess(root.clone());
        assert_routed_to_php(&state, "/page.html", SOURCE).await;
        assert_served_static(&state, "/uploads/evil.html", UPLOAD).await;
        // A configured script suffix is never stripped by `.htaccess`.
        std::fs::write(root.join("uploads/x.php"), SOURCE).unwrap();
        std::fs::write(
            root.join("uploads/.htaccess"),
            format!("{child_directive}RemoveHandler .php\nRemoveType .php\n"),
        )
        .unwrap();
        let state = build_state_htaccess(root.clone());
        assert_routed_to_php(&state, "/uploads/x.php", SOURCE).await;
        std::fs::remove_dir_all(root).unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn directory_index_disabled_stops_the_index_search() {
    // #856: neither the parent's list nor the vhost's `index.html` applies.
    let root = temp_root("dirindex-disabled");
    for dir in ["off", "on", "nested", "nested/off"] {
        std::fs::create_dir_all(root.join(dir)).unwrap();
        std::fs::write(root.join(dir).join("index.html"), b"index page").unwrap();
        std::fs::write(root.join(dir).join("home.html"), b"home page").unwrap();
    }
    std::fs::write(root.join("off/.htaccess"), "DirectoryIndex disabled\n").unwrap();
    std::fs::write(root.join("nested/.htaccess"), "DirectoryIndex home.html\n").unwrap();
    std::fs::write(
        root.join("nested/off/.htaccess"),
        "DirectoryIndex disabled\n",
    )
    .unwrap();
    let state = build_state_htaccess(root.clone());

    for path in ["/off/", "/nested/off/"] {
        let resp = run(&state, get(CANON_HOST, path, None)).await;
        assert_eq!(
            resp.status(),
            http::StatusCode::NOT_FOUND,
            "dispatch {path}"
        );
        if let Some(fast) = fast_serve_get(&state, path).await {
            assert_eq!(
                fast.status(),
                http::StatusCode::NOT_FOUND,
                "fast_serve {path}"
            );
        }
    }
    // Files in a disabled directory are still served, and siblings keep theirs.
    assert_served_static(&state, "/off/index.html", b"index page").await;
    assert_served_static(&state, "/on/", b"index page").await;
    assert_served_static(&state, "/nested/", b"home page").await;
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn directory_index_disabled_never_selects_a_script_index() {
    // #856 on the script side: a parent `DirectoryIndex index.php` must not
    // route the disabled child directory to its index.php either.
    const SOURCE: &[u8] = b"<?php echo 'child index';";
    let root = temp_root("dirindex-disabled-script");
    std::fs::create_dir(root.join("child")).unwrap();
    std::fs::write(root.join("child/index.php"), SOURCE).unwrap();
    std::fs::write(root.join(".htaccess"), "DirectoryIndex index.php\n").unwrap();
    std::fs::write(root.join("child/.htaccess"), "DirectoryIndex disabled\n").unwrap();
    let state = build_state_htaccess(root.clone());
    let resp = run(&state, get(CANON_HOST, "/child/", None)).await;
    assert_eq!(resp.status(), http::StatusCode::NOT_FOUND);
    assert!(!contains_bytes(&body_bytes(resp.into_body()), SOURCE));
    if let Some(fast) = fast_serve_get(&state, "/child/").await {
        assert_eq!(fast.status(), http::StatusCode::NOT_FOUND);
    }
    std::fs::remove_dir_all(root).unwrap();
}

/// A static handler takes a suffix back from PHP. A reload that drops it, or adds a
/// denied context, applies to the new generation only.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reloaded_suffix_or_context_leaves_the_old_generation_unchanged() {
    let root = temp_root("reload-suffixes");
    std::fs::write(root.join("index.html"), b"visible").unwrap();
    let initial = build_state_inner(root.clone(), vec![], vec![], false, None, None, |server| {
        server.php_config = Some(hj_core::config::PhpConfig {
            suffixes: vec!["HTML".into(), "php".into()],
            ..Default::default()
        });
        let vhost = server.vhosts.get_mut(VHOST).unwrap();
        Arc::make_mut(vhost.config.as_mut().unwrap()).script_handlers = vec![ScriptHandler {
            suffix: "htML".into(),
            kind: ContextKind::Static,
            handler: String::new(),
            path_prefix: String::new(),
        }];
    });
    let mut next = (*initial.server).clone();
    let vhost = next.vhosts.get_mut(VHOST).unwrap();
    let cfg = Arc::make_mut(vhost.config.as_mut().unwrap());
    cfg.script_handlers.clear();
    let mut deny = plain_context(ContextKind::Static, "/private");
    deny.allow_browse = false;
    cfg.contexts.push(deny);
    let reloaded = ServerState::reload(&initial, Arc::new(next)).unwrap();
    assert!(Arc::ptr_eq(&initial.trust_epoch, &reloaded.trust_epoch));
    assert_eq!(reloaded.generation, initial.generation + 1);
    for (state, path, status) in [
        (&reloaded, "/index.html", 503),
        (&reloaded, "/private", 403),
        (&initial, "/private", 404),
    ] {
        let resp = run(state, get(CANON_HOST, path, None)).await;
        assert_eq!(resp.status(), status, "{path}");
    }
    assert!(fast_serve_get(&reloaded, "/index.html").await.is_none());
    let full = run(&initial, get(CANON_HOST, "/index.html", None)).await;
    let fast = fast_serve_get(&initial, "/index.html").await.unwrap();
    for resp in [full, fast] {
        assert_eq!(resp.status(), 200);
        assert_eq!(body_bytes(resp.into_body()), "visible");
    }
    std::fs::remove_dir_all(root).unwrap();
}
