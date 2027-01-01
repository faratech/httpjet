use super::*;

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_moved_symlink_is_judged_by_its_new_target() {
    use std::os::unix::fs::symlink;

    const SOURCE: &[u8] = b"<?php echo 'same-inode secret';";
    let root = temp_root("symlink-script-memo");
    let public = root.join("public.txt");
    let script = root.join("secret.php");
    let alias = root.join("alias.txt");
    std::fs::write(&public, SOURCE).unwrap();
    std::fs::hard_link(&public, &script).unwrap();
    symlink("public.txt", &alias).unwrap();
    let state = build_state_with(root, Vec::new(), Vec::new());

    let first = run(&state, get(CANON_HOST, "/alias.txt", None)).await;
    assert_eq!(first.status(), http::StatusCode::OK);
    assert_eq!(body_bytes(first.into_body()).as_ref(), SOURCE);

    std::fs::remove_file(&alias).unwrap();
    symlink("secret.php", &alias).unwrap();
    let second = run(&state, get(CANON_HOST, "/alias.txt", None)).await;
    assert_eq!(
        second.status(),
        http::StatusCode::SERVICE_UNAVAILABLE,
        "the script behind the link was judged by the name the link had before"
    );
    assert_ne!(body_bytes(second.into_body()).as_ref(), SOURCE);
}

/// A page hit once on a worker is not copied into the response memo; the second hit
/// within the window stores it and the third replays it.
#[tokio::test]
async fn a_page_enters_the_response_memo_on_its_second_hit() {
    let doc_root = temp_root("memo-second-sighting");
    let mut cfg = hj_pagecache::StoreConfig::default();
    cfg.response_memo = true;
    cfg.standard_cc_vhosts.push(VHOST.into());
    let store = Arc::new(hj_pagecache::PageStore::new(cfg));
    let state = build_state_full(
        doc_root.clone(),
        Vec::new(),
        Vec::new(),
        Some(store.clone()),
        None,
    );
    let load =
        |counter: &std::sync::atomic::AtomicU64| counter.load(std::sync::atomic::Ordering::Relaxed);
    for path in ["/once-a.html", "/once-b.html", "/twice.html"] {
        seed_public_entry(&state, &store, path, b"<h1>page</h1>").await;
    }
    for path in ["/once-a.html", "/once-b.html", "/twice.html"] {
        assert!(fast_serve_get(&state, path).await.is_some());
    }
    assert_eq!(
        load(&state.metrics.fast_memo_stores),
        0,
        "single hits copy nothing"
    );
    assert!(fast_serve_get(&state, "/twice.html").await.is_some());
    assert_eq!(load(&state.metrics.fast_memo_stores), 1);
    let memo_hits = || {
        state
            .metrics
            .fast_memo_hits
            .load(std::sync::atomic::Ordering::Relaxed)
    };
    let hits = memo_hits();
    assert!(fast_serve_get(&state, "/twice.html").await.is_some());
    assert_eq!(memo_hits(), hits + 1);

    // A purge that removes nothing leaves the memo alone.
    store.purge_tags(&["a-tag-no-entry-carries"]);
    assert!(fast_serve_get(&state, "/twice.html").await.is_some());
    assert_eq!(memo_hits(), hits + 2, "an unrelated purge kept the memo");
    // Purging everything drops the page, and with it the memo's copy.
    store.purge_all();
    let after = fast_serve_get(&state, "/twice.html").await;
    assert_eq!(memo_hits(), hits + 2, "a purged page is never replayed");
    assert!(!is_cache_hit(after.as_ref()), "the page is gone");
    std::fs::remove_dir_all(doc_root).unwrap();
}

async fn serve_file_page(state: &Arc<ServerState>, path: &str) -> Option<Response> {
    serve_file_page_as(state, path, Proto::Http1).await
}

#[test]
fn promoted_file_pages_revalidate_against_the_entry_and_keep_full_get_replay() {
    use std::sync::atomic::Ordering::Relaxed;
    let tokio = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let _region = tokio.enter();
    crate::uring::build_core_runtime().unwrap().block_on(async {
        for files in [true, false] {
            let root = temp_root("revalidate-page-memo");
            let store = Arc::new(hj_pagecache::PageStore::new(hj_pagecache::StoreConfig {
                response_memo: true,
                standard_cc_vhosts: vec![VHOST.into()],
                store_path: files.then(|| root.join("disk")),
                hot_mem_bytes: 1 << 20,
                ..Default::default()
            }));
            if files {
                store.load_from_disk(|_| {});
            }
            let state = build_state_full(root.clone(), vec![], vec![], Some(store.clone()), None);
            let hits = || state.metrics.fast_memo_hits.load(Relaxed);
            for proto in [Proto::Http1, Proto::Http2, Proto::Http3] {
                // Keep each case independent of the worker’s recently seen URL hints.
                let path = format!("/page-{proto:?}-disk-{files}.html");
                let tag = "\"current;;;\"";
                seed_public_entry_for_headers(
                    &state,
                    &store,
                    &path,
                    b"stored body",
                    &Default::default(),
                    Some(tag),
                )
                .await;
                let before = hits();
                for _ in 0..3 {
                    let r = serve_file_page_as(&state, &path, proto).await.unwrap();
                    let (body, truncated) = crate::uring::bridge::buffer_body(r.into_body()).await;
                    assert!(!truncated);
                    assert_eq!(body, b"stored body"[..]);
                }
                assert_eq!(hits() - before, 1, "{proto:?}, file={files}");
                let warmed = hits();
                let r = serve_page_with_validator(&state, &path, proto, Some(tag))
                    .await
                    .unwrap();
                assert_eq!(r.status(), http::StatusCode::NOT_MODIFIED);
                let headers = r
                    .extensions()
                    .get::<hj_core::SharedHeaders>()
                    .map_or_else(|| r.headers(), |shared| shared.0.as_ref());
                assert_eq!(headers[header::ETAG], tag);
                assert!(!headers.contains_key(header::CONTENT_LENGTH));
                assert!(matches!(r.body(), Body::Empty));
                assert_eq!(
                    hits() - warmed,
                    u64::from(!files),
                    "{proto:?}, file={files}"
                );
                let r = serve_page_with_validator(&state, &path, proto, Some("\"old\""))
                    .await
                    .unwrap();
                assert_eq!(r.status(), http::StatusCode::OK);
                let (body, truncated) = crate::uring::bridge::buffer_body(r.into_body()).await;
                assert!(!truncated);
                assert_eq!(body, b"stored body"[..]);
                let old = hits();
                let r = serve_file_page_as(&state, &path, proto).await.unwrap();
                assert_eq!(r.status(), http::StatusCode::OK);
                assert_eq!(hits() - old, 1);
                store.purge_all();
                assert!(!is_cache_hit(
                    serve_page_with_validator(&state, &path, proto, Some(tag))
                        .await
                        .as_ref()
                ));
            }
            std::fs::remove_dir_all(root).unwrap();
        }
    });
}

#[test]
fn h1_warmup_preserves_h2_file_scheduling_and_buffered_replay() {
    use std::sync::atomic::Ordering::Relaxed;
    let tokio = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let _region = tokio.enter();
    crate::uring::build_core_runtime().unwrap().block_on(async {
        for files in [true, false] {
            let root = temp_root("h1-warm-h2");
            let store = Arc::new(hj_pagecache::PageStore::new(hj_pagecache::StoreConfig {
                response_memo: true,
                standard_cc_vhosts: vec![VHOST.into()],
                store_path: files.then(|| root.join("disk")),
                hot_mem_bytes: 1 << 20,
                ..Default::default()
            }));
            if files {
                store.load_from_disk(|_| {});
            }
            let state = build_state_full(root.clone(), vec![], vec![], Some(store.clone()), None);
            let hits = || state.metrics.fast_memo_hits.load(Relaxed);
            for payload in [
                &[b'a'; 1024][..],
                &[b'b'; 1025][..],
                &[b'c'; 4096][..],
                &[b'd'; 4097][..],
                &[b's'; 16384][..],
                &[b'l'; 65536][..],
            ] {
                let path = format!("/mixed-{files}-{}.html", payload.len());
                seed_public_entry(&state, &store, &path, payload).await;
                let before = hits();
                for _ in 0..3 {
                    let r = serve_file_page(&state, &path).await.unwrap();
                    assert!(matches!(r.body(), Body::Full(b) if b.as_ref() == payload));
                }
                assert_eq!(hits() - before, 1);
                let scheduled = files && cfg!(target_arch = "aarch64") && payload.len() > 4096;
                for _ in 0..2 {
                    let start = hits();
                    let r = serve_file_page_as(&state, &path, Proto::Http2)
                        .await
                        .unwrap();
                    assert_eq!(hits() - start, u64::from(!scheduled), "{path}");
                    if scheduled && payload.len() <= 16384 {
                        assert!(matches!(r.body(), Body::Stream(_)));
                    } else if scheduled {
                        assert!(matches!(r.body(), Body::File(_)));
                    }
                    let (body, truncated) = crate::uring::bridge::buffer_body(r.into_body()).await;
                    assert!(!truncated);
                    assert_eq!(body.as_ref(), payload);
                }
                // Declining the H2 lookup must leave the H1 response in place.
                let before = hits();
                let r = serve_file_page(&state, &path).await.unwrap();
                assert!(matches!(r.body(), Body::Full(b) if b.as_ref() == payload));
                assert_eq!(hits() - before, 1);
            }
            std::fs::remove_dir_all(root).unwrap();
        }
    });
}

#[test]
fn h2_file_page_delivery_keeps_exact_lengths_and_replays_only_supported_sizes() {
    use http_body_util::BodyExt;
    use std::sync::atomic::Ordering::Relaxed;
    let tokio = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let _region = tokio.enter();
    crate::uring::build_core_runtime().unwrap().block_on(async {
        let cases: [(&str, &'static [u8]); 9] = [
            ("tiny", &[b'x'; 1024]),
            ("tiny-plus", &[b'y'; 1025]),
            ("replay-limit", &[b'z'; 4096]),
            ("over-replay-limit", &[b'w'; 4097]),
            ("single-frame", &[b'a'; 16384]),
            ("over-frame", &[b'b'; 16385]),
            ("two-frames", &[b'd'; 32768]),
            ("over-two-frames", &[b'e'; 32769]),
            ("multi-frame", &[b'c'; 65536]),
        ];
        for (name, payload) in cases {
            let root = temp_root(name);
            let store = Arc::new(hj_pagecache::PageStore::new(hj_pagecache::StoreConfig {
                response_memo: true,
                standard_cc_vhosts: vec![VHOST.into()],
                store_path: Some(root.join("disk")),
                hot_mem_bytes: 1 << 20,
                ..Default::default()
            }));
            store.load_from_disk(|_| {});
            let state = build_state_full(root.clone(), vec![], vec![], Some(store.clone()), None);
            let path = format!("/disk-{name}.html");
            seed_public_entry(&state, &store, &path, payload).await;
            let memo = !cfg!(target_arch = "aarch64") || payload.len() <= 4096;
            for hit in 0..3 {
                let response = serve_file_page_as(&state, &path, Proto::Http2)
                    .await
                    .unwrap();
                assert_eq!(response.status(), http::StatusCode::OK);
                let headers = response
                    .extensions()
                    .get::<hj_core::SharedHeaders>()
                    .map_or_else(|| response.headers(), |shared| shared.0.as_ref());
                assert_eq!(headers[header::CONTENT_LENGTH], payload.len().to_string());
                let bytes = match response.into_body() {
                    Body::Stream(body) if !memo && hit > 0 && payload.len() <= 16384 => {
                        assert_eq!(
                            http_body::Body::size_hint(&body).exact(),
                            Some(payload.len() as u64)
                        );
                        body.collect().await.unwrap().to_bytes()
                    }
                    Body::File(file) if cfg!(target_arch = "aarch64") && payload.len() > 16384 => {
                        let (bytes, truncated) =
                            crate::uring::bridge::buffer_body(Body::File(file)).await;
                        assert!(!truncated);
                        bytes
                    }
                    Body::Full(bytes) if memo || (hit == 0 && payload.len() <= 16384) => bytes,
                    _ => panic!("unexpected HTTP/2 file delivery for {name}"),
                };
                assert_eq!(bytes.as_ref(), payload);
            }
            assert_eq!(
                state.metrics.fast_memo_stores.load(Relaxed),
                u64::from(memo)
            );
            assert_eq!(state.metrics.fast_memo_hits.load(Relaxed), u64::from(memo));
            assert_eq!(store.stats().hot_bytes > 0, memo || payload.len() <= 16384);
            if cfg!(target_arch = "aarch64") && payload.len() > 16384 {
                let conn = crate::uring::bridge::BridgeCtx::plain(
                    "127.0.0.1:40000".parse().unwrap(),
                    "127.0.0.1:80".parse().unwrap(),
                    Proto::Http2,
                );
                // Prime a serial connection, then exercise the same entry
                // on a multiplexed connection sharing the worker.
                for peak in [1, 1, 1, 2, 4, 5, 8, 9, 32] {
                    let mut req = identity_page_request(&path, None);
                    let mut resume = None;
                    let mut prefix = None;
                    let resp = super::fast_serve_uring_local(
                        &state,
                        LISTENER,
                        &conn,
                        &mut req,
                        false,
                        peak.into(),
                        &mut resume,
                        &mut prefix,
                    )
                    .await
                    .unwrap();
                    let body = resp.into_body();
                    match peak {
                        1 => assert!(matches!(body, Body::Full(_))),
                        2 | 4 => assert!(matches!(body, Body::Stream(_))),
                        5 | 8 if payload.len() <= 32768 => {
                            assert!(matches!(body, Body::Stream(_)));
                        }
                        _ => assert!(matches!(body, Body::File(_))),
                    }
                    let (bytes, truncated) = crate::uring::bridge::buffer_body(body).await;
                    assert!(!truncated);
                    assert_eq!(bytes.as_ref(), payload);
                }
                assert_eq!(state.metrics.fast_memo_stores.load(Relaxed), 1);
                assert_eq!(state.metrics.fast_memo_hits.load(Relaxed), 1);
            }
            assert_eq!(state.body_budget.in_flight(), 0);
            std::fs::remove_dir_all(root).unwrap();
        }
    });
}

#[test]
fn repeated_plain_file_hits_use_the_memo_only_while_the_public_snapshot_is_current() {
    let tokio = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let _region = tokio.enter();
    crate::uring::build_core_runtime().unwrap().block_on(async {
        use std::sync::atomic::Ordering;
        let root = temp_root("memo-file-page");
        let store = Arc::new(hj_pagecache::PageStore::new(hj_pagecache::StoreConfig {
            response_memo: true,
            standard_cc_vhosts: vec![VHOST.into()],
            store_path: Some(root.join("disk")),
            hot_mem_bytes: 1 << 20,
            ..Default::default()
        }));
        store.load_from_disk(|_| {});
        let state = build_state_full(root.clone(), vec![], vec![], Some(store.clone()), None);
        let hits = || state.metrics.fast_memo_hits.load(Ordering::Relaxed);
        let stored = || state.metrics.fast_memo_stores.load(Ordering::Relaxed);
        let path = "/disk-memo-page.html";
        let payload = &[b'p'; 65536];
        seed_public_entry(&state, &store, path, payload).await;

        // Pause between the lookup and the on-core file read. A variant fill can
        // revoke the lease here, even when it finds no smaller encoding. Keep the
        // old snapshot alive so the weak reference alone cannot reject the read.
        let request = identity_page_request(path, None);
        let mut pending = fast_serve_req(&state, &request).await.unwrap();
        let meta = crate::lscache::public_response_memo(&pending).unwrap();
        let snapshot = crate::lscache::page_hit_entry(&pending).unwrap();
        assert!(meta.lease.is_current() && !snapshot.variants_filled);
        assert!(fast_memo::page_body_eligible(
            &snapshot,
            &pending,
            store.config().hot_mem_bytes
        ));
        let key = hj_pagecache::PageCacheKey::public(
            crate::lscache::vhost_id_hash(VHOST),
            false,
            CANON_HOST,
            path,
            "",
        );
        store.fill_variants(
            &key,
            &snapshot.identity,
            snapshot.stored_at,
            Vec::new(),
            None,
        );
        assert!(!meta.lease.is_current());
        fast_memo::serve_plain_page(&state, true, &mut pending).await;
        assert!(matches!(pending.body(), Body::File(_)));
        let (bytes, truncated) = crate::uring::bridge::buffer_body(pending.into_body()).await;
        assert!(!truncated);
        assert_eq!(bytes.as_ref(), payload);
        assert_eq!(store.stats().hot_bytes, 0);
        assert_eq!(state.body_budget.in_flight(), 0);
        drop(snapshot);

        // The next lookup must promote the current snapshot and allow replay.
        let first = serve_file_page(&state, path).await.unwrap();
        assert_eq!(body_bytes(first.into_body()), payload[..]);
        assert!(store.stats().hot_bytes >= payload.len() as u64);
        assert_eq!((stored(), hits()), (0, 0));
        let second = serve_file_page(&state, path).await.unwrap();
        assert_eq!(body_bytes(second.into_body()), payload[..]);
        assert_eq!((stored(), hits()), (1, 0));
        let third = serve_file_page(&state, path).await.unwrap();
        assert_eq!(
            third
                .extensions()
                .get::<hj_core::SharedHeaders>()
                .unwrap()
                .0[header::CONTENT_LENGTH],
            "65536"
        );
        assert_eq!(body_bytes(third.into_body()), payload[..]);
        assert_eq!((stored(), hits()), (1, 1));
        assert_eq!(state.body_budget.in_flight(), 0);
        store.purge_all();
        assert_eq!(store.stats().hot_bytes, 0);
        let gone = serve_file_page(&state, path).await;
        assert!(!is_cache_hit(gone.as_ref()));
        assert_eq!(hits(), 1);
        seed_public_entry(&state, &store, path, b"new-version").await;
        let replacement = serve_file_page(&state, path).await.unwrap();
        let (bytes, truncated) = crate::uring::bridge::buffer_body(replacement.into_body()).await;
        assert!(!truncated);
        assert_eq!(bytes, b"new-version"[..]);
        assert_eq!(hits(), 1);
        std::fs::remove_dir_all(root).unwrap();
    });
}

#[test]
fn file_memo_keeps_large_and_opted_out_pages_on_the_normal_file_path() {
    let tokio = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let _region = tokio.enter();
    crate::uring::build_core_runtime().unwrap().block_on(async {
        use std::sync::atomic::Ordering;
        static LARGE: &[u8] = &[b'x'; 65537];
        for (name, response_memo, hot_mem_bytes, body) in [
            ("over-limit", true, 1 << 20, LARGE),
            ("no-budget", true, 0, &b"file"[..]),
            ("disabled", false, 1 << 20, &b"page"[..]),
        ] {
            let root = temp_root(name);
            let store = Arc::new(hj_pagecache::PageStore::new(hj_pagecache::StoreConfig {
                response_memo,
                hot_mem_bytes,
                standard_cc_vhosts: vec![VHOST.into()],
                store_path: Some(root.join("disk")),
                ..Default::default()
            }));
            store.load_from_disk(|_| {});
            let state = build_state_full(root.clone(), vec![], vec![], Some(store.clone()), None);
            let path = format!("/disk-memo-{name}.html");
            seed_public_entry(&state, &store, &path, body).await;
            for _ in 0..3 {
                let response = serve_file_page(&state, &path).await.unwrap();
                assert!(matches!(response.body(), Body::File(_)));
            }
            assert_eq!(state.metrics.fast_memo_stores.load(Ordering::Relaxed), 0);
            assert_eq!(store.stats().hot_bytes, 0);
            assert_eq!(state.body_budget.in_flight(), 0);
            std::fs::remove_dir_all(root).unwrap();
        }
    });
}

// ─── (#349) fast_memo under a `.htaccess`-heavy chain: the vary-set contract ───
// The production forum docroot file reads Origin (SetEnvIf → ACAO echo), the
// User-Agent (crawler class → X-Robots-Tag), Cookie (SetEnvIfNoCase) and
// `%{ENV:REDIRECT_STATUS}`, and carries scoped `Require`s and a `<FilesMatch>`
// canonical block. Every test below drives `fast_serve` on ONE thread (the
// memo is per-thread) and judges it by the :9090 counters plus byte identity.
mod fast_memo_e2e {
    use super::*;
    use std::sync::atomic::Ordering;

    const FORUM_HTACCESS: &str = r##"RewriteEngine On
<FilesMatch "\.(secret)$">
  Require all denied
</FilesMatch>
<Files "robots.txt">
  Require all granted
</Files>
Header set X-Static-Chain 1
Header unset ETag
SetEnvIf Query_String "(^|&)amp=1(&|$)" AMP_PAGE
SetEnvIf Origin "^https://(a\.test|b\.test)$" ORIGIN_ALLOWED=$0
Header set Access-Control-Allow-Origin "%{ORIGIN_ALLOWED}e" env=ORIGIN_ALLOWED
SetEnvIfNoCase Cookie xf_session_admin Cache-Control=no-cache
RewriteCond %{HTTP_USER_AGENT} (Googlebot|Bingbot)
RewriteRule .* - [E=KNOWN_CRAWLER:1]
Header set X-Robots-Tag "index, follow" env=KNOWN_CRAWLER
RewriteCond %{ENV:REDIRECT_STATUS} ^(403|5)
RewriteRule .* - [E=no-cache:1]
<FilesMatch "\.(css|js)$">
  RewriteCond %{HTTPS} !=on
  RewriteRule .* - [E=CANONICAL:http://%{HTTP_HOST}%{REQUEST_URI},NE]
  Header set Link "<%{CANONICAL}e>; rel=\"canonical\""
</FilesMatch>
RewriteCond %{REQUEST_FILENAME} -f
RewriteRule ^.*$ - [NC,L]
RewriteRule ^.*$ index.php [NC,L]
"##;

    fn setup(tag: &str, htaccess: &str) -> (PathBuf, Arc<ServerState>) {
        let doc_root = temp_root(tag);
        std::fs::write(doc_root.join("a.css"), "body{margin:0}\n").unwrap();
        std::fs::write(doc_root.join("robots.txt"), "User-agent: *\n").unwrap();
        std::fs::write(doc_root.join("x.secret"), "hidden\n").unwrap();
        std::fs::write(doc_root.join(".htaccess"), htaccess).unwrap();
        let state = build_state_htaccess(doc_root.clone());
        (doc_root, state)
    }

    fn req(path: &str, headers: &[(&str, &str)]) -> Request {
        let mut b = http::Request::builder()
            .method("GET")
            .uri(path)
            .header(header::HOST, CANON_HOST);
        for (k, v) in headers {
            b = b.header(*k, *v);
        }
        b.body(hj_core::empty_incoming()).unwrap()
    }

    fn stores(state: &ServerState) -> u64 {
        state.metrics.fast_memo_stores.load(Ordering::Relaxed)
    }
    fn hits(state: &ServerState) -> u64 {
        state.metrics.fast_memo_hits.load(Ordering::Relaxed)
    }
    fn ineligible(state: &ServerState) -> u64 {
        state.metrics.fast_memo_ineligible.load(Ordering::Relaxed)
    }

    fn hdr<'a>(r: &'a Response, name: &str) -> Option<&'a str> {
        r.headers().get(name).and_then(|v| v.to_str().ok())
    }

    async fn serve(state: &Arc<ServerState>, r: Request) -> Response {
        fast_serve_req(state, &r)
            .await
            .expect("static GET must be served on-core, not bridged")
    }

    fn borrowed_generation(state: &mut Arc<ServerState>) {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0xb000_0000);
        Arc::get_mut(state).unwrap().generation = NEXT.fetch_add(1, Ordering::Relaxed);
    }

    fn borrowed_h2(
        state: &Arc<ServerState>,
        request: &Request,
        tls: bool,
    ) -> Option<(Arc<http::HeaderMap>, bytes::Bytes)> {
        let mut out = None;
        super::super::probe_borrowed_h2_memo(
            state,
            LISTENER,
            Ipv4Addr::LOCALHOST.into(),
            tls,
            false,
            false,
            Proto::Http2,
            None,
            0,
            request.method(),
            request.uri(),
            request.headers(),
            None,
            &mut |headers, body, _, _| {
                out = Some((Arc::clone(headers), body.clone()));
                false
            },
        );
        out
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn split_encoding_preferences_never_alias_a_single_field_replay() {
        for single_first in [false, true] {
            let (root, mut state) = setup("memo-split-codings", "");
            borrowed_generation(&mut state);
            let css = std::fs::read(root.join("a.css")).unwrap();
            let gzip =
                hj_compress::encode_bytes(hj_compress::Encoding::Gzip, &css, &Default::default())
                    .unwrap();
            std::fs::write(root.join("a.css.gz"), gzip).unwrap();
            let single = || req("/a.css", &[("accept-encoding", "identity")]);
            let split = || {
                req(
                    "/a.css",
                    &[("accept-encoding", "identity"), ("accept-encoding", "gzip")],
                )
            };
            if single_first {
                let first = serve(&state, single()).await;
                assert_eq!(hdr(&first, "content-encoding"), None);
            }
            let count = stores(&state);
            let initial = serve(&state, split()).await;
            assert_eq!(stores(&state), count + 1);
            let prior_hits = hits(&state);
            let replay = serve(&state, split()).await;
            assert_eq!(hits(&state), prior_hits + 1);
            assert!(borrowed_h2(&state, &split(), false).is_none());
            let full = run(&state, split()).await;
            assert_eq!(hdr(&full, "content-encoding"), Some("gzip"));
            let etag = full.headers()[header::ETAG].clone();
            let compressed = body_bytes(full.into_body());
            let metrics = crate::metrics::render(&state);
            for path in ["replay", "on_core", "dispatch"] {
                let line =
                    format!(r#"httpjet_split_accept_encoding_total{{proto="h1",path="{path}"}} 1"#);
                assert!(
                    metrics.lines().any(|s| s == line),
                    "missing counter: {line}"
                );
            }
            for response in [initial, replay] {
                assert_eq!(hdr(&response, "content-encoding"), Some("gzip"));
                assert_eq!(response.headers()[header::ETAG], etag);
                assert_eq!(body_bytes(response.into_body()), compressed);
            }
            assert_eq!(
                hj_compress::decode_bytes(hj_compress::Encoding::Gzip, &compressed).unwrap(),
                css
            );
            let plain = serve(&state, single()).await;
            assert_eq!(hdr(&plain, "content-encoding"), None);
            assert_ne!(plain.headers()[header::ETAG], etag);
            for proto in [Proto::Http1, Proto::Http2, Proto::Http3] {
                let request = split();
                let fast = fast_serve(
                    &state,
                    LISTENER,
                    Ipv4Addr::LOCALHOST.into(),
                    SocketAddr::from(([127, 0, 0, 1], 80)),
                    40000,
                    false,
                    false,
                    false,
                    proto,
                    None,
                    &request,
                )
                .await;
                let fast = fast.expect("eligible split-field static request");
                assert_eq!(fast.headers()[header::ETAG], etag);
                assert_eq!(body_bytes(fast.into_body()), compressed);
                let full = handle(
                    state.clone(),
                    LISTENER,
                    Ipv4Addr::LOCALHOST.into(),
                    SocketAddr::from(([127, 0, 0, 1], 80)),
                    40000,
                    false,
                    false,
                    false,
                    None,
                    proto,
                    None,
                    request,
                )
                .await;
                assert_eq!(full.headers()[header::ETAG], etag);
                assert_eq!(hdr(&full, "content-encoding"), Some("gzip"));
                assert_eq!(body_bytes(full.into_body()), compressed);
            }
            assert_eq!(&body_bytes(plain.into_body())[..], b"body{margin:0}\n");
            let mut conditional = split();
            conditional
                .headers_mut()
                .insert(header::IF_NONE_MATCH, etag);
            assert!(fast_serve_req(&state, &conditional).await.is_none());
            assert_eq!(
                run(&state, conditional).await.status(),
                http::StatusCode::NOT_MODIFIED
            );
            let mut wildcard = req(
                "/robots.txt",
                &[("accept-encoding", "*"), ("accept-encoding", "gzip;q=0")],
            );
            std::fs::write(root.join("large.txt"), b"plain".repeat(201)).unwrap();
            *wildcard.uri_mut() = "/large.txt".parse().unwrap();
            let direct = serve(
                &state,
                req(
                    "/large.txt",
                    &[("accept-encoding", "*"), ("accept-encoding", "gzip;q=0")],
                ),
            )
            .await;
            assert_eq!(hdr(&direct, "content-encoding"), None);
            let response = run(&state, wildcard).await;
            assert_eq!(hdr(&response, "content-encoding"), None);
            std::fs::remove_dir_all(root).unwrap();
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn split_encoding_replay_respects_field_boundaries_and_fallbacks() {
        use http::{HeaderValue, Method};

        let (root, mut state) = setup("memo-split-boundaries", "");
        borrowed_generation(&mut state);
        let list = |a, b| req("/a.css", &[("accept-encoding", a), ("accept-encoding", b)]);
        for request in [
            list("gzip, identity", "br"),
            list("gzip", "identity, br"),
            list("identity, br", "gzip"),
            req("/a.css", &[("accept-encoding", "gzip, identity, br")]),
        ] {
            let count = hits(&state);
            assert!(fast_serve_req(&state, &request).await.is_some());
            assert_eq!(
                hits(&state),
                count,
                "different physical fields must not alias"
            );
            assert!(fast_serve_req(&state, &request).await.is_some());
            assert_eq!(hits(&state), count + 1);
        }

        for (name, value) in [
            ("range", "bytes=0-3"),
            ("cookie", "theme=dark"),
            ("cache-control", "no-cache"),
            ("pragma", "no-cache"),
            ("if-modified-since", "Sun, 06 Nov 1994 08:49:37 GMT"),
            ("content-length", "0"),
            ("authorization", "Basic test"),
        ] {
            let mut request = list("gzip", "identity, br");
            request
                .headers_mut()
                .insert(name, HeaderValue::from_static(value));
            assert!(fast_serve_req(&state, &request).await.is_none(), "{name}");
        }
        let mut head = list("gzip", "identity, br");
        *head.method_mut() = Method::HEAD;
        assert!(fast_serve_req(&state, &head).await.is_none());
        let mut invalid = list("gzip", "identity");
        invalid.headers_mut().append(
            header::ACCEPT_ENCODING,
            HeaderValue::from_bytes(b"\xff").unwrap(),
        );
        assert!(fast_serve_req(&state, &invalid).await.is_none());
        let long = "a".repeat(8192);
        assert!(fast_serve_req(&state, &list("gzip", &long)).await.is_none());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn split_encoding_rewritten_or_modified_requests_use_full_dispatch() {
        for rules in [
            "RewriteEngine On\nRewriteRule ^a\\.css$ robots.txt [L]\n",
            "RequestHeader set Accept-Encoding identity\n",
        ] {
            let (root, state) = setup("split-rewrite", rules);
            let request = req(
                "/a.css",
                &[("accept-encoding", "gzip"), ("accept-encoding", "identity")],
            );
            assert!(fast_serve_req(&state, &request).await.is_none(), "{rules}");
            std::fs::remove_dir_all(root).unwrap();
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn ordered_directory_index_changes_after_both_memos_expire() {
        let (root, mut state) = setup(
            "directory-priority",
            "DirectoryIndex preferred.txt fallback.txt\n",
        );
        borrowed_generation(&mut state);
        std::fs::create_dir(root.join("dir")).unwrap();
        std::fs::write(root.join("dir/fallback.txt"), b"old").unwrap();
        let get_dir = || req("/dir/", &[]);
        let dispatch = |request: Request| async {
            if let Some(resp) = fast_serve_req(&state, &request).await {
                resp
            } else {
                run(&state, request).await
            }
        };
        let fallback = dispatch(get_dir()).await;
        let etag = fallback.headers()[header::ETAG].clone();
        assert_eq!(&body_bytes(fallback.into_body())[..], b"old");
        std::fs::write(root.join("dir/preferred.txt"), b"preferred").unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
        for _ in 0..2 {
            let preferred = dispatch(get_dir()).await;
            assert_ne!(preferred.headers()[header::ETAG], etag);
            assert_eq!(&body_bytes(preferred.into_body())[..], b"preferred");
        }
        let head = run(&state, head_req("/dir/", &[])).await;
        assert_eq!(head.headers()[header::CONTENT_LENGTH], "9");
        std::fs::remove_dir_all(root).unwrap();
    }

    /// Store the answer to `warm` and return what `probe` finds. The memo keeps an answer for
    /// one second. A busy machine can use that up between two steps, and then a miss says
    /// nothing, so store it again.
    async fn hit_while_fresh<T>(
        state: &Arc<ServerState>,
        warm: impl Fn() -> Request,
        probe: impl Fn() -> Option<T>,
    ) -> T {
        loop {
            let stored = std::time::Instant::now();
            let _ = serve(state, warm()).await;
            if let Some(hit) = probe() {
                return hit;
            }
            assert!(
                stored.elapsed() >= std::time::Duration::from_secs(1),
                "a fresh answer was not served"
            );
        }
    }

    #[tokio::test]
    async fn borrowed_h2_memo_obeys_scope_vary_and_request_guards() {
        let (root, mut state) = setup(
            "borrowed-h2-guards",
            "SetEnvIf Origin \"^https://(a\\.test|b\\.test)$\" ORIGIN_ALLOWED=$0\nHeader set Access-Control-Allow-Origin \"%{ORIGIN_ALLOWED}e\" env=ORIGIN_ALLOWED\n",
        );
        borrowed_generation(&mut state);
        std::fs::write(root.join("borrowed.txt"), b"borrowed payload").unwrap();
        let plain = || req("/borrowed.txt", &[("origin", "https://a.test")]);
        assert!(
            borrowed_h2(&state, &plain(), false).is_none(),
            "cold lookup grants nothing"
        );
        let before = hits(&state);
        let hit = hit_while_fresh(&state, plain, || borrowed_h2(&state, &plain(), false)).await;
        assert_eq!(&hit.1[..], b"borrowed payload");
        assert_eq!(hit.0[header::ACCESS_CONTROL_ALLOW_ORIGIN], "https://a.test");
        assert!(hit.0.contains_key(header::DATE));
        assert_eq!(hits(&state), before + 1);
        for headers in [
            vec![("cookie", "")],
            vec![("authorization", "Basic x")],
            vec![("proxy-authorization", "Basic x")],
            vec![("range", "bytes=0-1")],
            vec![("if-none-match", "*")],
            vec![("if-match", "missing")],
            vec![("if-modified-since", "Mon, 01 Jan 2024 00:00:00 GMT")],
            vec![("if-unmodified-since", "Mon, 01 Jan 2024 00:00:00 GMT")],
            vec![("if-range", "missing")],
            vec![("accept-encoding", "gzip")],
            vec![("content-length", "0")],
        ] {
            assert!(
                borrowed_h2(
                    &state,
                    &req(
                        "/borrowed.txt",
                        &[vec![("origin", "https://a.test")], headers.clone()].concat()
                    ),
                    false
                )
                .is_none(),
                "{headers:?}"
            );
        }
        assert!(
            borrowed_h2(
                &state,
                &req("/borrowed.txt", &[("origin", "https://b.test")]),
                false
            )
            .is_none()
        );
        for path in ["/different.txt", "/borrowed.txt?q=1"] {
            assert!(
                borrowed_h2(&state, &req(path, &[("origin", "https://a.test")]), false).is_none()
            );
        }
        let mut changed = req("/borrowed.txt", &[("origin", "https://a.test")]);
        changed
            .headers_mut()
            .insert(header::HOST, http::HeaderValue::from_static("other.test"));
        assert!(borrowed_h2(&state, &changed, false).is_none());
        let mut head = req("/borrowed.txt", &[("origin", "https://a.test")]);
        *head.method_mut() = http::Method::HEAD;
        assert!(borrowed_h2(&state, &head, false).is_none());
        assert_eq!(
            hits(&state),
            before + 1,
            "declines must not count as served hits"
        );
        // Native static memo replay remains valid with CC/Pragma; page memo
        // replay is the narrower case tested separately below.
        let reload = req(
            "/borrowed.txt",
            &[
                ("origin", "https://a.test"),
                ("cache-control", "no-cache"),
                ("pragma", "no-cache"),
            ],
        );
        hit_while_fresh(&state, plain, || borrowed_h2(&state, &reload, false)).await;
        let (id_root, mut request_ids) = setup("borrowed-h2-request-id", "");
        Arc::get_mut(&mut request_ids).unwrap().generation = state.generation;
        hit_while_fresh(&state, plain, || borrowed_h2(&request_ids, &plain(), false)).await;
        Arc::get_mut(&mut request_ids).unwrap().request_id_header = true;
        let _ = serve(&state, plain()).await;
        assert!(borrowed_h2(&request_ids, &plain(), false).is_none());
        std::fs::remove_dir_all(root).unwrap();
        std::fs::remove_dir_all(id_root).unwrap();
    }

    #[tokio::test]
    async fn borrowed_h2_memo_keeps_page_purge_generation_and_waf_gates() {
        let root = temp_root("borrowed-h2-page");
        std::fs::write(root.join("cached.php"), b"<?php echo 'dynamic';").unwrap();
        let mut cfg = hj_pagecache::StoreConfig::default();
        cfg.response_memo = true;
        cfg.standard_cc_vhosts.push(VHOST.into());
        let store = Arc::new(hj_pagecache::PageStore::new(cfg));
        let mut state = build_state_full(
            root.clone(),
            Vec::new(),
            Vec::new(),
            Some(store.clone()),
            None,
        );
        borrowed_generation(&mut state);
        seed_public_entry(&state, &store, "/cached.php", b"public render").await;
        let request = req("/cached.php", &[]);
        // The memo keeps a page on its second recent hit.
        assert!(fast_serve_req(&state, &request).await.is_some());
        assert!(fast_serve_req(&state, &request).await.is_some());
        assert_eq!(
            &borrowed_h2(&state, &request, false).unwrap().1[..],
            b"public render"
        );
        assert!(
            borrowed_h2(
                &state,
                &req("/cached.php", &[("cache-control", "no-cache")]),
                false
            )
            .is_none()
        );
        let next_root = temp_root("borrowed-h2-next-generation");
        let mut next = build_state_full(
            next_root.clone(),
            Vec::new(),
            Vec::new(),
            Some(store.clone()),
            None,
        );
        Arc::get_mut(&mut next).unwrap().generation = state.generation;
        assert!(
            borrowed_h2(&next, &request, false).is_some(),
            "positive control has the same page store, enabled response memo and generation"
        );
        borrowed_generation(&mut next);
        assert_ne!(next.generation, state.generation);
        assert!(
            borrowed_h2(&next, &request, false).is_none(),
            "old generation cannot replay"
        );
        let waf_root = temp_root("borrowed-h2-waf");
        let mut waf = build_state_full(
            waf_root.clone(),
            Vec::new(),
            Vec::new(),
            Some(store.clone()),
            None,
        );
        Arc::get_mut(&mut waf).unwrap().generation = state.generation;
        assert!(
            borrowed_h2(&waf, &request, false).is_some(),
            "control has the same eligible page memo"
        );
        Arc::get_mut(&mut waf).unwrap().waf = Some(Arc::new(
            crate::waf::Sidecar::new(
                SocketAddr::from(([127, 0, 0, 1], 9)),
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
        assert!(
            borrowed_h2(&waf, &request, false).is_none(),
            "even a same-generation memo cannot bypass WAF"
        );
        store.purge_all();
        assert!(
            borrowed_h2(&state, &request, false).is_none(),
            "purged page must fall back"
        );
        std::fs::remove_dir_all(root).unwrap();
        std::fs::remove_dir_all(next_root).unwrap();
        std::fs::remove_dir_all(waf_root).unwrap();
    }

    #[tokio::test]
    async fn borrowed_h2_memo_rechecks_forwarded_acl_and_throttle() {
        let (root, mut state) = forwarded_deny_state("borrowed-h2-forwarded-acl");
        borrowed_generation(&mut state);
        let warm = get(CANON_HOST, "/page.html", None);
        assert!(fast_serve_tls(&state, &warm).await.is_some());
        let before = hits(&state);
        let denied = get_with(
            CANON_HOST,
            "/page.html",
            &[("CF-Connecting-IP", "203.0.113.9")],
        );
        assert!(borrowed_h2(&state, &denied, true).is_none());
        assert_eq!(
            hits(&state),
            before,
            "ACL refusal is never an admitted serve"
        );
        assert!(borrowed_h2(&state, &warm, true).is_some());
        let tuning = Tuning {
            per_ip_rate: 1,
            per_ip_rate_window: std::time::Duration::from_secs(60),
            ..Tuning::default()
        };
        Arc::get_mut(&mut state).unwrap().client_throttle =
            Arc::new(hj_acl::ClientThrottle::from_tuning(&tuning));
        assert!(borrowed_h2(&state, &warm, true).is_some());
        assert!(
            borrowed_h2(&state, &warm, true).is_none(),
            "rate checks remain live"
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    /// A raw replay that cannot be served is answered, and charged, by the normal path.
    #[tokio::test]
    async fn an_evicted_h3_replay_is_charged_to_the_client_once() {
        let (root, mut state) = setup("raw-h3-evicted", "");
        borrowed_generation(&mut state);
        let tuning = Tuning {
            per_ip_rate: 4,
            per_ip_rate_window: std::time::Duration::from_secs(60),
            ..Tuning::default()
        };
        Arc::get_mut(&mut state).unwrap().client_throttle =
            Arc::new(hj_acl::ClientThrottle::from_tuning(&tuning));
        let peer = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let request = req("/a.css", &[]);
        let raw = b"raw field section";
        let charged = || state.client_throttle.allowed_total();
        let serve = || {
            fast_serve(
                &state,
                LISTENER,
                peer,
                SocketAddr::from(([127, 0, 0, 1], 443)),
                40000,
                true,
                false,
                false,
                Proto::Http3,
                None,
                &request,
            )
        };
        let replay = || {
            super::super::probe_borrowed_h3_raw_memo(
                &state,
                LISTENER,
                peer,
                false,
                false,
                raw,
                std::time::Instant::now(),
                &mut |_, _, _| 200,
            )
        };
        assert!(serve().await.is_some());
        let (hit, _) = super::super::probe_borrowed_h3_memo(
            &state,
            LISTENER,
            peer,
            true,
            false,
            false,
            None,
            request.method(),
            request.uri(),
            request.headers(),
            Some(raw),
            None,
        );
        drop(hit.expect("the memo entry seeds the raw replay"));
        assert_eq!(charged(), 2);
        assert!(replay());
        assert_eq!(charged(), 3);

        super::super::fast_memo::reclaim_idle(
            std::time::Instant::now() + std::time::Duration::from_secs(3600),
        );
        assert!(!replay(), "the body went with the memo entry");
        assert_eq!(charged(), 3, "the normal path charges this request");
        assert!(serve().await.is_some());
        assert_eq!(charged(), 4);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn borrowed_h2_memo_rechecks_configured_geo_denial_with_positive_controls() {
        let (root, mut state) = forwarded_deny_state("borrowed-h2-geo");
        borrowed_generation(&mut state);
        let request = get_with(CANON_HOST, "/page.html", &[("CF-Connecting-IP", "8.8.8.8")]);
        assert!(fast_serve_tls(&state, &request).await.is_some());
        assert!(
            borrowed_h2(&state, &request, true).is_some(),
            "same memo and forwarded client are initially allowed"
        );
        let source = hj_geo::CidrList::parse("country US 8.8.8.0/24\n").unwrap();
        let rules = hj_acl::GeoRules::resolve(&source, &[], &["US".to_owned()], &[], &[]).unwrap();
        Arc::get_mut(&mut state).unwrap().geo = Arc::new(rules);
        let before = hits(&state);
        assert!(
            borrowed_h2(&state, &request, true).is_none(),
            "live configured Geo denial must override a matching memo"
        );
        assert_eq!(hits(&state), before);
        let allowed = get_with(CANON_HOST, "/page.html", &[("CF-Connecting-IP", "1.1.1.1")]);
        assert!(
            borrowed_h2(&state, &allowed, true).is_some(),
            "another allowed client still consumes the same memo"
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn borrowed_h2_memo_rechecks_plaintext_mtls_gate_with_positive_controls() {
        let (root, mut state) = setup("borrowed-h2-mtls", "");
        borrowed_generation(&mut state);
        std::fs::write(root.join("mtls.txt"), b"public before gate").unwrap();
        let request = req("/mtls.txt", &[]);
        let peer: IpAddr = "8.8.8.8".parse().unwrap();
        assert!(
            super::super::fast_serve(
                &state,
                LISTENER,
                peer,
                SocketAddr::from(([127, 0, 0, 1], 80)),
                40000,
                false,
                false,
                false,
                Proto::Http2,
                None,
                &request,
            )
            .await
            .is_some()
        );
        let probe = |state: &Arc<ServerState>| {
            super::super::probe_borrowed_h2_memo(
                state,
                LISTENER,
                peer,
                false,
                false,
                false,
                Proto::Http2,
                None,
                0,
                request.method(),
                request.uri(),
                request.headers(),
                None,
                &mut |_, _, _, _| false,
            ) == super::super::BorrowedMemoOutcome::Hit
        };
        assert!(
            probe(&state),
            "plaintext external peer initially matches the admitted memo"
        );
        Arc::get_mut(&mut state)
            .unwrap()
            .mtls_required_vhosts
            .insert(VHOST.to_owned());
        let before = hits(&state);
        assert!(
            !probe(&state),
            "mTLS redirect policy must precede cached bytes on plaintext"
        );
        assert_eq!(hits(&state), before);
        Arc::get_mut(&mut state)
            .unwrap()
            .mtls_required_vhosts
            .remove(VHOST);
        assert!(
            probe(&state),
            "removing only the live gate restores the same hit"
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    /// Full-pipeline dispatch for auth tests: auth-protected trees decline the
    /// on-core path by design, so the 401/200 verdict comes from dispatch().
    async fn dispatch_get(
        state: &Arc<ServerState>,
        path: &str,
        headers: &[(&str, &str)],
    ) -> Response {
        use std::net::{IpAddr, Ipv4Addr, SocketAddr};
        let r = req(path, headers);
        let req_host = CANON_HOST.to_string();
        let resolved = state.router.resolve(LISTENER, Some(CANON_HOST)).unwrap();
        let loopback = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let mut ctx = hj_core::ReqCtx {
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
            redirect_guard: None,
            request_time: std::time::SystemTime::UNIX_EPOCH,
            request_id: Default::default(),
            tls: None,
        };
        crate::pipeline::dispatch(state, false, req_host, &mut ctx, r, &mut None).await
    }

    // (Tier 1.3) Basic auth end-to-end through dispatch: challenge, wrong-password
    // rejection, and the served file on valid credentials.
    #[tokio::test]
    async fn basic_auth_challenges_then_accepts_valid_credentials() {
        // htpasswd -s user:password
        let ht = "AuthType Basic\n\
                 AuthName \"Restricted\"\n\
                 AuthUserFile htpasswd\n\
                 Require valid-user\n";
        let (root, state) = setup("auth_basic", ht);
        std::fs::write(
            root.join("htpasswd"),
            "user:{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g=\n",
        )
        .unwrap();

        // No credentials → 401 with the Basic challenge.
        let resp = dispatch_get(&state, "/x.secret", &[]).await;
        assert_eq!(resp.status(), 401);
        assert_eq!(
            hdr(&resp, "www-authenticate"),
            Some("Basic realm=\"Restricted\"")
        );

        // Wrong password → still 401.
        let bad = dispatch_get(
            &state,
            "/x.secret",
            &[("authorization", "Basic dXNlcjpwYXNz")],
        )
        .await;
        assert_eq!(bad.status(), 401);

        // Correct credentials (user:password) → the file is served.
        let ok = dispatch_get(
            &state,
            "/x.secret",
            &[("authorization", "Basic dXNlcjpwYXNzd29yZA==")],
        )
        .await;
        assert_eq!(ok.status(), 200);
        assert_eq!(&body_bytes(ok.into_body())[..], b"hidden\n");
        let _ = std::fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn stores_then_replays_byte_identically_under_the_forum_chain() {
        let (root, state) = setup("memo_basic", FORUM_HTACCESS);
        let ua = ("user-agent", "Mozilla/5.0 Chrome/120");
        let first = serve(&state, req("/a.css", &[ua])).await;
        assert_eq!((stores(&state), hits(&state)), (1, 0), "first sight stores");
        assert_eq!(hdr(&first, "x-static-chain"), Some("1"));
        assert_eq!(
            hdr(&first, "link"),
            Some("<http://canon.test/a.css>; rel=\"canonical\""),
            "the FilesMatch canonical block ran for the store"
        );
        assert!(hdr(&first, "x-robots-tag").is_none());
        assert!(hdr(&first, "access-control-allow-origin").is_none());

        let second = serve(&state, req("/a.css", &[ua])).await;
        assert_eq!((stores(&state), hits(&state)), (1, 1), "repeat key replays");
        assert_eq!(second.status(), first.status());
        // fast_serve's caller stamps Date on the original; a replay carries its own.
        let mut first_headers = first.headers().clone();
        first_headers.remove(http::header::DATE);
        let mut second_headers = second.headers().clone();
        assert_eq!(
            second_headers.remove(http::header::DATE),
            Some(hj_core::http_date_now()),
            "a replay carries a fresh Date"
        );
        assert_eq!(
            second_headers, first_headers,
            "replayed headers are identical"
        );
        let (a, b) = (
            body_bytes(first.into_body()),
            body_bytes(second.into_body()),
        );
        assert_eq!(a, b);
        assert_eq!(&a[..], b"body{margin:0}\n");
        assert_eq!(ineligible(&state), 0);
        let _ = std::fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn varies_on_origin_exactly_like_the_setenvif_echo() {
        let (root, state) = setup("memo_origin", FORUM_HTACCESS);
        let none = serve(&state, req("/a.css", &[])).await;
        assert!(hdr(&none, "access-control-allow-origin").is_none());
        let a = serve(&state, req("/a.css", &[("origin", "https://a.test")])).await;
        assert_eq!(
            hdr(&a, "access-control-allow-origin"),
            Some("https://a.test")
        );
        let evil = serve(&state, req("/a.css", &[("origin", "https://evil.test")])).await;
        assert!(hdr(&evil, "access-control-allow-origin").is_none());
        assert_eq!(
            (stores(&state), hits(&state)),
            (3, 0),
            "three distinct vary values"
        );

        // Replays land on their OWN variant — never a sibling's ACAO.
        let a2 = serve(&state, req("/a.css", &[("origin", "https://a.test")])).await;
        assert_eq!(
            hdr(&a2, "access-control-allow-origin"),
            Some("https://a.test")
        );
        let none2 = serve(&state, req("/a.css", &[])).await;
        assert!(hdr(&none2, "access-control-allow-origin").is_none());
        let b = serve(&state, req("/a.css", &[("origin", "https://b.test")])).await;
        assert_eq!(
            hdr(&b, "access-control-allow-origin"),
            Some("https://b.test")
        );
        assert_eq!((stores(&state), hits(&state)), (4, 2));
        let _ = std::fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn keys_the_user_agent_by_crawler_class_not_string() {
        let (root, state) = setup("memo_ua", FORUM_HTACCESS);
        // Classification is the deploy-time `--rewrite-ua-classify` tuning
        // (ON in prod); without it the memo varies on the raw UA (still correct).
        let mut tuned = build_state_htaccess(root.clone());
        Arc::get_mut(&mut tuned).unwrap().rewrite_ua_classify = true;
        drop(state);
        let state = tuned;
        let bot = serve(&state, req("/a.css", &[("user-agent", "Googlebot/2.1")])).await;
        assert_eq!(hdr(&bot, "x-robots-tag"), Some("index, follow"));
        let chrome = serve(&state, req("/a.css", &[("user-agent", "Chrome/120")])).await;
        assert!(hdr(&chrome, "x-robots-tag").is_none());
        assert_eq!((stores(&state), hits(&state)), (2, 0));

        let bing = serve(&state, req("/a.css", &[("user-agent", "Bingbot/2.0")])).await;
        assert_eq!(hdr(&bing, "x-robots-tag"), Some("index, follow"));
        let firefox = serve(&state, req("/a.css", &[("user-agent", "Firefox/130")])).await;
        assert!(hdr(&firefox, "x-robots-tag").is_none());
        assert_eq!(
            (stores(&state), hits(&state)),
            (2, 2),
            "a new UA string in a known class replays that class's entry"
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn cookied_requests_never_store_or_replay() {
        let (root, state) = setup("memo_cookie", FORUM_HTACCESS);
        let c = ("cookie", "xf_session_admin=1");
        let _ = serve(&state, req("/a.css", &[c])).await;
        let _ = serve(&state, req("/a.css", &[c])).await;
        assert_eq!(
            (stores(&state), hits(&state), ineligible(&state)),
            (0, 0, 0)
        );
        // And a cookieless entry is never handed to a cookied request.
        let _ = serve(&state, req("/a.css", &[])).await;
        let _ = serve(&state, req("/a.css", &[c])).await;
        assert_eq!((stores(&state), hits(&state)), (1, 0));
        let _ = std::fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn address_dependent_chains_never_store_and_are_counted() {
        for (tag, extra) in [
            ("memo_remote_addr", "SetEnvIf Remote_Addr ^127\\. LOCAL=1\n"),
            (
                "memo_deny_net",
                "Order allow,deny\nAllow from 10.0.0.0/8\nAllow from 127.0.0.1\n",
            ),
            (
                "memo_cookie_cond",
                "RewriteCond %{HTTP_COOKIE} xf_user\nRewriteRule .* - [E=X:1]\n",
            ),
        ] {
            let (root, state) = setup(tag, &format!("{FORUM_HTACCESS}{extra}"));
            let _ = serve(&state, req("/a.css", &[])).await;
            let _ = serve(&state, req("/a.css", &[])).await;
            assert_eq!(
                (stores(&state), hits(&state), ineligible(&state)),
                (0, 0, 2),
                "{tag}"
            );
            let _ = std::fs::remove_dir_all(root);
        }
    }

    #[tokio::test]
    async fn conditional_request_headers_bypass_the_memo() {
        let (root, state) = setup("memo_conditional", FORUM_HTACCESS);
        let _ = serve(&state, req("/a.css", &[])).await;
        assert_eq!(stores(&state), 1);
        // 412-class preconditions bridge (the static handler's verdict, not a
        // replayed 200) …
        for h in [
            ("if-match", "\"nope\""),
            ("if-unmodified-since", "Thu, 01 Jan 1970 00:00:00 GMT"),
        ] {
            assert!(
                fast_serve_req(&state, &req("/a.css", &[h])).await.is_none(),
                "{h:?} must not be answered from the memo"
            );
        }
        // … and a served-but-conditional request neither hits nor stores.
        let r = serve(&state, req("/a.css", &[("if-range", "\"nope\"")])).await;
        assert_eq!(r.status(), 200);
        assert_eq!((stores(&state), hits(&state)), (1, 0));
        let _ = std::fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn scoped_deny_and_canonical_link_follow_the_path() {
        let (root, state) = setup("memo_scopes", FORUM_HTACCESS);
        assert!(
            fast_serve_req(&state, &req("/x.secret", &[]))
                .await
                .is_none()
        );
        assert!(
            fast_serve_req(&state, &req("/x.secret", &[]))
                .await
                .is_none()
        );
        assert_eq!(
            (stores(&state), hits(&state)),
            (0, 0),
            "a denied path never memoizes"
        );
        let robots = serve(&state, req("/robots.txt", &[])).await;
        assert!(
            hdr(&robots, "link").is_none(),
            "canonical Link is FilesMatch-scoped"
        );
        let robots2 = serve(&state, req("/robots.txt", &[])).await;
        assert!(hdr(&robots2, "link").is_none());
        assert_eq!((stores(&state), hits(&state)), (1, 1));
        let _ = std::fs::remove_dir_all(root);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fast_serve_bridges_nonempty_and_unknown_request_bodies_before_memo_or_static() {
    use http_body_util::BodyExt;

    let doc_root = temp_root("fast-body-bridge");
    std::fs::write(doc_root.join("hello.txt"), b"hello\n").unwrap();
    let state = build_state(doc_root.clone());

    let nonempty = get_with_body("/hello.txt", b"x");
    assert!(fast_serve_req(&state, &nonempty).await.is_none());

    let unknown = http::Request::builder()
        .method("GET")
        .uri("/hello.txt")
        .header(header::HOST, CANON_HOST)
        .body(
            ScriptedBody {
                frames: vec![Ok(http_body::Frame::data(bytes::Bytes::from_static(b"x")))].into(),
            }
            .boxed(),
        )
        .unwrap();
    assert!(fast_serve_req(&state, &unknown).await.is_none());

    assert!(
        fast_serve_get(&state, "/hello.txt").await.is_some(),
        "an actually empty request remains eligible"
    );
    std::fs::remove_dir_all(doc_root).ok();
}

/// On-core memo hits and page-cache hits carry the context egress rate like every other
/// serve funnel.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fast_path_memo_and_cache_hits_keep_the_bandwidth_stamp() {
    let root = temp_root("bw-fast-hits");
    std::fs::create_dir_all(root.join("dl")).unwrap();
    std::fs::write(root.join("dl/big.txt"), vec![b'x'; 4096]).unwrap();
    let mut throttled = plain_context(ContextKind::Static, "/dl");
    throttled.bandwidth_limit = 250_000;
    let rate = |r: &Option<Response>| {
        r.as_ref()
            .and_then(|r| r.extensions().get::<super::PerConnBandwidth>().map(|b| b.0))
    };
    let state = build_state_with(root.clone(), vec![throttled.clone()], Vec::new());
    for i in 0..3 {
        let resp = fast_serve_get(&state, "/dl/big.txt").await;
        assert!(resp.is_some(), "iteration {i} served on-core");
        assert_eq!(rate(&resp), Some(250_000), "iteration {i}");
    }
    assert!(
        state
            .metrics
            .fast_memo_hits
            .load(std::sync::atomic::Ordering::Relaxed)
            > 0,
        "static response must be replayed from the memo"
    );
    let mut cfg = hj_pagecache::StoreConfig::default();
    cfg.standard_cc_vhosts.push(VHOST.into());
    let store = Arc::new(hj_pagecache::PageStore::new(cfg));
    let state = build_state_full(
        root.clone(),
        vec![throttled],
        Vec::new(),
        Some(store.clone()),
        None,
    );
    seed_public_entry(&state, &store, "/dl/page", b"<h1>cached</h1>").await;
    let fast = fast_serve_get(&state, "/dl/page").await;
    assert!(is_cache_hit(fast.as_ref()));
    assert_eq!(rate(&fast), Some(250_000));
    std::fs::remove_dir_all(root).ok();
}

/// A target chain that denies by client IP is not a pure function of the memo
/// key: a response served to one client must not be replayed to a denied one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fast_memo_never_replays_a_target_chain_ip_deny() {
    let root = temp_root("fast-target-ip-deny");
    std::fs::create_dir(root.join("restricted")).unwrap();
    std::fs::create_dir(root.join("pub")).unwrap();
    std::fs::write(root.join("restricted/file.txt"), b"restricted bytes").unwrap();
    std::fs::write(
        root.join("restricted/.htaccess"),
        "Order Allow,Deny\nAllow from all\nDeny from 203.0.113.7\n",
    )
    .unwrap();
    std::os::unix::fs::symlink(root.join("restricted/file.txt"), root.join("pub/file.txt"))
        .unwrap();
    std::fs::write(root.join(".htaccess"), "# root\n").unwrap();
    let state = build_state_htaccess(root.clone());
    let req = get(CANON_HOST, "/pub/file.txt", None);
    for _ in 0..2 {
        let served = fast_serve_from(&state, IpAddr::V4(Ipv4Addr::LOCALHOST), &req).await;
        assert_eq!(served.map(|r| r.status()), Some(http::StatusCode::OK));
    }
    let denied_peer = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));
    assert!(
        fast_serve_from(&state, denied_peer, &req).await.is_none(),
        "a memoized allow was replayed to a client the target chain denies"
    );
    std::fs::remove_dir_all(root).ok();
}

/// A cached page whose URL is a symlink into a directory with an address rule is refused
/// to a cookied client that rule denies, however often an allowed client was served it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cookied_page_hit_honours_a_symlink_targets_ip_deny() {
    let root = temp_root("prefix-target-ip-deny");
    std::fs::create_dir(root.join("restricted")).unwrap();
    std::fs::create_dir(root.join("pub")).unwrap();
    for name in ["pub/plain.html", "restricted/page.html"] {
        std::fs::write(root.join(name), b"cached").unwrap();
    }
    std::fs::write(
        root.join("restricted/.htaccess"),
        "Order Allow,Deny\nAllow from all\nDeny from 203.0.113.7\n",
    )
    .unwrap();
    std::os::unix::fs::symlink(
        root.join("restricted/page.html"),
        root.join("pub/page.html"),
    )
    .unwrap();
    std::fs::write(root.join(".htaccess"), "# root\n").unwrap();
    let mut cfg = hj_pagecache::StoreConfig::default();
    cfg.standard_cc_vhosts.push(VHOST.into());
    let store = Arc::new(hj_pagecache::PageStore::new(cfg));
    let state = build_state_full(
        root.clone(),
        Vec::new(),
        Vec::new(),
        Some(store.clone()),
        None,
    );
    let cookied = |path: &str| get_with(CANON_HOST, path, &[("cookie", "_ga=1")]);
    let allowed = IpAddr::V4(Ipv4Addr::LOCALHOST);
    for path in ["/pub/plain.html", "/pub/page.html"] {
        seed_public_entry(&state, &store, path, b"cached").await;
        for _ in 0..3 {
            let served = fast_serve_from(&state, allowed, &cookied(path)).await;
            assert!(is_cache_hit(served.as_ref()), "{path}");
        }
    }
    let denied = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));
    assert!(
        fast_serve_from(&state, denied, &cookied("/pub/page.html"))
            .await
            .is_none(),
        "a cookied page hit was served to a client the target chain denies"
    );
    std::fs::remove_dir_all(root).ok();
}

/// (#1023) A precompressed sibling the static handler substitutes may be a
/// symlink into a directory with its own `.htaccess`. That chain's revalidation
/// deadline bounds the memo entry exactly like the request chain's (#557): a
/// deny added there is honored once that chain is due for its recheck, not up
/// to a full memo TTL after the request chain was rechecked.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fast_memo_expires_with_a_substituted_sibling_target_chain() {
    use std::sync::atomic::Ordering;
    use std::time::{Duration, Instant};
    // The HtaccessCache revalidation window and the memo TTL.
    const WINDOW: Duration = Duration::from_secs(1);
    let identity = b"body{}".repeat(50);
    // Each attempt needs the serve to land inside a timing window; a loaded box
    // that misses it retries instead of failing.
    for _ in 0..3 {
        let root = temp_root("fast-sibling-target-deadline");
        std::fs::create_dir(root.join("restricted")).unwrap();
        std::fs::create_dir(root.join("pub")).unwrap();
        std::fs::write(root.join("pub/app.css"), &identity).unwrap();
        std::fs::write(root.join("restricted/app.css.br"), b"BRSIBLING").unwrap();
        std::fs::write(root.join("restricted/.htaccess"), "# restricted\n").unwrap();
        std::os::unix::fs::symlink(
            root.join("restricted/app.css.br"),
            root.join("pub/app.css.br"),
        )
        .unwrap();
        std::fs::write(root.join(".htaccess"), "# root\n").unwrap();
        let state = build_state_htaccess(root.clone());
        let req = || get_with(CANON_HOST, "/pub/app.css", &[("accept-encoding", "br")]);
        // Check the request chain first and the sibling's directory later, so the
        // serve below rechecks the request chain while the sibling's is still fresh.
        let (_, request_chain_until) = state.rewrite_cache.load_chain_with_dirs_and_deadline(
            &root,
            "/pub/app.css",
            ".htaccess",
        );
        tokio::time::sleep(Duration::from_millis(450)).await;
        let sibling_checked = Instant::now();
        state.rewrite_cache.load_chain_with_dirs_and_deadline(
            &root,
            "/restricted/app.css.br",
            ".htaccess",
        );
        let sibling_until = Instant::now() + WINDOW;
        tokio::time::sleep_until((request_chain_until + Duration::from_millis(20)).into()).await;
        let served_at = Instant::now();
        let served = fast_serve_from(&state, IpAddr::V4(Ipv4Addr::LOCALHOST), &req()).await;
        if Instant::now() >= sibling_checked + WINDOW {
            std::fs::remove_dir_all(&root).ok();
            continue;
        }
        let served = served.expect("the allowed sibling serves on-core");
        assert_eq!(
            served
                .headers()
                .get(header::CONTENT_ENCODING)
                .map(|v| v.as_bytes()),
            Some(&b"br"[..])
        );
        assert_eq!(body_bytes(served.into_body()).as_ref(), b"BRSIBLING");
        assert_eq!(state.metrics.fast_memo_stores.load(Ordering::Relaxed), 1);
        std::fs::write(root.join("restricted/.htaccess"), "Require all denied\n").unwrap();
        tokio::time::sleep_until((sibling_until + Duration::from_millis(50)).into()).await;
        let probed_at = Instant::now();
        let fresh = fast_serve_from(&state, IpAddr::V4(Ipv4Addr::LOCALHOST), &req())
            .await
            .expect("the identity primary serves on-core");
        let full = run(&state, req()).await;
        for resp in [fresh, full] {
            assert_eq!(resp.status(), 200);
            assert_ne!(
                resp.headers()
                    .get(header::CONTENT_ENCODING)
                    .map(|v| v.as_bytes()),
                Some(&b"br"[..]),
                "a memoized sibling outlived its own chain's revalidation deadline"
            );
            assert_eq!(identity_bytes(resp), identity);
        }
        std::fs::remove_dir_all(&root).ok();
        // Only a probe the request chain's deadline alone would still have
        // replayed past tells the two deadlines apart.
        if probed_at < served_at + WINDOW {
            return;
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn htaccess_h2_early_hints_policy_survives_fast_response_memo() {
    use std::sync::atomic::Ordering;

    let root = temp_root("h2-hints-policy");
    std::fs::create_dir_all(root.join("nested")).unwrap();
    std::fs::write(root.join("file.txt"), b"outer file").unwrap();
    std::fs::write(root.join("nested/file.txt"), b"inner file").unwrap();
    let link = "</site.css>; rel=preload; as=style";
    std::fs::write(
        root.join(".htaccess"),
        format!("H2EarlyHints off\nHeader set Link \"{link}\"\n"),
    )
    .unwrap();
    std::fs::write(root.join("nested/.htaccess"), "H2EarlyHints on\n").unwrap();
    let state = build_state_htaccess(root.clone());
    for (path, suppressed) in [("/file.txt", true), ("/nested/file.txt", false)] {
        let full = run(&state, get(CANON_HOST, path, None)).await;
        let request = get(CANON_HOST, path, None);
        let fast = fast_serve_req(&state, &request).await.unwrap();
        let hits = state.metrics.fast_memo_hits.load(Ordering::Relaxed);
        let memo = fast_serve_req(&state, &request).await.unwrap();
        assert_eq!(
            state.metrics.fast_memo_hits.load(Ordering::Relaxed),
            hits + 1
        );
        for response in [&full, &fast, &memo] {
            assert_eq!(response.status(), 200);
            assert_eq!(header_str(response, "link"), Some(link));
            assert_eq!(
                response
                    .extensions()
                    .get::<hj_core::SuppressH2EarlyHints>()
                    .is_some(),
                suppressed,
            );
        }
    }
    std::fs::remove_dir_all(root).unwrap();
}

async fn assert_htaccess_off_responses_and_memo(state: Arc<ServerState>) {
    for path in ["/admin/tokens/app.txt", "/builds/bg.webp"] {
        {
            let response = run(&state, get(CANON_HOST, path, None)).await;
            assert_eq!(response.status(), 200, "{path}");
            assert!(
                !response.headers().contains_key(header::CACHE_CONTROL),
                "{path}"
            );
            assert!(!response.headers().contains_key(header::EXPIRES), "{path}");
        }
        {
            let response = run(
                &state,
                get_with(CANON_HOST, path, &[("range", "bytes=0-1")]),
            )
            .await;
            assert_eq!(response.status(), 206, "{path}");
            assert!(
                !response.headers().contains_key(header::CACHE_CONTROL),
                "{path}"
            );
            assert!(!response.headers().contains_key(header::EXPIRES), "{path}");
        }
    }

    let hits_before = state
        .metrics
        .fast_memo_hits
        .load(std::sync::atomic::Ordering::Relaxed);
    for _ in 0..2 {
        let response = fast_serve_get(&state, "/admin/tokens/app.txt")
            .await
            .expect("static child serves on-core");
        assert!(!response.headers().contains_key(header::CACHE_CONTROL));
        assert!(!response.headers().contains_key(header::EXPIRES));
    }
    assert!(
        state
            .metrics
            .fast_memo_hits
            .load(std::sync::atomic::Ordering::Relaxed)
            > hits_before,
        "the ExpiresActive Off response was not replayed through fast memo"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn htaccess_expires_is_static_scoped_and_survives_fast_memo() {
    let (root, state) = htaccess_expires_fixture();
    tokio::spawn(assert_htaccess_off_responses_and_memo(state))
        .await
        .unwrap();
    std::fs::remove_dir_all(root).ok();
}
