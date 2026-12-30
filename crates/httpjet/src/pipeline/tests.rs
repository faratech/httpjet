use super::*;

#[test]
fn response_header_reuse_keeps_order_and_sensitivity_for_every_value() {
    use http::{HeaderMap, HeaderValue};
    let mut original = HeaderMap::new();
    original.append("x-variant", HeaderValue::from_static("one"));
    original.append("x-variant", HeaderValue::from_static("two"));
    let mut candidate = original.clone();
    assert!(header_maps_exact_eq(&original, &candidate));
    let mut second = HeaderValue::from_static("two");
    second.set_sensitive(true);
    candidate.insert("x-variant", HeaderValue::from_static("one"));
    candidate.append("x-variant", second.clone());
    assert!(!header_maps_exact_eq(&original, &candidate));
    assert!(!header_maps_exact_eq(&candidate, &original));
    original.insert("x-variant", second);
    original.append("x-variant", HeaderValue::from_static("one"));
    assert!(!header_maps_exact_eq(&original, &candidate));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn static_encodings_reuse_only_the_unmodified_body_under_current_policy() {
    let root = std::env::temp_dir().join(format!("hj-static-variants-{}", std::process::id()));
    std::fs::create_dir_all(&root).unwrap();
    let state = e2e::build_state(root.clone());
    state.buffered_work.set_threshold(1024);
    let path = root.join("site.css");
    let original = bytes::Bytes::from(vec![b'a'; 8192]);
    std::fs::write(&path, &original).unwrap();
    let mut ctx = bare_ctx_for_headers();
    ctx.env
        .push((hj_compress::ACCEPT_ENCODING_ENV.into(), "gzip".into()));
    let host = lscache::vhost_id_hash(&ctx.vhost_name);
    let make = |track_encodings| {
        let file = std::fs::File::open(&path).unwrap();
        let response = http::Response::builder()
            .header(CONTENT_TYPE, "text/css")
            .header(http::header::ETAG, "\"original\"")
            .body(Body::File(hj_core::FileBody {
                path: path.clone(),
                file: Some(file),
                len: original.len() as u64,
                cached: None,
                range: None,
            }))
            .unwrap();
        buffer_static_file(
            &state,
            host,
            response,
            StaticReadMode::Direct,
            track_encodings,
            None,
        )
        .unwrap()
    };
    let _ = make(false);
    assert!(
        make(false)
            .extensions()
            .get::<StaticEncodingSource>()
            .is_none()
    );
    let mut changed = make(true);
    let replacement = bytes::Bytes::from(vec![b'b'; original.len()]);
    *changed.body_mut() = Body::Full(replacement.clone());
    apply_response_transforms(&state, &ctx, &mut changed, false).await;
    let Body::Full(bytes) = changed.into_body() else {
        panic!("compressed full body")
    };
    assert_eq!(
        hj_compress::decode_bytes(hj_compress::Encoding::Gzip, &bytes).unwrap(),
        replacement
    );
    for bridged in [false, true] {
        let mut wire = None;
        for reuse in [false, true] {
            let mut resp = make(true);
            let before = state.buffered_work.encodes();
            apply_response_transforms(&state, &ctx, &mut resp, bridged).await;
            assert_eq!(
                state.buffered_work.encodes() - before,
                u64::from(bridged && !reuse)
            );
            assert_eq!(resp.headers()[http::header::CONTENT_ENCODING], "gzip");
            assert_eq!(resp.headers()[http::header::VARY], "Accept-Encoding");
            assert_eq!(
                resp.extensions().get::<hj_core::FreshBody>().is_none(),
                reuse
            );
            let Body::Full(bytes) = resp.into_body() else {
                panic!("compressed full body")
            };
            assert_eq!(
                hj_compress::decode_bytes(hj_compress::Encoding::Gzip, &bytes).unwrap(),
                original
            );
            assert_eq!(wire.get_or_insert_with(|| bytes.clone()), &bytes);
        }
        let mut refused = make(true);
        refused.headers_mut().insert(
            http::header::CACHE_CONTROL,
            HeaderValue::from_static("no-transform"),
        );
        apply_response_transforms(&state, &ctx, &mut refused, bridged).await;
        assert!(
            !refused
                .headers()
                .contains_key(http::header::CONTENT_ENCODING)
        );
        assert!(matches!(refused.body(),Body::Full(b) if b==&original));
    }
    use std::sync::atomic::Ordering::Relaxed;
    assert_eq!(state.metrics.static_variant_stores.load(Relaxed), 2);
    assert_eq!(state.metrics.static_variant_hits.load(Relaxed), 2);
    assert_eq!(state.metrics.static_variant_rejects.load(Relaxed), 0);
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn buffered_handoff_respects_core_funnel_and_compression_guards() {
    let root = std::env::temp_dir().join(format!("hj-buffered-transform-{}", std::process::id()));
    std::fs::create_dir_all(root.join("public")).unwrap();
    let state = e2e::build_state(root.join("public"));
    state.buffered_work.set_threshold(1024);
    let cases = [
        (false, "normal", false),
        (true, "normal", true),
        (true, "no-gzip", false),
        (true, "no-transform", false),
        (true, "range", false),
        (true, "head", false),
    ];
    for (bridged, kind, enters) in cases {
        let state = state.clone();
        tokio::spawn(async move {
            let mut ctx = bare_ctx_for_headers();
            ctx.env
                .push((hj_compress::ACCEPT_ENCODING_ENV.into(), "gzip".into()));
            if kind == "no-gzip" {
                ctx.env.push(("no-gzip".into(), "1".into()));
            }
            let payload = bytes::Bytes::from(vec![b'x'; 4096]);
            let mut response = Response::new(Body::Full(payload.clone()));
            response
                .headers_mut()
                .insert(CONTENT_TYPE, HeaderValue::from_static("text/plain"));
            if kind == "no-transform" {
                response.headers_mut().insert(
                    http::header::CACHE_CONTROL,
                    HeaderValue::from_static("no-transform"),
                );
            }
            if kind == "range" {
                *response.status_mut() = StatusCode::PARTIAL_CONTENT;
            }
            if kind == "head" {
                response.extensions_mut().insert(hj_compress::HeadResponse);
            }
            let before = state.buffered_work.encodes();
            apply_response_transforms(&state, &ctx, &mut response, bridged).await;
            let after = state.buffered_work.encodes();
            assert_eq!(after - before, u64::from(enters), "{kind}/{bridged}");
            let Body::Full(body) = response.into_body() else {
                panic!("full body")
            };
            if kind == "normal" {
                assert_eq!(
                    hj_compress::decode_bytes(hj_compress::Encoding::Gzip, &body).unwrap(),
                    payload
                );
            } else {
                assert_eq!(body, payload, "{kind}");
            }
        })
        .await
        .unwrap();
    }
    let reloaded = ServerState::reload(&state, state.server.clone()).unwrap();
    assert!(Arc::ptr_eq(&state.buffered_work, &reloaded.buffered_work));
    assert_eq!(reloaded.buffered_work.threshold(), 1024);
    drop(reloaded);
    drop(state);
    let _ = std::fs::remove_dir_all(root);
}

/// The thread keeps one full reservation across flushes (regrowing from empty
/// re-faulted pages per chunk), and ships each chunk at its exact size.
#[tokio::test]
async fn every_chunk_starts_from_one_full_reservation() {
    let dir = std::env::temp_dir().join(format!("hj-chunk-cap-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let log = Arc::new(hj_log::AccessLogger::spawn(
        dir.join("access.log"),
        hj_log::LogFormat::Common,
        0,
        0,
        false,
    ));
    let capacity = |log: &Arc<hj_log::AccessLogger>| {
        let key = Arc::as_ptr(log) as usize;
        ACCESS_CHUNKS.with(|c| {
            c.borrow()
                .iter()
                .find(|(k, _)| *k == key)
                .unwrap()
                .1
                .buf
                .capacity()
        })
    };
    let line = vec![b'x'; 300];
    chunk_access_line(&log, |buf, _| buf.extend_from_slice(&line));
    assert!(capacity(&log) >= ACCESS_CHUNK_CAPACITY);
    // Fill past the size threshold: the chunk flushes inline and hands its buffer off.
    while ACCESS_CHUNKS.with(|c| {
        let key = Arc::as_ptr(&log) as usize;
        c.borrow().iter().find(|(k, _)| *k == key).unwrap().1.lines
    }) > 0
    {
        chunk_access_line(&log, |buf, _| buf.extend_from_slice(&line));
    }
    chunk_access_line(&log, |buf, _| buf.extend_from_slice(&line));
    assert!(
        capacity(&log) >= ACCESS_CHUNK_CAPACITY,
        "after a size flush"
    );
    flush_access_chunks();
    chunk_access_line(&log, |buf, _| buf.extend_from_slice(&line));
    assert!(
        capacity(&log) >= ACCESS_CHUNK_CAPACITY,
        "after a ticker flush"
    );
    let (shipped, lines) = ACCESS_CHUNKS.with(|c| {
        let key = Arc::as_ptr(&log) as usize;
        c.borrow_mut()
            .iter_mut()
            .find(|(k, _)| *k == key)
            .unwrap()
            .1
            .take()
    });
    assert_eq!((shipped.len(), lines), (line.len(), 1));
    assert_eq!(
        shipped.capacity(),
        line.len(),
        "a one-line chunk ships at its size"
    );
    assert!(capacity(&log) >= ACCESS_CHUNK_CAPACITY, "after a take");
    let _ = std::fs::remove_dir_all(&dir);
}

/// The per-worker flush ticker parks on `access_chunk_pending` and must be woken by the
/// first line of a chunk — and only then — or an idle core would either take timer
/// wake-ups forever or strand a partial chunk.
#[tokio::test]
async fn chunk_ticker_parks_until_a_chunk_starts() {
    struct Count(std::sync::atomic::AtomicUsize);
    impl std::task::Wake for Count {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    }
    let dir = std::env::temp_dir().join(format!("hj-chunk-ticker-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let log = Arc::new(hj_log::AccessLogger::spawn(
        dir.join("access.log"),
        hj_log::LogFormat::Common,
        0,
        0,
        false,
    ));
    let count = Arc::new(Count(std::sync::atomic::AtomicUsize::new(0)));
    let waker = std::task::Waker::from(count.clone());
    let mut cx = std::task::Context::from_waker(&waker);
    let poll = |cx: &mut std::task::Context<'_>| {
        let mut fut = std::pin::pin!(access_chunk_pending());
        fut.as_mut().poll(cx).is_ready()
    };
    assert!(!poll(&mut cx), "no chunk: the ticker parks");
    assert!(!poll(&mut cx), "re-polling does not double-register");
    chunk_access_line(&log, |buf, _| buf.extend_from_slice(b"first\n"));
    assert_eq!(
        count.0.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "first line wakes once"
    );
    chunk_access_line(&log, |buf, _| buf.extend_from_slice(b"second\n"));
    assert_eq!(
        count.0.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "later lines do not"
    );
    assert!(poll(&mut cx), "a pending chunk resolves the wait");
    flush_access_chunks();
    assert!(!poll(&mut cx), "after the flush the ticker parks again");
    let _ = std::fs::remove_dir_all(dir);
}

/// The RESOLVE_NO_SYMLINKS fast path must name exactly the inode the slow
/// (open + /proc/self/fd readlink) path names, for every shape it accepts or declines.
#[test]
fn opened_target_path_matches_canonicalize_with_and_without_symlinks() {
    let root = std::env::temp_dir()
        .canonicalize()
        .unwrap()
        .join(format!("hj-opened-target-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("real/sub")).unwrap();
    std::fs::write(root.join("real/sub/index.php"), b"<?php").unwrap();
    std::os::unix::fs::symlink(root.join("real/sub/index.php"), root.join("file-link.php"))
        .unwrap();
    std::os::unix::fs::symlink(root.join("real"), root.join("dir-link")).unwrap();
    let fifo = root.join("pipe.php");
    rustix::fs::mknodat(
        rustix::fs::CWD,
        &fifo,
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::from_raw_mode(0o600),
        0,
    )
    .unwrap();

    let canonical = root.join("real/sub/index.php");
    for p in [
        root.join("real/sub/index.php"),
        PathBuf::from(format!("{}//real/./sub//index.php", root.display())),
        root.join("file-link.php"),
        root.join("dir-link/sub/index.php"),
    ] {
        assert_eq!(
            opened_target_path(&p).unwrap(),
            canonical,
            "{}",
            p.display()
        );
        assert_eq!(p.canonicalize().unwrap(), canonical);
    }
    // `..` declines the fast path; the resolving walk still names the target.
    let dotdot = root.join("real/sub/../sub/index.php");
    assert_eq!(opened_target_path(&dotdot).unwrap(), canonical);
    assert!(hj_static::symlink_free_candidate(&dotdot).is_none());
    // A FIFO is refused without blocking; a missing target is NotFound.
    assert_eq!(
        opened_target_path(&fifo).unwrap_err().raw_os_error(),
        Some(rustix::io::Errno::NXIO.raw_os_error())
    );
    assert_eq!(
        opened_target_path(&root.join("real/missing.php"))
            .unwrap_err()
            .kind(),
        std::io::ErrorKind::NotFound
    );
    assert_eq!(
        opened_target_path(&root.join("real/sub/index.php/x"))
            .unwrap_err()
            .raw_os_error(),
        Some(rustix::io::Errno::NOTDIR.raw_os_error())
    );
    // A `/`-terminated candidate (a file, a directory, a missing name, or a
    // symlink to either) can never open as a regular file.
    for p in [
        "real/sub/index.php/",
        "real/sub/",
        "real/missing/",
        "dir-link/",
    ] {
        let p = PathBuf::from(format!("{}/{p}", root.display()));
        assert!(opened_target_path(&p).is_err(), "{}", p.display());
        let opens_as_file =
            rustix::fs::open(&p, rustix::fs::OFlags::RDONLY, rustix::fs::Mode::empty())
                .ok()
                .and_then(|fd| rustix::fs::fstat(&fd).ok())
                .is_some_and(|st| rustix::fs::FileType::from_raw_mode(st.st_mode).is_file());
        assert!(!opens_as_file, "{}", p.display());
    }
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn http10_requests_report_http10() {
    let mut req: Request = http::Request::new(hj_core::empty_incoming());
    assert_eq!(effective_proto(Proto::Http1, &req), Proto::Http1);
    req.extensions_mut().insert(hj_core::Http10Request);
    assert_eq!(effective_proto(Proto::Http1, &req).as_str(), "HTTP/1.0");
    assert_eq!(effective_proto(Proto::Http2, &req), Proto::Http2);
}

#[test]
fn member_session_cookie_classification() {
    // Member marker present (either name, any case, any position).
    assert!(has_member_session_cookie(
        "xf_style_variation=dark; xf_user=42",
        "xf_session",
        "xf_user"
    ));
    assert!(has_member_session_cookie(
        "XF_SESSION=abc; theme=x",
        "xf_session",
        "xf_user"
    ));
    assert!(has_member_session_cookie(
        "consent=1; xf_session=abc",
        "xf_session",
        "xf_user"
    ));
    assert!(has_member_session_cookie(
        "xf[user=42",
        "xf_session",
        "xf_user"
    ));
    assert!(has_member_session_cookie(
        "xf_session[a]=1",
        "xf_session",
        "xf_user"
    ));
    // Benign-only: vary/analytics-style names without markers.
    assert!(!has_member_session_cookie(
        "xf_style_variation=dark; xf_style_id=3; consent=1",
        "xf_session",
        "xf_user"
    ));
    assert!(!has_member_session_cookie(
        "cf_bm=abc",
        "xf_session",
        "xf_user"
    ));
    // A marker PREFIX must not match (name equality, not prefix).
    assert!(!has_member_session_cookie(
        "xf_username=evil",
        "xf_session",
        "xf_user"
    ));
    // Values containing the marker name don't count (names before '=' only).
    assert!(!has_member_session_cookie(
        "theme=xf_user",
        "xf_session",
        "xf_user"
    ));
    // Empty configured names never match.
    assert!(!has_member_session_cookie("xf_session=abc", "", "xf_user"));
}

#[test]
fn revalidation_request_is_an_unconditional_get_with_vary_inputs() {
    let req = http::Request::builder()
        .method(http::Method::HEAD)
        .uri("/threads/example.1/?page=2")
        .version(http::Version::HTTP_3)
        .header(http::header::HOST, "example.com")
        .header(COOKIE, "style=4; language=2")
        .header(http::header::ACCEPT_ENCODING, "br, gzip")
        .header(http::header::IF_MATCH, "\"old\"")
        .header(http::header::IF_NONE_MATCH, "\"old\"")
        .header(
            http::header::IF_MODIFIED_SINCE,
            "Wed, 21 Oct 2015 07:28:00 GMT",
        )
        .header(
            http::header::IF_UNMODIFIED_SINCE,
            "Wed, 21 Oct 2015 07:28:00 GMT",
        )
        .header(http::header::IF_RANGE, "\"old\"")
        .header(http::header::RANGE, "bytes=0-99")
        .header(http::header::CONTENT_LENGTH, "123")
        .header(http::header::TRANSFER_ENCODING, "chunked")
        .header(http::header::EXPECT, "100-continue")
        .body(hj_core::empty_incoming())
        .unwrap();

    let sub = build_revalidation_request(&req, RefreshCookie::Preserve);
    assert_eq!(sub.method(), http::Method::GET);
    assert_eq!(sub.uri(), req.uri());
    assert_eq!(sub.version(), http::Version::HTTP_3);
    assert_eq!(
        sub.headers().get(http::header::HOST).unwrap(),
        "example.com"
    );
    assert_eq!(sub.headers().get(COOKIE).unwrap(), "style=4; language=2");
    assert_eq!(
        sub.headers().get(http::header::ACCEPT_ENCODING).unwrap(),
        "br, gzip"
    );
    for name in [
        http::header::IF_MATCH,
        http::header::IF_NONE_MATCH,
        http::header::IF_MODIFIED_SINCE,
        http::header::IF_UNMODIFIED_SINCE,
        http::header::IF_RANGE,
        http::header::RANGE,
        http::header::CONTENT_LENGTH,
        http::header::TRANSFER_ENCODING,
        http::header::EXPECT,
    ] {
        assert!(!sub.headers().contains_key(name));
    }
    assert!(sub.extensions().get::<RefreshMode>().is_some());
}

#[test]
fn capsule_revalidation_replaces_private_cookie_with_public_vary_cookie() {
    let req = http::Request::builder()
        .uri("/help/")
        .header(COOKIE, "xf_session=secret; style=4")
        .body(hj_core::empty_incoming())
        .unwrap();

    let sub = build_revalidation_request(
        &req,
        RefreshCookie::Replace(Some(HeaderValue::from_static("style=4"))),
    );
    assert_eq!(sub.headers().get(COOKIE).unwrap(), "style=4");

    let without_public_cookie = build_revalidation_request(&req, RefreshCookie::Replace(None));
    assert!(!without_public_cookie.headers().contains_key(COOKIE));
}

#[test]
fn capsule_revalidation_drops_request_credentials() {
    let req = http::Request::builder()
        .uri("/help/")
        .header(COOKIE, "xf_session=secret; style=4")
        .header(http::header::AUTHORIZATION, "Basic bWVtYmVyOnNlY3JldA==")
        .header(http::header::PROXY_AUTHORIZATION, "Basic cHJveHk6c2VjcmV0")
        .header(http::header::ACCEPT_LANGUAGE, "en")
        .body(hj_core::empty_incoming())
        .unwrap();

    for cookie in [Some(HeaderValue::from_static("style=4")), None] {
        let sub = build_revalidation_request(&req, RefreshCookie::Replace(cookie));
        assert!(!sub.headers().contains_key(http::header::AUTHORIZATION));
        assert!(
            !sub.headers()
                .contains_key(http::header::PROXY_AUTHORIZATION)
        );
        assert_eq!(
            sub.headers().get(http::header::ACCEPT_LANGUAGE).unwrap(),
            "en"
        );
    }
}

#[test]
fn strip_empty_query_only_touches_bare_question_mark() {
    // Bare "?" (empty query) is dropped, path preserved, query becomes None.
    let u: http::Uri = "/threads/x.1/?".parse().unwrap();
    assert_eq!(u.query(), Some(""));
    let n = strip_empty_query(&u).expect("bare ? should be rewritten");
    assert_eq!(n.path(), "/threads/x.1/");
    assert_eq!(n.query(), None);

    // Root "/?" -> "/".
    let root: http::Uri = "/?".parse().unwrap();
    assert_eq!(strip_empty_query(&root).unwrap().to_string(), "/");

    // No query -> untouched (None so the caller keeps the original).
    assert!(strip_empty_query(&"/threads/x.1/".parse::<http::Uri>().unwrap()).is_none());

    // Non-empty query -> untouched (these are handled/cached normally).
    assert!(strip_empty_query(&"/threads/x.1/?amp=1".parse::<http::Uri>().unwrap()).is_none());
    assert!(strip_empty_query(&"/threads/x.1/?amp".parse::<http::Uri>().unwrap()).is_none());

    // Scheme + authority are preserved when present (absolute-form URI).
    let abs: http::Uri = "https://forum.example/threads/x.1/?".parse().unwrap();
    let n = strip_empty_query(&abs).unwrap();
    assert_eq!(n.scheme_str(), Some("https"));
    assert_eq!(n.authority().map(|a| a.as_str()), Some("forum.example"));
    assert_eq!(n.path(), "/threads/x.1/");
    assert_eq!(n.query(), None);
}

#[test]
fn context_uri_matches_respects_segment_boundary() {
    // Exact + child paths match.
    assert!(context_uri_matches("/ws", "/ws"));
    assert!(context_uri_matches("/ws/", "/ws"));
    assert!(context_uri_matches("/ws/socket", "/ws"));
    assert!(context_uri_matches("/extended/x", "/extended"));
    // Shared-prefix siblings must NOT match (the parity bug).
    assert!(!context_uri_matches("/ws2", "/ws"));
    assert!(!context_uri_matches("/extendedness", "/extended"));
    assert!(!context_uri_matches("/active-clients-x", "/active-clients"));
    // A non-prefix never matches.
    assert!(!context_uri_matches("/other", "/ws"));
    // A mount URI that already ends in '/' keeps prefix semantics on the child.
    assert!(context_uri_matches("/api/v1/x", "/api/v1/"));
    assert!(!context_uri_matches("/api/v1x", "/api/v1/"));
    // The root context matches everything.
    assert!(context_uri_matches("/anything/at/all", "/"));
}

#[test]
fn resolved_static_target_is_checked_against_access_deny_dir() {
    let mut security = hj_core::config::Security::default();
    security.access_deny_dir = vec!["/srv/denied/*".to_string()];
    let acl = hj_acl::AccessControl::from_security(&security).unwrap();
    let mut resp = Response::new(Body::Empty);
    resp.extensions_mut()
        .insert(hj_static::ResolvedTargetPath("/srv/denied/file.txt".into()));
    assert!(resolved_target_in_deny_dir(&acl, &resp));

    let mut allowed = Response::new(Body::Empty);
    allowed
        .extensions_mut()
        .insert(hj_static::ResolvedTargetPath("/srv/public/file.txt".into()));
    assert!(!resolved_target_in_deny_dir(&acl, &allowed));
}

#[cfg(unix)]
#[test]
fn script_target_is_resolved_once_denied_and_pinned_for_lsapi() {
    use std::os::unix::fs::symlink;

    let root = std::env::temp_dir().join(format!(
        "httpjet-script-deny-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let public = root.join("public");
    let denied = root.join("denied");
    std::fs::create_dir_all(&public).unwrap();
    std::fs::create_dir_all(&denied).unwrap();
    let target = denied.join("index.php");
    std::fs::write(&target, b"<?php echo 1;").unwrap();
    let script = public.join("index.php");
    symlink(&target, &script).unwrap();

    let mut security = hj_core::config::Security::default();
    security.access_deny_dir = vec![format!("{}/*", denied.display())];
    let acl = hj_acl::AccessControl::from_security(&security).unwrap();
    let stats = crate::statcache::StatCache::new(std::time::Duration::from_secs(60));
    assert!(allowed_script_target(&stats, &acl, &script).is_none());

    let allowed = public.join("allowed.php");
    std::fs::write(&allowed, b"<?php echo 2;").unwrap();
    assert_eq!(
        allowed_script_target(&stats, &acl, &allowed).unwrap(),
        std::fs::canonicalize(&allowed).unwrap()
    );

    let first = public.join("first.php");
    let second = public.join("second.php");
    let switch = public.join("switch.php");
    std::fs::write(&first, b"first-script").unwrap();
    std::fs::write(&second, b"second-script").unwrap();
    symlink(&first, &switch).unwrap();
    let pinned = allowed_script_target(&stats, &acl, &switch).unwrap();
    std::fs::remove_file(&switch).unwrap();
    symlink(&second, &switch).unwrap();
    assert_eq!(std::fs::read(&pinned).unwrap(), b"first-script");
    assert_eq!(
        allowed_script_target(&stats, &acl, &switch).unwrap(),
        std::fs::canonicalize(&second).unwrap()
    );
    std::fs::remove_dir_all(root).ok();
}

fn resource_context(
    uri: &str,
    enabled: bool,
    max_body_override: Option<u64>,
    timeout_override: Option<u64>,
) -> hj_core::config::Context {
    hj_core::config::Context {
        kind: hj_core::config::ContextKind::Proxy,
        uri: uri.into(),
        location: None,
        handler: Some("app".into()),
        enabled,
        allow_browse: true,
        extra_headers: vec![],
        inherit_extra_headers: true,
        add_default_charset: None,
        charset: None,
        cache_policy: None,
        max_body_override,
        bandwidth_limit: 0,
        timeout_override,
        sub_filter: None,
    }
}

fn request_with_bytes(bytes: &'static [u8]) -> Request {
    use http_body_util::BodyExt;
    let body = http_body_util::Full::new(bytes::Bytes::from_static(bytes))
        .map_err(|never: std::convert::Infallible| -> hj_core::BoxError { match never {} })
        .boxed();
    http::Request::builder().uri("/api").body(body).unwrap()
}

#[derive(Debug)]
struct UnknownIncomingBody {
    frame: Option<Result<http_body::Frame<bytes::Bytes>, hj_core::BoxError>>,
}

impl http_body::Body for UnknownIncomingBody {
    type Data = bytes::Bytes;
    type Error = hj_core::BoxError;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        std::task::Poll::Ready(self.frame.take())
    }
}

fn request_with_unknown_body(bytes: &'static [u8]) -> Request {
    use http_body_util::BodyExt;
    http::Request::builder()
        .uri("/api")
        .body(
            UnknownIncomingBody {
                frame: Some(Ok(http_body::Frame::data(bytes::Bytes::from_static(bytes)))),
            }
            .boxed(),
        )
        .unwrap()
}

#[tokio::test]
async fn context_body_limit_uses_actual_body_size_without_content_length() {
    let mut ctx = bare_ctx_for_headers();
    let mut vhost = hj_core::config::VHostConfig::default();
    vhost.contexts = vec![
        resource_context("/", true, Some(100), None),
        resource_context("/api", true, Some(4), None),
        resource_context("/api", false, Some(1), None),
    ];
    ctx.vhost = Arc::new(vhost);

    let mut oversized = request_with_bytes(b"12345");
    assert!(!oversized.headers().contains_key(CONTENT_LENGTH));
    assert_eq!(exact_request_body_size(&oversized), Some(5));
    assert_eq!(
        enforce_context_body_limit(&ctx, "/api", 50, &mut oversized).await,
        Err(StatusCode::PAYLOAD_TOO_LARGE)
    );

    let mut allowed = request_with_bytes(b"1234");
    assert_eq!(
        enforce_context_body_limit(&ctx, "/api", 50, &mut allowed).await,
        Ok(())
    );

    let empty = request_with_bytes(b"");
    assert_eq!(exact_request_body_size(&empty), Some(0));
}

/// #1406: an on-core POST rewritten into a context with a body limit must leave the
/// on-core path, where only the requested path's limit used to be tested.
#[test]
fn oncore_post_honours_the_rewrite_targets_body_limit() {
    let mut ctx = bare_ctx_for_headers();
    let mut vhost = hj_core::config::VHostConfig::default();
    vhost.contexts = vec![resource_context("/index.php", true, Some(1024), None)];
    ctx.vhost = Arc::new(vhost);
    assert!(oncore_lsapi::post_body_capped(
        &ctx,
        "/threads/x/add-reply",
        "/index.php"
    ));
    assert!(oncore_lsapi::post_body_capped(
        &ctx,
        "/index.php",
        "/index.php"
    ));
    assert!(!oncore_lsapi::post_body_capped(
        &ctx,
        "/threads/x/add-reply",
        "/other.php"
    ));
}

#[tokio::test]
async fn context_body_limit_keeps_server_ceiling_and_collects_unknown_size() {
    let mut ctx = bare_ctx_for_headers();
    let mut vhost = hj_core::config::VHostConfig::default();
    vhost.contexts = vec![
        resource_context("/", true, Some(100), None),
        resource_context("/zero", true, Some(0), None),
    ];
    ctx.vhost = Arc::new(vhost);

    assert_eq!(matching_max_body_limit(&ctx, "/api", 50), Some(50));
    assert_eq!(matching_max_body_limit(&ctx, "/zero", 50), Some(0));
    assert_eq!(matching_max_body_limit(&ctx, "/other", 50), Some(50));

    let mut unknown = request_with_unknown_body(b"streamed");
    assert_eq!(exact_request_body_size(&unknown), None);
    assert_eq!(
        enforce_context_body_limit(&ctx, "/api", 50, &mut unknown).await,
        Ok(()),
        "an unknown-size body is measured rather than treated as oversized"
    );
    use http_body_util::BodyExt;
    let body = std::mem::replace(unknown.body_mut(), hj_core::empty_incoming());
    assert_eq!(body.collect().await.unwrap().to_bytes(), "streamed");

    let mut oversized = request_with_unknown_body(b"12345");
    assert_eq!(
        enforce_context_body_limit(&ctx, "/zero", 50, &mut oversized).await,
        Err(StatusCode::PAYLOAD_TOO_LARGE)
    );

    let mut failed = http::Request::builder()
        .uri("/api")
        .body(
            UnknownIncomingBody {
                frame: Some(Err(Box::new(std::io::Error::other("body failed")))),
            }
            .boxed(),
        )
        .unwrap();
    assert_eq!(
        enforce_context_body_limit(&ctx, "/api", 50, &mut failed).await,
        Err(StatusCode::BAD_REQUEST)
    );
}

#[test]
fn response_timeout_uses_most_specific_enabled_declaring_context() {
    let mut ctx = bare_ctx_for_headers();
    let mut vhost = hj_core::config::VHostConfig::default();
    vhost.contexts = vec![
        resource_context("/", true, None, Some(30)),
        resource_context("/api", true, None, Some(7)),
        resource_context("/instant", true, None, Some(0)),
        resource_context("/api/reports", true, None, None),
        resource_context("/api/reports/private", false, None, Some(1)),
    ];
    ctx.vhost = Arc::new(vhost);

    assert_eq!(effective_response_timeout(&ctx, "/other"), Some(30));
    assert_eq!(effective_response_timeout(&ctx, "/api/x"), Some(7));
    assert_eq!(effective_response_timeout(&ctx, "/instant/x"), Some(0));
    assert_eq!(
        effective_response_timeout(&ctx, "/api/reports/monthly"),
        Some(7),
        "a more-specific context with no override inherits the declaring ancestor"
    );
    assert_eq!(
        effective_response_timeout(&ctx, "/api/reports/private/x"),
        Some(7),
        "disabled contexts cannot supply an override"
    );
}

#[test]
fn php_suffixes_per_vhost_override() {
    use hj_core::config::{ContextKind, ScriptHandler};
    use std::collections::HashSet;

    let global: HashSet<String> = ["php".to_string(), "html".to_string()]
        .into_iter()
        .collect();
    let sh = |suffix: &str, kind| ScriptHandler {
        suffix: suffix.to_string(),
        kind,
        handler: String::new(),
        path_prefix: String::new(),
    };

    // No per-vhost handlers -> borrow the global set unchanged (fast path).
    let none = compute_php_suffixes(&global, &[]);
    assert!(matches!(none, std::borrow::Cow::Borrowed(_)));
    assert_eq!(none.len(), 2);

    // An lsapi handler for a suffix already global -> no change (still borrowed).
    let same = compute_php_suffixes(&global, &[sh("php", ContextKind::Lsapi)]);
    assert!(matches!(same, std::borrow::Cow::Borrowed(_)));

    // A `static` override removes html; php (from global) stays -> only php scripts.
    let only_php = compute_php_suffixes(
        &global,
        &[
            sh("php", ContextKind::Lsapi),
            sh("html", ContextKind::Static),
        ],
    );
    assert!(only_php.contains("php"));
    assert!(!only_php.contains("html"));

    // An lsapi handler for a NEW suffix adds it (additive union still works).
    let added = compute_php_suffixes(&global, &[sh("phtml", ContextKind::Lsapi)]);
    assert!(added.contains("phtml") && added.contains("php") && added.contains("html"));

    // An unsupported normalized kind remains executable so dispatch can
    // return 503; only an explicit static mapping may expose source bytes.
    let guarded = compute_php_suffixes(&global, &[sh("tmpl", ContextKind::Other)]);
    assert!(guarded.contains("tmpl"));

    // Duplicate declarations follow the same last-wins rule as handler
    // selection, including an explicit static opt-out.
    let last_static = compute_php_suffixes(
        &global,
        &[
            sh("phtml", ContextKind::Lsapi),
            sh("phtml", ContextKind::Static),
        ],
    );
    assert!(!last_static.contains("phtml"));
}

#[test]
fn fastcgi_suffix_mapping_is_explicit_case_insensitive_and_last_wins() {
    use hj_core::config::{ContextKind, ScriptHandler};

    let mut ctx = bare_ctx_for_headers();
    let mut vhost = hj_core::config::VHostConfig::default();
    vhost.script_handlers = vec![
        ScriptHandler {
            suffix: "FCGI".into(),
            kind: ContextKind::Cgi,
            handler: "old".into(),
            path_prefix: String::new(),
        },
        ScriptHandler {
            suffix: "fcgi".into(),
            kind: ContextKind::Cgi,
            handler: "app".into(),
            path_prefix: String::new(),
        },
        ScriptHandler {
            suffix: "php".into(),
            kind: ContextKind::Lsapi,
            handler: "php".into(),
            path_prefix: String::new(),
        },
    ];
    ctx.vhost = Arc::new(vhost);
    assert_eq!(
        fastcgi_handler_for_script(&ctx, std::path::Path::new("/srv/app.FCGI")),
        Some("app")
    );
    assert_eq!(
        fastcgi_handler_for_script(&ctx, std::path::Path::new("/srv/app.php")),
        None
    );

    Arc::make_mut(&mut ctx.vhost)
        .script_handlers
        .push(ScriptHandler {
            suffix: "fcgi".into(),
            kind: ContextKind::Lsapi,
            handler: "php".into(),
            path_prefix: String::new(),
        });
    assert_eq!(
        fastcgi_handler_for_script(&ctx, std::path::Path::new("/srv/app.fcgi")),
        None,
        "the last mapping for a suffix wins across handler kinds"
    );
}

/// A background refresh discards its response, but a streamed page-cache miss stores only
/// when its body is read to the end, so the refresher must drain it.
#[tokio::test]
async fn background_refresh_reads_a_streamed_response_to_the_end() {
    struct Tracked(u8, Arc<std::sync::atomic::AtomicBool>);
    impl http_body::Body for Tracked {
        type Data = bytes::Bytes;
        type Error = hj_core::BoxError;
        fn poll_frame(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
            self.0 += 1;
            std::task::Poll::Ready(if self.0 <= 2 {
                Some(Ok(http_body::Frame::data(bytes::Bytes::from_static(b"x"))))
            } else {
                self.1.store(true, std::sync::atomic::Ordering::Relaxed);
                None
            })
        }
    }
    use http_body_util::BodyExt;
    let ended = Arc::new(std::sync::atomic::AtomicBool::new(false));
    drain_response(Response::new(Body::Stream(
        Tracked(0, ended.clone()).boxed(),
    )))
    .await;
    assert!(ended.load(std::sync::atomic::Ordering::Relaxed));
}

/// Only httpjet's own 502/503/504 for a failed PHP dispatch is marked; PHP's own
/// error output and other statuses keep their normal ErrorDocument handling.
#[test]
fn php_backend_failure_marks_only_generated_gateway_errors() {
    for (status, marked) in [
        (StatusCode::BAD_GATEWAY, true),
        (StatusCode::SERVICE_UNAVAILABLE, true),
        (StatusCode::GATEWAY_TIMEOUT, true),
        (StatusCode::INTERNAL_SERVER_ERROR, false),
        (StatusCode::NOT_FOUND, false),
    ] {
        let mut resp = error_page(status);
        mark_php_backend_failure(&mut resp);
        assert_eq!(
            resp.extensions().get::<PhpBackendFailed>().is_some(),
            marked,
            "{status}"
        );
    }
    let mut app_page = Response::new(Body::Full(bytes::Bytes::from_static(b"maintenance")));
    *app_page.status_mut() = StatusCode::SERVICE_UNAVAILABLE;
    mark_php_backend_failure(&mut app_page);
    assert!(app_page.extensions().get::<PhpBackendFailed>().is_none());
}

#[test]
fn request_guard_tracks_inflight_and_decrements_on_drop() {
    let c = crate::state::ActiveRequests::default();
    {
        let _g = RequestGuard::new(&c);
        assert_eq!(c.load(), 1);
        let _g2 = RequestGuard::new(&c);
        assert_eq!(c.load(), 2);
    }
    // Both guards dropped (every handle() exit path) → back to zero.
    assert_eq!(c.load(), 0);
}

#[test]
fn mtls_redirect_forces_https_except_acme() {
    // (#2) A plaintext request to an mTLS-required vhost is 301'd to HTTPS,
    // preserving path + query.
    assert_eq!(
        mtls_https_redirect_target("forum.example", "/index.php", None).as_deref(),
        Some("https://forum.example/index.php")
    );
    assert_eq!(
        mtls_https_redirect_target("forum.example", "/search", Some("q=x")).as_deref(),
        Some("https://forum.example/search?q=x")
    );
    // Empty query string does not produce a dangling `?`.
    assert_eq!(
        mtls_https_redirect_target("tenant.example", "/a", Some("")).as_deref(),
        Some("https://tenant.example/a")
    );
    // The ACME http-01 challenge must stay plaintext-reachable (None = serve).
    assert_eq!(
        mtls_https_redirect_target(
            "forum.example",
            "/.well-known/acme-challenge/tokenXYZ",
            None
        ),
        None
    );
}

/// Regression (#939): an IPv6-literal Host reaches here unbracketed (`host_without_port`);
/// the Location must re-bracket it or `https://2001:db8::1/x` is unparseable.
#[test]
fn mtls_redirect_rebrackets_an_ipv6_literal_host() {
    let host = hj_core::host_without_port("[2001:db8::1]:80");
    let target = mtls_https_redirect_target(&host, "/index.html", Some("a=1")).unwrap();
    assert_eq!(target, "https://[2001:db8::1]/index.html?a=1");
    let uri: http::Uri = target.parse().expect("Location must be a valid URI");
    assert_eq!(uri.host(), Some("[2001:db8::1]"));
    assert_eq!(
        mtls_https_redirect_target("[::1]", "/", None).as_deref(),
        Some("https://[::1]/")
    );
    assert_eq!(
        mtls_https_redirect_target("192.0.2.1", "/", None).as_deref(),
        Some("https://192.0.2.1/")
    );
}

#[test]
fn mtls_acme_exemption_confined_to_normalized_single_token() {
    // (security #259) The exemption is decided on the NORMALIZED path with a strict
    // single-token shape: traversal that would escape the prefix after dispatch's
    // dot-segment collapse must REDIRECT (Some), never serve over plaintext.
    for escape in [
        "/.well-known/acme-challenge/x/../../../threads",
        "/.well-known/acme-challenge/../index.php",
        "/.well-known/acme-challenge/%2e%2e%2findex.php",
        "/.well-known/acme-challenge/a/b",
        "/.well-known/acme-challenge/.hidden",
        "/.well-known/acme-challenge/",
        "/.well-known/acme-challenge/token/../../admin",
    ] {
        assert!(
            mtls_https_redirect_target("forum.example", escape, None).is_some(),
            "traversal shape {escape} must not be exempt from the mTLS gate"
        );
    }
    // Legit tokens still exempt.
    assert!(acme_challenge_token("/.well-known/acme-challenge/t0kEn-_9").is_some());
}

#[test]
fn mtls_gate_exempts_only_loopback_when_no_peers_installed() {
    use std::net::IpAddr;
    let ext: IpAddr = "203.0.113.7".parse().unwrap(); // public client
    let cdn: IpAddr = "192.0.2.229".parse().unwrap(); // documentation CDN peer
    let lo: IpAddr = "127.0.0.1".parse().unwrap();
    let lan: IpAddr = "10.0.0.3".parse().unwrap(); // a LAN host (NOT an installed peer here)
    let lan2: IpAddr = "192.168.1.5".parse().unwrap();

    // Plaintext :80 to an mTLS-required vhost: external/CDN peers are
    // bounced to HTTPS so an unauthenticated direct hit never reaches backends.
    assert!(mtls_gate_redirects(false, true, ext));
    assert!(mtls_gate_redirects(false, true, cdn));
    // Loopback always reaches :80 directly (on-box `/etc/hosts` fetches).
    assert!(!mtls_gate_redirects(false, true, lo));
    // (audit-2026-06-19 narrowing) An arbitrary RFC1918/LAN host is NOT exempt — it
    // is bounced to HTTPS like any other non-loopback peer. Only loopback is exempt
    // (covered in hj-core::net tests).
    assert!(mtls_gate_redirects(false, true, lan));
    assert!(mtls_gate_redirects(false, true, lan2));
    // Already on TLS, or a vhost that doesn't require mTLS: never redirect.
    assert!(!mtls_gate_redirects(true, true, ext));
    assert!(!mtls_gate_redirects(false, false, ext));
}

#[test]
fn forwarded_scheme_https_parses_cf_visitor_and_xfp() {
    use http::header::HeaderName;
    let hm = |pairs: &[(&str, &str)]| {
        let mut m = http::HeaderMap::new();
        for (k, v) in pairs {
            m.insert(
                HeaderName::from_bytes(k.as_bytes()).unwrap(),
                v.parse().unwrap(),
            );
        }
        m
    };
    // CF-Visitor (Cloudflare), spacing-tolerant.
    assert!(forwarded_scheme_is_https(&hm(&[(
        "cf-visitor",
        r#"{"scheme":"https"}"#
    )])));
    assert!(forwarded_scheme_is_https(&hm(&[(
        "cf-visitor",
        r#"{ "scheme": "https" }"#
    )])));
    assert!(!forwarded_scheme_is_https(&hm(&[(
        "cf-visitor",
        r#"{"scheme":"http"}"#
    )])));
    // X-Forwarded-Proto, incl. a proxy chain (left-most is the client scheme).
    assert!(forwarded_scheme_is_https(&hm(&[(
        "x-forwarded-proto",
        "https"
    )])));
    assert!(forwarded_scheme_is_https(&hm(&[(
        "x-forwarded-proto",
        "HTTPS"
    )])));
    assert!(forwarded_scheme_is_https(&hm(&[(
        "x-forwarded-proto",
        "https, http"
    )])));
    assert!(!forwarded_scheme_is_https(&hm(&[(
        "x-forwarded-proto",
        "http"
    )])));
    // Absent → false (the caller then keeps the connection's physical scheme).
    assert!(!forwarded_scheme_is_https(&hm(&[])));
    // NOTE: this parser is only ever consulted after the peer is confirmed a trusted
    // proxy (see `handle`), so an untrusted client setting these cannot spoof https.
}

#[test]
fn effective_https_gates_forwarded_scheme_on_trusted_proxy() {
    use http::header::HeaderName;
    let xfp_https = {
        let mut m = http::HeaderMap::new();
        m.insert(
            HeaderName::from_static("x-forwarded-proto"),
            "https".parse().unwrap(),
        );
        m
    };
    let none = http::HeaderMap::new();
    // Physical TLS is always https, regardless of trust/headers.
    assert!(effective_request_https(true, false, &none));
    // Cleartext + a TRUSTED proxy asserting https → https (the CF "Flexible" case).
    assert!(effective_request_https(false, true, &xfp_https));
    // Cleartext + UNTRUSTED peer asserting https → still http (spoof rejected). This
    // is the security-critical case: a direct :80 client cannot forge the scheme.
    assert!(!effective_request_https(false, false, &xfp_https));
    // Cleartext + trusted proxy but no header → http.
    assert!(!effective_request_https(false, true, &none));
}

#[test]
fn redirect_cdn_caching_is_denied_for_generic_redirects() {
    use http::header::{CACHE_CONTROL, LOCATION};
    // Both loop variants must be de-cached: cross-scheme (http→https) AND same-scheme
    // HTTPS slug-canonicalization (the variant the old cross-scheme-only guard missed,
    // which Cloudflare cached slug-blind and replayed on the canonical URL = self-loop).
    for loc in [
        "https://forum.example/forums/x.302/", // cross-scheme upgrade
        "https://forum.example/threads/canonical-slug.422335/", // same-scheme canonicalization
        "/threads/canonical-slug.422335/",     // relative canonicalization
    ] {
        let mut resp: Response = Response::new(Body::Empty);
        *resp.status_mut() = http::StatusCode::MOVED_PERMANENTLY;
        let h = resp.headers_mut();
        h.insert(LOCATION, http::HeaderValue::from_str(loc).unwrap());
        h.insert(
            CACHE_CONTROL,
            http::HeaderValue::from_static("public, max-age=86400, s-maxage=604800"),
        );
        h.insert(
            http::HeaderName::from_static("cloudflare-cdn-cache-control"),
            http::HeaderValue::from_static("max-age=604800"),
        );
        deny_redirect_cdn_caching(&mut resp);
        assert!(
            !resp.headers().contains_key("cloudflare-cdn-cache-control"),
            "loc={loc}"
        );
        assert_eq!(
            resp.headers().get(CACHE_CONTROL).unwrap(),
            "private, no-store",
            "loc={loc}"
        );
    }
}

#[test]
fn explicit_cacheable_redirects_keep_cdn_cache_headers() {
    use http::header::{CACHE_CONTROL, LOCATION};
    let cf_cc = http::HeaderName::from_static("cloudflare-cdn-cache-control");
    let xco = http::HeaderName::from_static("x-cache-optimizer");
    for (status, loc, label) in [
        (
            http::StatusCode::SEE_OTHER,
            "/threads/canonical-slug.422335/#post-988619",
            "redirect-temp-303",
        ),
        (
            http::StatusCode::MOVED_PERMANENTLY,
            "/threads/canonical-slug.422335/#post-90362",
            "redirect-thread-post-301",
        ),
        (
            http::StatusCode::SEE_OTHER,
            "/proxy.php?image=https%3A%2F%2Fexample.test%2Fx.png&hash=abc",
            "unfurl-image-redirect",
        ),
        (
            http::StatusCode::MOVED_PERMANENTLY,
            "/tags/windows-11/",
            "redirect-301",
        ),
        (
            http::StatusCode::PERMANENT_REDIRECT,
            "/forums/windows-help-and-support.302/",
            "redirect-308",
        ),
        (
            http::StatusCode::SEE_OTHER,
            "https://attachments.forum.example/attachments/137/137096-abc.data?token=x",
            "redirect-attach-303",
        ),
    ] {
        let mut resp: Response = Response::new(Body::Empty);
        *resp.status_mut() = status;
        let h = resp.headers_mut();
        h.insert(LOCATION, http::HeaderValue::from_str(loc).unwrap());
        h.insert(
            CACHE_CONTROL,
            http::HeaderValue::from_static("public, max-age=300, s-maxage=1800"),
        );
        h.insert(
            cf_cc.clone(),
            http::HeaderValue::from_static("max-age=1800"),
        );
        h.insert(xco.clone(), http::HeaderValue::from_static(label));

        deny_redirect_cdn_caching(&mut resp);
        assert_eq!(
            resp.headers().get(CACHE_CONTROL).unwrap(),
            "public, max-age=300, s-maxage=1800",
            "label={label}"
        );
        assert_eq!(
            resp.headers().get(&cf_cc).unwrap(),
            "max-age=1800",
            "label={label}"
        );
    }
}

#[test]
fn explicit_cacheable_redirect_with_set_cookie_is_denied() {
    use http::header::{CACHE_CONTROL, LOCATION, SET_COOKIE};
    let mut resp: Response = Response::new(Body::Empty);
    *resp.status_mut() = http::StatusCode::SEE_OTHER;
    let h = resp.headers_mut();
    h.insert(
        LOCATION,
        http::HeaderValue::from_static("/threads/canonical-slug.422335/#post-988619"),
    );
    h.insert(
        CACHE_CONTROL,
        http::HeaderValue::from_static("public, max-age=300, s-maxage=1800"),
    );
    h.insert(
        http::HeaderName::from_static("cloudflare-cdn-cache-control"),
        http::HeaderValue::from_static("max-age=1800"),
    );
    h.insert(
        http::HeaderName::from_static("x-cache-optimizer"),
        http::HeaderValue::from_static("redirect-temp-303"),
    );
    h.insert(
        SET_COOKIE,
        http::HeaderValue::from_static("xf_session=abc; Path=/; HttpOnly"),
    );

    deny_redirect_cdn_caching(&mut resp);
    assert!(!resp.headers().contains_key("cloudflare-cdn-cache-control"));
    assert_eq!(
        resp.headers().get(CACHE_CONTROL).unwrap(),
        "private, no-store"
    );
}

#[test]
fn labeled_self_redirect_is_hard_denied() {
    use http::header::{CACHE_CONTROL, LOCATION};
    // A response that carries an allow-listed label AND public cache
    // headers must STILL be de-cached when its Location points back at
    // the request's own path+query — the loop shape the allow-list must
    // never re-enable. Covers relative and absolute same-host forms.
    for loc in [
        "/tags/windows-11",
        "/tags/windows-11#frag",
        "https://forum.example/tags/windows-11",
        // Uppercase scheme and protocol-relative must not evade the deny.
        "HTTPS://forum.example/tags/windows-11",
        "//forum.example/tags/windows-11",
        // Percent-encoding of an unreserved byte (%2D = '-'): CF normalizes
        // its cache key, so this is the SAME edge entry as the request URL.
        "/tags/windows%2D11",
    ] {
        let mut resp: Response = Response::new(Body::Empty);
        *resp.status_mut() = http::StatusCode::MOVED_PERMANENTLY;
        let h = resp.headers_mut();
        h.insert(LOCATION, http::HeaderValue::from_str(loc).unwrap());
        h.insert(
            CACHE_CONTROL,
            http::HeaderValue::from_static("public, max-age=86400, s-maxage=604800"),
        );
        h.insert(
            http::HeaderName::from_static("cloudflare-cdn-cache-control"),
            http::HeaderValue::from_static("max-age=604800"),
        );
        h.insert(
            http::HeaderName::from_static("x-cache-optimizer"),
            http::HeaderValue::from_static("redirect-301"),
        );
        assert!(
            deny_labeled_self_redirect("/tags/windows-11", &mut resp),
            "loc={loc}"
        );
        assert_eq!(
            resp.headers().get(CACHE_CONTROL).unwrap(),
            "private, no-store",
            "loc={loc}"
        );
        assert!(!resp.headers().contains_key("cloudflare-cdn-cache-control"));
    }

    // NOT self: different path (the slash-append canonicalization) — untouched.
    let mut resp: Response = Response::new(Body::Empty);
    *resp.status_mut() = http::StatusCode::MOVED_PERMANENTLY;
    resp.headers_mut().insert(
        LOCATION,
        http::HeaderValue::from_static("/tags/windows-11/"),
    );
    resp.headers_mut().insert(
        CACHE_CONTROL,
        http::HeaderValue::from_static("public, max-age=86400"),
    );
    assert!(!deny_labeled_self_redirect("/tags/windows-11", &mut resp));
    assert_eq!(
        resp.headers().get(CACHE_CONTROL).unwrap(),
        "public, max-age=86400"
    );

    // Scheme-BLIND on purpose: the http->https upgrade to the SAME
    // path+query is exactly what a scheme-blind shared cache replays
    // into a loop (cache_scheme_test contract) — denied even though
    // the origin labels upgrades cacheable.
    let mut up: Response = Response::new(Body::Empty);
    *up.status_mut() = http::StatusCode::MOVED_PERMANENTLY;
    up.headers_mut().insert(
        LOCATION,
        http::HeaderValue::from_static("https://forum.example/tags/windows-11"),
    );
    up.headers_mut().insert(
        CACHE_CONTROL,
        http::HeaderValue::from_static("public, max-age=86400"),
    );
    assert!(deny_labeled_self_redirect("/tags/windows-11", &mut up));
    assert_eq!(
        up.headers().get(CACHE_CONTROL).unwrap(),
        "private, no-store"
    );

    // The normalized compare also works with the ENCODED form on the
    // request side (crawlers hit `%5F` URLs; the origin 301s to the
    // decoded canonical slug — one CF cache-key entry, i.e. a loop).
    let mut enc: Response = Response::new(Body::Empty);
    *enc.status_mut() = http::StatusCode::MOVED_PERMANENTLY;
    enc.headers_mut().insert(
        LOCATION,
        http::HeaderValue::from_static("/threads/erlang-ssh_sftpd.405371/"),
    );
    enc.headers_mut().insert(
        CACHE_CONTROL,
        http::HeaderValue::from_static("public, max-age=86400"),
    );
    assert!(deny_labeled_self_redirect(
        "/threads/erlang-ssh%5Fsftpd.405371/",
        &mut enc
    ));
}

#[test]
fn location_host_foreignness_covers_vhost_name_and_request_host() {
    // Canonical vhost name matches (case/www-insensitive) — not foreign.
    assert!(!location_host_is_foreign(
        "forum.example",
        "forum.example",
        None
    ));
    assert!(!location_host_is_foreign(
        "www.forum.example",
        "Forum.Example",
        None
    ));
    // An exact ALIAS host (resolves to the vhost but differs from its
    // canonical name) must count as same-host via the request host —
    // otherwise a backend reflecting the alias into an absolute
    // self-Location slips past the deny as "cross-host".
    assert!(!location_host_is_foreign(
        "alias.example",
        "forum.example",
        Some("alias.example")
    ));
    // Genuinely foreign target (the R2 offload shape) stays exempt even
    // when the request host is present.
    assert!(location_host_is_foreign(
        "attachments.forum.example",
        "forum.example",
        Some("forum.example")
    ));
}

#[test]
fn rewrite_env_merge_reserves_the_hj_prefix() {
    let mut ctx = bare_ctx_for_headers();
    ctx.set_env("HJ_REQUEST_PATH_QUERY", "/real".to_string());
    merge_rewrite_env(
        &mut ctx,
        vec![
            ("no-cache".into(), "1".into()),
            ("HJ_REQUEST_PATH_QUERY".into(), "/poisoned".into()),
            ("HJ_ANYTHING".into(), "x".into()),
        ],
    );
    assert_eq!(ctx.get_env("no-cache"), Some("1"));
    assert_eq!(ctx.get_env("HJ_REQUEST_PATH_QUERY"), Some("/real"));
    assert_eq!(ctx.get_env("HJ_ANYTHING"), None);
}

#[test]
fn rewrite_env_merge_applies_bang_unsets() {
    let mut ctx = bare_ctx_for_headers();
    ctx.set_env("HJ_REQUEST_PATH_QUERY", "/real".to_string());
    ctx.set_env("ok", "1".to_string());
    merge_rewrite_env(
        &mut ctx,
        vec![
            ("!ok".into(), String::new()),
            ("!HJ_REQUEST_PATH_QUERY".into(), String::new()),
        ],
    );
    assert_eq!(ctx.get_env("ok"), None);
    assert_eq!(ctx.get_env("!ok"), None);
    assert_eq!(ctx.get_env("HJ_REQUEST_PATH_QUERY"), Some("/real"));
}

#[test]
fn redirect_guard_set_on_ctx() {
    let mut ctx = bare_ctx_for_headers();
    let uri: http::Uri = "https://forum.example/tags/x?a=b".parse().unwrap();
    set_redirect_guard(&mut ctx, &uri, "alias.example");
    let guard = ctx.redirect_guard.as_ref().unwrap();
    assert_eq!(guard.path_query(), Some("/tags/x?a=b"));
    assert_eq!(guard.host, "alias.example");

    // An empty query is dropped — parity with strip_empty_query on the
    // path that doesn't normalize the URI (fast_serve).
    let mut ctx = bare_ctx_for_headers();
    let uri: http::Uri = "/tags/x?".parse().unwrap();
    set_redirect_guard(&mut ctx, &uri, "forum.example");
    let guard = ctx.redirect_guard.as_ref().unwrap();
    assert_eq!(guard.path_query(), Some("/tags/x"));
}

#[tokio::test]
async fn deny_redirect_transform_needs_the_guard() {
    use http::header::{CACHE_CONTROL, LOCATION};
    let labeled_self = || {
        let mut resp: Response = Response::new(Body::Empty);
        *resp.status_mut() = http::StatusCode::MOVED_PERMANENTLY;
        let h = resp.headers_mut();
        h.insert(LOCATION, http::HeaderValue::from_static("/tags/x"));
        h.insert(
            CACHE_CONTROL,
            http::HeaderValue::from_static("public, max-age=86400"),
        );
        h.insert(
            http::HeaderName::from_static("x-cache-optimizer"),
            http::HeaderValue::from_static("redirect-301"),
        );
        resp
    };

    // With the guard (both entry paths set it): the labeled
    // self-redirect is hard-denied at egress.
    let mut ctx = bare_ctx_for_headers();
    set_redirect_guard(
        &mut ctx,
        &"/tags/x".parse::<http::Uri>().unwrap(),
        "forum.example",
    );
    let mut resp = labeled_self();
    DenyRedirectCdnTransform.transform(&ctx, &mut resp).await;
    assert_eq!(
        resp.headers().get(CACHE_CONTROL).unwrap(),
        "private, no-store"
    );
    assert!(
        !resp.headers().contains_key("x-cache-optimizer"),
        "the internal label must not egress"
    );

    // Without it the allow-listed label keeps CDN headers — the transform
    // is BLIND to self-loops, which is why every serve path (handle AND
    // fast_serve) must call set_redirect_guard.
    let ctx = bare_ctx_for_headers();
    let mut resp = labeled_self();
    DenyRedirectCdnTransform.transform(&ctx, &mut resp).await;
    assert_eq!(
        resp.headers().get(CACHE_CONTROL).unwrap(),
        "public, max-age=86400"
    );
    assert!(!resp.headers().contains_key("x-cache-optimizer"));
}

#[test]
fn redirect_target_path_query_parses_forms() {
    assert_eq!(
        redirect_target_path_query("/threads/x.1/?a=b#frag").as_deref(),
        Some("/threads/x.1/?a=b")
    );
    assert_eq!(
        redirect_target_path_query("https://forum.example/tags/x?q=1").as_deref(),
        Some("/tags/x?q=1")
    );
    // Scheme matching is case-INsensitive (parity with lscache's
    // location_is_self — an uppercase-scheme self-loop must not evade).
    assert_eq!(
        redirect_target_path_query("HTTPS://forum.example/tags/x").as_deref(),
        Some("/tags/x")
    );
    // A bare authority is an implicit root — the homepage self-redirect
    // shape (`/` -> `https://host`) must compare equal to `/`.
    assert_eq!(
        redirect_target_path_query("https://forum.example").as_deref(),
        Some("/")
    );
    assert_eq!(
        redirect_target_path_query("https://forum.example?a=b").as_deref(),
        Some("/?a=b")
    );
    // Protocol-relative is parsed (same-scheme by construction); host
    // gating is the transform's job via redirect_target_host.
    assert_eq!(
        redirect_target_path_query("//forum.example/path").as_deref(),
        Some("/path")
    );
    assert_eq!(redirect_target_path_query("///x"), None);
    assert_eq!(redirect_target_path_query("mailto:a@b"), None);
    assert_eq!(redirect_target_path_query("threads/x"), None);
}

#[test]
fn redirect_cdn_caching_leaves_304_and_non_redirects_untouched() {
    use http::header::CACHE_CONTROL;
    let cc = "public, s-maxage=600";
    // (1) 304 Not Modified is 3xx but carries no Location — its cacheability is preserved
    // (conditional-request revalidation depends on it).
    let mut not_modified: Response = Response::new(Body::Empty);
    *not_modified.status_mut() = http::StatusCode::NOT_MODIFIED;
    not_modified
        .headers_mut()
        .insert(CACHE_CONTROL, http::HeaderValue::from_static(cc));
    deny_redirect_cdn_caching(&mut not_modified);
    assert_eq!(not_modified.headers().get(CACHE_CONTROL).unwrap(), cc);

    // (2) A 200 (not a redirect): untouched.
    let mut ok: Response = Response::new(Body::Empty);
    ok.headers_mut()
        .insert(CACHE_CONTROL, http::HeaderValue::from_static(cc));
    deny_redirect_cdn_caching(&mut ok);
    assert_eq!(ok.headers().get(CACHE_CONTROL).unwrap(), cc);

    // (3) A redirect WITHOUT a Location (degenerate) is also left alone.
    let mut bare: Response = Response::new(Body::Empty);
    *bare.status_mut() = http::StatusCode::MOVED_PERMANENTLY;
    bare.headers_mut()
        .insert(CACHE_CONTROL, http::HeaderValue::from_static(cc));
    deny_redirect_cdn_caching(&mut bare);
    assert_eq!(bare.headers().get(CACHE_CONTROL).unwrap(), cc);
}

#[test]
fn redirect_target_host_parses_absolute_http_urls_only() {
    // The cross-host redirect exemption hinges on this parse: absolute
    // http(s) or protocol-relative target -> Some(host); anything else
    // (relative = same-host, exotic schemes, empty authority) -> None ->
    // the strict deny applies.
    assert_eq!(
        redirect_target_host("HTTPS://Example.COM/x").as_deref(),
        Some("example.com")
    );
    assert_eq!(
        redirect_target_host("//cdn.example/x").as_deref(),
        Some("cdn.example")
    );
    assert_eq!(redirect_target_host("///x"), None);
    assert_eq!(
        redirect_target_host("https://attachments.forum.example/processed-images/a/b.jpg")
            .as_deref(),
        Some("attachments.forum.example")
    );
    assert_eq!(
        redirect_target_host("http://Example.COM:8080/p?q#f").as_deref(),
        Some("example.com")
    );
    assert_eq!(
        redirect_target_host("https://u:p@host.tld/x").as_deref(),
        Some("host.tld")
    );
    // IPv6 literal authority must not be mangled by the port strip.
    assert_eq!(
        redirect_target_host("https://[::1]:8443/x").as_deref(),
        Some("::1")
    );
    assert_eq!(
        redirect_target_host("https://[2001:db8::1]/x").as_deref(),
        Some("2001:db8::1")
    );
    assert_eq!(redirect_target_host("/threads/some-slug.123/"), None);
    assert_eq!(redirect_target_host("ftp://h/x"), None);
    assert_eq!(redirect_target_host("https:///nohost"), None);
}

#[test]
fn foreign_host_decache_forces_private_nostore_for_every_status() {
    use http::header::{CACHE_CONTROL, EXPIRES};
    // Unlike the redirect guard, this covers ALL statuses — a foreign-Host 200 (the
    // homepage-poison shape), a 301, a 304, a 500 — because Cloudflare edge-caches per
    // hostname regardless of status, and the page-cache bypass does NOT stop the origin
    // from SENDING a `public` response.
    for status in [
        http::StatusCode::OK,
        http::StatusCode::MOVED_PERMANENTLY,
        http::StatusCode::NOT_MODIFIED,
        http::StatusCode::INTERNAL_SERVER_ERROR,
    ] {
        let mut resp: Response = Response::new(Body::Empty);
        *resp.status_mut() = status;
        let h = resp.headers_mut();
        h.insert(
            CACHE_CONTROL,
            http::HeaderValue::from_static("public, max-age=300, s-maxage=300"),
        );
        h.insert(
            http::HeaderName::from_static("cloudflare-cdn-cache-control"),
            http::HeaderValue::from_static("max-age=600"),
        );
        h.insert(
            http::HeaderName::from_static("cdn-cache-control"),
            http::HeaderValue::from_static("max-age=600"),
        );
        h.insert(
            EXPIRES,
            http::HeaderValue::from_static("Wed, 21 Oct 2099 07:28:00 GMT"),
        );
        deny_foreign_host_cdn_caching(&mut resp);
        let cc = resp.headers().get(CACHE_CONTROL).unwrap().to_str().unwrap();
        assert_eq!(cc, "private, no-store", "status={status}");
        // No shared-cache directive of any kind survives.
        assert!(
            !cc.contains("public") && !cc.contains("s-maxage"),
            "status={status}"
        );
        assert!(
            !resp.headers().contains_key("cloudflare-cdn-cache-control"),
            "status={status}"
        );
        assert!(
            !resp.headers().contains_key("cdn-cache-control"),
            "status={status}"
        );
        assert!(!resp.headers().contains_key(EXPIRES), "status={status}");
    }
}

/// Build a minimal `ReqCtx` whose `env` is empty (enough for `apply_response_headers`,
/// which only reads `ctx.env`). Avoids spinning up a full ServerState.
pub(super) fn bare_ctx_for_headers() -> ReqCtx {
    use hj_core::config::{MimeMap, ServerConfig, VHostConfig};
    use std::collections::BTreeMap;
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};
    let server = ServerConfig {
        server_root: std::path::PathBuf::from("/tmp"),
        server_name: "test".into(),
        user: "nobody".into(),
        group: "nobody".into(),
        index_files: vec!["index.html".into()],
        tuning: Default::default(),
        quic_enable: false,
        use_ip_in_proxy_header: 0,
        expires: Default::default(),
        cache: Default::default(),
        security: Default::default(),
        suexec: Default::default(),
        ext_processors: vec![],
        php_config: None,
        listeners: vec![],
        vhosts: BTreeMap::new(),
        vhost_order: vec![],
        mime: MimeMap::default(),
        health_path: None,
        access_log_json: None,
    };
    ReqCtx {
        server: Arc::new(server),
        vhost_name: "v".into(),
        vhost: Arc::new(VHostConfig::default()),
        peer_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        client_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        is_tls: true,
        protocol: Proto::Http1,
        trusted_proxy: false,
        forwarding_trusted: false,
        env: Vec::new(),
        local_addr: SocketAddr::from(([127, 0, 0, 1], 443)),
        peer_port: 12345,
        peer_unix: false,
        tls: None,
        redirect_guard: None,
        request_time: std::time::SystemTime::now(),
        request_id: Default::default(),
    }
}

#[test]
fn rewrite_redirect_and_proxy_get_header_always_set() {
    // (#11) `.htaccess` `Header always set` must land on a rewrite-generated 3xx and on
    // a `[P]`-proxied response, exactly as it does on the Status arm — Apache/LiteSpeed
    // scope `always` to redirects and proxied responses. This exercises the same
    // apply_response_headers call the Redirect/Proxy early-return arms now make.
    let ht = Arc::new(Htaccess::parse("Header always set X-Test foo").unwrap());
    let chain = [ht];
    let ctx = bare_ctx_for_headers();

    // Redirect-shaped response (what the Redirect arm builds via `redirect`).
    let mut redir = redirect(301, "https://forum.example/canonical/");
    apply_response_headers_for_request(&ctx, &chain, "/old", "/old", None, &mut redir);
    assert_eq!(
        redir.headers().get("x-test").unwrap(),
        "foo",
        "redirect must carry always-set header"
    );

    // Proxy-shaped response (status 200, opaque upstream body).
    let mut proxied: Response = Response::new(Body::Empty);
    *proxied.status_mut() = StatusCode::OK;
    apply_response_headers_for_request(&ctx, &chain, "/api", "/api", None, &mut proxied);
    assert_eq!(
        proxied.headers().get("x-test").unwrap(),
        "foo",
        "proxied must carry always-set header"
    );
}

#[test]
fn mtls_ok_depends_on_whether_the_listener_requests_client_auth() {
    // (#16, corrected) mtls_ok gates whether forwarded client-IP headers are honored.
    // - When the listener REQUESTS client certs (clientVerify>=1, `client_auth_requested=true`):
    //   require an ACTUAL presented cert (a cert-less internal TLS peer must not be trusted).
    // - When it does NOT (--no-mtls / clientVerify=0, the prod topology, `client_auth_requested=false`):
    //   trust the network boundary — any completed TLS connection counts (pre-#16 behavior).
    // The unconditional cert requirement broke 100% of --no-mtls real-IP resolution.
    let mtls_ok = |client_auth_requested: bool, is_tls: bool, tls: &Option<hj_core::TlsParams>| {
        super::mtls_ok(client_auth_requested, is_tls, tls.as_ref())
    };
    let tls_no_cert = Some(hj_core::TlsParams::new(
        "TLSv1.3",
        "TLS_AES_256_GCM_SHA384".into(),
        None,
    ));
    let tls_cert = Some(hj_core::TlsParams::new(
        "TLSv1.3",
        "TLS_AES_256_GCM_SHA384".into(),
        Some(hj_core::ClientCert {
            subject_dn: "CN=origin".into(),
            issuer_dn: "CN=CF".into(),
            serial_hex: "01".into(),
            verified: true,
            not_before: "".into(),
            not_after: "".into(),
        }),
    ));

    // Listener requires client auth (clientVerify>=1): cert presence is decisive.
    assert!(!mtls_ok(true, false, &None)); // plaintext: never ok
    assert!(!mtls_ok(true, true, &tls_no_cert)); // TLS, no cert: NOT ok (hardening)
    assert!(mtls_ok(true, true, &tls_cert)); // TLS + presented cert: ok

    // --no-mtls / clientVerify=0 (local-test or explicit rollback mode): no cert is ever
    // requested, so trust the network boundary — any TLS connection is ok, plaintext is not.
    // THIS is the case the unconditional cert check broke (was false for every CF :443 request).
    assert!(mtls_ok(false, true, &None)); // TLS, no cert, no client-auth: ok (the fix)
    assert!(mtls_ok(false, true, &tls_no_cert)); // ditto
    assert!(!mtls_ok(false, false, &None)); // plaintext :80: not ok

    // Forwarding headers reach backends from a trusted network; on a client-auth
    // listener only with a presented cert. Plaintext from a trusted net keeps them
    // (the TCP peer address is not spoofable), unlike real-IP resolution above.
    let fwd = |trusted: bool, required: bool, tls: &Option<hj_core::TlsParams>| {
        super::forwarding_trusted(trusted, required, tls.as_ref())
    };
    assert!(!fwd(false, false, &None));
    assert!(!fwd(false, true, &tls_cert));
    assert!(fwd(true, false, &None));
    assert!(fwd(true, false, &tls_no_cert));
    assert!(!fwd(true, true, &tls_no_cert));
    assert!(!fwd(true, true, &None));
    assert!(fwd(true, true, &tls_cert));
}

#[test]
fn mtls_redirect_is_uncacheable_by_shared_caches() {
    // (#13) The mTLS HTTP->HTTPS 301 now runs through the funnel: deny_redirect_cdn_caching
    // marks it `private, no-store` so a cleartext proxy / ISP transparent cache cannot
    // cache+replay it. (requests_total/access-log wiring is exercised by handle() in prod;
    // here we lock the observable header behavior the funnel adds to the early-return 301.)
    let mut resp = redirect(301, "https://forum.example/index.php");
    deny_redirect_cdn_caching(&mut resp);
    assert_eq!(
        resp.headers().get(http::header::CACHE_CONTROL).unwrap(),
        "private, no-store"
    );
}

#[test]
fn h1_memo_hint_never_served_without_matching_slot() {
    let mut root = std::env::temp_dir();
    root.push(format!(
        "httpjet-h1-hint-slot-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let doc = root.join("doc");
    std::fs::create_dir_all(root.join("logs")).unwrap();
    std::fs::create_dir_all(&doc).unwrap();
    std::fs::write(doc.join("a.txt"), b"ALPHA").unwrap();
    std::fs::write(doc.join("x.txt"), b"XRAY").unwrap();

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    let state = runtime.block_on(async {
        let mut config = hj_core::config::ServerConfig::default();
        config.server_root = root.clone();
        let mut vh = hj_core::config::VHostConfig::default();
        vh.doc_root = doc.clone();
        config.vhosts.insert(
            "a.test".into(),
            hj_core::config::VHostDecl {
                name: "a.test".into(),
                vh_root: doc.clone(),
                config_file: root.join("conf/vhosts/a.test.xml"),
                allow_symbol_link: None,
                restrained: false,
                enable_script: false,
                config: Some(Arc::new(vh)),
            },
        );
        config.listeners.push(hj_core::config::Listener {
            name: "Default".into(),
            address: "*:80".into(),
            secure: false,
            tls: None,
            vhost_map: vec![hj_core::config::VhostMap {
                vhost: "a.test".into(),
                domains: vec!["a.test".into()],
            }],
            uds_path: None,
            proxy_protocol: false,
            proxy_protocol_peers: Vec::new(),
        });
        crate::state::ServerState::new(
            Arc::new(config),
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
        .unwrap()
    });

    // Populate fast_memo via fast_serve_uring_local and probe on the same thread.
    runtime.block_on(async {
        for path in ["/a.txt", "/x.txt"] {
            let mut req = http::Request::builder()
                .method(http::Method::GET)
                .uri(path)
                .header(http::header::HOST, "a.test")
                .body(hj_core::empty_incoming())
                .unwrap();
            let mut resume = None;
            let mut prefix = None;
            let res = super::fast_serve_uring_local(
                &state,
                "Default",
                &crate::uring::bridge::BridgeCtx::plain(
                    "127.0.0.1:12345".parse().unwrap(),
                    "127.0.0.1:80".parse().unwrap(),
                    Proto::Http1,
                ),
                &mut req,
                false,
                Default::default(),
                &mut resume,
                &mut prefix,
            )
            .await;
            assert!(res.is_some());
        }

        let mut hdrs = http::HeaderMap::new();
        hdrs.insert(http::header::HOST, http::HeaderValue::from_static("a.test"));
        let uri_a: http::Uri = "/a.txt".parse().unwrap();
        let uri_x: http::Uri = "/x.txt".parse().unwrap();

        // Populate a hint slot for /a.txt.
        let mut slot_a: Option<super::H1MemoHint> = None;
        let mut got = bytes::Bytes::new();
        let outcome = super::probe_borrowed_h1_memo_with_hint(
            &state,
            "Default",
            IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            false,
            false,
            false,
            None,
            &http::Method::GET,
            &uri_a,
            &hdrs,
            std::time::Instant::now(),
            Some(&mut slot_a),
            &mut |_, body, _| got = body.clone(),
        );
        assert!(outcome == super::BorrowedMemoOutcome::Hit);
        assert_eq!(got.as_ref(), b"ALPHA");
        assert!(slot_a.is_some());

        // Probing /x.txt with `hint_slot = None` must return /x.txt and leave slot_a untouched.
        got = bytes::Bytes::new();
        let outcome = super::probe_borrowed_h1_memo_with_hint(
            &state,
            "Default",
            IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            false,
            false,
            false,
            None,
            &http::Method::GET,
            &uri_x,
            &hdrs,
            std::time::Instant::now(),
            None,
            &mut |_, body, _| got = body.clone(),
        );
        assert!(outcome == super::BorrowedMemoOutcome::Hit);
        assert_eq!(got.as_ref(), b"XRAY");

        // Re-probing /a.txt with `slot_a` must still return /a.txt from the hint.
        got = bytes::Bytes::new();
        let outcome = super::probe_borrowed_h1_memo_with_hint(
            &state,
            "Default",
            IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            false,
            false,
            false,
            None,
            &http::Method::GET,
            &uri_a,
            &hdrs,
            std::time::Instant::now(),
            Some(&mut slot_a),
            &mut |_, body, _| got = body.clone(),
        );
        assert!(outcome == super::BorrowedMemoOutcome::Hit);
        assert_eq!(got.as_ref(), b"ALPHA");
    });
    let _ = std::fs::remove_dir_all(&root);
}

/// #1404: the shared page-hit headers were keyed by the entry's address alone, so an
/// entry freed and another allocated in its place within the same second was served
/// the first entry's headers (ETag, Link, security headers) with its own body.
#[test]
fn shared_page_hit_headers_never_follow_a_freed_entry_address() {
    fn entry() -> Arc<hj_pagecache::CachedResponse> {
        Arc::new(hj_pagecache::CachedResponse {
            status: 200,
            identity: "https\nforum.example\n/p".to_string(),
            headers: Vec::new(),
            prebuilt_headers: None,
            body: hj_pagecache::PageBody::InMem(bytes::Bytes::from_static(b"same-length")),
            variants: Vec::new(),
            variants_filled: false,
            dict_gen: 0,
            tags: Vec::new(),
            vary_cookie_name: String::new(),
            vary_value: String::new(),
            scope: hj_pagecache::PageScope::Public,
            stored_at: std::time::Instant::now(),
            ttl: std::time::Duration::from_secs(60),
            swr: std::time::Duration::ZERO,
            sie: std::time::Duration::ZERO,
        })
    }
    fn hit(entry: &Arc<hj_pagecache::CachedResponse>, etag: &'static str) -> Response {
        let mut resp = Response::new(Body::Full(bytes::Bytes::from_static(b"same-length")));
        resp.headers_mut().insert(
            http::header::DATE,
            HeaderValue::from_static("Thu, 10 Dec 2026 07:00:00 GMT"),
        );
        resp.headers_mut()
            .insert(http::header::ETAG, HeaderValue::from_static(etag));
        resp.extensions_mut().insert(lscache::PageHitSharedKey {
            entry: Some(Arc::downgrade(entry)),
            age_sec: 0,
        });
        resp
    }
    fn etag(resp: &Response) -> String {
        let shared = resp
            .extensions()
            .get::<hj_core::SharedHeaders>()
            .expect("a page hit shares its headers");
        shared.0[http::header::ETAG].to_str().unwrap().to_string()
    }
    let first = entry();
    let mut resp = hit(&first, "\"first\"");
    promote_page_hit_shared_headers(7, &mut resp);
    assert_eq!(etag(&resp), "\"first\"");
    drop(first);
    for _ in 0..256 {
        let next = entry();
        let mut resp = hit(&next, "\"next\"");
        promote_page_hit_shared_headers(7, &mut resp);
        assert_eq!(etag(&resp), "\"next\"", "served a freed entry's headers");
    }
    let mut unpinned = hit(&entry(), "\"x\"");
    unpinned
        .extensions_mut()
        .get_mut::<lscache::PageHitSharedKey>()
        .unwrap()
        .entry = None;
    promote_page_hit_shared_headers(7, &mut unpinned);
    assert!(
        unpinned
            .extensions()
            .get::<hj_core::SharedHeaders>()
            .is_none(),
        "a hit without its entry handle is not shared"
    );
}

#[test]
fn busy_pipeline_workers_send_sparse_records_before_writer_shutdown() {
    use std::sync::mpsc;
    use std::time::Duration;
    let dir = std::env::temp_dir().join(format!("hj-busy-log-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let make = |name| {
        Arc::new(hj_log::AccessLogger::spawn(
            dir.join(name),
            hj_log::LogFormat::Common,
            0,
            0,
            false,
        ))
    };
    let sparse = make("sparse.log");
    let busy = make("busy.log");
    let logs = PipelineLogs::new(3);
    let workers = logs.clone();
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(3)
        .on_thread_start(move || workers.attach())
        .on_thread_stop(flush_access_chunks)
        .enable_all()
        .build()
        .unwrap();
    let ticker = rt.spawn(logs.clone().run());
    let (tx, rx) = mpsc::channel();
    let mut handles = Vec::new();
    // Pin two workers in one poll each. The third runs the common timer.
    for worker in 0..2 {
        let sparse = sparse.clone();
        let busy = busy.clone();
        let tx = tx.clone();
        let (release, held) = mpsc::channel();
        let task = rt.spawn(async move {
            chunk_access_line(&sparse, |buf, _| {
                buf.extend_from_slice(format!("sparse-{worker}\n").as_bytes())
            });
            for id in 0..256 {
                chunk_access_line(&busy, |buf, _| {
                    buf.extend_from_slice(format!("busy-{worker}-{id}\n").as_bytes())
                });
            }
            assert!(!ACCESS_CHUNKS.with(|c| c.borrow().iter().any(|(_, e)| e.lines > 0)));
            tx.send(()).unwrap();
            held.recv_timeout(Duration::from_secs(5)).unwrap();
        });
        handles.push((task, release));
    }
    drop(tx);
    for _ in 0..2 {
        rx.recv_timeout(Duration::from_secs(3)).unwrap();
    }
    let start = std::time::Instant::now();
    while !std::fs::read_to_string(dir.join("sparse.log")).is_ok_and(|s| s.lines().count() == 2) {
        assert!(
            start.elapsed() < Duration::from_secs(2),
            "a busy thread kept the sparse record"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    ticker.abort();
    rt.block_on(async {
        let _ = ticker.await;
        // No timer or park hook will publish this final line.
        let final_log = sparse.clone();
        rt.spawn(async move {
            pipeline_access_line(&final_log, std::time::Instant::now(), |buf, _| {
                buf.extend_from_slice(b"last\n")
            });
        })
        .await
        .unwrap();
        logs.close();
        for logger in [&sparse, &busy] {
            (**logger).clone().shutdown().await;
        }
        for (task, release) in handles {
            release.send(()).unwrap();
            task.await.unwrap();
        }
    });
    drop(rt);
    for (log, name, expected) in [(sparse, "sparse", 3), (busy, "busy", 512)] {
        assert_eq!(log.dropped_lines(), 0);
        let lines = std::fs::read_to_string(dir.join(format!("{name}.log"))).unwrap();
        assert_eq!(lines.lines().count(), expected);
        assert_eq!(
            lines
                .lines()
                .collect::<std::collections::HashSet<_>>()
                .len(),
            expected
        );
    }
    std::fs::remove_dir_all(dir).unwrap();
}
