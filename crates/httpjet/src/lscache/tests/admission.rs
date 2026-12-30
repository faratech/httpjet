use super::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelled_file_fill_keeps_its_budget_until_the_worker_finishes() {
    use super::*;
    let budget = Arc::new(BodyBufferBudget::new(256));
    let mut lease = BodyBufferLease::new(budget.clone());
    assert!(lease.reserve(128));
    let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel(1);
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let file = hj_core::FileBody {
        path: std::path::PathBuf::from("unused-fixture"),
        file: None,
        len: 128,
        range: None,
        cached: None,
    };
    let task = tokio::spawn(blocking_file_fill(lease, move || {
        entered_tx.send(()).unwrap();
        release_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        (Some(Bytes::from(vec![7u8; 128])), file)
    }));
    tokio::task::spawn_blocking(move || entered_rx.recv_timeout(Duration::from_secs(5)).unwrap())
        .await
        .unwrap();
    task.abort();
    assert!(task.await.is_err());
    assert_eq!(
        budget.in_flight(),
        128,
        "the detached read still owns its reservation"
    );
    release_tx.send(()).unwrap();
    for _ in 0..500 {
        if budget.in_flight() == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        budget.in_flight(),
        0,
        "the abandoned worker output releases once"
    );
}

#[test]
fn response_memo_deadline_never_crosses_age_or_freshness_boundary() {
    let now = Instant::now();
    let born = now - Duration::from_millis(750);
    assert_eq!(
        response_memo_deadline(born, Duration::from_secs(5), now),
        Some(now + Duration::from_millis(250))
    );
    assert_eq!(
        response_memo_deadline(born, Duration::from_millis(900), now),
        Some(now + Duration::from_millis(150))
    );
    assert_eq!(
        response_memo_deadline(born, Duration::from_millis(750), now),
        None
    );
    assert_eq!(
        response_memo_deadline(now + Duration::from_secs(1), Duration::from_secs(5), now),
        None
    );
    assert_eq!(response_memo_deadline(now, Duration::MAX, now), None);
}

// Regression: the io_uring on-core fast path (`uring::CoreHandler::fast` →
// `cache_lookup`) calls `spawn_guarded` from a monoio thread with NO ambient tokio
// reactor. A bare `tokio::spawn` there panics ("no reactor running") and, under
// panic=abort, SIGABRTs the whole process — a live prod crash loop (2026-06-20).
// With the pipeline runtime captured in PIPELINE_RT, the task must run there even
// when spawned from a thread that is not inside any tokio runtime.
#[test]
fn spawn_guarded_runs_from_non_tokio_thread() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    let _ = PIPELINE_RT.set(rt.handle().clone());

    let registry = RefreshRegistry::new(2);
    let (tx, rx) = std::sync::mpsc::channel();
    // Spawn from a plain OS thread: no ambient tokio runtime in scope, exactly like
    // the monoio io_uring core. Pre-fix this panicked; post-fix it must enqueue.
    std::thread::spawn(move || {
        spawn_guarded(&registry, 0xC0FFEE, async move {
            let _ = tx.send(());
        });
    })
    .join()
    .unwrap();

    rx.recv_timeout(Duration::from_secs(5))
        .expect("guarded task ran on the captured pipeline runtime");
}

#[test]
fn xf_error_page_detected_only_for_the_error_template() {
    let html = hdrs(&[("content-type", "text/html; charset=utf-8")]);
    // A XenForo error page: data-template="error" in the <html> tag → never cache.
    let err = br#"<!DOCTYPE html><html id="XF" data-template="error" lang="en"><head>"#;
    assert!(is_xf_error_page(200, &html, err));
    // A normal page carries a different content template → cacheable.
    let ok = br#"<!DOCTYPE html><html id="XF" data-template="thread_view" lang="en"><head>"#;
    assert!(!is_xf_error_page(200, &html, ok));
    let home = br#"<html data-template="forum_list">"#;
    assert!(!is_xf_error_page(200, &html, home));
    // Must not false-positive on a longer template name that merely starts with "error".
    let close = br#"<html data-template="error_report_form">"#;
    assert!(!is_xf_error_page(200, &html, close));
}

#[test]
fn xf_error_page_only_for_200_html() {
    let html = hdrs(&[("content-type", "text/html")]);
    let err = br#"<html data-template="error">"#;
    // Non-200 is excluded by the cacheable-status gate already.
    assert!(!is_xf_error_page(301, &html, err));
    // Non-HTML (e.g. an API/JSON 200) is never scanned.
    let json = hdrs(&[("content-type", "application/json")]);
    assert!(!is_xf_error_page(200, &json, err));
}

#[test]
fn event_stream_content_type_is_case_insensitive() {
    assert!(is_event_stream("text/event-stream"));
    assert!(is_event_stream("Text/Event-Stream; charset=utf-8"));
    assert!(!is_event_stream("text/plain; note=text/event-stream"));
}

#[test]
fn xf_error_marker_past_scan_window_is_ignored() {
    // The marker lives in the <html> tag near the top; a stray occurrence deep in a large
    // body (e.g. a forum post quoting the attribute) must not block caching a normal page.
    let html = hdrs(&[("content-type", "text/html")]);
    let mut body = vec![b' '; 9000];
    body.extend_from_slice(br#"data-template="error""#);
    assert!(!is_xf_error_page(200, &html, &body));
}

/// #985: the substring search answers exactly what the former `windows` scan did,
/// including a marker that ends on, or straddles, the 8 KiB scan boundary.
#[test]
fn xf_error_marker_scan_matches_the_window_scan_at_the_boundary() {
    const MARKER: &[u8] = br#"data-template="error""#;
    fn window_scan(body: &[u8]) -> bool {
        let head = &body[..body.len().min(8192)];
        head.windows(MARKER.len()).any(|w| w == MARKER)
    }
    let check = |body: &[u8]| {
        assert_eq!(
            is_xf_error_body(200, "text/html", body),
            window_scan(body),
            "len {}",
            body.len()
        );
    };
    check(b"");
    check(&MARKER[..MARKER.len() - 1]);
    check(MARKER);
    for at in (8192 - MARKER.len() - 3)..=8192 {
        for tail in [0usize, 1, 64] {
            let mut body = vec![b' '; at];
            body.extend_from_slice(MARKER);
            body.extend(std::iter::repeat_n(b' ', tail));
            check(&body);
        }
    }
    let mut ends_on_boundary = vec![b' '; 8192 - MARKER.len()];
    ends_on_boundary.extend_from_slice(MARKER);
    assert!(is_xf_error_body(200, "text/html", &ends_on_boundary));
    let mut straddles = vec![b' '; 8192 - MARKER.len() + 1];
    straddles.extend_from_slice(MARKER);
    assert!(!is_xf_error_body(200, "text/html", &straddles));
}

#[test]
fn strip_removes_control_headers_only() {
    let mut h = hdrs(&[
        ("x-litespeed-cache-control", "public,max-age=60"),
        ("x-litespeed-tag", "public, T1"),
        ("x-litespeed-vary", "cookie=xf_style_id"),
        ("x-litespeed-purge", "T1"),
        ("cache-control", "public, max-age=60"),
        ("cloudflare-cdn-cache-control", "max-age=600"),
    ]);
    strip_control_headers(&mut h);
    assert!(!h.contains_key("x-litespeed-cache-control"));
    assert!(!h.contains_key("x-litespeed-tag"));
    assert!(!h.contains_key("x-litespeed-vary"));
    assert!(!h.contains_key("x-litespeed-purge"));
    // CF-facing cache headers must survive.
    assert!(h.contains_key("cache-control"));
    assert!(h.contains_key("cloudflare-cdn-cache-control"));
}

fn script_hdrs(pairs: &[(&'static str, &'static str)]) -> HeaderMap {
    let mut h = HeaderMap::new();
    for (k, v) in pairs {
        h.insert(HeaderName::from_static(k), HeaderValue::from_static(v));
    }
    h
}

/// The on-core handover for a script GET is the page cache's own verdict: a plain response
/// finishes on the serving core; anything the store step would act on goes to dispatch.
#[test]
fn fill_capacity_follows_the_recent_average_with_headroom() {
    use std::sync::atomic::AtomicUsize;
    let hint = AtomicUsize::new(0);
    assert_eq!(
        fill_capacity(&hint, usize::MAX),
        0,
        "no history: the default capacity decides"
    );
    fill_observed(&hint, 800_000);
    assert_eq!(hint.load(std::sync::atomic::Ordering::Relaxed), 800_000);
    let cap = fill_capacity(&hint, usize::MAX);
    assert!(
        cap >= 900_000 && cap % 4096 == 0,
        "an eighth of headroom, page-rounded: {cap}"
    );
    fill_observed(&hint, 400_000);
    assert_eq!(
        hint.load(std::sync::atomic::Ordering::Relaxed),
        700_000,
        "weight 1/4"
    );
    fill_observed(&hint, 100 << 20);
    assert!(
        fill_capacity(&hint, usize::MAX) <= FILL_HINT_MAX,
        "a huge body never asks for more than the cap"
    );
    assert!(
        fill_capacity(&hint, 10_000) <= 10_000,
        "the limit always wins"
    );
}

#[test]
fn idle_fill_reuse_charges_capacity_and_falls_back_without_waiting() {
    use super::*;
    let small = hj_core::BODY_BUF_CAP;
    let large = small * 2;
    let budget = Arc::new(BodyBufferBudget::new(large as u64));
    let mut lease = BodyBufferLease::new(budget.clone());
    assert!(lease.reserve(65536));
    let mut spare = vec![8u8; large];
    let address = spare.as_ptr();
    spare.clear();
    let buffers = std::sync::Mutex::new(vec![Vec::with_capacity(large * 2), spare]);
    {
        let _busy = buffers.lock().unwrap();
        assert!(take_idle_large(&buffers, small + 1, large, 0, &mut lease).is_none());
    }
    // The original lease and pool both survive a failed reservation.
    assert!(take_idle_large(&buffers, small + 1, large, 1, &mut lease).is_none());
    assert_eq!(lease.held(), 65536);
    assert_eq!(budget.rejected(), 0);
    assert_eq!(buffers.lock().unwrap().len(), 2);
    let mut selected = take_idle_large(&buffers, small + 1, large, 0, &mut lease).unwrap();
    assert_eq!(selected.as_ptr(), address);
    assert!(selected.is_empty());
    assert_eq!(budget.in_flight(), large as u64);
    selected.extend_from_slice(b"valid bytes");
    assert_eq!(selected, b"valid bytes");
    drop(selected);
    drop(lease);
    assert_eq!(budget.in_flight(), 0);
}

#[test]
fn moves_only_empty_large_spares_within_the_requested_range() {
    use super::*;
    let budget = Arc::new(BodyBufferBudget::new(16 * 1024 * 1024));
    let mut lease = BodyBufferLease::new(budget.clone());
    let mb = 1024 * 1024;
    let make = |n| Vec::<u8>::with_capacity(n);
    let buffers = std::sync::Mutex::new(vec![make(mb), make(3 * mb), vec![7; 2 * mb]]);
    // The copied input spans still occupy their original reservation.
    assert!(lease.reserve((2 * mb) as u64));
    assert!(take_idle_large(&buffers, mb + 1, mb, 0, &mut lease).is_none());
    let buf = take_idle_large(&buffers, mb + 1, 2 * mb, (2 * mb) as u64, &mut lease).unwrap();
    assert_eq!(buf.capacity(), 3 * mb);
    assert_eq!(lease.held(), (5 * mb) as u64);
    drop((buf, lease));
    let mut lease = BodyBufferLease::new(budget.clone());
    let partial = take_idle_large(&buffers, mb, 2 * mb, 0, &mut lease).unwrap();
    assert_eq!(partial.capacity(), mb);
    assert_eq!(buffers.lock().unwrap().len(), 1);
    drop((partial, lease));
    assert_eq!(budget.in_flight(), 0);
}

#[test]
fn a_larger_returned_buffer_replaces_the_smallest_in_a_full_pool() {
    let cap = |n: usize| Vec::<u8>::with_capacity(n);
    let mut pool = vec![cap(300_000), cap(500_000)];
    keep_big_fill_buf(&mut pool, cap(200_000));
    let mut sizes: Vec<_> = pool.iter().map(Vec::capacity).collect();
    sizes.sort();
    assert!(
        sizes[0] >= 300_000 && sizes[1] >= 500_000,
        "a smaller one is not kept"
    );
    keep_big_fill_buf(&mut pool, cap(900_000));
    let mut sizes: Vec<_> = pool.iter().map(Vec::capacity).collect();
    sizes.sort();
    assert!(
        sizes[0] >= 500_000 && sizes[1] >= 900_000,
        "the smallest was replaced"
    );
    assert_eq!(pool.len(), FILL_BIG_BUFS_KEEP);
}

#[test]
fn big_fill_buffers_are_reused_but_only_two_are_kept() {
    let big = hj_core::BODY_BUF_CAP + 4096;
    let a = take_fill_buf(big);
    assert!(a.capacity() >= big);
    let a_ptr = a.as_ptr();
    give_fill_buf(a);
    let again = take_fill_buf(big);
    assert_eq!(
        again.as_ptr(),
        a_ptr,
        "the pooled buffer comes back, already resident"
    );
    assert!(again.is_empty());
    let (b, c, d) = (take_fill_buf(big), take_fill_buf(big), take_fill_buf(big));
    give_fill_buf(again);
    give_fill_buf(b);
    give_fill_buf(c);
    give_fill_buf(d);
    let kept = FILL_BIG_BUFS.lock().unwrap().len();
    assert!(
        kept <= FILL_BIG_BUFS_KEEP,
        "at most two kept resident, saw {kept}"
    );
    FILL_BIG_BUFS.lock().unwrap().clear();
}

#[test]
fn a_frozen_big_fill_buffer_returns_to_the_pool_on_the_last_drop() {
    FILL_BIG_BUFS.lock().unwrap().clear();
    let mut buf = take_fill_buf(hj_core::BODY_BUF_CAP * 2);
    buf.extend_from_slice(&[7u8; 1000]);
    let ptr = buf.as_ptr();
    let bytes = freeze_fill_buf(buf);
    let slice = bytes.slice(10..20);
    drop(bytes);
    assert_eq!(
        FILL_BIG_BUFS.lock().unwrap().len(),
        0,
        "a slice still holds the buffer"
    );
    drop(slice);
    let pool = FILL_BIG_BUFS.lock().unwrap();
    assert_eq!(pool.len(), 1);
    assert_eq!(pool[0].as_ptr(), ptr);
    assert!(pool[0].is_empty());
}

#[tokio::test]
async fn oncore_script_get_handover_follows_the_classifier() {
    let (state, ctx, _store) = cache_test_ctx();
    let ok = StatusCode::OK;
    let needs = |status, h: &HeaderMap| oncore_get_needs_dispatch(&state, &ctx, status, h);
    assert!(
        !needs(ok, &script_hdrs(&[("content-type", "text/plain")])),
        "plain 200 stays on-core"
    );
    assert!(!needs(StatusCode::NO_CONTENT, &script_hdrs(&[])));
    assert!(
        needs(
            ok,
            &script_hdrs(&[("x-litespeed-cache-control", "public,max-age=60")])
        ),
        "opt-in"
    );
    let nocache = script_hdrs(&[("x-litespeed-cache-control", "no-cache")]);
    let mut plain = ctx.clone();
    plain.vhost_name = "plain.example".into();
    assert!(
        !oncore_get_needs_dispatch(&state, &plain, ok, &nocache),
        "an explicit no-cache is never stored: finished on-core"
    );
    assert!(
        needs(ok, &nocache),
        "a control header on a capsule vhost is read by the capsule store"
    );
    assert!(
        needs(ok, &script_hdrs(&[("x-litespeed-purge", "tag=T1")])),
        "purge"
    );
    assert!(needs(ok, &script_hdrs(&[("set-cookie", "a=b")])), "cookie");
    assert!(
        needs(StatusCode::NOT_FOUND, &script_hdrs(&[])),
        "any other status"
    );
    assert!(needs(
        StatusCode::FOUND,
        &script_hdrs(&[("location", "/x")])
    ));
}

/// #492: with the opt-in configured, an app-opted 404 and a `/whats-new/` 303 are stored and
/// then hit; a 303 elsewhere, a self-redirecting 303, and a 404 that sets a private cookie
/// are not.
#[tokio::test]
async fn opted_in_404_and_allowlisted_303_are_cached_but_nothing_else() {
    let (state, ctx, store) =
        cache_test_ctx_with(crate::state::XfCapsuleConfig::disabled(), |cfg| {
            cfg.opt_in_status = vec![404, 410, 303];
            cfg.opt_in_303_prefixes = vec!["/whats-new/".into()];
            cfg.private_cookies = vec!["xf_session".into()];
        });
    let run = |path: &'static str, status: u16, extra: Vec<(&'static str, &'static str)>| {
        let state = state.clone();
        let ctx = ctx.clone();
        let store = store.clone();
        async move {
            let method = Method::GET;
            let identity = format!("https\nforum.example\n{path}");
            let cc = CacheCtx {
                enabled: true,
                method: &method,
                host: "forum.example",
                cookie: None,
                identity: &identity,
                req_path: path,
                req_query: "",
                chain: &[],
                render_epoch: store.purge_epoch(),
                has_range: false,
                vary_value: None,
                host_foreign: false,
                origin: None,
                ua_class: None,
                header_vary: None,
                env_vary: false,
            };
            let _ = cache_lookup(&state, &ctx, &cc, None, false, None);
            let mut resp = http::Response::builder()
                .status(status)
                .header(CONTENT_TYPE, "text/html")
                .header(HDR_CACHE_CONTROL, "public,max-age=86400");
            for (k, v) in extra {
                resp = resp.header(k, v);
            }
            let body = if status == 404 {
                &b"<p>gone</p>"[..]
            } else {
                &b""[..]
            };
            let _ = cache_store(
                &state,
                &ctx,
                &cc,
                resp.body(Body::Full(Bytes::from_static(body))).unwrap(),
            )
            .await;
            matches!(
                cache_lookup(&state, &ctx, &cc, None, false, None),
                CacheOutcome::Hit(_)
            )
        }
    };
    assert!(
        run("/missing-page/", 404, vec![]).await,
        "an opted-in 404 is cached"
    );
    assert!(
        run(
            "/whats-new/posts/",
            303,
            vec![("location", "https://forum.example/whats-new/posts/42/")]
        )
        .await,
        "an allowlisted 303 is cached"
    );
    assert!(
        !run(
            "/threads/slug.1/latest",
            303,
            vec![("location", "https://forum.example/threads/slug.1/page-9")]
        )
        .await,
        "a 303 outside the allowlist is not"
    );
    assert!(
        !run(
            "/whats-new/",
            303,
            vec![("location", "https://forum.example/whats-new/")]
        )
        .await,
        "a self-redirect is never cached"
    );
    assert!(
        !run(
            "/cookie-404/",
            404,
            vec![("set-cookie", "xf_session=abc; path=/")]
        )
        .await,
        "a 404 setting a private cookie is not"
    );
    for (path, name) in [
        ("/cookie-dot-404/", "xf.session=abc; path=/"),
        ("/cookie-space-404/", "xf session=abc; path=/"),
    ] {
        assert!(!run(path, 404, vec![("set-cookie", name)]).await);
    }
}

/// #490: the fill response Cloudflare caches must carry the same synthesized validator as
/// every later hit, and a response that was not stored must carry none.
#[tokio::test]
async fn fill_response_carries_the_stored_etag() {
    let (state, ctx, store) = cache_test_ctx();
    let method = Method::GET;
    let cc = CacheCtx {
        enabled: true,
        method: &method,
        host: "forum.example",
        cookie: None,
        identity: "https\nforum.example\n/etag",
        req_path: "/etag",
        req_query: "",
        chain: &[],
        render_epoch: store.purge_epoch(),
        has_range: false,
        vary_value: None,
        host_foreign: false,
        origin: None,
        ua_class: None,
        header_vary: None,
        env_vary: false,
    };
    // The lookup that precedes a real render records the admission sighting.
    assert!(matches!(
        cache_lookup(&state, &ctx, &cc, None, false, None),
        CacheOutcome::Miss(_)
    ));
    let fill = cache_store(
        &state,
        &ctx,
        &cc,
        http::Response::builder()
            .status(200)
            .header(CONTENT_TYPE, "text/html")
            .header(HDR_CACHE_CONTROL, "public,max-age=600")
            .body(Body::Full(Bytes::from_static(b"<p>page</p>")))
            .unwrap(),
    )
    .await;
    let fill_etag = fill.headers().get(ETAG).cloned().expect("fill has an ETag");
    assert!(fill_etag.to_str().unwrap().starts_with("W/\"pc"));
    let CacheOutcome::Hit(hit) = cache_lookup(&state, &ctx, &cc, None, false, None) else {
        panic!("second request must hit");
    };
    assert_eq!(hit.headers().get(ETAG), Some(&fill_etag));

    let not_stored = cache_store(
        &state,
        &ctx,
        &CacheCtx {
            enabled: true,
            identity: "https\nforum.example\n/etag-private",
            req_path: "/etag-private",
            ..cc
        },
        http::Response::builder()
            .status(200)
            .header(CONTENT_TYPE, "text/html")
            .header(HDR_CACHE_CONTROL, "no-cache")
            .body(Body::Full(Bytes::from_static(b"<p>page</p>")))
            .unwrap(),
    )
    .await;
    assert!(not_stored.headers().get(ETAG).is_none());
}

/// #985: a buffered miss the admission sketch rejects hashes no validator and carries
/// none; once admitted it hashes once, and the fill, the hit and the body hash agree.
#[tokio::test]
async fn buffered_store_hashes_the_validator_only_when_admitted() {
    let (state, ctx, store) = cache_test_ctx();
    let method = Method::GET;
    let identity = "https\nforum.example\n/admit";
    let cc = page_cc(&method, "/admit", identity, store.purge_epoch());

    let before = stored_etag_hashes();
    let rejected = cache_store(&state, &ctx, &cc, opted_in_page(b"<p>page</p>")).await;
    assert_eq!(
        stored_etag_hashes(),
        before,
        "a rejected miss hashes nothing"
    );
    assert!(rejected.headers().get(ETAG).is_none());
    assert_eq!(rejected.headers().get(HDR_CACHE_STATUS).unwrap(), "miss");
    assert_eq!(store.entry_count(), 0);

    assert!(matches!(
        cache_lookup(&state, &ctx, &cc, None, false, None),
        CacheOutcome::Miss(_)
    ));
    let fill = cache_store(&state, &ctx, &cc, opted_in_page(b"<p>page</p>")).await;
    assert_eq!(stored_etag_hashes(), before + 1);
    let fill_etag = fill
        .headers()
        .get(ETAG)
        .cloned()
        .expect("admitted fill ETag");
    assert_eq!(fill_etag, hit::weak_etag(b"<p>page</p>").as_str());
    let CacheOutcome::Hit(hit) = cache_lookup(&state, &ctx, &cc, None, false, None) else {
        panic!("the admitted miss was stored");
    };
    assert_eq!(hit.headers().get(ETAG), Some(&fill_etag));
}

/// A response whose body ended at the upstream's close is never stored: it cannot
/// be told from one that was cut short.
#[tokio::test]
async fn a_close_delimited_response_is_not_stored() {
    let (state, ctx, store) = cache_test_ctx();
    let get = Method::GET;
    let cc = page_cc(
        &get,
        "/feed/",
        "https\nforum.example\n/feed/",
        store.purge_epoch(),
    );
    let response = |marked: bool| {
        let mut resp = http::Response::builder()
            .status(200)
            .header(CONTENT_TYPE, "text/html")
            .header(HDR_CACHE_CONTROL, "public,max-age=60")
            .body(Body::Full(Bytes::from_static(b"<p>part of a pa")))
            .unwrap();
        if marked {
            resp.extensions_mut().insert(hj_core::CloseDelimitedBody);
        }
        resp
    };
    for _ in 0..3 {
        let _ = cache_lookup(&state, &ctx, &cc, None, false, None);
    }
    let served = cache_store(&state, &ctx, &cc, response(true)).await;
    assert_eq!(served.status(), 200);
    assert_eq!(store.entry_count(), 0);
    let _ = cache_store(&state, &ctx, &cc, response(false)).await;
    assert_eq!(
        store.entry_count(),
        1,
        "the same response, framed, is stored"
    );
}

/// #985: the streamed store adds its validator only after admission too, and the
/// admitted entry's ETag is still the hash of the whole streamed body.
#[tokio::test]
async fn streamed_store_hashes_the_validator_only_when_admitted() {
    let (state, ctx, store) = stream_fill_ctx();
    let method = Method::GET;
    let identity = "https\nforum.example\n/stream-admit".to_string();
    let cc = page_cc(&method, "/stream-admit", &identity, store.purge_epoch());
    let before = stored_etag_hashes();

    for admitted in [false, true] {
        // The uncounted probe leaves the sketch empty, so the first fill is rejected.
        let probe = if admitted {
            cache_lookup(&state, &ctx, &cc, None, false, None)
        } else {
            cache_lookup_fast_path(&state, &ctx, &cc, None)
        };
        let CacheOutcome::Miss(key_hash) = probe else {
            panic!("admitted={admitted}: misses");
        };
        let Enter::Leader(guard) = state.page_cache_inflight.enter(key_hash, 0) else {
            panic!("admitted={admitted}: leads");
        };
        let (feed, resp) = fed_page(None);
        let resp = cache_store_leading(&state, &ctx, &cc, resp, &mut Some(guard)).await;
        let Body::Stream(mut body) = resp.into_body() else {
            panic!("admitted={admitted}: streams");
        };
        let Enter::Follower(follower) = state.page_cache_inflight.enter(key_hash, 0) else {
            panic!("admitted={admitted}: still in flight");
        };
        feed.send(Ok(Bytes::from_static(b"<head>"))).unwrap();
        feed.send(Ok(Bytes::from_static(b"<body>"))).unwrap();
        drop(feed);
        assert_eq!(next_data(&mut body).await.unwrap(), "<head>");
        assert_eq!(next_data(&mut body).await.unwrap(), "<body>");
        assert!(next_data(&mut body).await.is_none());
        tokio::time::timeout(Duration::from_secs(5), follower.wait())
            .await
            .expect("the store attempt releases the leader");
        assert_eq!(stored_etag_hashes(), before + usize::from(admitted));
    }
    let CacheOutcome::Hit(hit) = cache_lookup(&state, &ctx, &cc, None, false, None) else {
        panic!("the admitted stream was stored");
    };
    assert_eq!(
        hit.headers().get(ETAG).unwrap(),
        hit::weak_etag(b"<head><body>").as_str()
    );
}

#[test]
fn public_publication_returns_before_install_and_holds_the_leader_until_settled() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .max_blocking_threads(1)
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        for cancel in ["none", "purge", "reload", "saturated"] {
            let nonce = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let root =
                std::env::temp_dir().join(format!("hj-queued-{}-{nonce}", std::process::id()));
            std::fs::create_dir(&root).unwrap();
            let (mut state, ctx, store) =
                cache_test_ctx_with(crate::state::XfCapsuleConfig::disabled(), |cfg| {
                    cfg.store_path = Some(root.clone());
                    cfg.max_mem_bytes = 8 << 20;
                    cfg.max_disk_bytes = 8 << 20;
                    cfg.max_obj_bytes = 1 << 20;
                });
            let mutable = Arc::get_mut(&mut state).unwrap();
            mutable.publications = Arc::new(publication::Publisher::new(true));
            if cancel == "saturated" {
                mutable.body_budget = Arc::new(BodyBufferBudget::new(1));
            }
            store.load_from_disk(|_| {});
            let method = Method::GET;
            let cc = page_cc(
                &method,
                "/public",
                "https\nforum.example\n/public",
                store.purge_epoch(),
            );
            let CacheOutcome::Miss(hash) = cache_lookup(&state, &ctx, &cc, None, false, None)
            else {
                panic!("expected miss");
            };
            let Enter::Leader(mut guard) = state.page_cache_inflight.enter(hash, 0) else {
                panic!("expected leader");
            };
            guard.allow_publication();
            let Enter::Follower(waiter) = state.page_cache_inflight.enter(hash, 0) else {
                panic!("expected follower");
            };
            let mut leader = Some(guard);
            // The only blocking thread is parked, so client progress cannot
            // depend on disk work. Drop of the sender also releases on unwind.
            let (release, hold) = std::sync::mpsc::channel::<()>();
            let (started, ready) = tokio::sync::oneshot::channel();
            let blocker = tokio::task::spawn_blocking(move || {
                let _ = started.send(());
                let _ = hold.recv_timeout(Duration::from_secs(5));
            });
            ready.await.unwrap();
            let mut r = Response::new(Body::Full(Bytes::from_static(b"public response")));
            r.headers_mut().insert(
                HDR_CACHE_CONTROL,
                HeaderValue::from_static("public,max-age=600"),
            );
            r.headers_mut()
                .insert(HDR_TAG, HeaderValue::from_static("queued"));
            r.headers_mut()
                .insert(CONTENT_TYPE, HeaderValue::from_static("text/plain"));
            let reply = cache_store_leading(&state, &ctx, &cc, r, &mut leader).await;
            assert!(reply.headers().contains_key(ETAG));
            assert!(!reply.headers().contains_key(HDR_TAG));
            assert!(matches!(reply.body(),Body::Full(b) if b.as_ref()==b"public response"));
            if cancel == "saturated" {
                assert!(leader.is_some());
                assert_eq!(store.entry_count(), 1);
                drop(leader);
            } else {
                assert!(leader.is_none());
                assert!(!waiter.is_completed());
                assert!(state.body_budget.in_flight() > 0);
                assert_eq!(store.entry_count(), 0);
                if cancel == "purge" {
                    store.purge_all();
                }
                if cancel == "reload" {
                    store.activate_generation(state.generation + 1);
                }
            }
            drop(release);
            blocker.await.unwrap();
            assert!(
                state
                    .publications
                    .close_and_drain(Duration::from_secs(3))
                    .await
            );
            assert!(waiter.is_completed());
            assert_eq!(state.body_budget.in_flight(), 0);
            assert_eq!(
                store.entry_count(),
                u64::from(matches!(cancel, "none" | "saturated"))
            );
            if cancel == "none" {
                assert!(matches!(
                    cache_lookup(&state, &ctx, &cc, None, false, None),
                    CacheOutcome::Hit(_)
                ));
            }
            std::fs::remove_dir_all(root).unwrap();
        }
    });
}

/// A caller that keeps its flight to itself ends it on return, so its page is stored by then.
#[tokio::test]
async fn a_store_whose_flight_stays_with_the_caller_is_not_deferred() {
    let root = std::env::temp_dir().join(format!("hj-inplace-{}", std::process::id()));
    std::fs::create_dir_all(&root).unwrap();
    let (state, ctx, store) =
        cache_test_ctx_with(crate::state::XfCapsuleConfig::disabled(), |cfg| {
            cfg.store_path = Some(root.clone());
            cfg.max_mem_bytes = 8 << 20;
            cfg.max_disk_bytes = 8 << 20;
        });
    store.load_from_disk(|_| {});
    let get = Method::GET;
    let cc = page_cc(
        &get,
        "/now",
        "https\nforum.example\n/now",
        store.purge_epoch(),
    );
    assert!(matches!(
        cache_lookup(&state, &ctx, &cc, None, false, None),
        CacheOutcome::Miss(_)
    ));
    let page = http::Response::builder()
        .status(200)
        .header(CONTENT_TYPE, "text/html")
        .header(HDR_CACHE_CONTROL, "public,max-age=60")
        .body(Body::Full(Bytes::from_static(b"<p>page</p>")))
        .unwrap();
    let _ = after_reply::scope(cache_store(&state, &ctx, &cc, page)).await;
    assert_eq!(store.entry_count(), 1);
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn observing_static_followers_never_changes_the_configured_threshold() {
    let (mut state, ctx, store) = cache_test_ctx();
    let mutable = Arc::get_mut(&mut state).unwrap();
    mutable.page_cache_admit_base = 2;
    mutable.publications = Arc::new(publication::Publisher::new(true));
    let method = Method::GET;
    let cc = page_cc(
        &method,
        "/static",
        "https\nforum.example\n/static",
        store.purge_epoch(),
    );
    let CacheOutcome::Miss(hash) = cache_lookup(&state, &ctx, &cc, None, false, None) else {
        panic!("expected miss")
    };
    assert_eq!(state.page_cache_admission.estimate(hash), 1);
    let Enter::Leader(mut guard) = state.page_cache_inflight.enter(hash, 0) else {
        panic!("expected leader")
    };
    let Enter::Follower(follower) = state.page_cache_inflight.enter(hash, 0) else {
        panic!("expected follower")
    };
    guard.allow_publication();
    assert!(guard.offer_buffered_only());
    let mut leader = Some(guard);
    let mut r = Response::new(Body::Full(Bytes::from_static(b"content")));
    r.headers_mut().insert(
        HDR_CACHE_CONTROL,
        HeaderValue::from_static("public,max-age=600"),
    );
    let _ = cache_store_leading(&state, &ctx, &cc, r, &mut leader).await;
    assert_eq!(state.page_cache_admission.estimate(hash), 1);
    assert_eq!(store.entry_count(), 0);
    assert!(!follower.is_completed());
    drop(leader);
    assert!(follower.is_completed());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cache_bypass_preserves_response_and_controls_the_outgoing_headers() {
    let (state, ctx, store) = cache_test_ctx();
    let method = Method::GET;
    let cc = page_cc(
        &method,
        "/uncached.php",
        "https\nforum.example\n/uncached.php",
        store.purge_epoch(),
    );
    let payload = Bytes::from_static(b"uncached");
    for status in [200, 302, 404] {
        let response = http::Response::builder()
            .status(status)
            .header(HDR_CACHE_CONTROL, "no-cache")
            .header(HDR_TAG, "nocache")
            .header(HDR_VARY, "cookie=locale")
            .header(http::header::CACHE_CONTROL, "private, no-store")
            .header(http::header::SET_COOKIE, "visitor=blue")
            .body(Body::Full(payload.clone()))
            .unwrap();
        let response = cache_store(&state, &ctx, &cc, response).await;
        assert_eq!(response.status().as_u16(), status);
        assert_eq!(response.headers()[http::header::SET_COOKIE], "visitor=blue");
        assert_eq!(
            response.headers()[http::header::CACHE_CONTROL],
            "private, no-store"
        );
        for name in [HDR_CACHE_CONTROL, HDR_TAG, HDR_VARY, "x-litespeed-cache"] {
            assert!(!response.headers().contains_key(name));
        }
        assert!(
            matches!(response.into_body(), Body::Full(bytes) if bytes.as_ptr() == payload.as_ptr())
        );
    }
    assert_eq!(store.entry_count(), 0);
}

/// A miss on a stream-fill vhost reaches the client frame by frame while the backend is
/// still writing, and is stored once the backend finishes. Single-flight followers keep
/// waiting until the entry exists.
#[tokio::test]
async fn streamed_miss_is_forwarded_early_and_stored_at_the_end() {
    let (state, ctx, store) = stream_fill_ctx();
    let method = Method::GET;
    let identity = "https\nforum.example\n/moon".to_string();
    let cc = page_cc(&method, "/moon", &identity, store.purge_epoch());
    let CacheOutcome::Miss(key_hash) = cache_lookup(&state, &ctx, &cc, None, false, None) else {
        panic!("first request misses");
    };
    let Enter::Leader(guard) = state.page_cache_inflight.enter(key_hash, 0) else {
        panic!("first misser leads");
    };
    let mut leader = Some(guard);
    let (feed, resp) = fed_page(None);
    let resp = cache_store_leading(&state, &ctx, &cc, resp, &mut leader).await;
    assert!(leader.is_none(), "the streamed miss owns the leader");
    assert!(resp.headers().get(CONTENT_LENGTH).is_none());
    assert_eq!(resp.headers().get(HDR_CACHE_STATUS).unwrap(), "miss");
    assert!(
        resp.extensions()
            .get::<hj_compress::ProgressiveBody>()
            .is_some()
    );
    let Body::Stream(mut body) = resp.into_body() else {
        panic!("a no-Content-Length miss streams");
    };

    feed.send(Ok(Bytes::from_static(b"<head>"))).unwrap();
    assert_eq!(next_data(&mut body).await.unwrap(), "<head>");
    let Enter::Follower(follower) = state.page_cache_inflight.enter(key_hash, 0) else {
        panic!("the render is still in flight");
    };
    feed.send(Ok(Bytes::from_static(b"<body>"))).unwrap();
    drop(feed);
    assert_eq!(next_data(&mut body).await.unwrap(), "<body>");
    assert!(next_data(&mut body).await.is_none());

    tokio::time::timeout(Duration::from_secs(5), follower.wait())
        .await
        .expect("the leader is released after the store");
    let CacheOutcome::Hit(hit) = cache_lookup(&state, &ctx, &cc, None, false, None) else {
        panic!("the finished stream was stored before followers woke");
    };
    match hit.into_body() {
        Body::Full(b) => assert_eq!(&b[..], b"<head><body>"),
        _ => panic!("an in-RAM hit is Full"),
    }
    let m = &state.metrics;
    assert_eq!(
        m.pagecache_stream_fills
            .load(std::sync::atomic::Ordering::Relaxed),
        1
    );
    assert_eq!(
        m.pagecache_stream_fill_stores
            .load(std::sync::atomic::Ordering::Relaxed),
        1
    );
}

#[tokio::test]
async fn size_history_needs_clean_eof_even_when_the_copy_is_already_dead() {
    let tag = 0x8e5b_d7f1_6064_4591;
    for end in ["cancel", "error", "clean"] {
        let (feed, response) = fed_page(None);
        let Body::Stream(inner) = response.into_body() else {
            panic!("missing stream");
        };
        let mut tap = FillTap {
            inner,
            copy: Arc::new(std::sync::Mutex::new(FillCopy {
                chunks: None,
                buf: Vec::new(),
                identity_floor: 0,
                encoded_len: 0,
                lease: None,
                max_bytes: 0,
                dead: true,
                admit_limit: 0,
                recheck: None,
            })),
            length: Some(fill_chunks::Length::new(tag)),
        };
        let frame = Bytes::from(vec![7; 128 * 1024]);
        for _ in 0..4 {
            feed.send(Ok(frame.clone())).unwrap();
            let data = tap.frame().await.unwrap().unwrap().into_data().unwrap();
            assert_eq!(data.as_ptr(), frame.as_ptr());
        }
        assert!(!fill_chunks::defer(3, 2, Some(tag)));
        if end == "error" {
            feed.send(Err("truncated upstream".into())).unwrap();
            assert!(tap.frame().await.unwrap().is_err());
        }
        drop(feed);
        if end != "cancel" {
            assert!(tap.frame().await.is_none());
        }
        drop(tap);
        assert_eq!(fill_chunks::defer(3, 2, Some(tag)), end == "clean");
        assert!(!fill_chunks::defer(4, 2, Some(tag)));
    }
}

#[tokio::test]
async fn progressive_fill_waits_for_second_sighting_before_capturing() {
    let (state, ctx, store) =
        cache_test_ctx_with(crate::state::XfCapsuleConfig::disabled(), |cfg| {
            cfg.stream_fill_vhosts = vec!["forum.example".into()];
            cfg.stream_fill_second_sighting_vhosts = vec!["forum.example".into()];
        });
    let method = Method::GET;
    let cc = page_cc(
        &method,
        "/moon",
        "https\nforum.example\n/moon",
        store.purge_epoch(),
    );
    for attempt in 0..2 {
        let CacheOutcome::Miss(key) = cache_lookup(&state, &ctx, &cc, None, false, None) else {
            panic!("expected a miss");
        };
        let Enter::Leader(mut guard) = state.page_cache_inflight.enter(key, 0) else {
            panic!("expected an available leader slot");
        };
        assert_eq!(guard.track_stream(&state, &ctx.vhost_name), attempt == 1);
        assert!(!guard.track_stream(&state, "unconfigured.example"));
        let (feed, resp) = fed_page(None);
        let resp = cache_store_leading(&state, &ctx, &cc, resp, &mut Some(guard)).await;
        assert!(
            resp.extensions()
                .get::<hj_compress::ProgressiveBody>()
                .is_some()
        );
        let Body::Stream(mut body) = resp.into_body() else {
            panic!("expected a progressive stream");
        };
        if attempt == 0 {
            // No store to await. A competing request can lead the next render.
            assert!(matches!(
                state.page_cache_inflight.enter(key, 0),
                Enter::Leader(_)
            ));
        }
        feed.send(Ok(Bytes::from_static(b"<head>"))).unwrap();
        assert_eq!(next_data(&mut body).await.unwrap(), "<head>");
        drop(feed);
        assert!(next_data(&mut body).await.is_none());
        assert_eq!(
            state
                .metrics
                .pagecache_stream_fill_stores
                .load(std::sync::atomic::Ordering::Relaxed),
            attempt
        );
    }
    let CacheOutcome::Hit(hit) = cache_lookup(&state, &ctx, &cc, None, false, None) else {
        panic!("the second completed request should have stored the entry");
    };
    assert!(matches!(hit.into_body(), Body::Full(bytes) if bytes.as_ref() == b"<head>"));
}

#[tokio::test]
async fn streamed_fill_copy_stops_at_the_fill_budget() {
    let (mut state, ctx, store) =
        cache_test_ctx_with(crate::state::XfCapsuleConfig::disabled(), |cfg| {
            cfg.stream_fill_vhosts = vec!["forum.example".into()];
        });
    let budget = Arc::new(BodyBufferBudget::new(COLLECT_DEFAULT_CAPACITY as u64 + 10));
    Arc::get_mut(&mut state)
        .expect("the test state is unshared")
        .body_budget = budget.clone();
    let method = Method::GET;
    let identity = "https\nforum.example\n/moon".to_string();
    let cc = page_cc(&method, "/moon", &identity, store.purge_epoch());
    assert!(matches!(
        cache_lookup(&state, &ctx, &cc, None, false, None),
        CacheOutcome::Miss(_)
    ));
    let (feed, resp) = fed_page(None);
    let resp = cache_store(&state, &ctx, &cc, resp).await;
    assert_eq!(resp.headers().get(HDR_CACHE_STATUS).unwrap(), "miss");
    let Body::Stream(mut body) = resp.into_body() else {
        panic!("a no-Content-Length miss streams");
    };
    assert_eq!(budget.in_flight(), COLLECT_DEFAULT_CAPACITY as u64);
    let frame = Bytes::from(vec![b'm'; COLLECT_DEFAULT_CAPACITY]);
    for _ in 0..2 {
        feed.send(Ok(frame.clone())).unwrap();
        assert_eq!(next_data(&mut body).await.unwrap(), frame);
    }
    assert_eq!(
        budget.in_flight(),
        0,
        "the abandoned copy releases its lease"
    );
    drop(feed);
    assert!(next_data(&mut body).await.is_none());
    assert_eq!(store.entry_count(), 0);

    let mut hog = BodyBufferLease::new(budget.clone());
    assert!(hog.reserve(budget.capacity()));
    let (feed, resp) = fed_page(None);
    let resp = cache_store(&state, &ctx, &cc, resp).await;
    assert!(resp.headers().get(HDR_CACHE_STATUS).is_none());
    assert!(resp.headers().get(HDR_CACHE_CONTROL).is_none());
    let Body::Stream(mut body) = resp.into_body() else {
        panic!("a fill without budget streams through");
    };
    feed.send(Ok(Bytes::from_static(b"<p>"))).unwrap();
    drop(feed);
    assert_eq!(next_data(&mut body).await.unwrap(), "<p>");
    assert!(next_data(&mut body).await.is_none());
    drop(hog);
    assert_eq!(budget.in_flight(), 0);
}

/// Regression (#949): a cacheable streamed response sent with `X-Accel-Buffering: no`
/// is a live feed. The store must not collect it (that held every byte until the
/// backend finished): it passes through frame by frame and is never stored.
#[tokio::test]
async fn accel_buffering_off_stream_passes_through_uncached() {
    let (state, ctx, store) =
        cache_test_ctx_with(crate::state::XfCapsuleConfig::disabled(), |_| {});
    let method = Method::GET;
    let identity = "https\nforum.example\n/feed".to_string();
    let cc = page_cc(&method, "/feed", &identity, store.purge_epoch());
    let (feed, mut resp) = fed_page(None);
    resp.headers_mut()
        .insert("x-accel-buffering", HeaderValue::from_static("no"));
    let resp = cache_store(&state, &ctx, &cc, resp).await;
    assert!(resp.headers().get(HDR_CACHE_CONTROL).is_none());
    let Body::Stream(mut body) = resp.into_body() else {
        panic!("an unbuffered feed stays a stream");
    };
    feed.send(Ok(Bytes::from_static(b"line1\n"))).unwrap();
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(5), next_data(&mut body))
            .await
            .expect("the first frame arrives before the backend finishes")
            .unwrap(),
        "line1\n"
    );
    drop(feed);
    assert!(next_data(&mut body).await.is_none());
    assert!(matches!(
        cache_lookup(&state, &ctx, &cc, None, false, None),
        CacheOutcome::Miss(_)
    ));
}

/// A streamed miss that errors or outgrows the object cap is never stored, and its
/// leader is released so followers render for themselves.
#[tokio::test]
async fn cut_short_or_oversized_streamed_miss_stores_nothing() {
    let (state, ctx, store) = stream_fill_ctx();
    let method = Method::GET;
    for (path, case) in [("/err", 0), ("/big", 2)] {
        let identity = format!("https\nforum.example\n{path}");
        let cc = page_cc(&method, path, &identity, store.purge_epoch());
        let CacheOutcome::Miss(key_hash) = cache_lookup(&state, &ctx, &cc, None, false, None)
        else {
            panic!("{path}: first request misses");
        };
        let Enter::Leader(guard) = state.page_cache_inflight.enter(key_hash, 0) else {
            panic!("{path}: first misser leads");
        };
        let (feed, resp) = fed_page(None);
        let resp = cache_store_leading(&state, &ctx, &cc, resp, &mut Some(guard)).await;
        let Body::Stream(mut body) = resp.into_body() else {
            panic!("{path}: streams");
        };
        feed.send(Ok(Bytes::from_static(b"<head>"))).unwrap();
        assert_eq!(next_data(&mut body).await.unwrap(), "<head>");
        match case {
            0 => {
                feed.send(Err("backend died".into())).unwrap();
                assert!(matches!(body.frame().await, Some(Err(_))));
            }
            _ => {
                let big = Bytes::from(vec![b'x'; 100]);
                feed.send(Ok(big.clone())).unwrap();
                drop(feed);
                assert_eq!(next_data(&mut body).await.unwrap(), big, "still served");
                assert!(next_data(&mut body).await.is_none());
            }
        }
        tokio::task::yield_now().await;
        assert!(
            matches!(
                state.page_cache_inflight.enter(key_hash, 0),
                Enter::Leader(_)
            ),
            "{path}: leader released"
        );
        assert!(
            matches!(
                cache_lookup(&state, &ctx, &cc, None, false, None),
                CacheOutcome::Miss(_)
            ),
            "{path}: nothing stored"
        );
    }
    assert_eq!(
        state
            .metrics
            .pagecache_stream_fill_stores
            .load(std::sync::atomic::Ordering::Relaxed),
        0
    );
}

/// The leading streamed miss of `path`: its key hash, the backend feed and the response.
async fn leading_stream(
    state: &Arc<ServerState>,
    ctx: &ReqCtx,
    cc: &CacheCtx<'_>,
) -> (u64, Feed, Response) {
    let CacheOutcome::Miss(key_hash) = cache_lookup(state, ctx, cc, None, false, None) else {
        panic!("first request misses");
    };
    let Enter::Leader(guard) = state.page_cache_inflight.enter(key_hash, 0) else {
        panic!("first misser leads");
    };
    let (feed, resp) = fed_page(None);
    let resp = cache_store_leading(state, ctx, cc, resp, &mut Some(guard)).await;
    (key_hash, feed, resp)
}

/// Regression: the fill follows the backend, not the client. A client that has
/// read nothing neither delays the store nor keeps followers waiting, and it still gets
/// the whole body afterwards.
#[tokio::test]
async fn stalled_reader_does_not_hold_the_streamed_store() {
    let (state, ctx, store) = stream_fill_ctx();
    let method = Method::GET;
    let identity = "https\nforum.example\n/stalled".to_string();
    let cc = page_cc(&method, "/stalled", &identity, store.purge_epoch());
    let (key_hash, feed, resp) = leading_stream(&state, &ctx, &cc).await;
    let Body::Stream(mut body) = resp.into_body() else {
        panic!("a no-Content-Length miss streams");
    };
    let Enter::Follower(follower) = state.page_cache_inflight.enter(key_hash, 0) else {
        panic!("the render is in flight");
    };
    feed.send(Ok(Bytes::from_static(b"<head>"))).unwrap();
    feed.send(Ok(Bytes::from_static(b"<body>"))).unwrap();
    drop(feed);

    tokio::time::timeout(Duration::from_secs(5), follower.wait())
        .await
        .expect("the store does not wait for the client");
    let CacheOutcome::Hit(hit) = cache_lookup(&state, &ctx, &cc, None, false, None) else {
        panic!("stored while the client had read nothing");
    };
    assert!(matches!(hit.into_body(), Body::Full(b) if &b[..] == b"<head><body>"));

    assert_eq!(next_data(&mut body).await.unwrap(), "<head>");
    assert_eq!(next_data(&mut body).await.unwrap(), "<body>");
    assert!(next_data(&mut body).await.is_none());
    assert_eq!(state.body_budget.in_flight(), 0, "every lease is returned");
}

/// A client that leaves mid-body does not waste the render: the backend is read to its
/// end and the page is stored for the next request.
#[tokio::test]
async fn streamed_miss_is_stored_after_its_client_left() {
    let (state, ctx, store) = stream_fill_ctx();
    let method = Method::GET;
    let identity = "https\nforum.example\n/left".to_string();
    let cc = page_cc(&method, "/left", &identity, store.purge_epoch());
    let (key_hash, feed, resp) = leading_stream(&state, &ctx, &cc).await;
    let Body::Stream(mut body) = resp.into_body() else {
        panic!("a no-Content-Length miss streams");
    };
    feed.send(Ok(Bytes::from_static(b"<head>"))).unwrap();
    assert_eq!(next_data(&mut body).await.unwrap(), "<head>");
    drop(body);
    let Enter::Follower(follower) = state.page_cache_inflight.enter(key_hash, 0) else {
        panic!("the render is still in flight");
    };
    feed.send(Ok(Bytes::from_static(b"<body>"))).unwrap();
    drop(feed);
    tokio::time::timeout(Duration::from_secs(5), follower.wait())
        .await
        .expect("the backend's end releases the leader");
    let CacheOutcome::Hit(hit) = cache_lookup(&state, &ctx, &cc, None, false, None) else {
        panic!("the finished render is stored");
    };
    assert!(matches!(hit.into_body(), Body::Full(b) if &b[..] == b"<head><body>"));
    assert_eq!(state.body_budget.in_flight(), 0, "every lease is returned");
}

/// A client further behind than the queue bound costs the fill its store, not memory:
/// the leader is released, the backend is then read at the client's pace, and the
/// client still gets every byte.
#[tokio::test]
async fn reader_behind_by_the_whole_queue_ends_the_store_and_is_paced() {
    let (state, ctx, store) =
        cache_test_ctx_with(crate::state::XfCapsuleConfig::disabled(), |cfg| {
            cfg.stream_fill_vhosts = vec!["forum.example".into()];
        });
    let method = Method::GET;
    let identity = "https\nforum.example\n/behind".to_string();
    let cc = page_cc(&method, "/behind", &identity, store.purge_epoch());
    let (key_hash, feed, resp) = leading_stream(&state, &ctx, &cc).await;
    let Body::Stream(mut body) = resp.into_body() else {
        panic!("a no-Content-Length miss streams");
    };
    let frame = Bytes::from(vec![b'q'; 1024 * 1024]);
    let frames = FILL_QUEUE_MAX as usize / frame.len() + 3;
    for _ in 0..frames {
        feed.send(Ok(frame.clone())).unwrap();
    }
    drop(feed);

    let mut released = false;
    for _ in 0..200 {
        if let Enter::Leader(_) = state.page_cache_inflight.enter(key_hash, 0) {
            released = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(released, "the stalled client no longer holds the leader");
    assert!(
        state.body_budget.in_flight() <= FILL_QUEUE_MAX,
        "only the bounded queue is held: {}",
        state.body_budget.in_flight()
    );

    for _ in 0..frames {
        assert_eq!(next_data(&mut body).await.unwrap().len(), frame.len());
    }
    assert!(next_data(&mut body).await.is_none());
    assert!(matches!(
        cache_lookup(&state, &ctx, &cc, None, false, None),
        CacheOutcome::Miss(_)
    ));
    assert_eq!(state.body_budget.in_flight(), 0, "every lease is returned");
}

/// The per-client bound does not depend on the server-wide body budget: with that budget
/// full a stalled client used to be sent the whole backend body into memory.
#[tokio::test]
async fn a_stalled_reader_is_paced_while_the_body_budget_is_full() {
    let (mut state, ctx, store) =
        cache_test_ctx_with(crate::state::XfCapsuleConfig::disabled(), |cfg| {
            cfg.stream_fill_vhosts = vec!["forum.example".into()];
        });
    let budget = Arc::new(BodyBufferBudget::new(COLLECT_DEFAULT_CAPACITY as u64 + 10));
    Arc::get_mut(&mut state)
        .expect("the test state is unshared")
        .body_budget = budget.clone();
    let method = Method::GET;
    let identity = "https\nforum.example\n/full".to_string();
    let cc = page_cc(&method, "/full", &identity, store.purge_epoch());
    /// A backend that always has its next frame ready, counting the ones read from it.
    struct Eager {
        frame: Bytes,
        left: usize,
        read: Arc<std::sync::atomic::AtomicUsize>,
    }
    impl http_body::Body for Eager {
        type Data = Bytes;
        type Error = hj_core::BoxError;
        fn poll_frame(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Result<http_body::Frame<Bytes>, Self::Error>>> {
            if self.left == 0 {
                return std::task::Poll::Ready(None);
            }
            self.left -= 1;
            self.read.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            std::task::Poll::Ready(Some(Ok(http_body::Frame::data(self.frame.clone()))))
        }
    }
    let frame = Bytes::from(vec![b'q'; 256 * 1024]);
    let frames = 8 * FILL_QUEUE_MAX as usize / frame.len();
    let read = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let (_feed, page) = fed_page(None);
    let page = page.map(|_| {
        Body::Stream(
            Eager {
                frame: frame.clone(),
                left: frames,
                read: read.clone(),
            }
            .boxed(),
        )
    });
    let resp = cache_store(&state, &ctx, &cc, page).await;
    let Body::Stream(mut body) = resp.into_body() else {
        panic!("a no-Content-Length miss streams");
    };
    tokio::time::sleep(Duration::from_millis(100)).await;
    let taken = read.load(std::sync::atomic::Ordering::SeqCst);
    assert!(
        taken * frame.len() <= FILL_QUEUE_MAX as usize + frame.len(),
        "{taken} frames were read for a client that took none"
    );
    for _ in 0..frames {
        assert_eq!(next_data(&mut body).await.unwrap().len(), frame.len());
    }
    assert!(next_data(&mut body).await.is_none());
    assert_eq!(budget.in_flight(), 0, "every lease is returned");
}

/// On an egress-at-rest vhost a streamed miss served as zstd is encoded once: the
/// frames the client got are the stored body, a zstd hit replays them, and any other
/// client gets the identity back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn streamed_fill_stores_the_zstd_stream_it_sent() {
    let (base, mut ctx, store) =
        cache_test_ctx_with(crate::state::XfCapsuleConfig::disabled(), |cfg| {
            cfg.stream_fill_vhosts = vec!["forum.example".into()];
            cfg.egress_at_rest_vhosts = vec!["forum.example".into()];
        });
    let registry =
        hj_compress::PageDictRegistry::new(std::collections::HashMap::new(), None).with_plain(3);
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
    let plain_ctx = ctx.clone();
    ctx.env
        .push((hj_compress::ACCEPT_ENCODING_ENV.into(), "zstd".into()));
    let method = Method::GET;
    let identity = "https\nforum.example\n/moon-zstd".to_string();
    let cc = page_cc(&method, "/moon-zstd", &identity, store.purge_epoch());
    let (key_hash, feed, resp) = leading_stream(&state, &ctx, &cc).await;
    assert_eq!(resp.headers()[CONTENT_ENCODING], "zstd");
    assert!(resp.headers().get(CONTENT_LENGTH).is_none());
    assert!(
        state.compress.should_compress(&resp, "zstd").is_none(),
        "the transform leaves the encoded stream alone"
    );
    let Body::Stream(mut body) = resp.into_body() else {
        panic!("a no-Content-Length miss streams");
    };
    let Enter::Follower(follower) = state.page_cache_inflight.enter(key_hash, 0) else {
        panic!("the render is in flight");
    };

    let head = DICT_CORPUS.repeat(2);
    let rest = DICT_CORPUS.repeat(6);
    let page = [head.as_slice(), rest.as_slice()].concat();
    feed.send(Ok(Bytes::from(head.clone()))).unwrap();
    let first = tokio::time::timeout(Duration::from_secs(5), next_data(&mut body))
        .await
        .expect("the head goes out while the backend is still writing")
        .unwrap();
    let mut sent = first.to_vec();
    feed.send(Ok(Bytes::from(rest))).unwrap();
    drop(feed);
    while let Some(data) = next_data(&mut body).await {
        sent.extend_from_slice(&data);
    }
    assert_eq!(zstd::decode_all(sent.as_slice()).unwrap(), page);

    tokio::time::timeout(Duration::from_secs(5), follower.wait())
        .await
        .expect("the leader is released after the store");
    let CacheOutcome::Hit(hit) = cache_lookup(&state, &ctx, &cc, None, false, None) else {
        panic!("the streamed page is stored");
    };
    assert_eq!(hit.headers()[CONTENT_ENCODING], "zstd");
    let replay = crate::uring::bridge::buffer_body(hit.into_body()).await.0;
    assert_eq!(
        replay.as_ref(),
        sent.as_slice(),
        "the stored body is what went out"
    );

    let CacheOutcome::Hit(hit) = cache_lookup(&state, &plain_ctx, &cc, None, false, None) else {
        panic!("the entry serves every client");
    };
    assert!(!hit.headers().contains_key(CONTENT_ENCODING));
    assert_eq!(
        hit.headers().get(ETAG).unwrap(),
        hit::weak_etag(&page).as_str(),
        "the validator is the identity body's"
    );
    let got = crate::uring::bridge::buffer_body(hit.into_body()).await.0;
    assert_eq!(got.as_ref(), page.as_slice(), "an identity hit decodes it");

    tokio::time::sleep(Duration::from_millis(100)).await;
    let queued = state
        .page_cache_dict_metrics
        .get("forum.example")
        .map(|m| m.queued.load(std::sync::atomic::Ordering::Relaxed))
        .unwrap_or(0);
    assert_eq!(queued, 0, "no second encode in the background");
    assert_eq!(state.body_budget.in_flight(), 0, "every lease is returned");
}

/// Framed (Content-Length) bodies and vhosts without the opt-in keep the buffered miss.
#[tokio::test]
async fn framed_or_unlisted_misses_are_still_buffered() {
    for (listed, content_length) in [(true, Some(6)), (false, None)] {
        let (state, ctx, store) =
            cache_test_ctx_with(crate::state::XfCapsuleConfig::disabled(), |cfg| {
                if listed {
                    cfg.stream_fill_vhosts = vec!["forum.example".into()];
                }
            });
        let method = Method::GET;
        let identity = "https\nforum.example\n/framed".to_string();
        let cc = page_cc(&method, "/framed", &identity, store.purge_epoch());
        let _ = cache_lookup(&state, &ctx, &cc, None, false, None);
        let (feed, resp) = fed_page(content_length);
        feed.send(Ok(Bytes::from_static(b"<page>"))).unwrap();
        drop(feed);
        let resp = cache_store(&state, &ctx, &cc, resp).await;
        assert!(
            resp.extensions()
                .get::<hj_compress::ProgressiveBody>()
                .is_none()
        );
        assert!(
            matches!(resp.into_body(), Body::Full(b) if &b[..] == b"<page>"),
            "listed={listed}: buffered"
        );
        assert!(matches!(
            cache_lookup(&state, &ctx, &cc, None, false, None),
            CacheOutcome::Hit(_)
        ));
    }
}

/// Regression (#594): a buffered (non-stream-fill) miss whose backend body ends
/// in an error (LSAPI now surfaces a worker that died before RESP_END this way)
/// must store nothing, so a truncated page can never become a hit.
#[tokio::test]
async fn buffered_miss_with_errored_body_stores_nothing() {
    let (state, ctx, store) =
        cache_test_ctx_with(crate::state::XfCapsuleConfig::disabled(), |_| {});
    let method = Method::GET;
    let identity = "https\nforum.example\n/cut".to_string();
    let cc = page_cc(&method, "/cut", &identity, store.purge_epoch());
    let _ = cache_lookup(&state, &ctx, &cc, None, false, None);
    let (feed, resp) = fed_page(None);
    feed.send(Ok(Bytes::from_static(b"<page>"))).unwrap();
    feed.send(Err("lsapi response EOF before RESP_END".into()))
        .unwrap();
    drop(feed);
    let _ = cache_store(&state, &ctx, &cc, resp).await;
    assert!(
        matches!(
            cache_lookup(&state, &ctx, &cc, None, false, None),
            CacheOutcome::Miss(_)
        ),
        "a truncated body must not be stored"
    );
}

/// Regression (30b7fda): a cookieless request probes on the fast path and, on a miss,
/// looks up again in dispatch. Both used to record the admission sighting and the miss,
/// so the "seen twice" bar passed on first sight and the miss count doubled.
#[tokio::test]
async fn fast_path_probe_counts_only_the_hits_it_serves() {
    let (state, ctx, store) = cache_test_ctx();
    let method = Method::GET;
    let cc = CacheCtx {
        enabled: true,
        method: &method,
        host: "forum.example",
        cookie: None,
        identity: "https\nforum.example\n/fast",
        req_path: "/fast",
        req_query: "",
        chain: &[],
        render_epoch: store.purge_epoch(),
        has_range: false,
        vary_value: None,
        host_foreign: false,
        origin: None,
        ua_class: None,
        header_vary: None,
        env_vary: false,
    };
    let key = configuration_key(
        &state,
        build_cache_key(&ctx, &cc, &store, &PrivateRoute::Public),
    );
    let key_hash = hash_key(&key);

    // First request: fast-path miss, then dispatch's lookup — ONE sighting, ONE miss.
    assert!(matches!(
        cache_lookup_fast_path(&state, &ctx, &cc, None),
        CacheOutcome::Miss(_)
    ));
    assert_eq!(state.page_cache_admission.estimate(key_hash), 0);
    assert_eq!(store.stats().misses, 0);
    assert!(matches!(
        cache_lookup(&state, &ctx, &cc, None, false, None),
        CacheOutcome::Miss(_)
    ));
    assert_eq!(state.page_cache_admission.estimate(key_hash), 1);
    assert_eq!(store.stats().misses, 1);
    // (The fixture admits on one sighting.) A fast-path hit ends the request, so it is
    // the lookup that records the sighting and the hit.
    let response = http::Response::builder()
        .status(200)
        .header(CONTENT_TYPE, "text/plain")
        .header(HDR_CACHE_CONTROL, "public,max-age=600")
        .body(Body::Full(Bytes::from_static(b"page")))
        .unwrap();
    let _ = cache_store(&state, &ctx, &cc, response).await;
    let hits_before = store.stats().hits;
    assert!(matches!(
        cache_lookup_fast_path(&state, &ctx, &cc, None),
        CacheOutcome::Hit(_)
    ));
    assert_eq!(store.stats().hits, hits_before + 1);
    assert_eq!(store.stats().misses, 1);
    assert_eq!(state.page_cache_admission.estimate(key_hash), 2);
}

/// The admission bar grows with the body, so a large page is judged on its demand again
/// each time its entry expires. Hits served on the core are most of that demand.
#[tokio::test]
async fn hits_on_the_core_keep_a_large_page_admitted_after_it_expires() {
    let (state, ctx, store) =
        cache_test_ctx_with(crate::state::XfCapsuleConfig::disabled(), |cfg| {
            cfg.max_obj_bytes = 4 << 20;
        });
    let method = Method::GET;
    let identity = "https\nforum.example\n/large".to_string();
    let cc = page_cc(&method, "/large", &identity, store.purge_epoch());
    let body = Bytes::from(vec![b'p'; 1_300_000]);
    let bar = admission_threshold(state.page_cache_admit_base, body.len() as u64);
    assert!(bar > 4);
    let key_hash = hash_key(&configuration_key(
        &state,
        build_cache_key(&ctx, &cc, &store, &PrivateRoute::Public),
    ));
    let admission = &state.page_cache_admission;
    for _ in 0..bar {
        admission.record(key_hash);
    }
    let response = http::Response::builder()
        .status(200)
        .header(CONTENT_TYPE, "text/plain")
        .header(HDR_CACHE_CONTROL, "public,max-age=600")
        .body(Body::Full(body))
        .unwrap();
    let _ = cache_store(&state, &ctx, &cc, response).await;
    for _ in 0..12 {
        assert!(matches!(
            cache_lookup_fast_path(&state, &ctx, &cc, None),
            CacheOutcome::Hit(_)
        ));
    }
    let passes = admission.aging_passes();
    let mut other = 0u64;
    while admission.aging_passes() == passes {
        other += 1;
        admission.record(other.wrapping_mul(0x9E37_79B9_7F4A_7C15));
    }
    admission.drain_aging();
    admission.record(key_hash);
    assert!(
        admission.estimate(key_hash) >= bar,
        "the miss after the entry expired is refused: {} of {bar}",
        admission.estimate(key_hash)
    );
}

#[tokio::test]
async fn a_plain_entry_skips_the_zstd_fill_only_while_cold() {
    let (state, _ctx, _store) = cache_test_ctx();
    let mut entry = CachedResponse {
        status: 200,
        identity: "id".into(),
        headers: Vec::new(),
        prebuilt_headers: None,
        body: PageBody::InMem(Bytes::from_static(b"x")),
        variants: Vec::new(),
        variants_filled: false,
        dict_gen: hj_compress::PLAIN_GENERATION,
        tags: Vec::new(),
        vary_cookie_name: String::new(),
        vary_value: String::new(),
        scope: PageScope::Public,
        stored_at: Instant::now(),
        ttl: Duration::from_secs(60),
        swr: Duration::ZERO,
        sie: Duration::ZERO,
    };
    let key_hash = 0x5eed_u64;
    assert!(plain_skips_zstd_fill(&state, key_hash, &entry));
    for _ in 0..HOT_PLAIN_ZSTD_FILL {
        state.page_cache_admission.record(key_hash);
    }
    assert!(!plain_skips_zstd_fill(&state, key_hash, &entry), "hot");
    entry.dict_gen = 0;
    assert!(!plain_skips_zstd_fill(&state, 0x1234, &entry), "not plain");
}

#[tokio::test]
async fn stale_if_error_fallback_skips_range_requests() {
    let (state, ctx, store) = cache_test_ctx();
    let method = Method::GET;
    let chain: Vec<Arc<Htaccess>> = Vec::new();
    let cc = CacheCtx {
        enabled: true,
        method: &method,
        host: "forum.example",
        cookie: None,
        identity: "forum.example\n/range",
        req_path: "/range",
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
    let route = PrivateRoute::Public;
    let key = build_cache_key(&ctx, &cc, &store, &route);
    assert!(store.store(
        key,
        CachedResponse {
            status: 200,
            identity: cc.identity.to_string(),
            headers: vec![(CONTENT_TYPE, HeaderValue::from_static("text/plain"))],
            prebuilt_headers: None,
            body: PageBody::InMem(Bytes::from_static(b"stale-body")),
            variants: Vec::new(),
            variants_filled: false,
            dict_gen: 0,
            tags: Vec::new(),
            vary_cookie_name: String::new(),
            vary_value: String::new(),
            scope: PageScope::Public,
            stored_at: Instant::now() - Duration::from_secs(5),
            ttl: Duration::from_secs(1),
            swr: Duration::ZERO,
            sie: Duration::from_secs(60),
        }
    ));
    assert!(
        stale_if_error_fallback(&state, &ctx, &cc, &store, &route, 503).is_some(),
        "plain GET may use stale-if-error"
    );
    let ranged = CacheCtx {
        enabled: true,
        has_range: true,
        ..cc
    };
    assert!(
        stale_if_error_fallback(&state, &ctx, &ranged, &store, &route, 503).is_none(),
        "Range requests must not receive a full stale-if-error body"
    );
}

#[tokio::test]
async fn stale_if_error_fallback_never_serves_a_fresh_error_entry() {
    let (state, ctx, store) = cache_test_ctx();
    let method = Method::GET;
    let chain: Vec<Arc<Htaccess>> = Vec::new();
    let cc = CacheCtx {
        enabled: true,
        method: &method,
        host: "forum.example",
        cookie: None,
        identity: "forum.example\n/gone",
        req_path: "/gone",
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
    let route = PrivateRoute::Public;
    let key = build_cache_key(&ctx, &cc, &store, &route);
    assert!(store.store(
        key,
        CachedResponse {
            status: 404,
            identity: cc.identity.to_string(),
            headers: vec![(CONTENT_TYPE, HeaderValue::from_static("text/plain"))],
            prebuilt_headers: None,
            body: PageBody::InMem(Bytes::from_static(b"not found")),
            variants: Vec::new(),
            variants_filled: false,
            dict_gen: 0,
            tags: Vec::new(),
            vary_cookie_name: String::new(),
            vary_value: String::new(),
            scope: PageScope::Public,
            stored_at: Instant::now(),
            ttl: Duration::from_secs(300),
            swr: Duration::ZERO,
            sie: Duration::ZERO,
        }
    ));
    assert!(
        stale_if_error_fallback(&state, &ctx, &cc, &store, &route, 503).is_none(),
        "a cached 404 must not replace a backend 5xx"
    );
}

/// Regression (#1016): a backend stream that fails while a cacheable miss is
/// buffered falls back to the retained stale public entry, like a 5xx render;
/// with nothing retained it is still a bare 502.
#[tokio::test]
async fn backend_stream_error_on_a_cacheable_miss_serves_stale_if_error() {
    let (state, ctx, store) = cache_test_ctx();
    let method = Method::GET;
    for (path, retained) in [("/sie-stream", true), ("/no-stale", false)] {
        let identity = format!("https\nforum.example\n{path}");
        let cc = page_cc(&method, path, &identity, store.purge_epoch());
        if retained {
            let key = build_cache_key(&ctx, &cc, &store, &PrivateRoute::Public);
            let entry = retained_entry(&identity, PageScope::Public, Duration::ZERO);
            assert!(store.store(key, entry));
        }
        let (feed, resp) = fed_page(None);
        feed.send(Ok(Bytes::from_static(b"<p>partial"))).unwrap();
        feed.send(Err("backend reset".into())).unwrap();
        drop(feed);
        let resp = cache_store(&state, &ctx, &cc, resp).await;
        if retained {
            assert_eq!(resp.status(), http::StatusCode::OK);
            assert_eq!(
                resp.headers().get(HDR_CACHE_STATUS).unwrap(),
                "hit,stale-if-error"
            );
            assert!(matches!(resp.into_body(), Body::Full(b) if &b[..] == b"stale-body"));
        } else {
            assert_eq!(resp.status(), http::StatusCode::BAD_GATEWAY);
        }
    }
}

/// Regression (#1016): a stale PRIVATE entry is never served stale (that serve uses
/// the public stale egress); the member's lookup misses and re-renders. A stale
/// public entry still serves stale to a guest.
#[tokio::test]
async fn stale_private_entry_is_a_miss_not_a_stale_hit() {
    let (state, mut ctx, store) =
        cache_test_ctx_with(crate::state::XfCapsuleConfig::disabled(), |cfg| {
            cfg.private_enabled = true;
        });
    ctx.vhost = Arc::new(hj_core::config::VHostConfig {
        cache_policy: Some(hj_core::config::VhostCachePolicy {
            enable_cache: true,
            enable_public: true,
            enable_private: true,
        }),
        ..Default::default()
    });
    let method = Method::GET;
    let identity = "https\nforum.example\n/threads/stale.1/";
    let guest = page_cc(&method, "/threads/stale.1/", identity, store.purge_epoch());
    let member = CacheCtx {
        cookie: Some("xf_user=1; xf_session=sessSTALE"),
        ..guest
    };
    let route = private_route(&state, &ctx, &store, &member, false);
    let PrivateRoute::Private { owner, .. } = route else {
        panic!("a member request takes the private route");
    };
    let key = build_cache_key(&ctx, &member, &store, &route);
    let scope = PageScope::Private { owner_hash: owner };
    let entry = retained_entry(identity, scope, Duration::from_secs(60));
    assert!(store.store(key.clone(), entry));
    assert!(matches!(
        store.get_entry_uncounted(&key, identity, Instant::now()),
        hj_pagecache::EntryState::Stale(_)
    ));
    assert!(matches!(
        cache_lookup(&state, &ctx, &member, None, false, None),
        CacheOutcome::Miss(_)
    ));

    let public_key = build_cache_key(&ctx, &guest, &store, &PrivateRoute::Public);
    let entry = retained_entry(identity, PageScope::Public, Duration::from_secs(60));
    assert!(store.store(public_key, entry));
    assert!(matches!(
        cache_lookup(&state, &ctx, &guest, None, false, None),
        CacheOutcome::StaleHit(..)
    ));
}

#[tokio::test]
async fn collect_body_reads_file_into_bytes() {
    // (#9) A Body::File reaching the eligible store path must buffer to its real
    // bytes (so it can be cached + served), NOT yield None (which 502'd the client).
    let n = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let path = std::env::temp_dir().join(format!("httpjet_collect_file_{n}"));
    std::fs::write(&path, b"static-file-body").unwrap();
    let fb = Body::File(hj_core::FileBody {
        path: path.clone(),
        file: None,
        len: 16,
        range: None,
        cached: None,
    });
    match collect_body(fb, 1024, 0, &unlimited_fill_budget()).await {
        Collected::Buffered(b, _) => assert_eq!(b.as_ref(), b"static-file-body"),
        _ => panic!("file body must buffer to its bytes"),
    }
    // A missing file is returned unchanged for uncached pass-through, not a 502.
    let _ = std::fs::remove_file(&path);
    let missing = Body::File(hj_core::FileBody {
        path,
        file: None,
        len: 0,
        range: None,
        cached: None,
    });
    assert!(matches!(
        collect_body(missing, 1024, 0, &unlimited_fill_budget()).await,
        Collected::Passthrough(Body::File(_))
    ));
}

#[tokio::test]
async fn collect_file_requires_exact_advertised_length() {
    let n = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let path = std::env::temp_dir().join(format!("httpjet_collect_short_{n}"));
    std::fs::write(&path, b"short").unwrap();
    let body = Body::File(hj_core::FileBody {
        path: path.clone(),
        file: None,
        len: 8,
        range: None,
        cached: None,
    });
    match collect_body(body, 1024, 0, &unlimited_fill_budget()).await {
        Collected::Passthrough(Body::File(f)) => {
            assert!(
                f.file.is_some(),
                "the opened fallback descriptor stays pinned"
            );
            assert_eq!(f.len, 8);
        }
        _ => panic!("a short EOF must never become cacheable buffered bytes"),
    }
    let _ = std::fs::remove_file(path);
}

#[cfg(target_os = "linux")]
fn pinned_fill_fixture(data: &[u8]) -> hj_core::FileBody {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let path = std::env::temp_dir().join(format!("hj-fill-{}-{stamp}", std::process::id()));
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .mode(0o600)
        .create_new(true)
        .open(&path)
        .unwrap();
    std::fs::remove_file(&path).unwrap();
    file.write_all(data).unwrap();
    hj_core::FileBody {
        path,
        file: Some(file),
        len: data.len() as u64,
        range: None,
        cached: None,
    }
}

#[cfg(target_os = "linux")]
#[test]
fn resident_fill_skips_ranges_missing_descriptors_and_oversized_bodies() {
    let mut f = pinned_fill_fixture(b"selected");
    let mut scratch = Vec::new();
    f.range = Some((2, 5));
    assert!(!read_resident_fill(&f, &mut scratch));
    f.range = None;
    for len in [0, 65537, u64::MAX] {
        f.len = len;
        assert!(!read_resident_fill(&f, &mut scratch));
    }
    f.len = 8;
    f.file = None;
    assert!(!read_resident_fill(&f, &mut scratch));
    assert_eq!(scratch.capacity(), 0);
}

#[cfg(target_os = "linux")]
#[test]
fn resident_fill_rejects_an_incomplete_read_and_preserves_the_offset() {
    use std::io::Seek;
    let mut f = pinned_fill_fixture(b"inode");
    let mut buf = Vec::new();
    f.len = 7;
    assert!(!read_resident_fill(&f, &mut buf));
    f.len = 5;
    // A filesystem can decline NOWAIT even for a recently written file.
    if read_resident_fill(&f, &mut buf) {
        assert_eq!(buf, b"inode");
    }
    assert_eq!(f.file.as_mut().unwrap().stream_position().unwrap(), 5);
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn resident_fill_releases_a_collected_file_on_consumer_cancellation() {
    let budget = Arc::new(BodyBufferBudget::new(4));
    let worker_budget = budget.clone();
    let file = pinned_fill_fixture(b"body");
    let (tx, rx) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(async move {
        let body = collect_body(Body::File(file), 4, 0, &worker_budget).await;
        let Collected::Buffered(bytes, Some(lease)) = body else {
            panic!("missing completed file or lease");
        };
        assert_eq!(bytes.as_ref(), b"body");
        tx.send(()).unwrap();
        std::future::pending::<()>().await;
        drop((bytes, lease));
    });
    rx.await.unwrap();
    assert_eq!(budget.in_flight(), 4);
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    assert_eq!(budget.in_flight(), 0);
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn resident_fill_does_not_release_another_request_budget() {
    let budget = Arc::new(BodyBufferBudget::new(4));
    let first = pinned_fill_fixture(b"body");
    let second = pinned_fill_fixture(b"next");
    let held = collect_body(Body::File(first), 4, 0, &budget).await;
    assert_eq!(budget.in_flight(), 4);
    let next = collect_body(Body::File(second), 4, 0, &budget).await;
    let Collected::Passthrough(Body::File(file)) = next else {
        panic!("a full budget must pass the selected file through");
    };
    assert_eq!(budget.in_flight(), 4);
    drop(held);
    let next = collect_body(Body::File(file), 4, 0, &budget).await;
    let Collected::Buffered(bytes, Some(lease)) = next else {
        panic!("the original descriptor must still be readable");
    };
    assert_eq!(bytes.as_ref(), b"next");
    assert_eq!(budget.in_flight(), 4);
    drop((bytes, lease));
    assert_eq!(budget.in_flight(), 0);
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn resident_fill_preserves_budget_and_exact_contents_across_the_cutoff() {
    for len in [1, 4096, 65536, 65537] {
        let data = vec![0xab; len];
        let budget = Arc::new(BodyBufferBudget::new(len as u64));
        let file = pinned_fill_fixture(&data);
        let body = collect_body(Body::File(file), 65537, 0, &budget).await;
        let Collected::Buffered(bytes, Some(lease)) = body else {
            panic!("expected complete pinned file and its reservation");
        };
        assert_eq!(budget.in_flight(), len as u64);
        assert_eq!(bytes.as_ref(), data);
        let next = Body::File(pinned_fill_fixture(&data));
        assert!(matches!(
            collect_body(next, 65537, 0, &budget).await,
            Collected::Passthrough(Body::File(f)) if f.file.is_some()
        ));
        assert_eq!(budget.in_flight(), len as u64);
        drop((bytes, lease));
        assert_eq!(budget.in_flight(), 0);
    }
}

#[tokio::test]
async fn collect_file_reads_the_pinned_version_after_atomic_replacement() {
    let n = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let path = std::env::temp_dir().join(format!("httpjet_collect_replace_{n}"));
    let replacement = path.with_extension("new");
    std::fs::write(&path, b"OLD-BODY").unwrap();
    let pinned = std::fs::File::open(&path).unwrap();
    std::fs::write(&replacement, b"NEW-BODY").unwrap();
    std::fs::rename(&replacement, &path).unwrap();

    let body = Body::File(hj_core::FileBody {
        path: path.clone(),
        file: Some(pinned),
        len: 8,
        range: None,
        cached: None,
    });
    match collect_body(body, 1024, 0, &unlimited_fill_budget()).await {
        Collected::Buffered(bytes, _) => assert_eq!(bytes.as_ref(), b"OLD-BODY"),
        _ => panic!("the selected descriptor is exact and must buffer"),
    }
    let _ = std::fs::remove_file(path);
}

#[tokio::test]
async fn collect_file_cached_bytes_apply_the_inclusive_range_once() {
    let body = Body::File(hj_core::FileBody {
        path: std::path::PathBuf::from("unused-cached-path"),
        file: None,
        len: 8,
        range: Some((2, 5)),
        cached: Some(Bytes::from_static(b"01234567")),
    });
    match collect_body(body, 1024, 0, &unlimited_fill_budget()).await {
        Collected::Buffered(bytes, _) => assert_eq!(bytes.as_ref(), b"2345"),
        _ => panic!("a complete cached range must buffer without reopening"),
    }
}

#[tokio::test]
async fn recompress_keeps_an_already_built_file_body_readable() {
    let n = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = std::env::temp_dir().join(format!("httpjet_recompress_file_lease_{n}"));
    let mut cfg = hj_pagecache::StoreConfig::default();
    cfg.store_path = Some(root.clone());
    cfg.max_mem_bytes = 8 * 1024 * 1024;
    cfg.max_disk_bytes = 8 * 1024 * 1024;
    cfg.max_obj_bytes = 1024 * 1024;
    let store = hj_pagecache::PageStore::new(cfg);
    store.load_from_disk(|_| {});

    let key = hj_pagecache::PageCacheKey::public(1, true, "example.com", "/lease", "");
    let identity = "https\nexample.com\n/lease";
    let body = Bytes::from(vec![b'x'; 32 * 1024]);
    let stored_at = Instant::now();
    assert!(store.store(
        key.clone(),
        CachedResponse {
            status: 200,
            identity: identity.to_owned(),
            headers: vec![(CONTENT_TYPE, HeaderValue::from_static("text/html"))],
            prebuilt_headers: None,
            body: PageBody::InMem(body.clone()),
            variants: Vec::new(),
            variants_filled: false,
            dict_gen: 0,
            tags: Vec::new(),
            vary_cookie_name: String::new(),
            vary_value: String::new(),
            scope: PageScope::Public,
            stored_at,
            ttl: Duration::from_secs(60),
            swr: Duration::ZERO,
            sie: Duration::ZERO,
        }
    ));
    let hit = store.lookup(&key, identity, Instant::now()).unwrap();
    let file_body = stored_file_body(&store, &hit, None).expect("file-tier hit");
    let retired_path = file_body.path.clone();

    assert!(store.fill_recompress_disk(
        &key,
        identity,
        stored_at,
        Bytes::from_static(b"dict-compressed"),
        7,
    ));
    assert!(
        !retired_path.exists(),
        "the cache index still unlinks a retired pathname synchronously"
    );

    let (served, truncated) = crate::uring::bridge::buffer_body(Body::File(file_body)).await;
    assert!(
        !truncated,
        "the pinned descriptor must outlive pathname unlink"
    );
    assert_eq!(served, body, "the in-flight hit reads its selected version");

    drop(store);
    let _ = std::fs::remove_dir_all(root);
}

#[tokio::test]
async fn stale_file_snapshot_retries_the_recompressed_successor() {
    let n = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = std::env::temp_dir().join(format!("httpjet_recompress_retry_{n}"));
    let mut cfg = hj_pagecache::StoreConfig::default();
    cfg.store_path = Some(root.clone());
    cfg.max_mem_bytes = 8 * 1024 * 1024;
    cfg.max_disk_bytes = 8 * 1024 * 1024;
    cfg.max_obj_bytes = 1024 * 1024;
    let store = Arc::new(hj_pagecache::PageStore::new(cfg));
    store.load_from_disk(|_| {});

    let (base_state, _, _) = cache_test_ctx();
    let dict = Arc::new(
        hj_compress::PageDict::new(DICT_CORPUS.to_vec(), hj_compress::DEFAULT_DICT_LEVEL)
            .expect("test dictionary"),
    );
    let state = ServerState::new(
        base_state.server.clone(),
        None,
        None,
        Some(store.clone()),
        Arc::new(hj_compress::PageDictRegistry::new(
            std::collections::HashMap::from([("forum.example".to_string(), dict.clone())]),
            None,
        )),
        1,
        crate::state::XfCapsuleConfig::disabled(),
        None,
        false,
        None,
        false,
        crate::state::RewriteTuning::default(),
    )
    .unwrap();

    let key = hj_pagecache::PageCacheKey::public(1, true, "example.com", "/retry", "");
    let identity = "https\nexample.com\n/retry";
    let body = Bytes::from(DICT_CORPUS.repeat(16));
    let stored_at = Instant::now();
    assert!(store.store(
        key.clone(),
        CachedResponse {
            status: 200,
            identity: identity.to_owned(),
            headers: vec![(CONTENT_TYPE, HeaderValue::from_static("text/html"))],
            prebuilt_headers: None,
            body: PageBody::InMem(body.clone()),
            variants: Vec::new(),
            variants_filled: false,
            dict_gen: 0,
            tags: Vec::new(),
            vary_cookie_name: String::new(),
            vary_value: String::new(),
            scope: PageScope::Public,
            stored_at,
            ttl: Duration::from_secs(60),
            swr: Duration::ZERO,
            sie: Duration::ZERO,
        }
    ));

    // A normal hit snapshot has already passed its caller's dict/redirect/scope
    // checks. The helper must build it without invoking the successor validator.
    let mut current = store.lookup(&key, identity, Instant::now()).unwrap();
    let current_validations = std::cell::Cell::new(0usize);
    let response = build_hit_response_with_successor_retry(
        &state,
        &store,
        &key,
        identity,
        &mut current,
        Instant::now(),
        AcceptEncoding::parse(""),
        false,
        |candidate| {
            current_validations.set(current_validations.get() + 1);
            candidate.dict_gen == 0 || matching_dict(&state, candidate.dict_gen).is_some()
        },
    )
    .expect("the validated current snapshot must build directly");
    assert_eq!(current_validations.get(), 0);
    drop(response);

    let mut stale = store.lookup(&key, identity, Instant::now()).unwrap();
    let retired_path = match &stale.body {
        PageBody::File { path, .. } => path.clone(),
        _ => panic!("file tier should offload the identity"),
    };
    let compressed = Bytes::from(dict.encode(&body).expect("dictionary compression"));
    assert!(store.fill_recompress_disk(&key, identity, stored_at, compressed, dict.generation(),));
    assert!(!retired_path.exists(), "old snapshot path was retired");

    let before = store.stats();
    let successor_validations = std::cell::Cell::new(0usize);
    let response = build_hit_response_with_successor_retry(
        &state,
        &store,
        &key,
        identity,
        &mut stale,
        Instant::now(),
        AcceptEncoding::parse(""),
        false,
        |candidate| {
            successor_validations.set(successor_validations.get() + 1);
            candidate.dict_gen == 0 || matching_dict(&state, candidate.dict_gen).is_some()
        },
    )
    .expect("the successor must satisfy the stale snapshot hit");
    assert_eq!(
        successor_validations.get(),
        1,
        "only the fetched successor needs validation"
    );
    let after = store.stats();
    assert_eq!(
        after.disk_read_errors, before.disk_read_errors,
        "a swap the successor recovered is not a read error (#997)"
    );
    assert_eq!(
        after.disk_read_swap_retries,
        before.disk_read_swap_retries + 1
    );
    let (served, truncated) = crate::uring::bridge::buffer_body(response.into_body()).await;
    assert!(!truncated);
    assert_eq!(served, body);
    assert_eq!(stale.dict_gen, dict.generation());
    assert!(matches!(
        store.get_entry_uncounted(&key, identity, Instant::now()),
        hj_pagecache::EntryState::Fresh(_)
    ));

    drop(state);
    drop(store);
    let _ = std::fs::remove_dir_all(root);
}

#[tokio::test]
async fn lost_file_body_without_successor_counts_a_read_error_and_misses() {
    let n = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = std::env::temp_dir().join(format!("httpjet_lost_body_{n}"));
    let mut cfg = hj_pagecache::StoreConfig::default();
    cfg.store_path = Some(root.clone());
    cfg.max_mem_bytes = 8 * 1024 * 1024;
    cfg.max_disk_bytes = 8 * 1024 * 1024;
    cfg.max_obj_bytes = 1024 * 1024;
    let store = Arc::new(hj_pagecache::PageStore::new(cfg));
    store.load_from_disk(|_| {});
    let (base_state, _, _) = cache_test_ctx();
    let state = ServerState::new(
        base_state.server.clone(),
        None,
        None,
        Some(store.clone()),
        Arc::new(hj_compress::PageDictRegistry::new(
            std::collections::HashMap::new(),
            None,
        )),
        1,
        crate::state::XfCapsuleConfig::disabled(),
        None,
        false,
        None,
        false,
        crate::state::RewriteTuning::default(),
    )
    .unwrap();

    let key = hj_pagecache::PageCacheKey::public(1, true, "example.com", "/lost", "");
    let identity = "https\nexample.com\n/lost";
    assert!(store.store(
        key.clone(),
        CachedResponse {
            status: 200,
            identity: identity.to_owned(),
            headers: vec![(CONTENT_TYPE, HeaderValue::from_static("text/html"))],
            prebuilt_headers: None,
            body: PageBody::InMem(Bytes::from(DICT_CORPUS.repeat(4))),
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
        }
    ));
    let mut current = store.lookup(&key, identity, Instant::now()).unwrap();
    match &current.body {
        PageBody::File { path, .. } => std::fs::remove_file(path.as_ref()).unwrap(),
        _ => panic!("file tier should offload the identity"),
    }

    let before = store.stats();
    let response = build_hit_response_with_successor_retry(
        &state,
        &store,
        &key,
        identity,
        &mut current,
        Instant::now(),
        AcceptEncoding::parse("gzip"),
        false,
        |_| true,
    );
    assert!(response.is_none(), "a lost body fails closed to a miss");
    let after = store.stats();
    assert_eq!(after.disk_read_errors, before.disk_read_errors + 1);
    assert_eq!(after.disk_read_swap_retries, before.disk_read_swap_retries);
    assert!(matches!(
        store.get_entry_uncounted(&key, identity, Instant::now()),
        hj_pagecache::EntryState::Miss
    ));

    drop(state);
    drop(store);
    let _ = std::fs::remove_dir_all(root);
}

/// Build a multi-frame `Body::Stream` — one data frame per chunk — by nesting `PrefixedBody`
/// over an `Empty` tail. Each `PrefixedBody` emits its prefix as one frame then delegates, so
/// wrapping the chunks in reverse yields them in order. Exercises frame-by-frame accumulation
/// + a preserved unread remainder.
fn stream_of(chunks: &[&[u8]]) -> Body {
    let mut body: hj_core::StreamBody = http_body_util::Empty::<Bytes>::new()
        .map_err(|e| -> hj_core::BoxError { match e {} })
        .boxed();
    for c in chunks.iter().rev() {
        body = PrefixedBody {
            prefix: Some(Bytes::copy_from_slice(c)),
            rest: body,
        }
        .boxed();
    }
    Body::Stream(body)
}

#[tokio::test]
async fn collect_stream_under_and_at_cap_buffers() {
    // Under the cap: fully buffered.
    match collect_body(
        stream_of(&[b"ab", b"cd", b"ef"]),
        1024,
        0,
        &unlimited_fill_budget(),
    )
    .await
    {
        Collected::Buffered(b, _) => assert_eq!(b.as_ref(), b"abcdef"),
        _ => panic!("under-cap stream must buffer"),
    }
    // Exactly at the cap (6 bytes, cap 6): buffered (the store guard is `<= max_obj_bytes`).
    match collect_body(stream_of(&[b"abc", b"def"]), 6, 0, &unlimited_fill_budget()).await {
        Collected::Buffered(b, _) => assert_eq!(b.as_ref(), b"abcdef"),
        _ => panic!("at-cap stream must buffer"),
    }
}

#[tokio::test]
async fn collect_stream_over_cap_serves_through_uncached() {
    // 10 bytes over a 4-byte cap: Passthrough, and the body must reproduce the
    // FULL original bytes (prefix read so far + the unread remainder), never truncated.
    match collect_body(
        stream_of(&[b"abcd", b"efgh", b"ij"]),
        4,
        0,
        &unlimited_fill_budget(),
    )
    .await
    {
        Collected::Passthrough(Body::Stream(s)) => {
            let bytes = s.collect().await.expect("pass-through collects").to_bytes();
            assert_eq!(
                bytes.as_ref(),
                b"abcdefghij",
                "over-cap pass-through must be complete"
            );
        }
        _ => panic!("over-cap stream must be Passthrough(Stream), not buffered"),
    }
}

#[tokio::test]
async fn collect_charges_the_fill_budget_and_serves_through_without_room() {
    let budget = Arc::new(BodyBufferBudget::new(6));
    let Collected::Buffered(bytes, Some(lease)) =
        collect_body(stream_of(&[b"abc", b"def"]), 1024, 4, &budget).await
    else {
        panic!("a stream within the budget buffers");
    };
    assert_eq!(bytes.as_ref(), b"abcdef");
    assert_eq!((lease.held(), budget.in_flight()), (6, 6));
    drop(lease);
    assert_eq!(budget.in_flight(), 0);

    match collect_body(stream_of(&[b"abcd", b"efgh", b"ij"]), 1024, 4, &budget).await {
        Collected::Passthrough(Body::Stream(s)) => {
            assert_eq!(
                budget.in_flight(),
                0,
                "a served-through fill holds no lease"
            );
            let bytes = s.collect().await.expect("pass-through collects").to_bytes();
            assert_eq!(bytes.as_ref(), b"abcdefghij");
        }
        _ => panic!("a stream past the fill budget is served through"),
    }
    assert!(matches!(
        collect_body(stream_of(&[b"a"]), 1024, 7, &budget).await,
        Collected::Passthrough(Body::Stream(_))
    ));

    let path = std::env::temp_dir().join(format!(
        "httpjet_collect_budget_{}_{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    std::fs::write(&path, b"0123456789").unwrap();
    let file = Body::File(hj_core::FileBody {
        path: path.clone(),
        file: None,
        len: 10,
        range: None,
        cached: None,
    });
    assert!(matches!(
        collect_body(file, 1024, 0, &budget).await,
        Collected::Passthrough(Body::File(f)) if f.file.is_none()
    ));
    assert_eq!(budget.in_flight(), 0);
    let _ = std::fs::remove_file(path);
}

fn opted_in_file(path: &std::path::Path, len: u64) -> Response {
    http::Response::builder()
        .status(200)
        .header(CONTENT_TYPE, "application/javascript")
        .header(HDR_CACHE_CONTROL, "public,max-age=600")
        .body(Body::File(hj_core::FileBody {
            path: path.to_path_buf(),
            file: None,
            len,
            range: None,
            cached: None,
        }))
        .unwrap()
}

// An opted-in static asset admission rejects keeps zero-copy instead of being
// read into RAM on every sighting; once admitted it fills, and its fill lease
// ends with the store.
#[tokio::test]
async fn unadmitted_static_file_miss_is_not_materialized() {
    let (state, ctx, store) = cache_test_ctx();
    let method = Method::GET;
    let identity = "https\nforum.example\n/asset.js";
    let cc = page_cc(&method, "/asset.js", identity, store.purge_epoch());
    let body = vec![b'j'; 64 * 1024];
    let path = std::env::temp_dir().join(format!(
        "httpjet_unadmitted_file_{}_{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    std::fs::write(&path, &body).unwrap();
    let len = body.len() as u64;

    let rejected = cache_store(&state, &ctx, &cc, opted_in_file(&path, len)).await;
    assert!(
        matches!(rejected.body(), Body::File(f) if f.cached.is_none()),
        "an unadmitted file miss stays a file"
    );
    assert_eq!(rejected.headers().get(HDR_CACHE_STATUS).unwrap(), "miss");
    assert!(rejected.headers().get(HDR_CACHE_CONTROL).is_none());
    assert_eq!(store.entry_count(), 0);

    assert!(matches!(
        cache_lookup(&state, &ctx, &cc, None, false, None),
        CacheOutcome::Miss(_)
    ));
    let fill = cache_store(&state, &ctx, &cc, opted_in_file(&path, len)).await;
    assert!(matches!(fill.body(), Body::Full(b) if b.as_ref() == &body[..]));
    assert_eq!(store.entry_count(), 1);
    assert_eq!(
        state.body_budget.in_flight(),
        0,
        "the fill lease ends with the store"
    );
    let CacheOutcome::Hit(_) = cache_lookup(&state, &ctx, &cc, None, false, None) else {
        panic!("the admitted file was stored");
    };
    let _ = std::fs::remove_file(path);
}

#[tokio::test]
async fn admitted_fill_without_budget_serves_through_uncached() {
    let (mut state, ctx, store) = cache_test_ctx();
    Arc::get_mut(&mut state)
        .expect("the test state is unshared")
        .body_budget = Arc::new(BodyBufferBudget::new(8 * 1024));
    let method = Method::GET;
    let identity = "https\nforum.example\n/big";
    let cc = page_cc(&method, "/big", identity, store.purge_epoch());
    assert!(matches!(
        cache_lookup(&state, &ctx, &cc, None, false, None),
        CacheOutcome::Miss(_)
    ));
    let chunk = [b'x'; 4 * 1024];
    let resp = http::Response::builder()
        .status(200)
        .header(CONTENT_TYPE, "text/html")
        .header(HDR_CACHE_CONTROL, "public,max-age=600")
        .body(stream_of(&[&chunk, &chunk, &chunk]))
        .unwrap();
    let resp = cache_store(&state, &ctx, &cc, resp).await;
    assert_eq!(store.entry_count(), 0);
    assert!(resp.headers().get(HDR_CACHE_CONTROL).is_none());
    let Body::Stream(s) = resp.into_body() else {
        panic!("a fill without budget streams through");
    };
    assert_eq!(s.collect().await.unwrap().to_bytes().len(), 12 * 1024);
    assert_eq!(state.body_budget.in_flight(), 0);
}

#[test]
fn forced_cache_control_keeps_no_transform() {
    let mut h = HeaderMap::new();
    h.insert(
        http::header::CACHE_CONTROL,
        HeaderValue::from_static("public, No-Transform, max-age=60"),
    );
    apply_stale_cf_egress(&mut h);
    assert_eq!(
        h[http::header::CACHE_CONTROL],
        "public, max-age=30, must-revalidate, no-transform"
    );
    let mut h = HeaderMap::new();
    h.insert(
        http::header::CACHE_CONTROL,
        HeaderValue::from_static("public"),
    );
    apply_capsule_member_egress(&mut h);
    assert_eq!(h[http::header::CACHE_CONTROL], "private, no-store");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn standard_cache_accounts_for_upstream_age_before_insertion() {
    for (age, expected) in [
        ("0", true),
        ("55", true),
        ("60", false),
        ("99", false),
        ("invalid", false),
    ] {
        let (state, ctx, store) = cache_test_ctx();
        let cc = page_cc(
            &Method::GET,
            "/aged",
            "https\nforum.example\n/aged",
            store.purge_epoch(),
        );
        for _ in 0..3 {
            let _ = cache_lookup(&state, &ctx, &cc, None, false, None);
        }
        let response = http::Response::builder()
            .status(200)
            .header("cache-control", "public, s-maxage=60")
            .header("age", age)
            .header(CONTENT_TYPE, "text/html")
            .body(Body::Full(Bytes::from_static(b"fresh origin")))
            .unwrap();
        let _ = cache_store(&state, &ctx, &cc, response).await;
        assert_eq!(store.entry_count(), u64::from(expected), "Age {age}");
        if !expected {
            continue;
        }
        let CacheOutcome::Hit(hit) = cache_lookup(&state, &ctx, &cc, None, false, None) else {
            panic!("missing aged response")
        };
        let actual = hit.headers()["age"]
            .to_str()
            .unwrap()
            .parse::<u64>()
            .unwrap();
        assert!(
            actual >= age.parse::<u64>().unwrap() && actual < 60,
            "age {actual} for upstream {age}"
        );
        let head = page_cc(&Method::HEAD, "/aged", cc.identity, store.purge_epoch());
        let CacheOutcome::Hit(hit) = cache_lookup(&state, &ctx, &head, None, false, None) else {
            panic!("missing HEAD response")
        };
        assert!(
            hit.headers()["age"]
                .to_str()
                .unwrap()
                .parse::<u64>()
                .unwrap()
                >= actual
        );
        assert!(matches!(hit.body(), Body::Empty));
        let key = build_cache_key(&ctx, &cc, &store, &PrivateRoute::Public);
        let later =
            store.get_entry_uncounted(&key, cc.identity, Instant::now() + Duration::from_secs(10));
        assert_eq!(
            matches!(later, hj_pagecache::EntryState::Fresh(_)),
            age == "0"
        );
    }
}

#[tokio::test]
async fn synchronous_failure_does_not_borrow_the_refresh_window() {
    for (age, swr, sie, usable) in [
        (30, 300, 0, true),
        (60, 300, 0, false),
        (64, 300, 5, true),
        (65, 300, 5, false),
        (90, 300, 5, false),
        (70, 5, 30, true),
        (90, 100, 30, false),
        (64, 5, 5, true),
    ] {
        let (state, ctx, store) = cache_test_ctx();
        let cc = page_cc(
            &Method::GET,
            "/fallback",
            "https\nforum.example\n/fallback",
            store.purge_epoch(),
        );
        let key = build_cache_key(&ctx, &cc, &store, &PrivateRoute::Public);
        let entry = CachedResponse {
            status: 200,
            identity: cc.identity.into(),
            headers: vec![(CONTENT_TYPE, HeaderValue::from_static("text/plain"))],
            prebuilt_headers: None,
            body: PageBody::InMem(Bytes::from_static(b"previous")),
            variants: Vec::new(),
            variants_filled: false,
            dict_gen: 0,
            tags: Vec::new(),
            vary_cookie_name: String::new(),
            vary_value: String::new(),
            scope: PageScope::Public,
            stored_at: Instant::now() - Duration::from_secs(age),
            ttl: Duration::from_secs(60),
            swr: Duration::from_secs(swr),
            sie: Duration::from_secs(sie),
        };
        assert!(store.store(key, entry));
        let serves = || {
            state
                .telemetry
                .shard()
                .cache_sie_serves
                .load(std::sync::atomic::Ordering::Relaxed)
        };
        let before = serves();
        let fallback = cache_store(
            &state,
            &ctx,
            &cc,
            hj_core::text_response(StatusCode::SERVICE_UNAVAILABLE, "down"),
        )
        .await;
        assert_eq!(serves() - before, u64::from(usable));
        assert_eq!(
            fallback.status().is_success(),
            usable,
            "age={age}, swr={swr}, sie={sie}"
        );
        assert_eq!(
            fallback
                .headers()
                .get(HDR_CACHE_STATUS)
                .is_some_and(|value| value == "hit,stale-if-error"),
            usable
        );
    }
}

#[test]
fn corrected_age_includes_transit_and_preserves_apparent_age() {
    let now = Instant::now();
    let wall = std::time::UNIX_EPOCH + Duration::from_secs(2_000_000_000);
    let mut headers = script_hdrs(&[("age", "5")]);
    let origin = |h: &HeaderMap| {
        standard_freshness_origin(
            h,
            Some(ProxyRequestStart(now - Duration::from_secs(2))),
            now,
            wall,
            Duration::from_secs(20),
        )
    };
    assert_eq!(origin(&headers), Some(now - Duration::from_secs(7)));
    let date = httpdate::fmt_http_date(wall - Duration::from_secs(15));
    headers.insert(DATE, HeaderValue::from_str(&date).unwrap());
    assert_eq!(origin(&headers), Some(now - Duration::from_secs(15)));
    headers.append("age", HeaderValue::from_static("1"));
    assert!(origin(&headers).is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn standard_streamed_cache_retains_upstream_age() {
    let (state, ctx, store) = stream_fill_ctx();
    let cc = page_cc(
        &Method::GET,
        "/moon",
        "https\nforum.example\n/moon",
        store.purge_epoch(),
    );
    let CacheOutcome::Miss(hash) = cache_lookup(&state, &ctx, &cc, None, false, None) else {
        panic!()
    };
    let Enter::Leader(guard) = state.page_cache_inflight.enter(hash, 0) else {
        panic!()
    };
    let mut leader = Some(guard);
    let (tx, mut resp) = fed_page(None);
    resp.headers_mut().remove(HDR_CACHE_CONTROL);
    resp.headers_mut().insert(
        "cache-control",
        HeaderValue::from_static("public, max-age=60"),
    );
    resp.headers_mut()
        .insert("age", HeaderValue::from_static("55"));
    let served = cache_store_leading(&state, &ctx, &cc, resp, &mut leader).await;
    let Body::Stream(mut stream) = served.into_body() else {
        panic!()
    };
    let Enter::Follower(follower) = state.page_cache_inflight.enter(hash, 0) else {
        panic!("stream still active")
    };
    tx.send(Ok(Bytes::from_static(b"body"))).unwrap();
    drop(tx);
    assert_eq!(next_data(&mut stream).await.unwrap(), "body");
    assert!(next_data(&mut stream).await.is_none());
    tokio::time::timeout(Duration::from_secs(5), follower.wait())
        .await
        .unwrap();
    let CacheOutcome::Hit(hit) = cache_lookup(&state, &ctx, &cc, None, false, None) else {
        panic!("streamed entry missing")
    };
    assert!(
        hit.headers()["age"]
            .to_str()
            .unwrap()
            .parse::<u64>()
            .unwrap()
            >= 55
    );
}

#[tokio::test]
async fn stored_standard_zero_windows_do_not_inherit_defaults() {
    let (state, ctx, store) = cache_test_ctx_with_rewrite(
        crate::state::XfCapsuleConfig::disabled(),
        |cfg| {
            cfg.default_stale_secs = 120;
            cfg.default_sie_secs = 150;
        },
        crate::state::RewriteTuning::default(),
    );
    let cc = page_cc(
        &Method::GET,
        "/zero",
        "https\nforum.example\n/zero",
        store.purge_epoch(),
    );
    for _ in 0..3 {
        let _ = cache_lookup(&state, &ctx, &cc, None, false, None);
    }
    let response = http::Response::builder()
        .status(200)
        .header("cache-control", "public, max-age=60")
        .header("cache-control", "stale-if-error=0")
        .header("cache-control", "stale-while-revalidate=0")
        .header(CONTENT_TYPE, "text/html")
        .body(Body::Full(Bytes::from_static(b"never stale")))
        .unwrap();
    let _ = cache_store(&state, &ctx, &cc, response).await;
    let key = build_cache_key(&ctx, &cc, &store, &PrivateRoute::Public);
    let hj_pagecache::EntryState::Fresh(entry) =
        store.get_entry_uncounted(&key, cc.identity, Instant::now())
    else {
        panic!("no stored response")
    };
    assert_eq!((entry.swr, entry.sie), (Duration::ZERO, Duration::ZERO));
    assert!(matches!(
        store.get_entry_uncounted(&key, cc.identity, entry.stored_at + entry.ttl),
        hj_pagecache::EntryState::Miss
    ));
}
