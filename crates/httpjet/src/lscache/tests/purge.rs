use super::*;

/// The on-core caller has no ambient Tokio runtime. The purge must still leave
/// the thread: 0.2.9 looked only for an ambient runtime and ran it inline there.
#[test]
fn a_purge_is_deferred_from_a_thread_without_a_runtime() {
    let rt: &'static tokio::runtime::Runtime = Box::leak(Box::new(
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap(),
    ));
    let _ = PIPELINE_RT.set(rt.handle().clone());
    // The state is built on the runtime (its log writer needs one); the call
    // under test is made from a thread that is in none.
    let (state, ctx, _store) = {
        let _on_runtime = rt.enter();
        cache_test_ctx()
    };
    let vhost = ctx.vhost_name.clone();
    let deferred = std::thread::spawn(move || {
        let mut headers = HeaderMap::new();
        headers.insert(HDR_PURGE, HeaderValue::from_static("tag=T1"));
        defer_purges(&state, &vhost, &mut headers);
        !headers.contains_key(HDR_PURGE)
    })
    .join()
    .unwrap();
    assert!(deferred, "the purge left the calling thread");
}

#[test]
fn private_cookie_guard() {
    let priv_set = vec!["xf_session".to_string(), "xf_user".to_string()];
    // csrf/analytics cookies are fine (cached + stripped).
    assert!(!sets_private_cookie(
        &hdrs(&[("set-cookie", "xf_csrf=abc; path=/")]),
        &priv_set
    ));
    // a session cookie forbids public caching.
    assert!(sets_private_cookie(
        &hdrs(&[("set-cookie", "xf_session=secret; path=/")]),
        &priv_set
    ));
    for name in ["xf.session", "xf session", "xf.user", "xf user"] {
        let mut headers = hdrs(&[("set-cookie", "analytics=x")]);
        headers.append(
            SET_COOKIE,
            format!("{name}=secret; path=/").parse().unwrap(),
        );
        assert!(sets_private_cookie(&headers, &priv_set), "{name}");
    }
    assert!(!sets_private_cookie(
        &hdrs(&[("set-cookie", "xf.session_extra=x")]),
        &priv_set
    ));
    // empty guard list => never blocks.
    assert!(!sets_private_cookie(
        &hdrs(&[("set-cookie", "xf_session=x")]),
        &[]
    ));
}

/// One session keeps a bounded number of private pages; the rest are served
/// without being stored.
#[tokio::test]
async fn one_session_keeps_a_bounded_number_of_private_pages() {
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
    let get = Method::GET;
    for n in 0..PRIVATE_ENTRIES_PER_SESSION + 20 {
        let path: &'static str = Box::leak(format!("/page-{n}/").into_boxed_str());
        let identity: &'static str =
            Box::leak(format!("https\nforum.example\n{path}").into_boxed_str());
        let cc = CacheCtx {
            cookie: Some("xf_user=1; xf_session=greedy"),
            ..page_cc(&get, path, identity, store.purge_epoch())
        };
        let resp = http::Response::builder()
            .status(200)
            .header(CONTENT_TYPE, "text/html")
            .header(HDR_CACHE_CONTROL, "private,max-age=60")
            .body(Body::Full(Bytes::from_static(b"<p>member</p>")))
            .unwrap();
        let served = cache_store(&state, &ctx, &cc, resp).await;
        assert_eq!(served.status(), 200);
    }
    assert_eq!(store.entry_count(), PRIVATE_ENTRIES_PER_SESSION as u64);
}

/// The on-core path hands a purge to the blocking pool: the header leaves the
/// response at once and the entry is gone shortly after.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_deferred_purge_leaves_the_response_and_still_purges() {
    let (state, ctx, store) = cache_test_ctx();
    let get = Method::GET;
    let identity = "https\nforum.example\n/deferred/";
    let cc = page_cc(&get, "/deferred/", identity, store.purge_epoch());
    let fill = http::Response::builder()
        .status(200)
        .header(CONTENT_TYPE, "text/html")
        .header(HDR_CACHE_CONTROL, "public,max-age=60")
        .header(HDR_TAG, "T9")
        .body(Body::Full(Bytes::from_static(b"<p>page</p>")))
        .unwrap();
    for _ in 0..3 {
        let _ = cache_lookup(&state, &ctx, &cc, None, false, None);
    }
    let _ = cache_store(&state, &ctx, &cc, fill).await;
    assert!(store.entry_count() > 0, "the page was stored");
    let mut headers = HeaderMap::new();
    headers.insert(HDR_PURGE, HeaderValue::from_static("tag=T9"));
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("text/html"));
    defer_purges(&state, &ctx.vhost_name, &mut headers);
    assert!(!headers.contains_key(HDR_PURGE));
    assert!(headers.contains_key(CONTENT_TYPE));
    for _ in 0..200 {
        if store.entry_count() == 0 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!("the deferred purge never ran");
}

/// A member page whose response issues a new session is not stored under the
/// session the request came with, and a response that changes the login drops
/// what that session had cached.
#[tokio::test]
async fn a_session_change_is_never_stored_and_ends_the_old_sessions_pages() {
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
    let get = Method::GET;
    let page = |path: &'static str, identity: &'static str| CacheCtx {
        cookie: Some("xf_user=1; xf_session=planted"),
        ..page_cc(&get, path, identity, store.purge_epoch())
    };
    let member_page = |set_cookie: Option<&'static str>| {
        let mut resp = http::Response::builder()
            .status(200)
            .header(CONTENT_TYPE, "text/html")
            .header(HDR_CACHE_CONTROL, "private,max-age=60");
        if let Some(value) = set_cookie {
            resp = resp.header(SET_COOKIE, value);
        }
        resp.body(Body::Full(Bytes::from_static(b"<p>member</p>")))
            .unwrap()
    };

    // The app restored the login and issued a new session: nothing is stored.
    let first = page("/account/", "https\nforum.example\n/account/");
    let _ = cache_store(
        &state,
        &ctx,
        &first,
        member_page(Some("xf_session=fresh; Path=/")),
    )
    .await;
    assert_eq!(store.entry_count(), 0);
    assert!(matches!(
        cache_lookup(&state, &ctx, &first, None, false, None),
        CacheOutcome::Miss(_)
    ));

    // An ordinary member page, requested afterwards, is stored and served to its
    // session.
    ctx.request_time = std::time::SystemTime::now() + Duration::from_secs(1);
    let second = page("/watched/", "https\nforum.example\n/watched/");
    let _ = cache_store(&state, &ctx, &second, member_page(None)).await;
    assert!(matches!(
        cache_lookup(&state, &ctx, &second, None, false, None),
        CacheOutcome::Hit(_)
    ));

    // Logging out (the cookie is deleted) drops that session's pages.
    let post = Method::POST;
    let logout = CacheCtx {
        method: &post,
        ..page("/logout/", "https\nforum.example\n/logout/")
    };
    let gone = http::Response::builder()
        .status(303)
        .header(SET_COOKIE, "xf_user=deleted; Max-Age=0; Path=/")
        .body(Body::Empty)
        .unwrap();
    let _ = cache_store(&state, &ctx, &logout, gone).await;
    assert!(matches!(
        cache_lookup(&state, &ctx, &second, None, false, None),
        CacheOutcome::Miss(_)
    ));
}

/// `X-LiteSpeed-Purge: private, *` from a member's response clears that member's
/// private pages (OpenLiteSpeed's private cache), never the public store.
#[tokio::test]
async fn a_private_scope_wildcard_purge_clears_only_the_requesting_session() {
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
    let get = Method::GET;
    let guest = page_cc(
        &get,
        "/forums/",
        "https\nforum.example\n/forums/",
        store.purge_epoch(),
    );
    let public = || {
        http::Response::builder()
            .status(200)
            .header(CONTENT_TYPE, "text/html")
            .header(HDR_CACHE_CONTROL, "public,max-age=60")
            .body(Body::Full(Bytes::from_static(b"<p>guest</p>")))
            .unwrap()
    };
    for _ in 0..3 {
        if matches!(
            cache_lookup(&state, &ctx, &guest, None, false, None),
            CacheOutcome::Hit(_)
        ) {
            break;
        }
        let _ = cache_store(&state, &ctx, &guest, public()).await;
    }
    let member = CacheCtx {
        cookie: Some("xf_user=1; xf_session=member-a"),
        ..page_cc(
            &get,
            "/watched/",
            "https\nforum.example\n/watched/",
            store.purge_epoch(),
        )
    };
    let private = http::Response::builder()
        .status(200)
        .header(CONTENT_TYPE, "text/html")
        .header(HDR_CACHE_CONTROL, "private,max-age=60")
        .body(Body::Full(Bytes::from_static(b"<p>member</p>")))
        .unwrap();
    let _ = cache_store(&state, &ctx, &member, private).await;
    assert!(matches!(
        cache_lookup(&state, &ctx, &guest, None, false, None),
        CacheOutcome::Hit(_)
    ));
    assert!(matches!(
        cache_lookup(&state, &ctx, &member, None, false, None),
        CacheOutcome::Hit(_)
    ));

    let post = Method::POST;
    let action = CacheCtx {
        method: &post,
        cookie: Some("xf_user=1; xf_session=member-a"),
        ..page_cc(
            &post,
            "/react/",
            "https\nforum.example\n/react/",
            store.purge_epoch(),
        )
    };
    let purging = http::Response::builder()
        .status(200)
        .header(HDR_PURGE, "private, *")
        .body(Body::Empty)
        .unwrap();
    let _ = cache_store(&state, &ctx, &action, purging).await;
    assert!(
        matches!(
            cache_lookup(&state, &ctx, &guest, None, false, None),
            CacheOutcome::Hit(_)
        ),
        "a private-scope purge flushed the public store"
    );
    assert!(matches!(
        cache_lookup(&state, &ctx, &member, None, false, None),
        CacheOutcome::Miss(_)
    ));
}

/// A logout that finds nothing cached must still stop a page of that session that
/// was rendering at the time from being stored when it finishes.
#[tokio::test]
async fn a_page_rendering_across_a_logout_is_not_stored() {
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
    let get = Method::GET;
    let post = Method::POST;
    let member = |path: &'static str, identity: &'static str| CacheCtx {
        cookie: Some("xf_user=1; xf_session=acrosslogout"),
        ..page_cc(&get, path, identity, store.purge_epoch())
    };
    let page = || {
        http::Response::builder()
            .status(200)
            .header(CONTENT_TYPE, "text/html")
            .header(HDR_CACHE_CONTROL, "private,max-age=60")
            .body(Body::Full(Bytes::from_static(b"<p>member</p>")))
            .unwrap()
    };
    // The page's request began (ctx.request_time) before the logout below.
    ctx.request_time = std::time::SystemTime::now() - Duration::from_secs(2);
    let slow = member("/slow/", "https\nforum.example\n/slow/");
    let logout = CacheCtx {
        method: &post,
        ..member("/logout/", "https\nforum.example\n/logout/")
    };
    let gone = http::Response::builder()
        .status(303)
        .header(SET_COOKIE, "xf_user=deleted; Max-Age=0; Path=/")
        .body(Body::Empty)
        .unwrap();
    let epoch = store.purge_epoch();
    let _ = cache_store(&state, &ctx, &logout, gone).await;
    assert_eq!(
        store.purge_epoch(),
        epoch,
        "nothing cached, so no purge ran"
    );
    let _ = cache_store(&state, &ctx, &slow, page()).await;
    assert_eq!(store.entry_count(), 0, "the page that straddled the logout");
    // The same holds when the logout lands while the body is still being read:
    // the entry is looked at again after it is committed.
    ctx.request_time = std::time::SystemTime::now();
    let mid = member("/mid/", "https\nforum.example\n/mid/");
    let PrivateRoute::Private { owner, .. } = private_route(&state, &ctx, &store, &mid, false)
    else {
        panic!("a member request takes the private route");
    };
    /// A body whose first poll is the moment the logout is processed.
    struct LogoutMidBody(Option<u64>);
    impl http_body::Body for LogoutMidBody {
        type Data = Bytes;
        type Error = hj_core::BoxError;
        fn poll_frame(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Result<http_body::Frame<Bytes>, Self::Error>>> {
            std::task::Poll::Ready(self.0.take().map(|owner| {
                note_session_ended(owner);
                Ok(http_body::Frame::data(Bytes::from_static(b"<p>member</p>")))
            }))
        }
    }
    let streaming = http::Response::builder()
        .status(200)
        .header(CONTENT_TYPE, "text/html")
        .header(HDR_CACHE_CONTROL, "private,max-age=60")
        .body(Body::Stream(http_body_util::BodyExt::boxed(LogoutMidBody(
            Some(owner),
        ))))
        .unwrap();
    let served = cache_store(&state, &ctx, &mid, streaming).await;
    if let Body::Stream(body) = served.into_body() {
        let _ = http_body_util::BodyExt::collect(body).await;
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        store.entry_count(),
        0,
        "the page whose body straddled the logout"
    );
    // A request that begins afterwards is a new use of the session.
    ctx.request_time = std::time::SystemTime::now() + Duration::from_secs(1);
    let later = member("/later/", "https\nforum.example\n/later/");
    let _ = cache_store(&state, &ctx, &later, page()).await;
    assert_eq!(store.entry_count(), 1);
}

fn member_vhost() -> Arc<hj_core::config::VHostConfig> {
    Arc::new(hj_core::config::VHostConfig {
        cache_policy: Some(hj_core::config::VhostCachePolicy {
            enable_cache: true,
            enable_public: true,
            enable_private: true,
        }),
        ..Default::default()
    })
}

fn member_page() -> Response {
    http::Response::builder()
        .status(200)
        .header(CONTENT_TYPE, "text/html")
        .header(HDR_CACHE_CONTROL, "private,max-age=60")
        .body(Body::Full(Bytes::from_static(b"<p>member</p>")))
        .unwrap()
}

/// #1485: right after a restart the saved pages of a session are not indexed yet, so a
/// logout found nothing to purge and the boot scan then brought its page back.
#[tokio::test]
async fn a_logout_during_the_boot_scan_ends_the_saved_pages() {
    for logs_out in [false, true] {
        let dir = std::env::temp_dir().join(format!(
            "httpjet_boot_scan_{}_{logs_out}",
            std::process::id()
        ));
        std::fs::create_dir(&dir).unwrap();
        let boot = || {
            let (state, mut ctx, store) =
                cache_test_ctx_with(crate::state::XfCapsuleConfig::disabled(), |cfg| {
                    cfg.private_enabled = true;
                    cfg.store_path = Some(dir.clone());
                });
            ctx.vhost = member_vhost();
            (state, ctx, store)
        };
        let (get, post) = (Method::GET, Method::POST);
        {
            let (state, ctx, store) = boot();
            store.load_from_disk(|_| {});
            let page = CacheCtx {
                cookie: Some("xf_user=1; xf_session=bootscan"),
                ..page_cc(
                    &get,
                    "/kept/",
                    "https\nforum.example\n/kept/",
                    store.purge_epoch(),
                )
            };
            let _ = cache_store(&state, &ctx, &page, member_page()).await;
            assert_eq!(store.entry_count(), 1);
        }
        let (state, ctx, store) = boot();
        assert!(!store.is_warm());
        if logs_out {
            let logout = CacheCtx {
                cookie: Some("xf_user=1; xf_session=bootscan"),
                ..page_cc(
                    &post,
                    "/logout/",
                    "https\nforum.example\n/logout/",
                    store.purge_epoch(),
                )
            };
            let gone = http::Response::builder()
                .status(303)
                .header(SET_COOKIE, "xf_user=deleted; Max-Age=0; Path=/")
                .body(Body::Empty)
                .unwrap();
            let _ = cache_store(&state, &ctx, &logout, gone).await;
        }
        store.load_from_disk(|_| {});
        assert_eq!(store.entry_count(), u64::from(!logs_out));
        std::fs::remove_dir_all(dir).unwrap();
    }
}

/// #1531: the boot scan may finish between the two questions a logout asks. Whichever is
/// asked first, the pages the scan just indexed must be noticed.
#[test]
fn a_logout_as_the_boot_scan_ends_sees_its_pages() {
    let scanned = std::cell::Cell::new(false);
    // The scan completes right after the first question is answered.
    let is_warm = || scanned.replace(true);
    let indexed = || usize::from(scanned.replace(true));
    assert!(may_hold_pages(is_warm, indexed));
    // Warm from the start: only an indexed page counts.
    assert!(!may_hold_pages(|| true, || 0));
    assert!(may_hold_pages(|| true, || 1));
}

/// #1507: `private, *` ends the session's pages as a logout does, one that is still
/// rendering included.
#[tokio::test]
async fn a_private_purge_covers_a_page_still_rendering() {
    let (state, mut ctx, store) =
        cache_test_ctx_with(crate::state::XfCapsuleConfig::disabled(), |cfg| {
            cfg.private_enabled = true;
        });
    ctx.vhost = member_vhost();
    let (get, post) = (Method::GET, Method::POST);
    let member = |path: &'static str, identity: &'static str| CacheCtx {
        cookie: Some("xf_user=1; xf_session=privatestar"),
        ..page_cc(&get, path, identity, store.purge_epoch())
    };
    ctx.request_time = std::time::SystemTime::now() - Duration::from_secs(2);
    let purge = CacheCtx {
        method: &post,
        ..member("/save/", "https\nforum.example\n/save/")
    };
    let saved = http::Response::builder()
        .status(200)
        .header(HDR_PURGE, "private, *")
        .body(Body::Empty)
        .unwrap();
    let _ = cache_store(&state, &ctx, &purge, saved).await;
    let slow = member("/slow/", "https\nforum.example\n/slow/");
    let _ = cache_store(&state, &ctx, &slow, member_page()).await;
    assert_eq!(store.entry_count(), 0, "the page began before the purge");
    ctx.request_time = std::time::SystemTime::now() + Duration::from_secs(1);
    let _ = cache_store(&state, &ctx, &slow, member_page()).await;
    assert_eq!(store.entry_count(), 1);
}

/// #1506: one byte outside ASCII discarded the whole line, so the page kept no tag at
/// all, or the purge named nothing.
#[tokio::test]
async fn a_tag_line_with_non_ascii_bytes_still_purges() {
    for purge in [
        &b"tag=T123"[..],
        b"tag=gr\xc3\xb6\xc3\x9fe",
        b"tag=caf\xe9, tag=T123",
    ] {
        let (state, ctx, store) = cache_test_ctx();
        let get = Method::GET;
        let cc = page_cc(
            &get,
            "/t/",
            "https\nforum.example\n/t/",
            store.purge_epoch(),
        );
        for _ in 0..3 {
            let _ = cache_lookup(&state, &ctx, &cc, None, false, None);
        }
        let page = http::Response::builder()
            .status(200)
            .header(CONTENT_TYPE, "text/html")
            .header(HDR_CACHE_CONTROL, "public,max-age=60")
            .header(
                HDR_TAG,
                HeaderValue::from_bytes(b"T123, gr\xc3\xb6\xc3\x9fe, caf\xe9").unwrap(),
            )
            .body(Body::Full(Bytes::from_static(b"<p>page</p>")))
            .unwrap();
        let _ = cache_store(&state, &ctx, &cc, page).await;
        assert_eq!(store.entry_count(), 1);
        let mut headers = HeaderMap::new();
        headers.insert(HDR_PURGE, HeaderValue::from_bytes(purge).unwrap());
        execute_purges(&store, "forum.example", &headers);
        assert_eq!(store.entry_count(), 0, "{}", purge.escape_ascii());
    }
}

/// A session nobody cached anything for has nothing to drop: a client inventing
/// session values must not be able to make the server purge (each purge takes the
/// commit lock, invalidates every worker's memo and appends to the purge journal).
#[tokio::test]
async fn a_made_up_session_cannot_trigger_a_purge() {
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
    let get = Method::GET;
    let epoch = store.purge_epoch();
    for n in 0..50 {
        let cookie: &'static str =
            Box::leak(format!("xf_user=junk; xf_session=invented{n}").into_boxed_str());
        let cc = CacheCtx {
            cookie: Some(cookie),
            ..page_cc(&get, "/help/", "https\nforum.example\n/help/", epoch)
        };
        let resp = http::Response::builder()
            .status(200)
            .header(SET_COOKIE, "xf_user=deleted; Max-Age=0; Path=/")
            .body(Body::Full(Bytes::from_static(b"<p>guest</p>")))
            .unwrap();
        let _ = cache_store(&state, &ctx, &cc, resp).await;
    }
    assert_eq!(store.purge_epoch(), epoch, "no purge ran");
}

/// #983: a member POST takes no private route on the store side, yet its purge still
/// drops the member's private entry and its response is otherwise passed through.
#[tokio::test]
async fn member_post_store_purges_without_a_private_route() {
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
    let member = Some("xf_user=1; xf_session=sessAAAA");
    let identity = "https\nforum.example\n/threads/p.1/";
    let get = Method::GET;
    let get_cc = CacheCtx {
        cookie: member,
        ..page_cc(&get, "/threads/p.1/", identity, store.purge_epoch())
    };
    assert!(matches!(
        cache_lookup(&state, &ctx, &get_cc, None, false, None),
        CacheOutcome::Miss(_)
    ));
    let fill = http::Response::builder()
        .status(200)
        .header(CONTENT_TYPE, "text/html")
        .header(HDR_CACHE_CONTROL, "private,max-age=60")
        .header(HDR_TAG, "T1")
        .body(Body::Full(Bytes::from_static(b"<p>member</p>")))
        .unwrap();
    let _ = cache_store(&state, &ctx, &get_cc, fill).await;
    assert!(matches!(
        cache_lookup(&state, &ctx, &get_cc, None, false, None),
        CacheOutcome::Hit(_)
    ));

    let post = Method::POST;
    let post_cc = CacheCtx {
        method: &post,
        ..get_cc
    };
    let resp = http::Response::builder()
        .status(200)
        .header(CONTENT_TYPE, "text/html")
        .header(http::header::CACHE_CONTROL, "public, max-age=60")
        .header(HDR_CACHE_CONTROL, "private,max-age=60")
        .header(HDR_PURGE, "tag=T1")
        .body(Body::Full(Bytes::from_static(b"<p>saved</p>")))
        .unwrap();
    let resp = cache_store(&state, &ctx, &post_cc, resp).await;
    assert_eq!(
        resp.headers().get(http::header::CACHE_CONTROL).unwrap(),
        "public, max-age=60"
    );
    for name in [HDR_CACHE_CONTROL, HDR_PURGE, "x-litespeed-cache"] {
        assert!(!resp.headers().contains_key(name), "{name}");
    }
    assert!(matches!(resp.into_body(), Body::Full(b) if &b[..] == b"<p>saved</p>"));
    assert_eq!(
        store.entry_count(),
        0,
        "the purge dropped the private entry"
    );
}

/// A bridged miss answers first and commits second. Until then the page is not served, its
/// flight stays closed to followers, and a purge or a logout still wins over it.
#[tokio::test]
async fn a_page_is_stored_after_its_reply_unless_it_was_purged_or_logged_out_meanwhile() {
    // The size of the file tier never decides when a page is stored.
    let sized = [8 << 20, 1 << 30].into_iter().flat_map(|disk| {
        ["nothing", "tag purge", "purge all", "logout", "cancel"]
            .map(|event| (disk, 200, "<p>page</p>", event))
    });
    let other = [(301, ""), (404, "<p>gone</p>")]
        .into_iter()
        .flat_map(|(status, body)| {
            ["nothing", "tag purge", "purge all", "cancel"]
                .map(|event| (8 << 20, status, body, event))
        });
    for (disk_bytes, status, body, meanwhile) in sized.chain(other) {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("hj-after-{}-{nonce}", std::process::id()));
        std::fs::create_dir(&root).unwrap();
        let (state, mut ctx, store) =
            cache_test_ctx_with(crate::state::XfCapsuleConfig::disabled(), |cfg| {
                cfg.store_path = Some(root.clone());
                cfg.max_mem_bytes = 8 << 20;
                cfg.max_disk_bytes = disk_bytes;
                cfg.private_enabled = true;
                cfg.opt_in_status = vec![404];
            });
        store.load_from_disk(|_| {});
        ctx.vhost = Arc::new(hj_core::config::VHostConfig {
            cache_policy: Some(hj_core::config::VhostCachePolicy {
                enable_cache: true,
                enable_public: true,
                enable_private: true,
            }),
            ..Default::default()
        });
        let private = meanwhile == "logout";
        // An ended session stays ended for the whole process.
        let session = format!("xf_user=1; xf_session=after-reply-{disk_bytes}");
        let get = Method::GET;
        let cc = CacheCtx {
            cookie: private.then_some(session.as_str()),
            ..page_cc(
                &get,
                "/later",
                "https\nforum.example\n/later",
                store.purge_epoch(),
            )
        };
        let CacheOutcome::Miss(hash) = cache_lookup(&state, &ctx, &cc, None, false, None) else {
            panic!("expected miss");
        };
        let Enter::Leader(guard) = state.page_cache_inflight.enter(hash, 0) else {
            panic!("expected leader");
        };
        let Enter::Follower(waiter) = state.page_cache_inflight.enter(hash, 0) else {
            panic!("expected follower");
        };
        let mut leader = Some(guard);
        let mut page = http::Response::builder()
            .status(status)
            .header(CONTENT_TYPE, "text/html")
            .header(
                HDR_CACHE_CONTROL,
                if private {
                    "private,max-age=60"
                } else {
                    "public,max-age=60"
                },
            )
            .header(HDR_TAG, "later")
            .body(if body.is_empty() {
                Body::Empty
            } else {
                Body::Full(Bytes::from_static(body.as_bytes()))
            })
            .unwrap();
        if status == 301 {
            page.headers_mut().insert(
                http::header::LOCATION,
                HeaderValue::from_static("/now-here"),
            );
        }
        let (reply, mut after) = {
            let mut request = std::pin::pin!(after_reply::scope(cache_store_leading(
                &state,
                &ctx,
                &cc,
                page,
                &mut leader
            )));
            let reply = request.as_mut().await;
            (reply, after_reply::take(request))
        };
        assert_eq!(reply.headers().contains_key(ETAG), status == 200);
        assert!(!reply.headers().contains_key(HDR_TAG));
        assert!(
            leader.is_none(),
            "the flight moves to the commit ({status}, {disk_bytes})"
        );
        assert!(!waiter.is_completed());
        assert_eq!(store.entry_count(), 0);
        match meanwhile {
            "tag purge" => {
                store.purge_tags(&["later"]);
            }
            "purge all" => {
                store.purge_all();
            }
            "logout" => {
                let post = Method::POST;
                let logout = CacheCtx {
                    method: &post,
                    ..cc
                };
                let gone = http::Response::builder()
                    .status(303)
                    .header(SET_COOKIE, "xf_user=deleted; Max-Age=0; Path=/")
                    .body(Body::Empty)
                    .unwrap();
                let _ = cache_store(&state, &ctx, &logout, gone).await;
            }
            "cancel" => after = Default::default(),
            _ => {}
        }
        after.run();
        assert!(waiter.is_completed(), "{status} {meanwhile}");
        assert_eq!(
            store.entry_count(),
            u64::from(meanwhile == "nothing"),
            "{status} {meanwhile}"
        );
        match cache_lookup(&state, &ctx, &cc, None, false, None) {
            CacheOutcome::Hit(hit) if meanwhile == "nothing" => {
                assert_eq!(hit.status(), status);
                assert_eq!(
                    hit.headers().contains_key(http::header::LOCATION),
                    status == 301
                );
            }
            CacheOutcome::Miss(_) if meanwhile != "nothing" => {}
            _ => panic!("{status} {meanwhile}"),
        }
        let idle = Duration::from_secs(1);
        assert!(state.publications.close_and_drain(idle).await);
        std::fs::remove_dir_all(root).unwrap();
    }
}

/// A tag purge that lands while a streamed miss is still being written vetoes its
/// store even after maintenance has pruned the purge stamp: the fill keeps its
/// render epoch active although dispatch()'s own guard is gone.
#[tokio::test]
async fn streamed_miss_purged_mid_stream_is_not_stored_after_maintenance() {
    let (state, ctx, store) = stream_fill_ctx();
    let method = Method::GET;
    let identity = "https\nforum.example\n/purged".to_string();
    let cc = page_cc(&method, "/purged", &identity, store.purge_epoch());
    let CacheOutcome::Miss(key_hash) = cache_lookup(&state, &ctx, &cc, None, false, None) else {
        panic!("first request misses");
    };
    let Enter::Leader(guard) = state.page_cache_inflight.enter(key_hash, 0) else {
        panic!("first misser leads");
    };
    let (feed, mut resp) = fed_page(None);
    resp.headers_mut()
        .insert(HDR_TAG, HeaderValue::from_static("T1"));
    let resp = cache_store_leading(&state, &ctx, &cc, resp, &mut Some(guard)).await;
    let Body::Stream(mut body) = resp.into_body() else {
        panic!("a no-Content-Length miss streams");
    };
    feed.send(Ok(Bytes::from_static(b"<pre-purge>"))).unwrap();
    assert_eq!(next_data(&mut body).await.unwrap(), "<pre-purge>");
    let Enter::Follower(follower) = state.page_cache_inflight.enter(key_hash, 0) else {
        panic!("the render is still in flight");
    };

    store.purge_tags(&["T1"]);
    store.maintenance(Duration::from_secs(90));
    store.maintenance(Duration::from_secs(90));

    drop(feed);
    assert!(next_data(&mut body).await.is_none());
    tokio::time::timeout(Duration::from_secs(5), follower.wait())
        .await
        .expect("the leader is released after the store attempt");
    assert!(
        matches!(
            cache_lookup(&state, &ctx, &cc, None, false, None),
            CacheOutcome::Miss(_)
        ),
        "a body rendered before the purge must not be stored"
    );
}

#[tokio::test]
async fn configuration_generations_isolate_late_cache_writers() {
    let (old, ctx, store) = cache_test_ctx();
    let mut next = ServerState::reload(&old, old.server.clone()).unwrap();
    Arc::get_mut(&mut next).unwrap().response_cache_epoch = Some(Arc::from("test-incarnation-1"));
    let later = ServerState::reload(&next, next.server.clone()).unwrap();
    let method = Method::GET;
    let cc = CacheCtx {
        enabled: true,
        method: &method,
        host: "forum.example",
        cookie: None,
        identity: "https\nforum.example\n/config",
        req_path: "/config",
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
    let base = build_cache_key(&ctx, &cc, &store, &PrivateRoute::Public);
    let old_key = configuration_key(&old, base.clone());
    let next_key = configuration_key(&next, base.clone());
    let later_key = configuration_key(&later, base.clone());
    assert_eq!(old_key, base);
    assert_ne!(old_key, next_key);
    assert_ne!(next_key, later_key);
    for (state, key, text) in [(&next, &next_key, "new"), (&old, &old_key, "late old")] {
        state.page_cache_admission.record(hash_key(key));
        let response = http::Response::builder()
            .status(200)
            .header(CONTENT_TYPE, "text/plain")
            .header(HDR_CACHE_CONTROL, "public,max-age=600")
            .body(Body::Full(Bytes::from_static(text.as_bytes())))
            .unwrap();
        let _ = cache_store(state, &ctx, &cc, response).await;
    }
    let hj_pagecache::EntryState::Fresh(entry) =
        store.get_entry(&next_key, cc.identity, Instant::now())
    else {
        panic!("new generation entry missing");
    };
    assert!(matches!(&entry.body, PageBody::InMem(bytes) if bytes.as_ref() == b"new"));
    let CacheOutcome::Hit(response) = cache_lookup(&next, &ctx, &cc, None, false, None) else {
        panic!("new generation lookup did not hit");
    };
    assert!(matches!(response.into_body(), Body::Full(bytes) if bytes.as_ref() == b"new"));
    assert!(matches!(
        store.get_entry(&later_key, cc.identity, Instant::now()),
        hj_pagecache::EntryState::Miss
    ));
    for key in [
        capsule_key(&ctx, &cc, &store),
        capsule_public_fallback_key(&ctx, &cc, &store),
    ] {
        assert_ne!(
            configuration_key(&old, key.clone()),
            configuration_key(&next, key)
        );
    }
}

#[tokio::test]
async fn per_url_vary_variants_follow_tag_purge_and_purge_all() {
    let (state, ctx, store) = cache_test_ctx();
    for d in ["10-17", "10-18"] {
        let c = format!("tz_date={d}");
        uv_fill(&state, &ctx, "/", Some(&c), TZ, Some("home"), d).await;
    }
    assert_eq!(
        uv_get(&state, &ctx, "/", Some("tz_date=10-17"))
            .await
            .unwrap(),
        "10-17"
    );
    store.purge_tags(&["home"]);
    assert_eq!(uv_get(&state, &ctx, "/", Some("tz_date=10-17")).await, None);
    assert_eq!(uv_get(&state, &ctx, "/", Some("tz_date=10-18")).await, None);
    // The spec survives a tag purge: the re-render is varied again.
    uv_fill(
        &state,
        &ctx,
        "/",
        Some("tz_date=10-17"),
        TZ,
        Some("home"),
        "again",
    )
    .await;
    assert_eq!(uv_get(&state, &ctx, "/", Some("tz_date=10-18")).await, None);
    assert_eq!(
        uv_get(&state, &ctx, "/", Some("tz_date=10-17"))
            .await
            .unwrap(),
        "again"
    );
    store.purge_all();
    assert_eq!(store.url_vary_spec_count(), 0);
    assert_eq!(uv_get(&state, &ctx, "/", Some("tz_date=10-17")).await, None);
    assert_eq!(store.entry_count(), 0);
}

/// With vhost purge isolation a response, or a loopback purge request naming a
/// vhost, purges that vhost's entries only.
#[test]
fn isolated_purges_stay_inside_the_vhost_that_asked() {
    let store = hj_pagecache::PageStore::new(hj_pagecache::StoreConfig {
        isolate_vhost_purges: true,
        ..Default::default()
    });
    let key = |vhost: &str| {
        hj_pagecache::PageCacheKey::public(vhost_id_hash(vhost), true, vhost, "/p", "")
    };
    let put = |vhost: &str| {
        assert!(store.store(
            key(vhost),
            CachedResponse {
                status: 200,
                identity: "id".into(),
                headers: Vec::new(),
                prebuilt_headers: None,
                body: PageBody::InMem(Bytes::from_static(b"page")),
                variants: Vec::new(),
                variants_filled: false,
                dict_gen: 0,
                tags: entry_tags(&store, vhost, vec![Arc::from("T1")]),
                vary_cookie_name: String::new(),
                vary_value: String::new(),
                scope: PageScope::Public,
                stored_at: Instant::now(),
                ttl: Duration::from_secs(60),
                swr: Duration::ZERO,
                sie: Duration::ZERO,
            }
        ));
    };
    let cached = |vhost: &str| store.lookup(&key(vhost), "id", Instant::now()).is_some();
    let purge = |value: &'static str| {
        let mut headers = HeaderMap::new();
        headers.insert(HDR_PURGE, HeaderValue::from_static(value));
        headers
    };

    put("a.example");
    put("b.example");
    execute_purges(&store, "a.example", &purge("tag=T1"));
    assert!(!cached("a.example"));
    assert!(cached("b.example"), "another vhost's tag is another tag");

    put("a.example");
    execute_purges(&store, "a.example", &purge("*"));
    assert!(!cached("a.example"));
    assert!(cached("b.example"), "a vhost's `*` clears that vhost");

    // The loopback endpoint purges for the vhost its request names.
    put("a.example");
    execute_vhost_purge(&store, "b.example", Purge::Tags(vec!["T1".into()]));
    assert!(cached("a.example") && !cached("b.example"));
}

/// Without isolation nothing changes: tags are stored and purged as named.
#[test]
fn purges_are_server_wide_without_isolation() {
    let store = hj_pagecache::PageStore::new(hj_pagecache::StoreConfig::default());
    let tags = entry_tags(&store, "a.example", vec![Arc::from("T1")]);
    assert_eq!(tags.len(), 1);
    assert_eq!(tags[0].as_ref(), "T1");
    assert_eq!(
        tag_name(&scoped_tag(7, "xf_capsule_shell")),
        "xf_capsule_shell"
    );
}
