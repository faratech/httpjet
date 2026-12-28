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

use super::*;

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

fn unlimited_fill_budget() -> Arc<BodyBufferBudget> {
    Arc::new(BodyBufferBudget::new(0))
}

// (CORS vary) A chain that reads `Origin` (SetEnvIf Origin — the forum's
// reflected-ACAO rule) must key origin-conditional renders per origin, or
// the first storer's `Access-Control-Allow-Origin` is replayed to every
// later visitor. A chain that does not read Origin keeps the historic base
// key, and an absent Origin keeps it too (pre-fold entries stay hit-able).
#[tokio::test]
async fn origin_reading_chain_varies_the_cache_key() {
    let (_state, ctx, store) = cache_test_ctx();
    let reads_origin: Vec<Arc<hj_rewrite::Htaccess>> = vec![Arc::new(
        hj_rewrite::Htaccess::parse("SetEnvIf Origin ^https://a\\.example$ CORS=1\n")
            .expect("parse"),
    )];
    let silent_chain: Vec<Arc<hj_rewrite::Htaccess>> = vec![];
    let origin_a = "https://a.example".to_string();
    let origin_b = "https://b.example".to_string();

    let key_for =
        |chain: &Vec<Arc<hj_rewrite::Htaccess>>, origin: Option<&String>, identity: &str| {
            let cc = CacheCtx {
                enabled: true,
                method: &Method::GET,
                host: "forum.example",
                cookie: None,
                identity,
                req_path: "/config",
                req_query: "",
                chain,
                render_epoch: store.purge_epoch(),
                has_range: false,
                vary_value: None,
                host_foreign: false,
                origin: origin.map(|s| s.as_str()),
                ua_class: None,
                header_vary: None,
                env_vary: false,
            };
            build_cache_key(&ctx, &cc, &store, &PrivateRoute::Public)
        };

    assert_ne!(
        key_for(&reads_origin, Some(&origin_a), "i"),
        key_for(&reads_origin, Some(&origin_b), "i"),
        "each origin gets its own entry when the chain reflects Origin"
    );
    assert_eq!(
        key_for(&reads_origin, None, "i"),
        key_for(&silent_chain, None, "i"),
        "an absent Origin keeps the historic base key"
    );
    assert_eq!(
        key_for(&silent_chain, Some(&origin_a), "i"),
        key_for(&silent_chain, Some(&origin_b), "i"),
        "a chain that does not read Origin ignores Origin entirely"
    );
}

#[tokio::test]
async fn second_preimage_header_values_get_distinct_vary_keys() {
    let (state, ctx, store) = cache_test_ctx();
    for (attacker, victim) in FNV_COLLIDING_ORIGINS {
        assert_eq!(
            fnv64(attacker.as_bytes(), OWNER_BASIS_A),
            fnv64(victim.as_bytes(), OWNER_BASIS_A),
            "fixture must collide under FNV-1a-64"
        );
    }
    let chain: Vec<Arc<hj_rewrite::Htaccess>> = vec![Arc::new(
        hj_rewrite::Htaccess::parse("SetEnvIf Origin ^https:// CORS=1\n").expect("parse"),
    )];
    let ran = vec![(
        std::path::PathBuf::from("/"),
        Arc::new(
            hj_rewrite::Htaccess::parse(concat!(
                "SetEnvIf Origin ^https:// CORS=1\n",
                "SetEnvIf X-Partner . PARTNER=1\n",
                "SetEnvIf Cookie ab=([^;]+) AB=$1\n",
            ))
            .expect("parse"),
        ),
    )];
    let key_for = |origin: &str| {
        let cc = CacheCtx {
            enabled: true,
            method: &Method::GET,
            host: "forum.example",
            cookie: None,
            identity: "i",
            req_path: "/config",
            req_query: "",
            chain: &chain,
            render_epoch: store.purge_epoch(),
            has_range: false,
            vary_value: None,
            host_foreign: false,
            origin: Some(origin),
            ua_class: None,
            header_vary: None,
            env_vary: false,
        };
        build_cache_key(&ctx, &cc, &store, &PrivateRoute::Public)
    };
    let vary = |name: &'static str, value: &str| {
        let mut headers = http::HeaderMap::new();
        headers.insert(name, value.parse().unwrap());
        crate::pipeline::page_cache_header_vary(&state, &ctx, &ran, &headers)
            .expect("a read header varies")
    };
    for (attacker, victim) in FNV_COLLIDING_ORIGINS {
        assert_ne!(key_for(attacker), key_for(victim), "\\0origin: dimension");
        for name in ["origin", "x-partner"] {
            assert_ne!(vary(name, attacker), vary(name, victim), "{name} dimension");
        }
        assert_ne!(
            vary("cookie", &format!("ab={attacker}")),
            vary("cookie", &format!("ab={victim}")),
            "@cookie-env dimension"
        );
    }
    let digest = vary("x-partner", "a");
    let hex = digest
        .strip_prefix("x-partner:")
        .and_then(|d| d.strip_suffix(';'))
        .unwrap();
    assert_eq!(hex.len(), 64, "a full SHA-256 digest: {digest}");
    assert!(hex.bytes().all(|b| b.is_ascii_hexdigit()));
}

// Regression (#617/#618): a chain reading a non-Origin/UA header (Accept
// here, via both SetEnvIf and %{HTTP:Accept}) must key per header value.
#[tokio::test]
async fn accept_reading_chain_varies_the_cache_key_by_header_vary() {
    let (state, ctx, _store) = cache_test_ctx();
    let ran: Vec<(std::path::PathBuf, Arc<hj_rewrite::Htaccess>)> = vec![(
        std::path::PathBuf::from("/"),
        Arc::new(
            hj_rewrite::Htaccess::parse(
                "RewriteEngine On\nRewriteCond %{HTTP:Accept} text/event-stream\nRewriteCond %{HTTP:X-Partner} ^yes\nRewriteRule .* - [E=SSE:1]\nSetEnvIf Referer ^https://ref\\.example REF=1\nSetEnvIf User_Agent Googlebot BOT=1\nSetEnvIf Cookie ab_test=b AB=B\n",
            )
            .expect("parse"),
        ),
    )];
    let vary = |accept: Option<&str>, referer: Option<&str>| {
        let mut h = http::HeaderMap::new();
        if let Some(a) = accept {
            h.insert(http::header::ACCEPT, a.parse().unwrap());
        }
        if let Some(r) = referer {
            h.insert(http::header::REFERER, r.parse().unwrap());
        }
        crate::pipeline::page_cache_header_vary(&state, &ctx, &ran, &h)
    };
    assert!(
        vary(None, None).is_none(),
        "absent headers keep historic key"
    );
    assert_ne!(
        vary(Some("text/event-stream"), None),
        vary(Some("text/html"), None)
    );
    assert_eq!(vary(Some("text/html"), None), vary(Some("text/html"), None));
    assert_ne!(vary(None, Some("https://ref.example/x")), vary(None, None));

    let vary_named = |name: &'static str, value: &str| {
        let mut h = http::HeaderMap::new();
        h.insert(name, value.parse().unwrap());
        crate::pipeline::page_cache_header_vary(&state, &ctx, &ran, &h)
    };
    assert_ne!(
        vary_named("x-partner", "yes"),
        vary_named("x-partner", "no")
    );
    assert_ne!(vary_named("user-agent", "Googlebot"), vary(None, None));
    assert_ne!(
        vary_named("cookie", "ab_test=b"),
        vary_named("cookie", "ab_test=a")
    );
}

#[tokio::test]
async fn setenvif_empty_origin_distinguishes_absent_from_present_empty() {
    let (state, ctx, _) = cache_test_ctx();
    let ran = vec![(
        std::path::PathBuf::from("/"),
        Arc::new(hj_rewrite::Htaccess::parse("SetEnvIf Origin ^$ EMPTY=1\n").unwrap()),
    )];
    let absent = http::HeaderMap::new();
    let mut empty = http::HeaderMap::new();
    empty.insert(http::header::ORIGIN, http::HeaderValue::from_static(""));
    assert_ne!(
        crate::pipeline::page_cache_header_vary(&state, &ctx, &ran, &absent),
        crate::pipeline::page_cache_header_vary(&state, &ctx, &ran, &empty)
    );
}

#[tokio::test]
async fn cookie_setenv_vary_tracks_assignments_and_shares_unrelated_cookies() {
    let (state, ctx, _) = cache_test_ctx();
    let ran = vec![(
        std::path::PathBuf::from("/"),
        Arc::new(
            hj_rewrite::Htaccess::parse(concat!(
                "SetEnvIfNoCase Cookie admin=1 ADMIN=1\n",
                "SetEnvIf Cookie ab_test=([ab]) AB=$1\n",
            ))
            .unwrap(),
        ),
    )];
    let vary = |cookie: Option<&str>| {
        let mut headers = http::HeaderMap::new();
        if let Some(value) = cookie {
            headers.insert(http::header::COOKIE, value.parse().unwrap());
        }
        crate::pipeline::page_cache_header_vary(&state, &ctx, &ran, &headers)
    };
    assert_eq!(vary(None), vary(Some("xf_csrf=guest-one")));
    assert_eq!(
        vary(None),
        vary(Some("xf_user=1; xf_csrf=member-two")),
        "an ordinary member can find the visitor-invariant capsule shell"
    );
    assert_eq!(
        vary(Some("ab_test=b; xf_csrf=one")),
        vary(Some("ab_test=b; xf_csrf=two"))
    );
    assert_ne!(
        vary(Some("ab_test=a")),
        vary(Some("ab_test=b")),
        "captures must discriminate"
    );
    assert_ne!(vary(Some("admin=1")), vary(None));
    assert_eq!(vary(Some("ADMIN=1")), vary(Some("admin=1")));
}

#[tokio::test]
async fn cookie_rewrite_reads_keep_raw_vary_despite_equal_setenv_results() {
    let (state, ctx, _) = cache_test_ctx();
    let ran = vec![(
        std::path::PathBuf::from("/"),
        Arc::new(
            hj_rewrite::Htaccess::parse(concat!(
                "SetEnvIf Cookie admin=1 ADMIN=1\n",
                "RewriteEngine On\nRewriteCond %{HTTP:Cookie} token=one\n",
                "RewriteRule .* - [E=TOKEN:1]\n",
            ))
            .unwrap(),
        ),
    )];
    let vary = |cookie: &str| {
        let mut headers = http::HeaderMap::new();
        headers.insert(http::header::COOKIE, cookie.parse().unwrap());
        crate::pipeline::page_cache_header_vary(&state, &ctx, &ran, &headers)
    };
    assert_ne!(vary("token=one"), vary("token=two"));
    assert!(vary("token=one").unwrap().starts_with("cookie:"));
}

#[tokio::test]
async fn cookie_setenv_vary_cannot_alias_a_real_header_dimension() {
    let (state, ctx, _) = cache_test_ctx();
    let ran = vec![(
        std::path::PathBuf::from("/"),
        Arc::new(
            hj_rewrite::Htaccess::parse(concat!(
                "SetEnvIf Cookie ab_test=b AB=b\n",
                "RewriteEngine On\nRewriteCond %{HTTP:Cookie-Env} .\n",
                "RewriteRule .* - [E=HEADER:1]\n",
            ))
            .unwrap(),
        ),
    )];
    let mut cookie = http::HeaderMap::new();
    cookie.insert(http::header::COOKIE, "ab_test=b".parse().unwrap());
    let mut header = http::HeaderMap::new();
    header.insert("cookie-env", "2:AB1:b".parse().unwrap());
    assert_ne!(
        crate::pipeline::page_cache_header_vary(&state, &ctx, &ran, &cookie),
        crate::pipeline::page_cache_header_vary(&state, &ctx, &ran, &header)
    );
}

#[tokio::test]
async fn setenvif_host_aliases_distinguish_the_canonical_vhost_key() {
    let (state, ctx, _) = cache_test_ctx();
    let ran = vec![(
        std::path::PathBuf::from("/"),
        Arc::new(hj_rewrite::Htaccess::parse("SetEnvIf Host ^alias ALIAS=1\n").unwrap()),
    )];
    let mut canonical = http::HeaderMap::new();
    canonical.insert(
        http::header::HOST,
        http::HeaderValue::from_static("forum.example"),
    );
    let mut alias = http::HeaderMap::new();
    alias.insert(
        http::header::HOST,
        http::HeaderValue::from_static("alias.example"),
    );
    assert_ne!(
        crate::pipeline::page_cache_header_vary(&state, &ctx, &ran, &canonical),
        crate::pipeline::page_cache_header_vary(&state, &ctx, &ran, &alias)
    );
}

// Regression (#603): a chain whose rewrite conditions read User-Agent produces
// UA-conditional headers (`Header set X-Crawler-Detected ... env=KNOWN_CRAWLER`), so
// a crawler's render must not land in (or be served from) the browsers' entry. The
// UA *class* is folded in; a request matching no UA condition keeps the historic key.
#[tokio::test]
async fn user_agent_reading_chain_varies_the_cache_key_by_ua_class() {
    let classified = crate::state::RewriteTuning {
        ua_classify: true,
        ..Default::default()
    };
    let (state, ctx, store) = cache_test_ctx_with_rewrite(
        crate::state::XfCapsuleConfig::disabled(),
        |_| {},
        classified,
    );
    let chain: Vec<Arc<hj_rewrite::Htaccess>> = vec![Arc::new(
        hj_rewrite::Htaccess::parse(
            "RewriteEngine On\nRewriteCond %{HTTP_USER_AGENT} (Googlebot|Bingbot)\nRewriteRule .* - [E=KNOWN_CRAWLER:1]\n",
        )
        .expect("parse"),
    )];
    let silent_chain: Vec<Arc<hj_rewrite::Htaccess>> = vec![];
    let ran: Vec<(std::path::PathBuf, Arc<hj_rewrite::Htaccess>)> = chain
        .iter()
        .map(|h| (std::path::PathBuf::from("/"), h.clone()))
        .collect();
    let class = |state: &ServerState, ua: &str| {
        let mut h = http::HeaderMap::new();
        h.insert(http::header::USER_AGENT, ua.parse().unwrap());
        crate::pipeline::page_cache_ua_class(state, &ctx, &ran, &h)
    };
    let browser = class(&state, "Mozilla/5.0 (X11; Linux) Chrome/140");
    let googlebot = class(&state, "Mozilla/5.0 (compatible; Googlebot/2.1)");
    let bingbot = class(&state, "Mozilla/5.0 (compatible; Bingbot/2.0)");
    assert!(browser.is_none(), "a browser matches no UA condition");
    assert!(googlebot.is_some());
    assert_eq!(googlebot, bingbot, "both crawlers share one class");

    let key_for = |chain: &Vec<Arc<hj_rewrite::Htaccess>>, ua_class: Option<&String>| {
        let cc = CacheCtx {
            enabled: true,
            method: &Method::GET,
            host: "forum.example",
            cookie: None,
            identity: "i",
            req_path: "/threads/x.1/",
            req_query: "",
            chain,
            render_epoch: store.purge_epoch(),
            has_range: false,
            vary_value: None,
            host_foreign: false,
            origin: None,
            ua_class: ua_class.map(|s| s.as_str()),
            header_vary: None,
            env_vary: false,
        };
        build_cache_key(&ctx, &cc, &store, &PrivateRoute::Public)
    };
    assert_ne!(
        key_for(&chain, googlebot.as_ref()),
        key_for(&chain, browser.as_ref()),
        "a crawler's render gets its own entry"
    );
    assert_eq!(
        key_for(&chain, browser.as_ref()),
        key_for(&silent_chain, None),
        "browsers keep the historic key"
    );

    let (unclassified, _, _) =
        cache_test_ctx_with(crate::state::XfCapsuleConfig::disabled(), |_| {});
    assert!(
        class(&unclassified, "Googlebot/2.1").is_none(),
        "without --rewrite-ua-classify the raw UA is never folded (check warns instead)"
    );

    // A UA cond in a ruleset that is NOT path-cacheable (here: it also reads a
    // cookie) still classifies — the page cache must not depend on that (#603).
    let mixed: Vec<(std::path::PathBuf, Arc<hj_rewrite::Htaccess>)> = vec![(
        std::path::PathBuf::from("/"),
        Arc::new(
            hj_rewrite::Htaccess::parse(
                "RewriteEngine On\nRewriteCond %{HTTP_REFERER} !^$\nRewriteCond %{HTTP_USER_AGENT} (Googlebot|Bingbot)\nRewriteRule .* - [E=KNOWN_CRAWLER:1]\n",
            )
            .expect("parse"),
        ),
    )];
    assert!(!mixed[0].1.rules.path_cacheable);
    let mut h = http::HeaderMap::new();
    h.insert(http::header::USER_AGENT, "Googlebot/2.1".parse().unwrap());
    assert_eq!(
        crate::pipeline::page_cache_ua_class(&state, &ctx, &mixed, &h),
        googlebot,
        "same UA conds, same restart-stable class"
    );
}

// Regression (#237): private-hit egress forces `private, no-store` onto
// Cache-Control, but Cloudflare gives `Cloudflare-CDN-Cache-Control` /
// `CDN-Cache-Control` priority — if the backend's directive survived in the
// stored headers it would be replayed on every private hit and CF could pin a
// member page at the shared edge. Both variants must be stripped.
#[test]
fn strip_shared_cdn_cache_directives_removes_priority_variants() {
    let mut h = http::HeaderMap::new();
    h.insert(
        "cloudflare-cdn-cache-control",
        http::HeaderValue::from_static("max-age=86400"),
    );
    h.insert(
        "cdn-cache-control",
        http::HeaderValue::from_static("max-age=3600"),
    );
    h.insert(
        http::header::CACHE_CONTROL,
        http::HeaderValue::from_static("private, must-revalidate"),
    );
    strip_shared_cdn_cache_directives(&mut h);
    assert!(h.get("cloudflare-cdn-cache-control").is_none());
    assert!(h.get("cdn-cache-control").is_none());
    assert_eq!(h[http::header::CACHE_CONTROL], "private, must-revalidate");
}

// Regression (#239): the xf-capsule vhost allowlist is CLOSED by default — an
// empty list must disable the capsule tier everywhere, not enable it on all
// vhosts (the old fail-open default).
#[tokio::test]
async fn capsule_vhost_allowlist_is_closed_by_default() {
    let mk_state = |vhosts: std::collections::HashSet<String>| {
        let server = Arc::new(hj_core::config::ServerConfig::default());
        ServerState::new(
            server,
            None,
            None,
            None,
            Arc::new(hj_compress::PageDictRegistry::empty()),
            1,
            {
                let mut xf = crate::state::XfCapsuleConfig::disabled();
                xf.enabled = true;
                xf.vhosts = vhosts;
                xf
            },
            None,
            false,
            None,
            false,
            crate::state::RewriteTuning::default(),
        )
        .unwrap()
    };
    let server2 = Arc::new(hj_core::config::ServerConfig::default());
    let vhost = Arc::new(hj_core::config::VHostConfig {
        cache_policy: Some(hj_core::config::VhostCachePolicy {
            enable_cache: true,
            enable_public: true,
            enable_private: false,
        }),
        ..Default::default()
    });
    let loopback = std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
    let ctx = ReqCtx {
        vhost_name: "forum.example".into(),
        vhost,
        peer_ip: loopback,
        client_ip: loopback,
        is_tls: true,
        protocol: hj_core::Proto::Http2,
        trusted_proxy: false,
        forwarding_trusted: false,
        env: Vec::new(),
        local_addr: "127.0.0.1:443".parse().unwrap(),
        peer_port: 12345,
        peer_unix: false,
        request_time: std::time::SystemTime::UNIX_EPOCH,
        request_id: Default::default(),
        tls: None,
        redirect_guard: None,
        server: server2,
    };
    assert!(!capsule_vhost_allowed(&mk_state(Default::default()), &ctx));
    let mut listed = std::collections::HashSet::new();
    listed.insert("forum.example".to_string());
    assert!(capsule_vhost_allowed(&mk_state(listed), &ctx));
}

// Regression (F15): the capsule safe-GET classifier must match an UNSAFE_PREFIXES entry at
// a route boundary, not only on a trailing `/`. The old `{prefix}/`-only test let hyphen/dot
// siblings (`/admin-home`, `/account.json`) be classified safe. The new boundary check is a
// strict superset, so real capsuled public pages stay safe while siblings of an unsafe
// prefix are excluded.
#[test]
fn capsule_safe_get_prefix_boundary() {
    // Real public pages the capsule serves — must remain SAFE.
    for p in [
        "/",
        "/threads/example.1/",
        "/forums/general.5/",
        "/whats-new/",
        "/help/",
        "/tags/windows/",
        "/members/jane.42/",
        "/index.php",
    ] {
        assert!(capsule_safe_get_candidate(p, ""), "should be safe: {p}");
    }
    // Exact + slash-boundary unsafe routes — unchanged behavior.
    for p in [
        "/admin",
        "/admin/",
        "/account/upgrades",
        "/misc/contact",
        "/login/",
    ] {
        assert!(!capsule_safe_get_candidate(p, ""), "should be unsafe: {p}");
    }
    // Hyphen/dot/query siblings of an unsafe prefix — newly caught by the boundary check.
    for p in [
        "/admin-home",
        "/login-page",
        "/account-x",
        "/api.json",
        "/reports-archive",
        "/misc-tools",
    ] {
        assert!(
            !capsule_safe_get_candidate(p, ""),
            "sibling should be unsafe: {p}"
        );
    }
    // A longer DISTINCT route that merely begins with the same letters must NOT be
    // over-matched (the next byte is alphanumeric, so it is a different token).
    assert!(
        capsule_safe_get_candidate("/admins", ""),
        "/admins is a distinct route"
    );
    assert!(
        capsule_safe_get_candidate("/apidocs", ""),
        "/apidocs is a distinct route"
    );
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
fn dict_saturation_warning_is_rate_limited_per_vhost() {
    let last = std::sync::atomic::AtomicU64::new(0);
    assert!(rate_limit_dict_saturation_warning(&last, 1_000));
    assert!(!rate_limit_dict_saturation_warning(&last, 1_059));
    assert!(rate_limit_dict_saturation_warning(&last, 1_060));
}

fn hdrs(pairs: &[(&'static str, &str)]) -> HeaderMap {
    let mut h = HeaderMap::new();
    for (k, v) in pairs {
        h.append(
            HeaderName::from_static(k),
            HeaderValue::from_str(v).unwrap(),
        );
    }
    h
}

#[test]
fn capsule_control_requires_public_shell_and_parses_ttl() {
    assert!(parse_capsule_control(&hdrs(&[]), 600).is_none());
    assert!(parse_capsule_control(&hdrs(&[("x-wf-capsule", "hit")]), 600).is_none());
    assert!(
        parse_capsule_control(&hdrs(&[("x-wf-capsule", "public-shell, max-age=42")]), 600)
            .is_none()
    );
    let c = parse_capsule_control(
        &hdrs(&[(
            "x-wf-capsule",
            "public-shell, hydrate=account-nav-v1, max-age=42",
        )]),
        600,
    )
    .unwrap();
    assert_eq!(c.ttl_secs, 42);
    let c = parse_capsule_control(
        &hdrs(&[("x-wf-capsule", "hydrate=account-nav-v1, public-shell")]),
        600,
    )
    .unwrap();
    assert_eq!(c.ttl_secs, 600);
}

#[test]
fn capsule_control_headers_are_not_replayed_from_store() {
    let h = hdrs(&[
        ("content-type", "text/html"),
        ("content-length", "12"),
        ("set-cookie", "xf_session=abc"),
        ("x-wf-capsule", "public-shell, max-age=60"),
        ("x-wf-capsule-tags", "public, T1"),
        ("x-litespeed-cache-control", "public,max-age=60"),
    ]);
    let stored = stored_headers_from(&h);
    assert!(stored.iter().any(|(k, _)| k == CONTENT_TYPE));
    assert!(!stored.iter().any(|(k, _)| k == CONTENT_LENGTH));
    assert!(!stored.iter().any(|(k, _)| k == SET_COOKIE));
    assert!(!stored.iter().any(|(k, _)| k.as_str() == HDR_XF_CAPSULE));
    assert!(
        !stored
            .iter()
            .any(|(k, _)| k.as_str() == HDR_XF_CAPSULE_TAGS)
    );
    assert!(!stored.iter().any(|(k, _)| k.as_str() == HDR_CACHE_CONTROL));
}

#[test]
fn capsule_tags_merge_litespeed_and_capsule_tags() {
    let base: Vec<Arc<str>> = vec![Arc::from("public"), Arc::from("T1")];
    let tags = capsule_tags(&hdrs(&[("x-wf-capsule-tags", "T1, F2")]), &base);
    let tags: Vec<&str> = tags.iter().map(|t| t.as_ref()).collect();
    assert_eq!(
        tags,
        vec!["public", "T1", "F2", "xf_capsule", "xf_capsule_shell"]
    );
}

#[test]
fn capsule_reserved_path_guard() {
    // (#95) Any path under the synthetic capsule prefix is refused on the public path so its
    // key can never collide with a dedicated capsule entry's slot. A normal page is unaffected.
    assert!(is_capsule_reserved_path(CAPSULE_KEY_PREFIX));
    assert!(is_capsule_reserved_path(&format!(
        "{CAPSULE_KEY_PREFIX}/threads/1"
    )));
    assert!(!is_capsule_reserved_path("/threads/1"));
    assert!(!is_capsule_reserved_path("/"));
    // The prefix is distinctive enough that no real forum path collides with it.
    assert!(!is_capsule_reserved_path("/account-nav-v1"));
}

#[test]
fn standard_vary_refuses_under_keying_dimensions() {
    // (G-vary) Only Accept-Encoding is keyable (variant system); anything else would
    // under-key and serve one variant to all clients → must not be stored.
    assert!(
        standard_vary_supported(&hdrs(&[])),
        "absent Vary is storable"
    );
    assert!(standard_vary_supported(&hdrs(&[(
        "vary",
        "Accept-Encoding"
    )])));
    assert!(standard_vary_supported(&hdrs(&[(
        "vary",
        "accept-encoding"
    )])));
    assert!(
        !standard_vary_supported(&hdrs(&[("vary", "Accept-Language")])),
        "language under-keys"
    );
    assert!(!standard_vary_supported(&hdrs(&[(
        "vary",
        "Accept-Encoding, User-Agent"
    )])));
    assert!(
        !standard_vary_supported(&hdrs(&[("vary", "*")])),
        "Vary:* is never cacheable"
    );
}

fn style_set() -> Vec<String> {
    vec![
        "xf_style_variation".into(),
        "xf_style_id".into(),
        "xf_language_id".into(),
    ]
}

fn declared(h: &HeaderMap) -> DeclaredVary {
    declared_vary(Vec::new(), h, &style_set())
}

fn names(d: DeclaredVary) -> Option<Vec<String>> {
    match d {
        DeclaredVary::Names(n) => Some(n),
        DeclaredVary::Unsupported { .. } => None,
    }
}

#[test]
fn declared_vary_unions_all_repeated_lines() {
    // Two X-LiteSpeed-Vary lines, both in the global set -> the historic global-only case.
    let mut h = HeaderMap::new();
    h.append(
        HeaderName::from_static("x-litespeed-vary"),
        HeaderValue::from_static("cookie=xf_style_id"),
    );
    h.append(
        HeaderName::from_static("x-litespeed-vary"),
        HeaderValue::from_static("cookie=xf_language_id"),
    );
    assert!(declared(&h).global_only());
    // A third line naming a cookie outside the set makes the URL vary on it.
    h.append(
        HeaderName::from_static("x-litespeed-vary"),
        HeaderValue::from_static("cookie=xf_user"),
    );
    assert_eq!(names(declared(&h)), Some(vec!["xf_user".to_string()]));
}

#[test]
fn vary_absent_is_global_only() {
    assert!(declared(&HeaderMap::new()).global_only());
}

#[test]
fn vary_cookie_subset_is_global_only() {
    let h = hdrs(&[(
        "x-litespeed-vary",
        "cookie=xf_style_variation, cookie=xf_style_id, cookie=xf_language_id",
    )]);
    assert!(declared(&h).global_only());
}

#[test]
fn vary_unknown_cookie_is_a_per_url_dimension() {
    let h = hdrs(&[("x-litespeed-vary", "cookie=tz_date,cookie=xf_style_id")]);
    assert_eq!(names(declared(&h)), Some(vec!["tz_date".to_string()]));
    // The rewrite env's Cache-Vary joins the response's names.
    assert_eq!(
        names(declared_vary(vec!["a_b", "tz_date"], &h, &style_set())),
        Some(vec!["a_b".to_string(), "tz_date".to_string()])
    );
}

#[test]
fn vary_non_cookie_or_malformed_is_unsupported() {
    for v in [
        "cookie=xf_style_id, ismobile",
        "cookie=bad name",
        "cookie=a,cookie=b,cookie=c,cookie=d,cookie=e",
    ] {
        let h = hdrs(&[("x-litespeed-vary", v)]);
        assert!(names(declared(&h)).is_none(), "{v}");
    }
    assert!(matches!(
        declared(&hdrs(&[(
            "x-litespeed-vary",
            "cookie=xf_style_id, ismobile"
        )])),
        DeclaredVary::Unsupported {
            extra_cookie: false
        }
    ));
    assert!(matches!(
        declared(&hdrs(&[("x-litespeed-vary", "cookie=tz_date, ismobile")])),
        DeclaredVary::Unsupported { extra_cookie: true }
    ));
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
fn variant_gate_ignores_dict_compressed_stored_len() {
    let mut entry = CachedResponse {
        status: 200,
        identity: "id".into(),
        headers: Vec::new(),
        prebuilt_headers: None,
        body: PageBody::InMem(Bytes::from_static(b"tiny")),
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
    };
    assert_eq!(variant_eligibility_len(&entry), 4);
    entry.dict_gen = 42;
    assert_eq!(variant_eligibility_len(&entry), usize::MAX);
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

#[test]
fn non_text_vary_and_set_cookie_values_refuse_the_store() {
    let obs = |name: HeaderName, value: &[u8]| {
        let mut h = hdrs(&[]);
        h.append(name, HeaderValue::from_bytes(value).unwrap());
        h
    };
    assert!(sets_private_cookie(
        &obs(SET_COOKIE, b"xf_session=s\xe9cret; path=/"),
        &["xf_session".to_string()]
    ));
    let mut vary = obs(http::header::VARY, b"User-Agent\xe9");
    vary.append(
        http::header::VARY,
        HeaderValue::from_static("Accept-Encoding"),
    );
    assert!(!standard_vary_supported(&vary));
    let ls_vary = obs(HeaderName::from_static(HDR_VARY), b"cookie=xf_style_id\xe9");
    assert!(matches!(
        declared(&ls_vary),
        DeclaredVary::Unsupported { extra_cookie: true }
    ));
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

#[test]
fn vhost_id_hash_is_stable_and_distinguishes_vhosts() {
    // (#20) Deterministic, and distinct vhost names get distinct ids so two
    // listeners routing one hostname to different vhosts never collide on the key.
    assert_eq!(
        vhost_id_hash("forum.example"),
        vhost_id_hash("forum.example")
    );
    assert_ne!(
        vhost_id_hash("forum.example"),
        vhost_id_hash("news.forum.example")
    );
    assert_ne!(vhost_id_hash("a"), vhost_id_hash("b"));
}

/// Mirror the exact key construction `cache_lookup`/`cache_store` now use (canonical
/// vhost name as host + FNV vhost_id), so we can assert the keying property without a
/// full ServerState/ReqCtx.
fn key_for(vhost_name: &str, path: &str) -> hj_pagecache::PageCacheKey {
    public_with_vary(
        vhost_id_hash(vhost_name),
        true,
        vhost_name.to_ascii_lowercase(),
        path,
        String::new(),
        String::new(),
    )
}

#[test]
fn cache_key_collapses_host_variants_to_canonical_vhost() {
    // (#5) Three distinct attacker-supplied Host values all routing to ONE wildcard
    // vhost must collapse to a SINGLE cache key — keyed by the canonical vhost name,
    // not the raw Host header — so an attacker can't multiply entries by varying Host
    // and evict the legitimate ones (cache-memory-exhaustion DoS). The raw Host is no
    // longer a key input; the resolved vhost name is.
    let k1 = key_for("default_wildcard", "/");
    let k2 = key_for("default_wildcard", "/");
    let k3 = key_for("default_wildcard", "/");
    assert_eq!(k1, k2);
    assert_eq!(k2, k3);
    let mut set = std::collections::HashSet::new();
    set.insert(k1);
    set.insert(k2);
    set.insert(k3);
    assert_eq!(
        set.len(),
        1,
        "all Host variants on one vhost must share one key"
    );
}

#[test]
fn cache_key_isolates_distinct_vhosts() {
    // (#20) Same path, different resolved vhost → different key (different vhost_id
    // AND different canonical host), so cross-vhost content can never collide.
    assert_ne!(
        key_for("forum.example", "/p"),
        key_for("news.forum.example", "/p")
    );
}

/// Every key family (public, private, capsule, capsule fallback) for one request.
fn all_keys_for(
    ctx: &ReqCtx,
    store: &hj_pagecache::PageStore,
    host: &str,
    host_foreign: bool,
    ua_class: Option<&str>,
) -> Vec<hj_pagecache::PageCacheKey> {
    let cc = CacheCtx {
        enabled: true,
        method: &Method::GET,
        host,
        cookie: Some("xf_style_id=3"),
        identity: "i",
        req_path: "/threads/a.1/",
        req_query: "page=2",
        chain: &[],
        render_epoch: store.purge_epoch(),
        has_range: false,
        vary_value: None,
        host_foreign,
        origin: None,
        ua_class,
        header_vary: None,
        env_vary: false,
    };
    vec![
        build_cache_key(ctx, &cc, store, &PrivateRoute::Public),
        build_cache_key(
            ctx,
            &cc,
            store,
            &PrivateRoute::Private {
                owner: 0x1234_5678_9abc_def0,
                owner2: "o2".into(),
            },
        ),
        capsule_key(ctx, &cc, store),
        capsule_public_fallback_key(ctx, &cc, store),
    ]
}

fn render_keys(keys: &[hj_pagecache::PageCacheKey]) -> String {
    keys.iter()
        .map(|k| {
            assert_eq!(hash_key(k), hj_pagecache::key_hash_ref(&k.as_ref()));
            // The golden bytes address files across process restarts.
            format!("{:016x}:{k:?}", hj_pagecache::diskstore::key_hash(k))
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// (#938) Exact-alias hosts get their own key, but a request whose normalized Host IS the
/// canonical vhost name (and a foreign wildcard-routed host) must keep the pre-#938 key
/// byte-for-byte, so persisted file-tier, capsule and private entries stay valid across
/// the deploy. The golden values were captured from the code BEFORE the alias fold.
#[tokio::test]
async fn canonical_host_cache_keys_are_byte_stable_across_the_alias_fold() {
    let (_state, ctx, store) = cache_test_ctx();
    assert_eq!(ctx.vhost_name, "forum.example");
    const PLAIN: &str = concat!(
        "5cbdff93fdbff4ab:PageCacheKey { vhost_id: 3328770662, secure: true, host: \"forum.example\", path: \"/threads/a.1/\", normalized_query: \"page=2\", vary_value: \"\", private_owner: 0 }\n",
        "fdcf0b5044494e02:PageCacheKey { vhost_id: 3328770662, secure: true, host: \"forum.example\", path: \"/threads/a.1/\", normalized_query: \"page=2\", vary_value: \"o2\", private_owner: 1311768467463790320 }\n",
        "fe8f818eed53c4e3:PageCacheKey { vhost_id: 3328770662, secure: true, host: \"forum.example\", path: \"/__hj_xf_capsule/account-nav-v1/threads/a.1/\", normalized_query: \"page=2\", vary_value: \"\", private_owner: 0 }\n",
        "5cbdff93fdbff4ab:PageCacheKey { vhost_id: 3328770662, secure: true, host: \"forum.example\", path: \"/threads/a.1/\", normalized_query: \"page=2\", vary_value: \"\", private_owner: 0 }",
    );
    const UA: &str = concat!(
        "af6a556163fd350c:PageCacheKey { vhost_id: 3328770662, secure: true, host: \"forum.example\", path: \"/threads/a.1/\", normalized_query: \"page=2\", vary_value: \"\\0ua:bot\", private_owner: 0 }\n",
        "7f7b01fd90c26d57:PageCacheKey { vhost_id: 3328770662, secure: true, host: \"forum.example\", path: \"/threads/a.1/\", normalized_query: \"page=2\", vary_value: \"o2\\0ua:bot\", private_owner: 1311768467463790320 }\n",
        "9a619d26d838d654:PageCacheKey { vhost_id: 3328770662, secure: true, host: \"forum.example\", path: \"/__hj_xf_capsule/account-nav-v1/threads/a.1/\", normalized_query: \"page=2\", vary_value: \"\\0ua:bot\", private_owner: 0 }\n",
        "af6a556163fd350c:PageCacheKey { vhost_id: 3328770662, secure: true, host: \"forum.example\", path: \"/threads/a.1/\", normalized_query: \"page=2\", vary_value: \"\\0ua:bot\", private_owner: 0 }",
    );
    for host in ["forum.example", "Forum.Example"] {
        assert_eq!(
            render_keys(&all_keys_for(&ctx, &store, host, false, None)),
            PLAIN
        );
        assert_eq!(
            render_keys(&all_keys_for(&ctx, &store, host, false, Some("bot"))),
            UA
        );
    }
    // A foreign (wildcard-routed) host never reads or writes, but its key must not move.
    assert_eq!(
        render_keys(&all_keys_for(&ctx, &store, "www.forum.example", true, None)),
        PLAIN
    );
    // An exact alias gets its own key in every family: same vhost id, alias host.
    let alias = all_keys_for(&ctx, &store, "alias.example", false, None);
    let canonical = all_keys_for(&ctx, &store, "forum.example", false, None);
    let vhost_debug = format!("{:?}", ctx.vhost);
    let namespace = canonical_cache_namespace(&ctx).unwrap();
    assert_eq!(format!("{:?}", ctx.vhost), vhost_debug);
    assert_eq!(namespace.host, "forum.example");
    for (a, c) in alias.iter().zip(&canonical) {
        assert_ne!(a, c);
        assert_ne!(hash_key(a), hash_key(c));
        assert_eq!(a.vhost_id, c.vhost_id);
        assert_eq!(a.host, "alias.example");
        assert_eq!((&a.path, &a.vary_value), (&c.path, &c.vary_value));
        for secure in [false, true] {
            let canonical_key = hj_pagecache::PageCacheKeyRef {
                secure,
                ..c.as_ref()
            };
            assert_eq!(
                hj_pagecache::key_hash_ref_with_prefix(
                    &canonical_key,
                    namespace.canonical_hash_prefix[usize::from(secure)],
                ),
                hj_pagecache::key_hash_ref(&canonical_key)
            );
            let alias_key = hj_pagecache::PageCacheKeyRef {
                secure,
                ..a.as_ref()
            };
            let alias_prefix = hj_pagecache::key_hash_host_prefix(
                namespace.vhost_hash_prefix[usize::from(secure)],
                alias_key.host,
            );
            assert_eq!(
                hj_pagecache::key_hash_ref_with_prefix(&alias_key, alias_prefix),
                hj_pagecache::key_hash_ref(&alias_key)
            );
        }
    }
    let mut other = ctx.clone();
    other.vhost_name = "another.example".to_owned();
    assert!(canonical_cache_namespace(&other).is_none());
}

fn cache_test_ctx() -> (Arc<ServerState>, ReqCtx, Arc<hj_pagecache::PageStore>) {
    cache_test_ctx_with_capsule(crate::state::XfCapsuleConfig::disabled())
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
fn an_idle_identity_spare_cannot_fund_the_encoded_copy() {
    use super::*;
    let budget = Arc::new(BodyBufferBudget::new(4096 + 24));
    let mut lease = BodyBufferLease::new(budget.clone());
    assert!(lease.reserve(4096));
    let mut copy = FillCopy {
        chunks: None,
        buf: Vec::with_capacity(4096),
        identity_floor: 4096,
        encoded_len: 0,
        lease: Some(lease),
        max_bytes: 8192,
        dead: false,
        admit_limit: 8192,
        recheck: None,
    };
    let mut encoded = Vec::new();
    let mut part = Bytes::from_static(b"the original");
    copy.push(&mut part);
    assert_eq!(copy.buf, b"the original");
    assert_eq!(budget.in_flight(), 4096);
    assert!(copy.push_encoded(&mut encoded, &Bytes::from_static(b"compressed")));
    assert_eq!(budget.in_flight(), 4106);
    assert!(!copy.push_encoded(&mut encoded, &Bytes::from_static(b"larger than spare")));
    assert!(copy.dead);
    assert_eq!(budget.in_flight(), 0);
    assert_eq!(encoded, b"compressed");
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

#[tokio::test]
async fn capsule_vhost_keeps_only_index_php_off_the_script_memo() {
    let mut cfg = capsule_member_config();
    cfg.vhosts = std::collections::HashSet::from(["forum.example".to_string()]);
    let (state, _ctx, _store) = cache_test_ctx_with_capsule(cfg);
    assert!(capsule_script_path(&state, "forum.example", "/index.php"));
    assert!(capsule_script_path(&state, "Forum.Example", "/index.php"));
    assert!(!capsule_script_path(&state, "forum.example", "/proxy.php"));
    assert!(!capsule_script_path(&state, "other.example", "/index.php"));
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

#[test]
fn buffered_fill_keeps_the_first_backend_validator_and_never_hashes_redirects() {
    let body = Bytes::from_static(b"cacheable response");
    let before = stored_etag_hashes();
    let mut h = HeaderMap::new();
    h.append(ETAG, HeaderValue::from_static("\"first\""));
    h.append(ETAG, HeaderValue::from_static("\"second\""));
    h.append(SET_COOKIE, HeaderValue::from_static("session=private"));
    let (stored, etag) = stored_headers_with_etag(200, &h, &body);
    assert_eq!(etag.unwrap(), "\"first\"");
    assert_eq!(stored.len(), 2);
    assert!(stored.iter().all(|(name, _)| name == ETAG));
    assert!(
        stored_headers_with_etag(301, &HeaderMap::new(), &body)
            .1
            .is_none()
    );
    assert_eq!(stored_etag_hashes(), before);
    let (stored, etag) = stored_headers_with_etag(200, &HeaderMap::new(), &body);
    assert_eq!(etag.as_ref().unwrap(), &stored[0].1);
    assert_eq!(stored_etag_hashes(), before + 1);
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

fn stored_etag_hashes() -> usize {
    STORED_ETAG_HASHES.with(|n| n.get())
}

fn opted_in_page(body: &'static [u8]) -> Response {
    http::Response::builder()
        .status(200)
        .header(CONTENT_TYPE, "text/html")
        .header(HDR_CACHE_CONTROL, "public,max-age=600")
        .body(Body::Full(Bytes::from_static(body)))
        .unwrap()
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

/// #985: a dedicated capsule shell is stored without the admission gate, so its validator
/// is still hashed eagerly; the fill carries it although the public mirror was rejected.
#[tokio::test]
async fn dedicated_capsule_store_keeps_its_eager_validator() {
    let mut capsule = capsule_member_config();
    capsule.dedicated_store = true;
    let (state, ctx, store) = cache_test_ctx_with_capsule(capsule);
    let method = Method::GET;
    let identity = "https\nforum.example\n/threads/eager.1/";
    let cc = page_cc(&method, "/threads/eager.1/", identity, store.purge_epoch());
    let before = stored_etag_hashes();
    let mut resp = opted_in_page(b"<p>shell</p>");
    resp.headers_mut().insert(
        HDR_XF_CAPSULE,
        HeaderValue::from_static("public-shell, hydrate=account-nav-v1, max-age=60"),
    );
    let fill = cache_store(&state, &ctx, &cc, resp).await;
    assert_eq!(stored_etag_hashes(), before + 1);
    assert_eq!(
        state
            .metrics
            .xf_capsule_dedicated_stores
            .load(std::sync::atomic::Ordering::Relaxed),
        1
    );
    assert_eq!(store.entry_count(), 1, "only the dedicated shell is stored");
    assert_eq!(
        fill.headers().get(ETAG).unwrap(),
        hit::weak_etag(b"<p>shell</p>").as_str()
    );
}

/// A backend body the test feeds frame by frame.
struct FedBody(tokio::sync::mpsc::UnboundedReceiver<Result<Bytes, hj_core::BoxError>>);

impl http_body::Body for FedBody {
    type Data = Bytes;
    type Error = hj_core::BoxError;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<http_body::Frame<Bytes>, Self::Error>>> {
        self.0
            .poll_recv(cx)
            .map(|item| item.map(|r| r.map(http_body::Frame::data)))
    }
}

type Feed = tokio::sync::mpsc::UnboundedSender<Result<Bytes, hj_core::BoxError>>;

fn fed_page(content_length: Option<usize>) -> (Feed, Response) {
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    let mut b = http::Response::builder()
        .status(200)
        .header(CONTENT_TYPE, "text/html")
        .header(HDR_CACHE_CONTROL, "public,max-age=600");
    if let Some(n) = content_length {
        b = b.header(CONTENT_LENGTH, n);
    }
    (tx, b.body(Body::Stream(FedBody(rx).boxed())).unwrap())
}

fn stream_fill_ctx() -> (Arc<ServerState>, ReqCtx, Arc<hj_pagecache::PageStore>) {
    cache_test_ctx_with(crate::state::XfCapsuleConfig::disabled(), |cfg| {
        cfg.stream_fill_vhosts = vec!["forum.example".into()];
        cfg.max_obj_bytes = 64;
    })
}

fn page_cc<'a>(method: &'a Method, path: &'a str, identity: &'a str, epoch: u64) -> CacheCtx<'a> {
    CacheCtx {
        enabled: true,
        method,
        host: "forum.example",
        cookie: None,
        identity,
        req_path: path,
        req_query: "",
        chain: &[],
        render_epoch: epoch,
        has_range: false,
        vary_value: None,
        host_foreign: false,
        origin: None,
        ua_class: None,
        header_vary: None,
        env_vary: false,
    }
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

/// A bridged miss answers first and commits second. Until then the page is not served, its
/// flight stays closed to followers, and a purge or a logout still wins over it.
#[tokio::test]
async fn a_page_is_stored_after_its_reply_unless_it_was_purged_or_logged_out_meanwhile() {
    for meanwhile in ["nothing", "tag purge", "purge all", "logout", "cancel"] {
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
                cfg.max_disk_bytes = 8 << 20;
                cfg.private_enabled = true;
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
        let get = Method::GET;
        let cc = CacheCtx {
            cookie: private.then_some("xf_user=1; xf_session=after-reply"),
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
        let page = http::Response::builder()
            .status(200)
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
            .body(Body::Full(Bytes::from_static(b"<p>page</p>")))
            .unwrap();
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
        assert!(reply.headers().contains_key(ETAG));
        assert!(!reply.headers().contains_key(HDR_TAG));
        assert!(leader.is_none(), "the flight moves to the commit");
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
        assert!(waiter.is_completed(), "{meanwhile}");
        assert_eq!(
            store.entry_count(),
            u64::from(meanwhile == "nothing"),
            "{meanwhile}"
        );
        assert_eq!(
            matches!(
                cache_lookup(&state, &ctx, &cc, None, false, None),
                CacheOutcome::Hit(_)
            ),
            meanwhile == "nothing",
            "{meanwhile}"
        );
        let idle = Duration::from_secs(1);
        assert!(state.publications.close_and_drain(idle).await);
        std::fs::remove_dir_all(root).unwrap();
    }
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

#[test]
fn publication_rejects_cookies_conditions_and_personalized_variants() {
    let m = Method::GET;
    let mut cc = page_cc(&m, "/", "id", 1);
    assert!(publication::anonymous(&cc, &HeaderMap::new()));
    for (k, v) in [
        ("set-cookie", "x=y"),
        ("www-authenticate", "Basic"),
        ("vary", "Cookie"),
        ("cache-control", "public, private"),
        ("content-range", "bytes 1-2/3"),
    ] {
        assert!(!publication::anonymous(&cc, &hdrs(&[(k, v)])));
    }
    cc.cookie = Some("x=y");
    assert!(!publication::anonymous(&cc, &HeaderMap::new()));
    cc.cookie = None;
    cc.has_range = true;
    assert!(!publication::anonymous(&cc, &HeaderMap::new()));
    cc.has_range = false;
    cc.header_vary = Some("x");
    assert!(!publication::anonymous(&cc, &HeaderMap::new()));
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

async fn next_data(body: &mut hj_core::StreamBody) -> Option<Bytes> {
    loop {
        match body.frame().await? {
            Ok(frame) => {
                if let Ok(data) = frame.into_data() {
                    return Some(data);
                }
            }
            Err(_) => return None,
        }
    }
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

#[test]
fn capsule_refresh_cookie_preserves_empty_and_duplicate_vary_key_pairs() {
    let mut cfg = hj_pagecache::StoreConfig::default();
    cfg.vary_cookies = vec![
        "xf_style_id".into(),
        "xf_language_id".into(),
        "xf_user".into(),
        "xf_session".into(),
    ];
    cfg.private_user_cookie = "xf_user".into();
    cfg.private_session_cookie = "xf_session".into();
    let store = hj_pagecache::PageStore::new(cfg);
    let original = "XF_STYLE_ID=; xf_style_id=4; xf_language_id=2; \
                    xf_user=secret; xf_session=session; unrelated=x";
    let rebuilt = capsule_public_refresh_cookie(Some(&HeaderValue::from_static(original)), &store)
        .expect("public vary pairs remain");
    assert_eq!(rebuilt, "xf_style_id=4; xf_language_id=2");

    let public_vary: Vec<String> = vec!["xf_style_id".into(), "xf_language_id".into()];
    let before = hj_pagecache::compute_vary_value(Some(original), &public_vary);
    let after = hj_pagecache::compute_vary_value(rebuilt.to_str().ok(), &public_vary);
    assert_eq!(
        after, before,
        "rebuilt Cookie must target the exact stale key"
    );
}

#[test]
fn capsule_refresh_cookie_survives_a_non_ascii_crumb() {
    let mut cfg = hj_pagecache::StoreConfig::default();
    cfg.vary_cookies = vec!["xf_style_id".into(), "xf_user".into()];
    cfg.private_user_cookie = "xf_user".into();
    let store = hj_pagecache::PageStore::new(cfg);
    let original =
        HeaderValue::from_bytes(b"consent=caf\xc3\xa9; xf_style_id=4; xf_user=secret; raw=\xff")
            .unwrap();
    assert!(
        original.to_str().is_err(),
        "the header is not visible ASCII"
    );

    let rebuilt = capsule_public_refresh_cookie(Some(&original), &store)
        .expect("the public vary pair survives a non-ASCII neighbour");
    assert_eq!(rebuilt, "xf_style_id=4");

    let public_vary: Vec<String> = vec!["xf_style_id".into()];
    let lossy = hj_core::header_value_lossy(&original);
    assert_eq!(
        hj_pagecache::compute_vary_value(rebuilt.to_str().ok(), &public_vary),
        hj_pagecache::compute_vary_value(Some(&lossy), &public_vary),
        "rebuilt Cookie must target the exact stale key"
    );
}

#[test]
fn cookie_lookup_is_case_sensitive_and_first_exact_match_wins() {
    let header = Some("XF_USER=wrong; xf_user=first; xf_user=second");
    assert_eq!(cookie_value(header, "xf_user"), Some("first"));
    assert_eq!(cookie_value(Some("xf[user=m"), "xf_user"), Some("m"));
    assert_eq!(cookie_value(Some("xf_user =m"), "xf_user"), None);
    assert_eq!(cookie_value(header, "XF_USER"), Some("wrong"));
    assert_eq!(cookie_value(header, "Xf_User"), None);
}

/// Fixture for the `--page-cache-shared-paths` routing tests: private tier ON,
/// vhost allows private + public, shared paths parsed from `spec` at `canary`%.
fn shared_paths_ctx(
    spec: &str,
    canary: u8,
) -> (Arc<ServerState>, ReqCtx, Arc<hj_pagecache::PageStore>) {
    let mut cfg = hj_pagecache::StoreConfig::default();
    cfg.private_enabled = true;
    cfg.private_user_cookie = "xf_user".into();
    cfg.private_session_cookie = "xf_session".into();
    cfg.shared_public_paths = hj_pagecache::parse_shared_paths(spec).unwrap();
    cfg.shared_paths_canary_percent = canary;
    let store = Arc::new(hj_pagecache::PageStore::new(cfg));
    let mut server = hj_core::config::ServerConfig::default();
    server.server_root = std::env::temp_dir().join(format!(
        "httpjet_sharedpaths_test_{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let server = Arc::new(server);
    let vhost = Arc::new(hj_core::config::VHostConfig {
        cache_policy: Some(hj_core::config::VhostCachePolicy {
            enable_cache: true,
            enable_public: true,
            enable_private: true,
        }),
        ..Default::default()
    });
    let state = ServerState::new(
        server.clone(),
        None,
        None,
        Some(store.clone()),
        Arc::new(hj_compress::PageDictRegistry::empty()),
        1,
        crate::state::XfCapsuleConfig::disabled(),
        None,
        false,
        None,
        false,
        crate::state::RewriteTuning::default(),
    )
    .unwrap();
    let loopback = std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
    let ctx = ReqCtx {
        server,
        vhost_name: "forum.example".into(),
        vhost,
        peer_ip: loopback,
        client_ip: loopback,
        is_tls: true,
        protocol: hj_core::Proto::Http2,
        trusted_proxy: false,
        forwarding_trusted: false,
        env: Vec::new(),
        local_addr: "127.0.0.1:443".parse().unwrap(),
        peer_port: 12345,
        peer_unix: false,
        request_time: std::time::SystemTime::UNIX_EPOCH,
        request_id: Default::default(),
        tls: None,
        redirect_guard: None,
    };
    (state, ctx, store)
}

fn shared_paths_route(
    state: &ServerState,
    ctx: &ReqCtx,
    store: &hj_pagecache::PageStore,
    cookie: Option<&'static str>,
    path: &'static str,
    query: &'static str,
    count: bool,
) -> PrivateRoute {
    let method = Method::GET;
    let chain: Vec<Arc<Htaccess>> = Vec::new();
    let cc = CacheCtx {
        enabled: true,
        method: &method,
        host: "forum.example",
        cookie,
        identity: "https\nforum.example\ntest",
        req_path: path,
        req_query: query,
        chain: &chain,
        render_epoch: 0,
        has_range: false,
        host_foreign: false,
        origin: None,
        ua_class: None,
        header_vary: None,
        env_vary: false,
        vary_value: None,
    };
    private_route(state, ctx, store, &cc, count)
}

const MEMBER: Option<&str> = Some("xf_user=1%2Ctok; xf_session=sessAAAAAAAA");
const SHARED_SPEC: &str = "proxy.php?image,/wf-unfurl/image";

#[tokio::test]
async fn shared_path_member_routes_public_and_counts() {
    let (state, ctx, store) = shared_paths_ctx(SHARED_SPEC, 100);
    // Matching exact-with-param and prefix forms both route PUBLIC for a member.
    for (p, q) in [
        ("/proxy.php", "image=https%3A%2F%2Fx&hash=abc"),
        ("/wf-unfurl/image/abc.webp", ""),
    ] {
        assert!(
            matches!(
                shared_paths_route(&state, &ctx, &store, MEMBER, p, q, true),
                PrivateRoute::Public
            ),
            "{p}?{q} must route public"
        );
    }
    assert_eq!(
        state
            .metrics
            .page_cache_shared_path_public_routes
            .load(std::sync::atomic::Ordering::Relaxed),
        2
    );
    // The store-side re-derivation (count=false) must not double-count.
    let _ = shared_paths_route(&state, &ctx, &store, MEMBER, "/proxy.php", "image=x", false);
    assert_eq!(
        state
            .metrics
            .page_cache_shared_path_public_routes
            .load(std::sync::atomic::Ordering::Relaxed),
        2
    );
}

/// (2026-10-04) A session-only login (`xf_session` without the `xf_user` remember cookie)
/// is a member too. Routing it PUBLIC served the cached GUEST page with `public,
/// max-age=604800` to a logged-in visitor; now either logged-in marker leaves the public
/// tier. Guests (no marker, or an empty session value) still route public, and the
/// visitor-invariant shared paths stay public for everyone.
#[tokio::test]
async fn session_only_cookie_never_routes_public() {
    let (state, ctx, store) = shared_paths_ctx(SHARED_SPEC, 100);
    let session_only = Some("xf_csrf=abc; xf_session=sessOnlyAAAA");
    assert!(
        !matches!(
            shared_paths_route(
                &state,
                &ctx,
                &store,
                session_only,
                "/threads/x.1/",
                "",
                true
            ),
            PrivateRoute::Public
        ),
        "a session-only login must never read or store the public tier"
    );
    assert!(matches!(
        shared_paths_route(
            &state,
            &ctx,
            &store,
            Some("xf_csrf=abc"),
            "/threads/x.1/",
            "",
            true
        ),
        PrivateRoute::Public
    ));
    assert!(matches!(
        shared_paths_route(
            &state,
            &ctx,
            &store,
            Some("xf_session="),
            "/threads/x.1/",
            "",
            true
        ),
        PrivateRoute::Public
    ));
    assert!(matches!(
        shared_paths_route(
            &state,
            &ctx,
            &store,
            session_only,
            "/wf-unfurl/image/abc.webp",
            "",
            true
        ),
        PrivateRoute::Public
    ));
}

#[tokio::test]
async fn shared_path_non_matching_member_stays_private() {
    let (state, ctx, store) = shared_paths_ctx(SHARED_SPEC, 100);
    // A page URL, the link-proxy form (no image=), and a prefix near-miss all
    // keep the private-tier routing.
    for (p, q) in [
        ("/help/", ""),
        ("/proxy.php", "link=https%3A%2F%2Fx&hash=abc"),
        ("/wf-unfurl", ""),
    ] {
        assert!(
            matches!(
                shared_paths_route(&state, &ctx, &store, MEMBER, p, q, true),
                PrivateRoute::Private { .. }
            ),
            "{p}?{q} must stay private"
        );
    }
    assert_eq!(
        state
            .metrics
            .page_cache_shared_path_public_routes
            .load(std::sync::atomic::Ordering::Relaxed),
        0
    );
}

#[tokio::test]
async fn shared_path_canary_zero_stays_private_and_counts_skip() {
    let (state, ctx, store) = shared_paths_ctx(SHARED_SPEC, 0);
    assert!(matches!(
        shared_paths_route(
            &state,
            &ctx,
            &store,
            MEMBER,
            "/proxy.php",
            "image=x&hash=y",
            true
        ),
        PrivateRoute::Private { .. }
    ));
    assert_eq!(
        state
            .metrics
            .page_cache_shared_path_canary_skipped
            .load(std::sync::atomic::Ordering::Relaxed),
        1
    );
    assert_eq!(
        state
            .metrics
            .page_cache_shared_path_public_routes
            .load(std::sync::atomic::Ordering::Relaxed),
        0
    );
}

#[tokio::test]
async fn shared_path_empty_spec_is_inert() {
    let (state, ctx, store) = shared_paths_ctx("", 100);
    assert!(matches!(
        shared_paths_route(
            &state,
            &ctx,
            &store,
            MEMBER,
            "/proxy.php",
            "image=x&hash=y",
            true
        ),
        PrivateRoute::Private { .. }
    ));
}

#[tokio::test]
async fn shared_path_guest_and_sessionless_member_route_as_expected() {
    let (state, ctx, store) = shared_paths_ctx(SHARED_SPEC, 100);
    // Guests are public regardless of the allowlist (unchanged behavior).
    assert!(matches!(
        shared_paths_route(&state, &ctx, &store, None, "/help/", "", true),
        PrivateRoute::Public
    ));
    // A member WITHOUT a session cookie is unkeyable for the private tier
    // (Bypass today) — but an allowlisted visitor-invariant endpoint may
    // still route public, while a page keeps the Bypass.
    let userless = Some("xf_user=1%2Ctok");
    assert!(matches!(
        shared_paths_route(
            &state,
            &ctx,
            &store,
            userless,
            "/proxy.php",
            "image=x",
            true
        ),
        PrivateRoute::Public
    ));
    assert!(matches!(
        shared_paths_route(&state, &ctx, &store, userless, "/help/", "", true),
        PrivateRoute::Bypass
    ));
}

/// A store must dict-compress on the STORE itself, with no cache hit ever occurring. Hit-gating
/// this left the never-hit tail — which is most of what fills the capacity-bound file tier —
/// stored as full-size identity, so those bodies evicted entries that would otherwise have
/// survived.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn store_dict_compresses_without_any_hit() {
    let (state, ctx, store) = cache_test_ctx_with_dict();
    let method = Method::GET;
    let chain: Vec<Arc<Htaccess>> = Vec::new();
    let identity = "https\nforum.example\n/threads/dict.1/";
    let cc = CacheCtx {
        enabled: true,
        method: &method,
        host: "forum.example",
        cookie: None,
        identity,
        req_path: "/threads/dict.1/",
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
    let key = build_cache_key(&ctx, &cc, &store, &PrivateRoute::Public);
    // Clear the W-TinyLFU bar the way a real second sighting would, so the entry is admitted.
    state.page_cache_admission.record(hash_key(&key));

    // A body the dictionary can actually shrink past the 12.5% savings gate.
    let body = DICT_CORPUS.repeat(8);
    let resp = http::Response::builder()
        .status(200)
        .header(CONTENT_TYPE, "text/html; charset=utf-8")
        .header(HDR_CACHE_CONTROL, "public,max-age=600")
        .body(Body::Full(Bytes::from(body.clone())))
        .unwrap();
    let _ = cache_store(&state, &ctx, &cc, resp).await;

    // The compression runs on the bounded background pool, so poll for it. NOTHING here ever
    // performs a lookup — the entry must shrink on the strength of the store alone.
    let mut compressed = None;
    for _ in 0..200 {
        if let hj_pagecache::EntryState::Fresh(e) =
            store.get_entry_uncounted(&key, identity, std::time::Instant::now())
            && e.dict_gen != 0
        {
            compressed = Some(e);
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let entry = compressed.expect("a stored entry must be dict-compressed without any hit");
    assert!(
        entry.body.len() < body.len(),
        "the stored body must be smaller than the identity it replaced ({} vs {})",
        entry.body.len(),
        body.len()
    );
    // Still losslessly serveable: the stored form decodes back to the exact identity bytes.
    let dict = state
        .page_cache_dicts
        .by_generation(entry.dict_gen)
        .expect("the entry's dict_gen must resolve to a loaded dictionary");
    let stored = store.body_bytes_cold(&entry).expect("stored body");
    assert_eq!(
        dict.decode(stored.as_ref(), hj_compress::MAX_DECODE as usize)
            .expect("stored body must decode"),
        body,
        "dict-compressed storage must round-trip to the identity body"
    );
}

/// (--page-cache-egress-at-rest-vhosts) A stored miss keeps the zstd encode it is served
/// with: one encode, written once, no background dictionary job, and the served bytes are
/// exactly what a fresh egress encode would have produced.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn egress_at_rest_stores_the_served_zstd_encode_once() {
    use hj_core::ResponseTransform;
    let n = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = std::env::temp_dir().join(format!("httpjet_egress_at_rest_{n}"));
    let (base, mut ctx, store) =
        cache_test_ctx_with(crate::state::XfCapsuleConfig::disabled(), |cfg| {
            cfg.store_path = Some(root.clone());
            cfg.max_mem_bytes = 8 * 1024 * 1024;
            cfg.max_disk_bytes = 8 * 1024 * 1024;
            cfg.max_obj_bytes = 1024 * 1024;
            cfg.egress_at_rest_vhosts = vec!["forum.example".into()];
        });
    store.load_from_disk(|_| {});
    let dict = Arc::new(
        hj_compress::PageDict::new(DICT_CORPUS.to_vec(), hj_compress::DEFAULT_DICT_LEVEL)
            .expect("non-empty dict"),
    );
    let registry = hj_compress::PageDictRegistry::new(
        std::collections::HashMap::from([("forum.example".to_string(), dict)]),
        None,
    )
    .with_plain(3);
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
    let method = Method::GET;
    let chain: Vec<Arc<Htaccess>> = Vec::new();
    let identity = "https\nforum.example\n/threads/egress.1/";
    let cc = CacheCtx {
        enabled: true,
        method: &method,
        host: "forum.example",
        cookie: None,
        identity,
        req_path: "/threads/egress.1/",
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
    let key = build_cache_key(&ctx, &cc, &store, &PrivateRoute::Public);
    state.page_cache_admission.record(hash_key(&key));

    let body = DICT_CORPUS.repeat(8);
    let resp = http::Response::builder()
        .status(200)
        .header(CONTENT_TYPE, "text/html; charset=utf-8")
        .header(HDR_CACHE_CONTROL, "public,max-age=600")
        .body(Body::Full(Bytes::from(body.clone())))
        .unwrap();
    ctx.env
        .push((hj_compress::ACCEPT_ENCODING_ENV.into(), "zstd".into()));
    let mut served = cache_store(&state, &ctx, &cc, resp).await;

    let hj_pagecache::EntryState::Fresh(entry) =
        store.get_entry_uncounted(&key, identity, Instant::now())
    else {
        panic!("the miss must be stored");
    };
    assert_eq!(entry.dict_gen, hj_compress::PLAIN_GENERATION);
    assert!(
        matches!(entry.body, PageBody::File { .. }),
        "persisted at birth"
    );
    let stored = store.body_bytes_cold(&entry).expect("stored body");
    assert_eq!(zstd::decode_all(stored.as_ref()).unwrap(), body);

    state.compress.transform(&ctx, &mut served).await;
    assert_eq!(served.headers()[CONTENT_ENCODING], "zstd");
    let Body::Full(sent) = served.body() else {
        panic!("a buffered miss stays Full");
    };
    assert_eq!(
        sent.as_ref(),
        stored.as_ref(),
        "the stored encode is what went out"
    );
    let fresh = state
        .compress
        .encode_full(Encoding::Zstd, &body)
        .expect("encode");
    assert_eq!(
        sent.as_ref(),
        fresh.as_ref(),
        "byte-identical to a fresh egress encode"
    );

    tokio::time::sleep(Duration::from_millis(100)).await;
    let queued = state
        .page_cache_dict_metrics
        .get("forum.example")
        .map(|m| m.queued.load(std::sync::atomic::Ordering::Relaxed))
        .unwrap_or(0);
    assert_eq!(queued, 0, "no background dictionary re-encode");
    let hj_pagecache::EntryState::Fresh(entry) =
        store.get_entry_uncounted(&key, identity, Instant::now())
    else {
        panic!("still stored");
    };
    assert_eq!(
        entry.dict_gen,
        hj_compress::PLAIN_GENERATION,
        "never re-encoded"
    );

    let mut plain_ctx = ctx.clone();
    plain_ctx
        .env
        .retain(|(k, _)| k != hj_compress::ACCEPT_ENCODING_ENV);
    match cache_lookup(&state, &plain_ctx, &cc, None, false, None) {
        CacheOutcome::Hit(resp) => {
            assert!(!resp.headers().contains_key(CONTENT_ENCODING));
            let got = crate::uring::bridge::buffer_body(resp.into_body()).await.0;
            assert_eq!(got.as_ref(), body.as_slice(), "an identity hit decodes it");
        }
        _ => panic!("the stored entry must hit"),
    }

    // A client that is not served zstd does not wait on the encode: its miss is stored as
    // identity, and the background pool gives the entry the plain form.
    let identity2 = "https\nforum.example\n/threads/egress.2/";
    let cc2 = CacheCtx {
        identity: identity2,
        req_path: "/threads/egress.2/",
        ..cc
    };
    let key2 = build_cache_key(&plain_ctx, &cc2, &store, &PrivateRoute::Public);
    state.page_cache_admission.record(hash_key(&key2));
    let resp = http::Response::builder()
        .status(200)
        .header(CONTENT_TYPE, "text/html; charset=utf-8")
        .header(HDR_CACHE_CONTROL, "public,max-age=600")
        .body(Body::Full(Bytes::from(body.clone())))
        .unwrap();
    let served = cache_store(&state, &plain_ctx, &cc2, resp).await;
    assert!(
        served
            .extensions()
            .get::<hj_compress::PreEncoded>()
            .is_none()
    );
    let mut plain_later = false;
    for _ in 0..200 {
        if let hj_pagecache::EntryState::Fresh(e) =
            store.get_entry_uncounted(&key2, identity2, Instant::now())
            && e.dict_gen == hj_compress::PLAIN_GENERATION
        {
            plain_later = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(plain_later, "the background pool stores the plain form");

    let identity3 = "https\nforum.example\n/threads/egress.3/";
    let cc3 = CacheCtx {
        identity: identity3,
        req_path: "/threads/egress.3/",
        ..cc
    };
    let key3 = build_cache_key(&ctx, &cc3, &store, &PrivateRoute::Public);
    state.page_cache_admission.record(hash_key(&key3));
    let mut seed = 123456789_u32;
    let data = Bytes::from(
        (0..16 * 1024)
            .map(|_| {
                seed ^= seed << 13;
                seed ^= seed >> 17;
                seed ^= seed << 5;
                seed as u8
            })
            .collect::<Vec<_>>(),
    );
    let fresh = state.compress.encode_full(Encoding::Zstd, &data).unwrap();
    assert!(fresh.len() > data.len() - data.len() / 8);
    let resp = http::Response::builder()
        .status(200)
        .header(CONTENT_TYPE, "text/plain")
        .header(HDR_CACHE_CONTROL, "public,max-age=600")
        .body(Body::Full(data.clone()))
        .unwrap();
    let mut served = cache_store(&state, &ctx, &cc3, resp).await;
    let hj_pagecache::EntryState::Fresh(entry) =
        store.get_entry_uncounted(&key3, identity3, Instant::now())
    else {
        panic!("the entry stays cacheable even when zstd saves too little space");
    };
    assert_eq!(entry.dict_gen, 0);
    assert_eq!(store.body_bytes_cold(&entry).unwrap(), data);
    assert!(
        served
            .extensions()
            .get::<hj_compress::PreEncoded>()
            .is_some()
    );
    state.compress.transform(&ctx, &mut served).await;
    assert_eq!(served.headers()[CONTENT_ENCODING], "zstd");
    assert!(matches!(served.body(), Body::Full(bytes) if bytes == &fresh));
    drop(entry);

    let cc4 = CacheCtx {
        identity: "https\nforum.example\n/threads/egress.4/",
        req_path: "/threads/egress.4/",
        ..cc
    };
    let key4 = build_cache_key(&ctx, &cc4, &store, &PrivateRoute::Public);
    state.page_cache_admission.record(hash_key(&key4));
    let resp = http::Response::builder()
        .status(200)
        .header(CONTENT_TYPE, "text/plain")
        .header(HDR_CACHE_CONTROL, "public,max-age=600")
        .header(
            http::header::CACHE_CONTROL,
            "public,max-age=600,no-transform",
        )
        .body(Body::Full(data.clone()))
        .unwrap();
    let mut served = cache_store(&state, &ctx, &cc4, resp).await;
    assert!(
        served
            .extensions()
            .get::<hj_compress::PreEncoded>()
            .is_none()
    );
    state.compress.transform(&ctx, &mut served).await;
    assert!(!served.headers().contains_key(CONTENT_ENCODING));
    assert!(matches!(served.body(), Body::Full(bytes) if bytes == &data));
    drop(state);
    drop(store);
    let _ = std::fs::remove_dir_all(root);
}

/// An image never clears the 12.5% savings gate, so it must not cost an L15 encode (or a
/// pool slot): the entry is marked attempted at store time and left as its identity body.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn store_skips_the_dict_encode_for_incompressible_types() {
    let (state, ctx, store) = cache_test_ctx_with_dict();
    let method = Method::GET;
    let chain: Vec<Arc<Htaccess>> = Vec::new();
    let identity = "https\nforum.example\n/proxy.php";
    let cc = CacheCtx {
        enabled: true,
        method: &method,
        host: "forum.example",
        cookie: None,
        identity,
        req_path: "/proxy.php",
        req_query: "image=x",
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
    let key = build_cache_key(&ctx, &cc, &store, &PrivateRoute::Public);
    state.page_cache_admission.record(hash_key(&key));
    let resp = http::Response::builder()
        .status(200)
        .header(CONTENT_TYPE, "image/png")
        .header(HDR_CACHE_CONTROL, "public,max-age=600")
        .body(Body::Full(Bytes::from(DICT_CORPUS.repeat(8))))
        .unwrap();
    let _ = cache_store(&state, &ctx, &cc, resp).await;

    let hj_pagecache::EntryState::Fresh(entry) =
        store.get_entry_uncounted(&key, identity, std::time::Instant::now())
    else {
        panic!("the image must still be cached");
    };
    assert_eq!(entry.dict_gen, 0);
    assert!(
        entry.dict_compression_attempted(),
        "marked so the hit-path retry never queues it"
    );
    let metrics = state
        .page_cache_dict_metrics
        .get("forum.example")
        .expect("dict metrics for the vhost")
        .clone();
    let load = |c: &std::sync::atomic::AtomicU64| c.load(std::sync::atomic::Ordering::Relaxed);
    assert_eq!(load(&metrics.queued), 0);
    assert_eq!(load(&metrics.attempts), 0);
    assert_eq!(
        load(&metrics.skipped_by_reason[DictSkip::ContentType as usize]),
        1
    );
}

/// A cached canonical redirect has an empty body: an encode of it can never clear the
/// savings gate, so it must not be queued (it was the bulk of the post-L12 `savings` skips).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn store_skips_the_dict_encode_for_tiny_bodies() {
    let (state, ctx, store) = cache_test_ctx_with_dict();
    let method = Method::GET;
    let chain: Vec<Arc<Htaccess>> = Vec::new();
    let identity = "https\nforum.example\n/threads/378554/";
    let cc = CacheCtx {
        enabled: true,
        method: &method,
        host: "forum.example",
        cookie: None,
        identity,
        req_path: "/threads/378554/",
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
    let key = build_cache_key(&ctx, &cc, &store, &PrivateRoute::Public);
    state.page_cache_admission.record(hash_key(&key));
    let resp = http::Response::builder()
        .status(301)
        .header(CONTENT_TYPE, "text/html; charset=utf-8")
        .header(
            http::header::LOCATION,
            "https://forum.example/threads/slug.378554/",
        )
        .header(HDR_CACHE_CONTROL, "public,max-age=600")
        .body(Body::Full(Bytes::new()))
        .unwrap();
    let _ = cache_store(&state, &ctx, &cc, resp).await;

    let hj_pagecache::EntryState::Fresh(entry) =
        store.get_entry_uncounted(&key, identity, std::time::Instant::now())
    else {
        panic!("the redirect must still be cached");
    };
    assert!(entry.dict_compression_attempted());
    let metrics = state
        .page_cache_dict_metrics
        .get("forum.example")
        .expect("dict metrics for the vhost")
        .clone();
    let load = |c: &std::sync::atomic::AtomicU64| c.load(std::sync::atomic::Ordering::Relaxed);
    assert_eq!(load(&metrics.queued), 0);
    assert_eq!(
        load(&metrics.skipped_by_reason[DictSkip::TooSmall as usize]),
        1
    );
}

/// Enough repeated page boilerplate to train a usable dictionary on.
const DICT_CORPUS: &[u8] =
    b"<html><head><title>example forum</title></head><body><div class=\"p-nav\">thread</div></body></html>";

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

/// (--page-cache-egress-at-rest-vhosts) Without dedicated capsule entries a capsule render is
/// one ordinary store, so its public shell takes the egress form inline and stays
/// shell-capable; with them, both entries share one background encode.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn capsule_shell_takes_the_egress_form_only_without_a_dedicated_entry() {
    for dedicated_store in [false, true] {
        let capsule = crate::state::XfCapsuleConfig {
            enabled: true,
            vhosts: std::collections::HashSet::from(["forum.example".to_string()]),
            path_prefixes: vec!["/threads/".into()],
            safe_get_mode: crate::state::XfCapsuleSafeGetMode::Prefixes,
            stale_secs: 86_400,
            canary_percent: 100,
            allow_members: true,
            member_canary_percent: 100,
            dedicated_store,
        };
        let (base, mut ctx, store) = cache_test_ctx_with(capsule.clone(), |cfg| {
            cfg.egress_at_rest_vhosts = vec!["forum.example".into()];
        });
        ctx.env
            .push((hj_compress::ACCEPT_ENCODING_ENV.into(), "zstd".into()));
        let dict = Arc::new(
            hj_compress::PageDict::new(DICT_CORPUS.to_vec(), hj_compress::DEFAULT_DICT_LEVEL)
                .expect("non-empty dict"),
        );
        let registry = hj_compress::PageDictRegistry::new(
            std::collections::HashMap::from([("forum.example".to_string(), dict)]),
            None,
        )
        .with_plain(3);
        let state = ServerState::new(
            base.server.clone(),
            None,
            None,
            Some(store.clone()),
            Arc::new(registry),
            1,
            capsule,
            None,
            false,
            None,
            false,
            crate::state::RewriteTuning::default(),
        )
        .unwrap();
        let method = Method::GET;
        let chain: Vec<Arc<Htaccess>> = Vec::new();
        let identity = "https\nforum.example\n/threads/egress-capsule.1/";
        let cc = CacheCtx {
            enabled: true,
            method: &method,
            host: "forum.example",
            cookie: None,
            identity,
            req_path: "/threads/egress-capsule.1/",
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
        let public_key = build_cache_key(&ctx, &cc, &store, &PrivateRoute::Public);
        state.page_cache_admission.record(hash_key(&public_key));
        let body = DICT_CORPUS.repeat(8);
        let resp = http::Response::builder()
            .status(200)
            .header(CONTENT_TYPE, "text/html; charset=utf-8")
            .header(HDR_CACHE_CONTROL, "public,max-age=60")
            .header(HDR_TAG, "public, T1")
            .header(
                HDR_XF_CAPSULE,
                "public-shell, hydrate=account-nav-v1, max-age=60",
            )
            .header(HDR_XF_CAPSULE_TAGS, "public, T1")
            .body(Body::Full(Bytes::from(body.clone())))
            .unwrap();
        let served = cache_store(&state, &ctx, &cc, resp).await;
        let hj_pagecache::EntryState::Fresh(entry) =
            store.get_entry_uncounted(&public_key, identity, Instant::now())
        else {
            panic!("the public shell must be stored (dedicated_store={dedicated_store})");
        };
        assert!(capsule_entry_shell_capable(&entry), "still a capsule shell");
        if dedicated_store {
            // Stored as identity; the shared background re-encode, which may already have
            // run on a loaded box, uses the vhost's plain codec.
            assert!(
                [0, hj_compress::PLAIN_GENERATION].contains(&entry.dict_gen),
                "no inline egress form with a dedicated entry: {}",
                entry.dict_gen
            );
        } else {
            assert_eq!(
                entry.dict_gen,
                hj_compress::PLAIN_GENERATION,
                "the egress form, stored inline"
            );
        }
        assert_eq!(
            served
                .extensions()
                .get::<hj_compress::PreEncoded>()
                .is_some(),
            !dedicated_store
        );
        if !dedicated_store {
            assert!(matching_dict(&state, entry.dict_gen).is_some());
            let stored = store.body_bytes_cold(&entry).expect("stored body");
            assert_eq!(zstd::decode_all(stored.as_ref()).unwrap(), body);
        }
    }
}

/// A capsule render is stored twice (dedicated capsule entry + public mirror) with the SAME
/// bytes. Both must end up dict-compressed from ONE encode: two back-to-back jobs used to
/// fill the 2-slot recompress pool and push other stores out as identity bodies.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn capsule_render_is_dict_encoded_once_for_both_entries() {
    let capsule = crate::state::XfCapsuleConfig {
        enabled: true,
        vhosts: std::collections::HashSet::from(["forum.example".to_string()]),
        path_prefixes: vec!["/threads/".into()],
        safe_get_mode: crate::state::XfCapsuleSafeGetMode::Prefixes,
        stale_secs: 86_400,
        canary_percent: 100,
        allow_members: true,
        member_canary_percent: 100,
        dedicated_store: true,
    };
    let (state, ctx, store) = cache_test_ctx_with_dict_and_capsule(capsule);
    let method = Method::GET;
    let chain: Vec<Arc<Htaccess>> = Vec::new();
    let identity = "https\nforum.example\n/threads/dict-capsule.1/";
    let cc = CacheCtx {
        enabled: true,
        method: &method,
        host: "forum.example",
        cookie: None,
        identity,
        req_path: "/threads/dict-capsule.1/",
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
    let public_key = build_cache_key(&ctx, &cc, &store, &PrivateRoute::Public);
    let capsule_key = configuration_key(&state, capsule_key(&ctx, &cc, &store));
    state.page_cache_admission.record(hash_key(&public_key));

    let body = DICT_CORPUS.repeat(8);
    let resp = http::Response::builder()
        .status(200)
        .header(CONTENT_TYPE, "text/html; charset=utf-8")
        .header(HDR_CACHE_CONTROL, "public,max-age=60")
        .header(HDR_TAG, "public, T1")
        .header(
            HDR_XF_CAPSULE,
            "public-shell, hydrate=account-nav-v1, max-age=60",
        )
        .header(HDR_XF_CAPSULE_TAGS, "public, T1")
        .body(Body::Full(Bytes::from(body.clone())))
        .unwrap();
    let _ = cache_store(&state, &ctx, &cc, resp).await;

    let compressed = |key: &hj_pagecache::PageCacheKey| {
        matches!(
            store.get_entry_uncounted(key, identity, std::time::Instant::now()),
            hj_pagecache::EntryState::Fresh(e) if e.dict_gen != 0
        )
    };
    for _ in 0..200 {
        if compressed(&public_key) && compressed(&capsule_key) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(
        compressed(&capsule_key),
        "the capsule entry must be dict-compressed"
    );
    assert!(
        compressed(&public_key),
        "the public mirror must be dict-compressed"
    );
    let metrics = state
        .page_cache_dict_metrics
        .get("forum.example")
        .expect("dict metrics for the vhost")
        .clone();
    let load = |c: &std::sync::atomic::AtomicU64| c.load(std::sync::atomic::Ordering::Relaxed);
    assert_eq!(load(&metrics.queued), 1, "one job per render");
    assert_eq!(load(&metrics.attempts), 1, "one encode per render");
    assert_eq!(load(&metrics.completed), 2, "both entries shrink");
    assert_eq!(load(&metrics.dropped), 0);
}

fn cache_test_ctx_with_dict() -> (Arc<ServerState>, ReqCtx, Arc<hj_pagecache::PageStore>) {
    cache_test_ctx_with_dict_and_capsule(crate::state::XfCapsuleConfig::disabled())
}

fn cache_test_ctx_with_dict_and_capsule(
    xf_capsule: crate::state::XfCapsuleConfig,
) -> (Arc<ServerState>, ReqCtx, Arc<hj_pagecache::PageStore>) {
    let (state, ctx, store) = cache_test_ctx();
    let dict = Arc::new(
        hj_compress::PageDict::new(DICT_CORPUS.to_vec(), hj_compress::DEFAULT_DICT_LEVEL)
            .expect("non-empty dict"),
    );
    let registry = hj_compress::PageDictRegistry::new(
        std::collections::HashMap::from([("forum.example".to_string(), dict)]),
        None,
    );
    let state = ServerState::new(
        state.server.clone(),
        None,
        None,
        Some(store.clone()),
        Arc::new(registry),
        1,
        xf_capsule,
        None,
        false,
        None,
        false,
        crate::state::RewriteTuning::default(),
    )
    .unwrap();
    (state, ctx, store)
}

fn cache_test_ctx_with_capsule(
    xf_capsule: crate::state::XfCapsuleConfig,
) -> (Arc<ServerState>, ReqCtx, Arc<hj_pagecache::PageStore>) {
    cache_test_ctx_with(xf_capsule, |_| {})
}

fn cache_test_ctx_with(
    xf_capsule: crate::state::XfCapsuleConfig,
    tweak: impl FnOnce(&mut hj_pagecache::StoreConfig),
) -> (Arc<ServerState>, ReqCtx, Arc<hj_pagecache::PageStore>) {
    cache_test_ctx_with_rewrite(xf_capsule, tweak, crate::state::RewriteTuning::default())
}

fn cache_test_ctx_with_rewrite(
    xf_capsule: crate::state::XfCapsuleConfig,
    tweak: impl FnOnce(&mut hj_pagecache::StoreConfig),
    rewrite_tuning: crate::state::RewriteTuning,
) -> (Arc<ServerState>, ReqCtx, Arc<hj_pagecache::PageStore>) {
    let mut cfg = hj_pagecache::StoreConfig::default();
    cfg.standard_cc_vhosts.push("forum.example".into());
    cfg.private_user_cookie = "xf_user".into();
    cfg.private_session_cookie = "xf_session".into();
    tweak(&mut cfg);
    let store = Arc::new(hj_pagecache::PageStore::new(cfg));
    let mut server = hj_core::config::ServerConfig::default();
    let root = std::env::temp_dir().join(format!(
        "httpjet_lscache_test_{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    server.server_root = root;
    let server = Arc::new(server);
    let vhost = Arc::new(hj_core::config::VHostConfig {
        cache_policy: Some(hj_core::config::VhostCachePolicy {
            enable_cache: true,
            enable_public: true,
            enable_private: false,
        }),
        ..Default::default()
    });
    let state = ServerState::new(
        server.clone(),
        None,
        None,
        Some(store.clone()),
        Arc::new(hj_compress::PageDictRegistry::empty()),
        1,
        {
            // (#239) The capsule allowlist is CLOSED by default now; tests here
            // exercise capsule MECHANICS against vhost forum.example, so an
            // explicitly-empty list is scoped to that vhost.
            let mut xf = xf_capsule;
            if xf.vhosts.is_empty() {
                xf.vhosts.insert("forum.example".into());
            }
            xf
        },
        None,
        false,
        None,
        false,
        rewrite_tuning,
    )
    .unwrap();
    let loopback = std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
    let ctx = ReqCtx {
        server,
        vhost_name: "forum.example".into(),
        vhost,
        peer_ip: loopback,
        client_ip: loopback,
        is_tls: true,
        protocol: hj_core::Proto::Http2,
        trusted_proxy: false,
        forwarding_trusted: false,
        env: Vec::new(),
        local_addr: "127.0.0.1:443".parse().unwrap(),
        peer_port: 12345,
        peer_unix: false,
        request_time: std::time::SystemTime::UNIX_EPOCH,
        request_id: Default::default(),
        tls: None,
        redirect_guard: None,
    };
    (state, ctx, store)
}

#[tokio::test]
async fn capsule_store_then_marked_member_cookie_lookup_hits_public_shell() {
    let (state, ctx, store) = cache_test_ctx_with_capsule(crate::state::XfCapsuleConfig {
        enabled: true,
        vhosts: std::collections::HashSet::new(),
        path_prefixes: vec!["/threads/".into()],
        safe_get_mode: crate::state::XfCapsuleSafeGetMode::Prefixes,
        stale_secs: 86_400,
        canary_percent: 100,
        allow_members: true,
        member_canary_percent: 100,
        dedicated_store: false,
    });
    let method = Method::GET;
    let chain: Vec<Arc<Htaccess>> = Vec::new();
    let identity = "https\nforum.example\n/threads/example.1/";
    let guest_cc = CacheCtx {
        enabled: true,
        method: &method,
        host: "forum.example",
        cookie: None,
        identity,
        req_path: "/threads/example.1/",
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
    let resp = http::Response::builder()
        .status(200)
        .header(CONTENT_TYPE, "text/html; charset=utf-8")
        .header(HDR_CACHE_CONTROL, "public,max-age=60")
        .header(HDR_TAG, "public, T1")
        .header(
            HDR_XF_CAPSULE,
            "public-shell, hydrate=account-nav-v1, max-age=60",
        )
        .header(HDR_XF_CAPSULE_TAGS, "public, T1")
        .body(Body::Full(Bytes::from_static(b"<html>capsule</html>")))
        .unwrap();
    // (2026-10-04) Members are served from the PUBLIC entry (dedicated capsule stores are
    // off), and the public store is admission-gated: record the sighting the guest
    // `cache_lookup` would have recorded before the render.
    state.page_cache_admission.record(hash_key(&build_cache_key(
        &ctx,
        &guest_cc,
        &store,
        &PrivateRoute::Public,
    )));
    let _ = cache_store(&state, &ctx, &guest_cc, resp).await;

    let member_cookie = "xf_user=1; xf_session=abc; xf_wf_capsule_member=1";
    let member_cc = CacheCtx {
        enabled: true,
        cookie: Some(member_cookie),
        ..guest_cc
    };
    let mut hit = match capsule_lookup(&state, &ctx, &member_cc, None, None) {
        CacheOutcome::Hit(hit) => hit,
        _ => panic!("expected capsule hit for member cookie"),
    };
    // #932: the terminal control-header settle in `handle()` keeps the status marker.
    settle_control_headers(&state, &ctx.vhost_name, hit.headers_mut());
    // (2026-10-04) Served from the shell-capable PUBLIC entry (dedicated stores off).
    assert_eq!(
        hit.headers().get(HDR_XF_CAPSULE_STATUS).unwrap(),
        "hit,public-fallback"
    );
    assert_eq!(
        hit.headers().get(http::header::CACHE_CONTROL).unwrap(),
        "private, no-store"
    );
    let mut conditioned = HeaderMap::new();
    conditioned.append(
        http::header::IF_NONE_MATCH,
        HeaderValue::from_static("\"old\""),
    );
    conditioned.append(http::header::IF_NONE_MATCH, hit.headers()[ETAG].clone());
    let CacheOutcome::Hit(revalidated) = capsule_lookup(
        &state,
        &ctx,
        &member_cc,
        Some(CachePrecondition {
            headers: &conditioned,
            response_chain: &chain,
            response_rel: "threads/example.1/",
        }),
        None,
    ) else {
        panic!("expected capsule fallback to revalidate the public entry");
    };
    assert_eq!(revalidated.status(), StatusCode::NOT_MODIFIED);
    assert_eq!(revalidated.headers()[ETAG], hit.headers()[ETAG]);
    assert_eq!(
        revalidated.headers()[http::header::CACHE_CONTROL],
        "private, no-store"
    );
    match hit.into_body() {
        Body::Full(b) => assert_eq!(&b[..], b"<html>capsule</html>"),
        _ => panic!("expected full capsule body"),
    }
}

#[tokio::test]
async fn capsule_zero_canary_stores_no_shell() {
    // (#101) With the capsule tier enabled but canary_percent==0, nothing is ever SERVED
    // from the capsule tier (capsule_canary_allows gates every lookup), so a shell must
    // never be STORED — else a 0% ramp accumulates unreadable dedicated entries that evict
    // live public entries. (member_canary 100 proves the guest canary is the master gate.)
    let (state, ctx, store) = cache_test_ctx_with_capsule(crate::state::XfCapsuleConfig {
        enabled: true,
        vhosts: std::collections::HashSet::new(),
        path_prefixes: vec!["/threads/".into()],
        safe_get_mode: crate::state::XfCapsuleSafeGetMode::Prefixes,
        stale_secs: 86_400,
        canary_percent: 0,
        allow_members: true,
        member_canary_percent: 100,
        dedicated_store: false,
    });
    let method = Method::GET;
    let chain: Vec<Arc<Htaccess>> = Vec::new();
    let identity = "https\nforum.example\n/threads/zero.1/";
    let guest_cc = CacheCtx {
        enabled: true,
        method: &method,
        host: "forum.example",
        cookie: None,
        identity,
        req_path: "/threads/zero.1/",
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
    let resp = http::Response::builder()
        .status(200)
        .header(CONTENT_TYPE, "text/html; charset=utf-8")
        .header(HDR_CACHE_CONTROL, "public,max-age=60")
        .header(
            HDR_XF_CAPSULE,
            "public-shell, hydrate=account-nav-v1, max-age=60",
        )
        .body(Body::Full(Bytes::from_static(b"<html>capsule</html>")))
        .unwrap();
    let _ = cache_store(&state, &ctx, &guest_cc, resp).await;

    // No dedicated capsule entry may have been stored.
    let dedicated = capsule_key(&ctx, &guest_cc, &store);
    assert!(
        matches!(
            store.get_entry(&dedicated, identity, std::time::Instant::now()),
            hj_pagecache::EntryState::Miss
        ),
        "no dedicated capsule entry must be stored at canary_percent==0"
    );
}

#[tokio::test]
async fn capsule_marked_member_cookie_falls_back_to_tagged_public_shell() {
    let (state, ctx, store) = cache_test_ctx_with_capsule(crate::state::XfCapsuleConfig {
        enabled: true,
        vhosts: std::collections::HashSet::new(),
        path_prefixes: vec!["/threads/".into()],
        safe_get_mode: crate::state::XfCapsuleSafeGetMode::Prefixes,
        stale_secs: 86_400,
        canary_percent: 100,
        allow_members: true,
        member_canary_percent: 100,
        dedicated_store: false,
    });
    let method = Method::GET;
    let chain: Vec<Arc<Htaccess>> = Vec::new();
    let identity = "https\nforum.example\n/threads/fallback.1/";
    let member_cookie = "xf_user=1; xf_session=abc; xf_wf_capsule_member=1";
    let member_cc = CacheCtx {
        enabled: true,
        method: &method,
        host: "forum.example",
        cookie: Some(member_cookie),
        identity,
        req_path: "/threads/fallback.1/",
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
    let key = capsule_public_fallback_key(&ctx, &member_cc, &store);
    assert!(store.store(
        key,
        CachedResponse {
            status: 200,
            identity: identity.into(),
            headers: vec![(
                CONTENT_TYPE,
                HeaderValue::from_static("text/html; charset=utf-8")
            )],
            prebuilt_headers: None,
            body: PageBody::InMem(Bytes::from_static(b"<html>public shell</html>")),
            variants: Vec::new(),
            variants_filled: false,
            dict_gen: 0,
            tags: vec![Arc::from(CAPSULE_SHELL_TAG)],
            vary_cookie_name: String::new(),
            vary_value: capsule_public_vary_value(Some(member_cookie), &store),
            scope: PageScope::Public,
            stored_at: Instant::now(),
            ttl: Duration::from_secs(60),
            swr: Duration::ZERO,
            sie: Duration::ZERO,
        }
    ));

    let hit = match capsule_lookup(&state, &ctx, &member_cc, None, None) {
        CacheOutcome::Hit(hit) => hit,
        _ => panic!("expected public fallback capsule hit"),
    };
    assert_eq!(
        hit.headers().get(HDR_XF_CAPSULE_STATUS).unwrap(),
        "hit,public-fallback"
    );
    assert_eq!(
        hit.headers().get(http::header::CACHE_CONTROL).unwrap(),
        "private, no-store"
    );
    match hit.into_body() {
        Body::Full(b) => assert_eq!(&b[..], b"<html>public shell</html>"),
        _ => panic!("expected full capsule body"),
    }
}

#[tokio::test]
async fn capsule_marked_member_cookie_serves_stale_public_shell() {
    let (state, ctx, store) = cache_test_ctx_with_capsule(crate::state::XfCapsuleConfig {
        enabled: true,
        vhosts: std::collections::HashSet::new(),
        path_prefixes: vec!["/threads/".into()],
        safe_get_mode: crate::state::XfCapsuleSafeGetMode::Prefixes,
        stale_secs: 86_400,
        canary_percent: 100,
        allow_members: true,
        member_canary_percent: 100,
        dedicated_store: false,
    });
    let method = Method::GET;
    let chain: Vec<Arc<Htaccess>> = Vec::new();
    let identity = "https\nforum.example\n/threads/stale-fallback.1/";
    let member_cookie = "xf_user=1; xf_session=abc; xf_wf_capsule_member=1";
    let member_cc = CacheCtx {
        enabled: true,
        method: &method,
        host: "forum.example",
        cookie: Some(member_cookie),
        identity,
        req_path: "/threads/stale-fallback.1/",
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
    let key = capsule_public_fallback_key(&ctx, &member_cc, &store);
    assert!(store.store(
        key,
        CachedResponse {
            status: 200,
            identity: identity.into(),
            headers: vec![(
                CONTENT_TYPE,
                HeaderValue::from_static("text/html; charset=utf-8")
            )],
            prebuilt_headers: None,
            body: PageBody::InMem(Bytes::from_static(b"<html>stale public shell</html>")),
            variants: Vec::new(),
            variants_filled: false,
            dict_gen: 0,
            tags: vec![Arc::from(CAPSULE_SHELL_TAG)],
            vary_cookie_name: String::new(),
            vary_value: capsule_public_vary_value(Some(member_cookie), &store),
            scope: PageScope::Public,
            stored_at: Instant::now(),
            ttl: Duration::ZERO,
            swr: Duration::from_secs(60),
            sie: Duration::ZERO,
        }
    ));

    let hit = match capsule_lookup(&state, &ctx, &member_cc, None, None) {
        CacheOutcome::CapsuleStaleHit(hit, _) => hit,
        _ => panic!("expected stale public fallback capsule hit"),
    };
    assert_eq!(
        hit.headers().get(HDR_XF_CAPSULE_STATUS).unwrap(),
        "hit,stale-public-fallback"
    );
    assert_eq!(hit.headers().get(HDR_XF_HOT_PATH).unwrap(), "l2-stale");
    assert_eq!(
        hit.headers().get(http::header::CACHE_CONTROL).unwrap(),
        "private, no-store"
    );
    match hit.into_body() {
        Body::Full(b) => assert_eq!(&b[..], b"<html>stale public shell</html>"),
        _ => panic!("expected full capsule body"),
    }
}

#[tokio::test]
async fn capsule_public_fallback_rejects_untagged_public_entries() {
    let (state, ctx, store) = cache_test_ctx_with_capsule(crate::state::XfCapsuleConfig {
        enabled: true,
        vhosts: std::collections::HashSet::new(),
        path_prefixes: vec!["/threads/".into()],
        safe_get_mode: crate::state::XfCapsuleSafeGetMode::Prefixes,
        stale_secs: 86_400,
        canary_percent: 100,
        allow_members: true,
        member_canary_percent: 100,
        dedicated_store: false,
    });
    let method = Method::GET;
    let chain: Vec<Arc<Htaccess>> = Vec::new();
    let identity = "https\nforum.example\n/threads/untagged.1/";
    let member_cookie = "xf_user=1; xf_session=abc; xf_wf_capsule_member=1";
    let member_cc = CacheCtx {
        enabled: true,
        method: &method,
        host: "forum.example",
        cookie: Some(member_cookie),
        identity,
        req_path: "/threads/untagged.1/",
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
    let key = capsule_public_fallback_key(&ctx, &member_cc, &store);
    assert!(store.store(
        key,
        CachedResponse {
            status: 200,
            identity: identity.into(),
            headers: vec![(
                CONTENT_TYPE,
                HeaderValue::from_static("text/html; charset=utf-8")
            )],
            prebuilt_headers: None,
            body: PageBody::InMem(Bytes::from_static(b"<html>ordinary public</html>")),
            variants: Vec::new(),
            variants_filled: false,
            dict_gen: 0,
            tags: vec![Arc::from("public")],
            vary_cookie_name: String::new(),
            vary_value: capsule_public_vary_value(Some(member_cookie), &store),
            scope: PageScope::Public,
            stored_at: Instant::now(),
            ttl: Duration::from_secs(60),
            swr: Duration::ZERO,
            sie: Duration::ZERO,
        }
    ));

    assert!(matches!(
        capsule_lookup(&state, &ctx, &member_cc, None, None),
        CacheOutcome::Miss(_)
    ));
}

fn capsule_member_config() -> crate::state::XfCapsuleConfig {
    crate::state::XfCapsuleConfig {
        enabled: true,
        vhosts: std::collections::HashSet::new(),
        path_prefixes: vec!["/threads/".into()],
        safe_get_mode: crate::state::XfCapsuleSafeGetMode::Prefixes,
        stale_secs: 86_400,
        canary_percent: 100,
        allow_members: true,
        member_canary_percent: 100,
        dedicated_store: false,
    }
}

#[tokio::test]
async fn private_cookie_aliases_block_public_and_dedicated_capsule_stores() {
    let mut capsule = capsule_member_config();
    capsule.dedicated_store = true;
    let (state, ctx, store) = cache_test_ctx_with(capsule, |cfg| {
        cfg.private_cookies = vec!["xf_session".into()];
    });
    for (number, cookie, stored) in [
        (0, "xf.session=secret", false),
        (1, "xf session=secret", false),
        (2, "analytics=ok", true),
    ] {
        let path = format!("/threads/cookie.{number}/");
        let identity = format!("https\nforum.example\n{path}");
        let cc = CacheCtx {
            enabled: true,
            method: &Method::GET,
            host: "forum.example",
            cookie: None,
            identity: &identity,
            req_path: &path,
            req_query: "",
            chain: &[],
            render_epoch: store.purge_epoch(),
            has_range: false,
            host_foreign: false,
            origin: None,
            ua_class: None,
            header_vary: None,
            env_vary: false,
            vary_value: None,
        };
        let public = build_cache_key(&ctx, &cc, &store, &PrivateRoute::Public);
        let dedicated = configuration_key(&state, capsule_key(&ctx, &cc, &store));
        state.page_cache_admission.record(hash_key(&public));
        let response = http::Response::builder()
            .status(200)
            .header(CONTENT_TYPE, "text/html")
            .header(HDR_CACHE_CONTROL, "public,max-age=60")
            .header(
                HDR_XF_CAPSULE,
                "public-shell, hydrate=account-nav-v1, max-age=60",
            )
            .header(SET_COOKIE, cookie)
            .body(Body::Full(Bytes::from_static(b"<html>shell</html>")))
            .unwrap();
        let _ = cache_store(&state, &ctx, &cc, response).await;
        for key in [&public, &dedicated] {
            assert_eq!(
                matches!(
                    store.get_entry_uncounted(key, &identity, Instant::now()),
                    hj_pagecache::EntryState::Fresh(_)
                ),
                stored,
                "cookie={cookie} key={key:?}"
            );
        }
    }
}

#[tokio::test]
async fn capsule_member_serve_refuses_non_public_dedicated_entry() {
    // (A.4 defense-in-depth) A non-Public entry occupying the dedicated capsule slot must
    // NEVER be handed to a member — the scope guard degrades it to a miss. (The slot is
    // namespaced + stored Public-scoped in prod, so this only triggers on collision/corruption.)
    let (state, ctx, store) = cache_test_ctx_with_capsule(capsule_member_config());
    let method = Method::GET;
    let chain: Vec<Arc<Htaccess>> = Vec::new();
    let identity = "https\nforum.example\n/threads/scope.1/";
    let member_cookie = "xf_user=1; xf_session=abc; xf_wf_capsule_member=1";
    let member_cc = CacheCtx {
        enabled: true,
        method: &method,
        host: "forum.example",
        cookie: Some(member_cookie),
        identity,
        req_path: "/threads/scope.1/",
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
    // Plant a PRIVATE entry directly at the dedicated capsule key, shell-tagged so the only
    // thing standing between a member and these bytes is the Public-scope guard.
    let key = capsule_key(&ctx, &member_cc, &store);
    assert!(store.store(
        key,
        CachedResponse {
            status: 200,
            identity: identity.into(),
            headers: vec![(
                CONTENT_TYPE,
                HeaderValue::from_static("text/html; charset=utf-8")
            )],
            prebuilt_headers: None,
            body: PageBody::InMem(Bytes::from_static(b"<html>PRIVATE leak</html>")),
            variants: Vec::new(),
            variants_filled: false,
            dict_gen: 0,
            tags: vec![Arc::from(CAPSULE_SHELL_TAG)],
            vary_cookie_name: String::new(),
            vary_value: String::new(),
            scope: PageScope::Private { owner_hash: 0xDEAD },
            stored_at: Instant::now(),
            ttl: Duration::from_secs(60),
            swr: Duration::ZERO,
            sie: Duration::ZERO,
        }
    ));

    // No public-fallback entry exists, so the guard's degrade-to-fallback ends in a miss —
    // the private bytes are never served.
    assert!(
        matches!(
            capsule_lookup(&state, &ctx, &member_cc, None, None),
            CacheOutcome::Miss(_)
        ),
        "a member must not be served a non-Public dedicated entry"
    );
}

#[tokio::test]
async fn capsule_hit_class_counters_split_member_and_guest() {
    // (A.1) A guest hit bumps the guest series + a member hit bumps the member series; the
    // shell-age summary count tracks total hits. Guests serve from the public path
    // (cache_lookup), members from the dedicated capsule path (capsule_lookup) — both feed
    // record_capsule_hit, so verify the dimension at the capsule serve sites.
    use std::sync::atomic::Ordering::Relaxed;
    let (state, ctx, store) = cache_test_ctx_with_capsule(capsule_member_config());
    let method = Method::GET;
    let chain: Vec<Arc<Htaccess>> = Vec::new();
    let identity = "https\nforum.example\n/threads/classcount.1/";
    let guest_cc = CacheCtx {
        enabled: true,
        method: &method,
        host: "forum.example",
        cookie: None,
        identity,
        req_path: "/threads/classcount.1/",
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
    let resp = http::Response::builder()
        .status(200)
        .header(CONTENT_TYPE, "text/html; charset=utf-8")
        .header(HDR_CACHE_CONTROL, "public,max-age=60")
        .header(HDR_TAG, "public, T1")
        .header(
            HDR_XF_CAPSULE,
            "public-shell, hydrate=account-nav-v1, max-age=60",
        )
        .header(HDR_XF_CAPSULE_TAGS, "public, T1")
        .body(Body::Full(Bytes::from_static(b"<html>capsule</html>")))
        .unwrap();
    // (2026-10-04) Members are served from the PUBLIC entry (dedicated capsule stores are
    // off), and the public store is admission-gated: record the sighting the guest
    // `cache_lookup` would have recorded before the render.
    state.page_cache_admission.record(hash_key(&build_cache_key(
        &ctx,
        &guest_cc,
        &store,
        &PrivateRoute::Public,
    )));
    let _ = cache_store(&state, &ctx, &guest_cc, resp).await;

    // (2026-10-04) Guests never probe the capsule tier: their page is the public entry
    // `cache_lookup` serves next, so capsule_lookup is a Bypass and the guest class is
    // never counted here.
    assert!(matches!(
        capsule_lookup(&state, &ctx, &guest_cc, None, None),
        CacheOutcome::Bypass
    ));
    assert_eq!(state.metrics.xf_capsule_hits_guest.load(Relaxed), 0);
    assert_eq!(state.metrics.xf_capsule_hits_member.load(Relaxed), 0);

    // A member serve of the same dedicated shell.
    let member_cc = CacheCtx {
        enabled: true,
        cookie: Some("xf_user=1; xf_session=abc; xf_wf_capsule_member=1"),
        ..guest_cc
    };
    assert!(matches!(
        capsule_lookup(&state, &ctx, &member_cc, None, None),
        CacheOutcome::Hit(_)
    ));
    assert_eq!(state.metrics.xf_capsule_hits_guest.load(Relaxed), 0);
    assert_eq!(state.metrics.xf_capsule_hits_member.load(Relaxed), 1);
    // One member hit => one shell-age observation.
    assert_eq!(
        state.metrics.xf_capsule_shell_age_secs_count.load(Relaxed),
        1
    );
}

/// #984: the dedicated capsule key is built only when dedicated stores are on; with them
/// off a member miss still falls back to the public shell and still counts as a miss.
#[tokio::test]
async fn capsule_member_miss_builds_the_dedicated_key_only_for_dedicated_stores() {
    use std::sync::atomic::Ordering::Relaxed;
    for dedicated_store in [false, true] {
        let mut capsule = capsule_member_config();
        capsule.dedicated_store = dedicated_store;
        let (state, ctx, store) = cache_test_ctx_with_capsule(capsule);
        let method = Method::GET;
        let identity = "https\nforum.example\n/threads/none.1/";
        let member_cc = CacheCtx {
            cookie: Some("xf_user=1; xf_session=abc; xf_wf_capsule_member=1"),
            ..page_cc(&method, "/threads/none.1/", identity, store.purge_epoch())
        };
        let before = CAPSULE_KEY_BUILDS.with(|n| n.get());
        assert!(matches!(
            capsule_lookup(&state, &ctx, &member_cc, None, None),
            CacheOutcome::Miss(_)
        ));
        assert_eq!(
            CAPSULE_KEY_BUILDS.with(|n| n.get()) - before,
            usize::from(dedicated_store),
            "dedicated_store={dedicated_store}"
        );
        let m = &state.metrics;
        assert_eq!(
            m.xf_capsule_misses_dedicated.load(Relaxed),
            u64::from(dedicated_store)
        );
        assert_eq!(m.xf_capsule_misses_public_fallback.load(Relaxed), 1);
        assert_eq!(m.xf_capsule_bypass_not_allowed.load(Relaxed), 0);
    }
}

#[tokio::test]
async fn capsule_member_cookie_bypasses_without_member_opt_in() {
    let (state, ctx, store) = cache_test_ctx_with_capsule(crate::state::XfCapsuleConfig {
        enabled: true,
        vhosts: std::collections::HashSet::new(),
        path_prefixes: vec!["/threads/".into()],
        safe_get_mode: crate::state::XfCapsuleSafeGetMode::Prefixes,
        stale_secs: 86_400,
        canary_percent: 100,
        allow_members: false,
        member_canary_percent: 0,
        dedicated_store: false,
    });
    let method = Method::GET;
    let chain: Vec<Arc<Htaccess>> = Vec::new();
    let identity = "https\nforum.example\n/threads/example.1/";
    let guest_cc = CacheCtx {
        enabled: true,
        method: &method,
        host: "forum.example",
        cookie: None,
        identity,
        req_path: "/threads/example.1/",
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
    let resp = http::Response::builder()
        .status(200)
        .header(CONTENT_TYPE, "text/html; charset=utf-8")
        .header(HDR_CACHE_CONTROL, "public,max-age=60")
        .header(HDR_TAG, "public, T1")
        .header(
            HDR_XF_CAPSULE,
            "public-shell, hydrate=account-nav-v1, max-age=60",
        )
        .header(HDR_XF_CAPSULE_TAGS, "public, T1")
        .body(Body::Full(Bytes::from_static(b"<html>capsule</html>")))
        .unwrap();
    let _ = cache_store(&state, &ctx, &guest_cc, resp).await;

    let member_cc = CacheCtx {
        enabled: true,
        cookie: Some("xf_user=1; xf_session=abc; xf_wf_capsule_member=1"),
        ..guest_cc
    };
    assert!(matches!(
        capsule_lookup(&state, &ctx, &member_cc, None, None),
        CacheOutcome::Bypass
    ));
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

fn retained_entry(identity: &str, scope: PageScope, swr: Duration) -> CachedResponse {
    CachedResponse {
        status: 200,
        identity: identity.to_string(),
        headers: vec![(CONTENT_TYPE, HeaderValue::from_static("text/html"))],
        prebuilt_headers: None,
        body: PageBody::InMem(Bytes::from_static(b"stale-body")),
        variants: Vec::new(),
        variants_filled: false,
        dict_gen: 0,
        tags: Vec::new(),
        vary_cookie_name: String::new(),
        vary_value: String::new(),
        scope,
        stored_at: Instant::now() - Duration::from_secs(5),
        ttl: Duration::from_secs(1),
        swr,
        sie: Duration::from_secs(60),
    }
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
async fn collect_file_failure_preserves_selected_descriptor_identity() {
    let n = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let path = std::env::temp_dir().join(format!("httpjet_collect_fallback_{n}"));
    let replacement = path.with_extension("new");
    std::fs::write(&path, b"OLD").unwrap();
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
    let fallback = match collect_body(body, 1024, 0, &unlimited_fill_budget()).await {
        Collected::Passthrough(Body::File(f)) => f,
        _ => panic!("short selected inode must pass through uncached"),
    };
    let (served, truncated) = crate::uring::bridge::buffer_body(Body::File(fallback)).await;
    assert!(
        truncated,
        "the selected inode is shorter than its old metadata"
    );
    assert_eq!(served.as_ref(), b"OLD", "fallback must not reopen NEW-BODY");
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
fn capsule_stale_guard_uses_parsed_cache_control_directives() {
    let s_maxage = hdrs(&[("cache-control", "public, s-maxage=60")]);
    assert!(stored_cc_forbids_stale(&s_maxage));

    let quoted = hdrs(&[(
        "cache-control",
        "public, extension=\"ignore, no-cache, private\"",
    )]);
    assert!(!stored_cc_forbids_stale(&quoted));

    let malformed = hdrs(&[("cache-control", "public, extension=\"unterminated")]);
    assert!(stored_cc_forbids_stale(&malformed));
}

#[test]
fn stale_egress_forces_edge_revalidate() {
    // A stale serve must neutralize the backend's long edge freshness so Cloudflare
    // re-fetches within seconds (and lands on the background-refreshed entry) instead
    // of pinning the stale body for the 7-day s-maxage — the CF-poison class. A short
    // public TTL (not no-store) keeps CF request-coalescing and browser bfcache alive.
    let mut h = hdrs(&[
        (
            "cache-control",
            "public, max-age=300, s-maxage=604800, stale-while-revalidate=600",
        ),
        ("cloudflare-cdn-cache-control", "max-age=604800"),
        ("cdn-cache-control", "max-age=604800"),
        ("expires", "Wed, 21 Oct 2099 07:28:00 GMT"),
        // build_hit_response stamps this on every hit; on a STALE entry it exceeds the
        // TTL, so it must be neutralized or the 30s window is expired-on-arrival (#131).
        ("age", "7200"),
        ("content-type", "text/html"),
    ]);
    apply_stale_cf_egress(&mut h);
    let cc = h.get("cache-control").unwrap().to_str().unwrap();
    assert_eq!(
        cc, "public, max-age=30, must-revalidate",
        "stale serve must emit a short public TTL, got `{cc}`"
    );
    assert!(
        !cc.contains("no-store"),
        "no-store on the stale main resource defeats CF coalescing and bfcache"
    );
    assert_eq!(
        h.get(http::header::AGE).unwrap(),
        "0",
        "Age must be reset to 0 so the 30s window starts at this stale serve, not \
         `max-age=30` minus a 7200s Age (which arrives already expired) (#131)"
    );
    assert!(
        !h.contains_key("cloudflare-cdn-cache-control"),
        "CDN-Cache-Control overrides Cache-Control at the CF edge — must be dropped"
    );
    assert!(!h.contains_key("cdn-cache-control"));
    assert!(
        !h.contains_key(http::header::EXPIRES),
        "a far-future Expires would pin the stale body on an Expires-honoring intermediary"
    );
    assert_eq!(
        h.get(HDR_CACHE_STATUS).unwrap(),
        "stale",
        "observability marker"
    );
    // Unrelated headers (the body's content-type) survive.
    assert_eq!(h.get(CONTENT_TYPE).unwrap(), "text/html");
}

#[test]
fn self_redirect_detection() {
    let host = "forum.example";
    let p = "/threads/x.422156/";
    let loc = |l: &str| hdrs(&[("location", l)]);
    // Same-scheme self-redirect (https request → https Location, same URL) → caught.
    assert!(is_self_redirect(
        301,
        &loc("https://forum.example/threads/x.422156/"),
        true,
        host,
        p,
        ""
    ));
    assert!(is_self_redirect(
        301,
        &loc("HTTPS://forum.example/threads/x.422156/"),
        true,
        host,
        p,
        ""
    ));
    // Same-scheme http self-redirect (http request → http Location, same URL) → caught.
    assert!(is_self_redirect(
        301,
        &loc("http://forum.example/threads/x.422156/"),
        false,
        host,
        p,
        ""
    ));
    // #fragment is stripped; root-relative resolves to the request scheme; query matters.
    assert!(is_self_redirect(
        301,
        &loc("https://forum.example/threads/x.422156/#post-1"),
        true,
        host,
        p,
        ""
    ));
    assert!(is_self_redirect(
        302,
        &loc("/threads/x.422156/"),
        true,
        host,
        p,
        ""
    ));
    assert!(is_self_redirect(
        301,
        &loc("https://forum.example/threads/x.422156/?page=2"),
        true,
        host,
        p,
        "page=2"
    ));
    // Percent-encoded unreserved bytes and hex case normalize before comparison.
    assert!(is_self_redirect(
        301,
        &loc("https://forum.example/threads/%78.422156/"),
        true,
        host,
        p,
        ""
    ));
    assert!(is_self_redirect(
        301,
        &loc("https://forum.example/threads/x.422156/?q=%7etest"),
        true,
        host,
        p,
        "q=~test"
    ));
    assert!(is_self_redirect(
        301,
        &loc("https://forum.example/threads/x.422156/?q=%2f"),
        true,
        host,
        p,
        "q=%2F"
    ));
    // (incident) h2 HTTP_HOST carries :443 while the Location is port-less — the host
    // compare must normalize both, else the homepage self-redirect loop gets cached.
    assert!(is_self_redirect(
        301,
        &loc("https://forum.example/"),
        true,
        "forum.example:443",
        "/",
        ""
    ));
    // ...and the reverse: a port-bearing Location vs a port-less request host.
    assert!(is_self_redirect(
        301,
        &loc("https://forum.example:443/threads/x.422156/"),
        true,
        host,
        p,
        ""
    ));
    // An empty-path absolute Location (no trailing slash) == a request path of "/".
    assert!(is_self_redirect(
        301,
        &loc("https://forum.example"),
        true,
        host,
        "/",
        ""
    ));
    // A PROTOCOL-RELATIVE `//host/path` resolves to the request's own scheme, so a
    // same-host, same-path one is a self-redirect loop (must not fall into the
    // root-relative arm and keep the `//host` prefix).
    assert!(is_self_redirect(
        301,
        &loc("//forum.example/threads/x.422156/"),
        true,
        host,
        p,
        ""
    ));
    assert!(is_self_redirect(
        301,
        &loc("//forum.example:443/threads/x.422156/"),
        true,
        host,
        p,
        ""
    ));

    // NOT self-redirects:
    // a protocol-relative Location to a DIFFERENT host is not a self-loop.
    assert!(!is_self_redirect(
        301,
        &loc("//other.example/threads/x.422156/"),
        true,
        host,
        p,
        ""
    ));
    // cross-scheme http→https is a LEGITIMATE upgrade, not a loop.
    assert!(!is_self_redirect(
        301,
        &loc("https://forum.example/threads/x.422156/"),
        false,
        host,
        p,
        ""
    ));
    assert!(!is_self_redirect(
        301,
        &loc("http://forum.example/threads/x.422156/"),
        true,
        host,
        p,
        ""
    ));
    // different path / trailing-slash canonical / query mismatch / non-3xx.
    assert!(!is_self_redirect(
        301,
        &loc("https://forum.example/threads/y.999/"),
        true,
        host,
        p,
        ""
    ));
    assert!(!is_self_redirect(
        301,
        &loc("https://forum.example/threads/x.422156/"),
        true,
        host,
        "/threads/x.422156",
        ""
    ));
    assert!(!is_self_redirect(
        301,
        &loc("https://forum.example/threads/x.422156/?page=2"),
        true,
        host,
        p,
        ""
    ));
    assert!(!is_self_redirect(
        301,
        &loc("https://forum.example/threads%2Fx.422156/"),
        true,
        host,
        p,
        ""
    ));
    assert!(!is_self_redirect(
        200,
        &loc("https://forum.example/threads/x.422156/"),
        true,
        host,
        p,
        ""
    ));
}

#[test]
fn raw_self_redirect_distinguishes_canonicalization_from_mis_render() {
    let host = "forum.example";
    let loc = |l: &str| {
        let mut h = HeaderMap::new();
        h.insert(LOCATION, http::HeaderValue::from_str(l).unwrap());
        h
    };
    // Encoded-slug canonical 301 (raw request /a%5Fb, Location /a_b): SELF
    // for the caching guards (normalized), NOT self for the re-render
    // futility test (raw) — the backend would emit it again identically.
    let l = loc("/threads/erlang-ssh_sftpd.405371/");
    let raw_path = "/threads/erlang-ssh%5Fsftpd.405371/";
    assert!(is_self_redirect(301, &l, true, host, raw_path, ""));
    assert!(!is_self_redirect_raw(301, &l, true, host, raw_path, ""));
    // A byte-exact self-redirect (the /whats-new/posts/N shape) is raw-self.
    let l = loc("https://forum.example/whats-new/posts/1/");
    assert!(is_self_redirect_raw(
        303,
        &l,
        true,
        host,
        "/whats-new/posts/1/",
        ""
    ));
    // Raw compare still respects scheme (an upgrade is not a loop) ...
    assert!(!is_self_redirect_raw(
        301,
        &loc("https://forum.example/x"),
        false,
        host,
        "/x",
        ""
    ));
    // ... and host.
    assert!(!is_self_redirect_raw(
        301,
        &loc("https://other.example/x"),
        true,
        host,
        "/x",
        ""
    ));
}

#[test]
fn raw_path_cache_canonical_admits_only_the_canonical_spelling() {
    for (raw, norm) in [
        ("/", "/"),
        ("/threads/x.422156/", "/threads/x.422156/"),
        ("/a%20b", "/a b"),
        ("/caf%C3%A9/", "/café/"),
        ("/caf%c3%a9/", "/café/"),
        ("/tag/r&d", "/tag/r&d"),
        ("/a%5D", "/a]"),
    ] {
        assert!(raw_path_is_cache_canonical(raw, norm), "{raw} -> {norm}");
    }
    for (raw, norm) in [
        ("/./", "/"),
        ("/index%2Ephp", "/index.php"),
        ("/a%5fb", "/a_b"),
        ("/zzz/..", "/"),
        ("/zzz/%2e%2e/target/", "/target/"),
        ("//target/", "/target/"),
        ("/a//b", "/a/b"),
        ("/a%2Fb", "/a/b"),
        ("/tag/r%26d", "/tag/r&d"),
        ("/a]", "/a]"),
        ("/a%2", "/a%2"),
        ("/a", "/a/"),
    ] {
        assert!(!raw_path_is_cache_canonical(raw, norm), "{raw} -> {norm}");
    }
}

#[test]
fn self_redirect_detection_decodes_reserved_and_non_ascii_location() {
    let host = "forum.example";
    let loc = |l: &str| hdrs(&[("location", l)]);
    for (l, path, query) in [
        ("/self%20x/", "/self x/", ""),
        ("/self%C3%A9/", "/selfé/", ""),
        ("https://forum.example/a%2Bb?p=1", "/a+b", "p=1"),
        ("/a/./b", "/a/b", ""),
    ] {
        assert!(
            is_self_redirect(301, &loc(l), true, host, path, query),
            "{l} from {path}"
        );
    }
    for (l, path, query) in [
        ("/self%20x", "/self x/", ""),
        ("/self%20y/", "/self x/", ""),
        ("/a%20b?p=2", "/a b", "p=1"),
        ("/a%20b?", "/a b", ""),
    ] {
        assert!(
            !is_self_redirect(301, &loc(l), true, host, path, query),
            "{l} from {path}"
        );
    }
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

#[test]
fn only_the_canonical_host_spelling_may_use_the_cache() {
    let req = |host: &str| {
        http::Request::builder()
            .uri("/")
            .header(http::header::HOST, host)
            .body(hj_core::empty_incoming())
            .unwrap()
    };
    for (host, tls) in [("x.test", true), ("x.test:443", true), ("x.test:80", false)] {
        assert!(raw_host_is_cache_canonical(&req(host), tls), "{host}");
    }
    for (host, tls) in [
        ("x.test:1234", true),
        ("x.test:99999999", true),
        ("X.TEST", true),
        ("x.test.", true),
        ("x.test.:443", true),
        ("x.test:80", true),
        ("x.test:443", false),
    ] {
        assert!(!raw_host_is_cache_canonical(&req(host), tls), "{host}");
    }
}

// ---- per-URL (response-declared) cookie vary ----------------------------------------

fn uv_cc<'a>(
    store: &hj_pagecache::PageStore,
    path: &'a str,
    identity: &'a str,
    cookie: Option<&'a str>,
) -> CacheCtx<'a> {
    CacheCtx {
        cookie,
        ..page_cc(&Method::GET, path, identity, store.purge_epoch())
    }
}

/// As the pipeline records it when merging the rewrite env.
fn uv_env_flag(ctx: &ReqCtx) -> bool {
    ctx.env.iter().any(|(k, v)| is_cache_vary_env(k, v))
}

fn uv_identity(path: &str) -> String {
    format!("https\nforum.example\n{path}")
}

/// Look `path` up with `cookie`; the served body on a hit.
async fn uv_get(
    state: &Arc<ServerState>,
    ctx: &ReqCtx,
    path: &str,
    cookie: Option<&str>,
) -> Option<Bytes> {
    let store = state.page_cache.clone().unwrap();
    let identity = uv_identity(path);
    let cc = CacheCtx {
        env_vary: uv_env_flag(ctx),
        ..uv_cc(&store, path, &identity, cookie)
    };
    match cache_lookup(state, ctx, &cc, None, false, None) {
        CacheOutcome::Hit(resp) => {
            assert_eq!(resp.headers()[HDR_CACHE_STATUS], "hit");
            assert!(!resp.headers().contains_key(HDR_VARY));
            Some(crate::uring::bridge::buffer_body(resp.into_body()).await.0)
        }
        _ => None,
    }
}

/// A miss for `path` + `cookie` rendered as `body`, declaring `vary` / `tag`.
async fn uv_fill(
    state: &Arc<ServerState>,
    ctx: &ReqCtx,
    path: &str,
    cookie: Option<&str>,
    vary: Option<&str>,
    tag: Option<&str>,
    body: &str,
) {
    let store = state.page_cache.clone().unwrap();
    let identity = uv_identity(path);
    let cc = CacheCtx {
        env_vary: uv_env_flag(ctx),
        ..uv_cc(&store, path, &identity, cookie)
    };
    let _ = cache_lookup(state, ctx, &cc, None, false, None);
    let mut resp = http::Response::builder()
        .status(200)
        .header(CONTENT_TYPE, "text/html")
        .header(HDR_CACHE_CONTROL, "public,max-age=600");
    if let Some(v) = vary {
        resp = resp.header(HDR_VARY, v);
    }
    if let Some(t) = tag {
        resp = resp.header(HDR_TAG, t);
    }
    let resp = resp
        .body(Body::Full(Bytes::from(body.to_string())))
        .unwrap();
    let out = cache_store(state, ctx, &cc, resp).await;
    assert!(
        !out.headers().contains_key(HDR_VARY),
        "control header leaked"
    );
}

const TZ: Option<&str> = Some("cookie=tz_date");

#[tokio::test]
async fn per_url_vary_keeps_each_cookie_value_on_its_own_entry() {
    let (state, ctx, store) = cache_test_ctx();
    let d17 = Some("xf_csrf=a; tz_date=10-17");
    let d18 = Some("tz_date=10-18");
    uv_fill(&state, &ctx, "/", d17, TZ, None, "day 10-17").await;
    assert_eq!(store.url_vary_spec_count(), 1);
    assert_eq!(uv_get(&state, &ctx, "/", d17).await.unwrap(), "day 10-17");
    assert_eq!(uv_get(&state, &ctx, "/", d18).await, None);
    assert_eq!(uv_get(&state, &ctx, "/", None).await, None);
    assert_eq!(uv_get(&state, &ctx, "/", Some("tz_date=")).await, None);
    uv_fill(&state, &ctx, "/", d18, TZ, None, "day 10-18").await;
    uv_fill(&state, &ctx, "/", None, TZ, None, "no date").await;
    for _ in 0..2 {
        assert_eq!(uv_get(&state, &ctx, "/", d17).await.unwrap(), "day 10-17");
        assert_eq!(uv_get(&state, &ctx, "/", d18).await.unwrap(), "day 10-18");
        assert_eq!(uv_get(&state, &ctx, "/", None).await.unwrap(), "no date");
        // Unrelated cookies do not split the absent-date entry.
        assert_eq!(
            uv_get(&state, &ctx, "/", Some("other=1")).await.unwrap(),
            "no date"
        );
    }
    // The cookieless on-core fast path resolves the same (absent-date) variant.
    let identity = uv_identity("/");
    let cc = uv_cc(&store, "/", &identity, None);
    let CacheOutcome::Hit(hit) = cache_lookup_fast_path(&state, &ctx, &cc, None) else {
        panic!("fast path missed the absent-date variant");
    };
    assert_eq!(
        crate::uring::bridge::buffer_body(hit.into_body()).await.0,
        "no date"
    );
    // A URL that never declares the extra vary shares one entry across tz_date values.
    uv_fill(&state, &ctx, "/help/", d17, None, None, "help").await;
    assert_eq!(uv_get(&state, &ctx, "/help/", d18).await.unwrap(), "help");
    assert_eq!(uv_get(&state, &ctx, "/help/", None).await.unwrap(), "help");
    assert_eq!(store.url_vary_spec_count(), 1);
}

/// The hard constraint: while other URLs carry per-URL specs, a URL that never declares
/// one keys, identifies and stores exactly as before (the golden key of
/// `canonical_host_cache_keys_are_byte_stable_across_the_alias_fold`).
#[tokio::test]
async fn non_varying_urls_keep_their_historic_key_and_identity_bytes() {
    let (state, ctx, store) = cache_test_ctx();
    const PLAIN: &str = "5cbdff93fdbff4ab:PageCacheKey { vhost_id: 3328770662, secure: true, host: \"forum.example\", path: \"/threads/a.1/\", normalized_query: \"page=2\", vary_value: \"\", private_owner: 0 }";
    let cc = CacheCtx {
        cookie: Some("xf_style_id=3; tz_date=10-17"),
        req_query: "page=2",
        ..page_cc(&Method::GET, "/threads/a.1/", "i", store.purge_epoch())
    };
    let check = |label: &str| {
        let r = resolved_cache_key(&state, &ctx, &cc, &store, &PrivateRoute::Public).unwrap();
        assert_eq!(render_keys(std::slice::from_ref(&r.key)), PLAIN, "{label}");
        assert!(matches!(r.identity, Cow::Borrowed("i")), "{label}");
        let sk = store_cache_key(&state, &ctx, &cc, &store, &PrivateRoute::Public, &[]).unwrap();
        assert_eq!(render_keys(std::slice::from_ref(&sk.key)), PLAIN, "{label}");
        assert_eq!(sk.key_hash, hash_key(&sk.key));
        assert_eq!(sk.identity, "i", "{label}");
    };
    check("no spec anywhere");
    uv_fill(&state, &ctx, "/", Some("tz_date=10-17"), TZ, None, "d").await;
    assert!(store.url_vary_active());
    check("another URL carries a spec");
    // The spec's own variant key is the base key plus the self-describing suffix.
    let identity = uv_identity("/");
    let vcc = uv_cc(&store, "/", &identity, Some("tz_date=10-17"));
    let r = resolved_cache_key(&state, &ctx, &vcc, &store, &PrivateRoute::Public).unwrap();
    assert_eq!(r.key.vary_value, "\0lsvary:tz_date=v:10-17");
    assert_eq!(r.identity, format!("{identity}\0lsvary:tz_date=v:10-17"));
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

#[tokio::test]
async fn per_url_vary_cap_evicts_the_least_recently_used_variant() {
    let (state, ctx, store) = cache_test_ctx();
    let max = hj_pagecache::urlvary::MAX_VARIANTS;
    for i in 0..max {
        let c = format!("tz_date=v{i}");
        uv_fill(&state, &ctx, "/", Some(&c), TZ, None, &format!("b{i}")).await;
    }
    assert_eq!(store.entry_count(), max as u64);
    // Every variant but v0 is served after the fills, so v0 is least recently used.
    // (A hit rewrites the last-use stamp at most once a second.)
    tokio::time::sleep(Duration::from_millis(1100)).await;
    for i in 1..max {
        let c = format!("tz_date=v{i}");
        assert!(uv_get(&state, &ctx, "/", Some(&c)).await.is_some());
    }
    uv_fill(&state, &ctx, "/", Some("tz_date=flood"), TZ, None, "x").await;
    assert_eq!(
        uv_get(&state, &ctx, "/", Some("tz_date=flood"))
            .await
            .unwrap(),
        "x"
    );
    assert_eq!(uv_get(&state, &ctx, "/", Some("tz_date=v0")).await, None);
    assert_eq!(
        uv_get(&state, &ctx, "/", Some("tz_date=v3")).await.unwrap(),
        "b3"
    );
    assert_eq!(store.entry_count(), max as u64);
    // A value too long to key is never stored.
    let long = format!("tz_date={}", "z".repeat(200));
    uv_fill(&state, &ctx, "/", Some(&long), TZ, None, "long").await;
    assert_eq!(uv_get(&state, &ctx, "/", Some(&long)).await, None);
    assert_eq!(store.entry_count(), max as u64);
}

/// A varying render the admission bar rejects records no spec (so one-hit cache-buster
/// renders cannot grow the spec map) but still retires the shared base entry it
/// supersedes; the next render is admitted as for any other URL.
#[tokio::test]
async fn rejected_variant_creates_no_spec_but_retires_the_base() {
    let (state, ctx, store) = cache_test_ctx();
    uv_fill(&state, &ctx, "/", None, None, None, "shared").await;
    assert_eq!(uv_get(&state, &ctx, "/", None).await.unwrap(), "shared");
    // > 256 KiB raises the admission bar to two sightings.
    let big = "d".repeat(300 * 1024);
    uv_fill(&state, &ctx, "/", Some("tz_date=10-17"), TZ, None, &big).await;
    assert_eq!(
        store.url_vary_spec_count(),
        0,
        "no spec without an admitted variant"
    );
    assert_eq!(store.url_vary_bytes(), 0);
    assert_eq!(uv_get(&state, &ctx, "/", None).await, None, "base retired");
    assert_eq!(store.entry_count(), 0);
    uv_fill(&state, &ctx, "/", Some("tz_date=10-17"), TZ, None, &big).await;
    assert_eq!(store.url_vary_spec_count(), 1);
    assert_eq!(
        uv_get(&state, &ctx, "/", Some("tz_date=10-17"))
            .await
            .unwrap(),
        big.as_str()
    );
    assert_eq!(uv_get(&state, &ctx, "/", None).await, None);
}

/// With the spec map at its bound, a newly varying URL evicts the least recently touched
/// spec rather than being refused, and its shared base entry is retired either way.
#[tokio::test]
async fn full_spec_map_still_retires_the_base_and_admits_the_new_url() {
    let (state, ctx, store) = cache_test_ctx();
    uv_fill(&state, &ctx, "/", None, None, None, "shared").await;
    let names = vec!["tz_date".to_string()];
    for i in 0..hj_pagecache::urlvary::MAX_SPECS as u64 {
        let b = hj_pagecache::PageCacheKey::public(1, true, "junk", format!("/j{i}"), "");
        assert!(store.url_vary_prepare(&b, hash_key(&b), &names, i));
    }
    assert_eq!(
        store.url_vary_spec_count(),
        hj_pagecache::urlvary::MAX_SPECS
    );
    assert!(store.url_vary_bytes() <= hj_pagecache::urlvary::MAX_SPEC_BYTES);
    uv_fill(&state, &ctx, "/", Some("tz_date=10-17"), TZ, None, "d17").await;
    assert_eq!(uv_get(&state, &ctx, "/", None).await, None, "base retired");
    assert_eq!(
        uv_get(&state, &ctx, "/", Some("tz_date=10-17"))
            .await
            .unwrap(),
        "d17"
    );
    assert_eq!(
        store.url_vary_spec_count(),
        hj_pagecache::urlvary::MAX_SPECS
    );
}

#[tokio::test]
async fn a_later_response_without_vary_drops_the_spec_and_its_variants() {
    let (state, ctx, store) = cache_test_ctx();
    uv_fill(&state, &ctx, "/", Some("tz_date=10-17"), TZ, None, "d17").await;
    uv_fill(&state, &ctx, "/", Some("tz_date=10-18"), TZ, None, "d18").await;
    // The app stops varying: the next render declares no vary.
    uv_fill(&state, &ctx, "/", Some("tz_date=10-19"), None, None, "same").await;
    assert_eq!(store.url_vary_spec_count(), 0);
    for c in [Some("tz_date=10-17"), Some("tz_date=10-18"), None] {
        assert_eq!(uv_get(&state, &ctx, "/", c).await.unwrap(), "same", "{c:?}");
    }
    assert_eq!(store.entry_count(), 1);
    // And back: declaring the vary again retires the shared entry.
    uv_fill(&state, &ctx, "/", Some("tz_date=10-17"), TZ, None, "d17").await;
    assert_eq!(uv_get(&state, &ctx, "/", Some("tz_date=10-18")).await, None);
    assert_eq!(store.entry_count(), 1);
    // A changed vary set retires the old variants.
    uv_fill(
        &state,
        &ctx,
        "/",
        Some("tz_date=10-17; lang=fr"),
        Some("cookie=lang"),
        None,
        "fr",
    )
    .await;
    assert_eq!(uv_get(&state, &ctx, "/", Some("tz_date=10-17")).await, None);
    assert_eq!(
        uv_get(&state, &ctx, "/", Some("tz_date=10-18; lang=fr"))
            .await
            .unwrap(),
        "fr"
    );
}

#[tokio::test]
async fn rewrite_env_cache_vary_keys_the_request_like_a_declared_vary() {
    for (k, v) in [
        ("Cache-Vary", "cookie=tz_date"),
        ("cache-control", "vary=tz_date"),
    ] {
        let (state, mut ctx, _store) = cache_test_ctx();
        ctx.env.push((k.into(), v.into()));
        uv_fill(
            &state,
            &ctx,
            "/env/",
            Some("tz_date=10-17"),
            None,
            None,
            "e17",
        )
        .await;
        assert_eq!(
            uv_get(&state, &ctx, "/env/", Some("tz_date=10-18")).await,
            None,
            "{k}"
        );
        uv_fill(
            &state,
            &ctx,
            "/env/",
            Some("tz_date=10-18"),
            None,
            None,
            "e18",
        )
        .await;
        assert_eq!(
            uv_get(&state, &ctx, "/env/", Some("tz_date=10-17"))
                .await
                .unwrap(),
            "e17"
        );
        assert_eq!(
            uv_get(&state, &ctx, "/env/", Some("tz_date=10-18"))
                .await
                .unwrap(),
            "e18"
        );
    }
}

fn uv_file_root(tag: &str) -> std::path::PathBuf {
    let n = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!("hj-urlvary-{tag}-{}-{n}", std::process::id()))
}

fn uv_file_boot(
    root: &std::path::Path,
) -> (Arc<ServerState>, ReqCtx, Arc<hj_pagecache::PageStore>) {
    let root = root.to_path_buf();
    let (state, ctx, store) =
        cache_test_ctx_with(crate::state::XfCapsuleConfig::disabled(), move |cfg| {
            cfg.store_path = Some(root);
            cfg.max_mem_bytes = 8 * 1024 * 1024;
            cfg.max_disk_bytes = 8 * 1024 * 1024;
        });
    assert!(store.has_disk(), "test requires a working file tier");
    store.load_from_disk(|_| {});
    (state, ctx, store)
}

/// Persisted variants are self-describing: after a restart the boot scan rebuilds the
/// spec, every variant serves only its own cookie value, and the un-varied key stays empty.
#[tokio::test]
async fn per_url_vary_variants_restore_from_the_file_tier() {
    let root = uv_file_root("restore");
    {
        let (state, ctx, store) = uv_file_boot(&root);
        uv_fill(&state, &ctx, "/", Some("tz_date=10-17"), TZ, None, "d17").await;
        uv_fill(&state, &ctx, "/", Some("tz_date=10-18"), TZ, None, "d18").await;
        uv_fill(&state, &ctx, "/", None, TZ, None, "none").await;
        uv_fill(&state, &ctx, "/help/", None, None, None, "help").await;
        assert_eq!(store.entry_count(), 4);
    }
    let (state, ctx, store) = uv_file_boot(&root);
    assert_eq!(store.scan_loaded(), 4);
    assert_eq!(store.url_vary_spec_count(), 1);
    assert_eq!(
        uv_get(&state, &ctx, "/", Some("tz_date=10-17"))
            .await
            .unwrap(),
        "d17"
    );
    assert_eq!(
        uv_get(&state, &ctx, "/", Some("tz_date=10-18"))
            .await
            .unwrap(),
        "d18"
    );
    assert_eq!(uv_get(&state, &ctx, "/", None).await.unwrap(), "none");
    assert_eq!(uv_get(&state, &ctx, "/", Some("tz_date=10-19")).await, None);
    assert_eq!(
        uv_get(&state, &ctx, "/help/", Some("tz_date=10-19"))
            .await
            .unwrap(),
        "help"
    );
    drop((state, store));
    let _ = std::fs::remove_dir_all(&root);
}

/// A restored un-varied entry older than the URL's variants is never served: the boot scan
/// keeps the newest vary decision for the base key.
#[tokio::test]
async fn boot_scan_prefers_the_newest_vary_decision() {
    let root = uv_file_root("newest");
    {
        let (state, ctx, store) = uv_file_boot(&root);
        uv_fill(
            &state,
            &ctx,
            "/",
            Some("tz_date=10-17"),
            None,
            None,
            "old shared",
        )
        .await;
        let identity = uv_identity("/");
        let cc = uv_cc(&store, "/", &identity, None);
        let base = resolved_cache_key(&state, &ctx, &cc, &store, &PrivateRoute::Public)
            .unwrap()
            .key;
        let old = store.lookup(&base, &identity, Instant::now()).unwrap();
        uv_fill(&state, &ctx, "/", Some("tz_date=10-17"), TZ, None, "d17").await;
        assert!(store.lookup(&base, &identity, Instant::now()).is_none());
        // Plant a stale un-varied base entry beside the newer variant, as a crash between
        // the two decisions could leave behind (`store` skips the per-URL bookkeeping).
        let mut replant = (*old).clone();
        replant.body = PageBody::InMem(Bytes::from_static(b"old shared"));
        replant.stored_at = Instant::now() - Duration::from_secs(1);
        assert!(store.store(base, replant));
    }
    let (state, ctx, store) = uv_file_boot(&root);
    assert_eq!(store.url_vary_spec_count(), 1);
    assert_eq!(uv_get(&state, &ctx, "/", Some("tz_date=10-18")).await, None);
    assert_eq!(uv_get(&state, &ctx, "/", None).await, None);
    assert_eq!(
        uv_get(&state, &ctx, "/", Some("tz_date=10-17"))
            .await
            .unwrap(),
        "d17"
    );
    // The losing base entry was retired, not merely shadowed.
    assert_eq!(store.entry_count(), 1);
    drop((state, store));
    let _ = std::fs::remove_dir_all(&root);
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

#[test]
fn guest_cookie_vary_allows_benign_cookies_without_private_enabled_and_rejects_private() {
    let mut cfg = hj_pagecache::StoreConfig::default();
    cfg.private_enabled = false;
    cfg.response_memo = true;
    cfg.private_session_cookie = "xf_session".into();
    cfg.private_user_cookie = "xf_user".into();
    cfg.private_cookies = vec!["xf_session".into(), "xf_user".into(), "custom_auth".into()];
    cfg.vary_cookies = vec!["xf_style_id".into()];
    // When private_tier_active == false, benign cookies and xf_session are allowed
    // (matching private_route returning Public), while xf_user and custom_auth stay rejected.
    assert!(!has_disqualifying_memo_cookie(
        "xf_style_id=3; _ga=GA1.2.123; consent=1",
        &cfg,
        false
    ));
    assert!(!has_disqualifying_memo_cookie(
        "xf_session=abc",
        &cfg,
        false
    ));
    assert!(has_disqualifying_memo_cookie("xf_user=1", &cfg, false));
    assert!(has_disqualifying_memo_cookie("xf.user=1", &cfg, false));
    assert!(has_disqualifying_memo_cookie(
        "custom_auth=tok",
        &cfg,
        false
    ));
    assert!(has_disqualifying_memo_cookie(
        "custom.auth=tok",
        &cfg,
        false
    ));
    // When private_tier_active == true, xf_session (and PHP-mangled/space variants) MUST be rejected.
    assert!(has_any_private_or_member_cookie("xf_user=1", &cfg));
    assert!(has_any_private_or_member_cookie("xf.user=1", &cfg));
    assert!(has_any_private_or_member_cookie("xf_session=abc", &cfg));
    assert!(has_any_private_or_member_cookie("xf.session=abc", &cfg));
    assert!(has_any_private_or_member_cookie("custom_auth=tok", &cfg));
    assert!(has_any_private_or_member_cookie("custom.auth=tok", &cfg));
    assert_eq!(
        hj_pagecache::key::compute_guest_vary_value_with_defaults_tiered(
            "xf_session=abc; xf_style_id=3",
            &cfg.private_session_cookie,
            &cfg.private_user_cookie,
            &cfg.private_cookies,
            &cfg.vary_cookies,
            &cfg.vary_defaults,
            false,
        ),
        Some("xf_style_id=v:3".to_string())
    );
    assert_eq!(
        hj_pagecache::key::compute_guest_vary_value_with_defaults_tiered(
            "xf_session=abc; xf_style_id=3",
            &cfg.private_session_cookie,
            &cfg.private_user_cookie,
            &cfg.private_cookies,
            &cfg.vary_cookies,
            &cfg.vary_defaults,
            true,
        ),
        None
    );
    assert_eq!(
        hj_pagecache::key::compute_guest_vary_value_with_defaults_tiered(
            "xf_session =abc",
            &cfg.private_session_cookie,
            &cfg.private_user_cookie,
            &cfg.private_cookies,
            &cfg.vary_cookies,
            &cfg.vary_defaults,
            true,
        ),
        None
    );
}

#[test]
fn guest_cookie_vary_headers_handles_h2_split_cookies_and_fails_closed_on_member() {
    let mut cfg = hj_pagecache::StoreConfig::default();
    cfg.response_memo = true;
    cfg.private_session_cookie = "xf_session".into();
    cfg.private_user_cookie = "xf_user".into();
    cfg.vary_cookies = vec!["xf_style_id".into()];
    let store = hj_pagecache::PageStore::new(cfg.clone());

    let mut benign = HeaderMap::new();
    benign.append(
        http::header::COOKIE,
        HeaderValue::from_static("xf_style_id=50"),
    );
    benign.append(
        http::header::COOKIE,
        HeaderValue::from_static("xf_csrf=bench123"),
    );
    let joined_benign = {
        let mut s = String::new();
        for (i, v) in benign.get_all(http::header::COOKIE).iter().enumerate() {
            let raw = v.to_str().unwrap();
            assert!(!has_any_private_or_member_cookie(raw, store.config()));
            if i > 0 {
                s.push_str("; ");
            }
            s.push_str(raw);
        }
        s
    };
    assert_eq!(
        compute_vary_value_with_defaults(
            Some(&joined_benign),
            &store.config().vary_cookies,
            &store.config().vary_defaults
        ),
        compute_vary_value_with_defaults(
            Some("xf_style_id=50; xf_csrf=bench123"),
            &store.config().vary_cookies,
            &store.config().vary_defaults
        )
    );

    let mut member = HeaderMap::new();
    member.append(
        http::header::COOKIE,
        HeaderValue::from_static("xf_style_id=50"),
    );
    member.append(http::header::COOKIE, HeaderValue::from_static("xf_user=42"));
    assert!(
        member
            .get_all(http::header::COOKIE)
            .iter()
            .any(|v| has_any_private_or_member_cookie(v.to_str().unwrap(), store.config()))
    );
}
