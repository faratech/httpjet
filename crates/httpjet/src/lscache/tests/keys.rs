use super::*;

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
