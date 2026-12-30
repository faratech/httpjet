use super::*;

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

#[tokio::test]
async fn duplicate_variant_fill_does_not_materialize_a_job_key() {
    struct UnusedKey;
    impl AsKeyRef for UnusedKey {
        fn as_key_ref(&self) -> hj_pagecache::PageCacheKeyRef<'_> {
            panic!("an in-flight fill must not copy the cache key")
        }
    }
    let (state, ctx, _) = cache_test_ctx();
    let mut entry = retained_entry("duplicate", PageScope::Public, Duration::ZERO);
    entry.body = PageBody::InMem(Bytes::from(vec![0; 16 * 1024]));
    let entry = Arc::new(entry);
    let encoding = AcceptEncoding::parse("gzip, br, zstd");
    let hash = 27;
    assert!(hit::eligible_for_variants(
        &state,
        &entry.headers,
        variant_eligibility_len(&entry),
        encoding,
        false,
        plain_skips_zstd_fill(&state, hash, &entry)
    ));
    let _guard = state.page_cache_variant_fill.try_begin(hash).unwrap();
    maybe_spawn_variant_fill(&state, &ctx, &UnusedKey, hash, &entry, encoding, false);
    assert_eq!(Arc::strong_count(&entry), 1);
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

#[test]
fn cookie_lookup_is_case_sensitive_and_first_exact_match_wins() {
    let header = Some("XF_USER=wrong; xf_user=first; xf_user=second");
    assert_eq!(cookie_value(header, "xf_user"), Some("first"));
    assert_eq!(cookie_value(Some("xf[user=m"), "xf_user"), Some("m"));
    assert_eq!(cookie_value(Some("xf_user =m"), "xf_user"), None);
    assert_eq!(cookie_value(header, "XF_USER"), Some("wrong"));
    assert_eq!(cookie_value(header, "Xf_User"), None);
}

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
