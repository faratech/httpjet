//! Repro: a docroot `.htaccess` with an [R=301] redirect followed by a
//! front-controller fallback. Verifies [R] yields an external redirect (not an
//! internal rewrite) and the fallback rewrites unknown paths to index.php.

use hj_rewrite::{RewriteInput, RewriteOutcome, RuleSet, evaluate};

const HT: &str = r#"
RewriteEngine On
RewriteRule ^redirect-me$ /landed [R=301,L]
RewriteCond %{REQUEST_FILENAME} !-f
RewriteCond %{REQUEST_FILENAME} !-d
RewriteRule ^(.*)$ index.php [L]
"#;

fn eval(uri: &str) -> RewriteOutcome {
    let rs = RuleSet::parse(HT).expect("parse");
    // No filesystem -> every -f/-d test is false, so !-f / !-d are true.
    let input = RewriteInput::new(uri.to_string(), "/tmp/doc")
        .method("GET")
        .host("php.test");
    evaluate(&rs, &input)
}

#[test]
fn r301_is_external_redirect() {
    match eval("/redirect-me") {
        RewriteOutcome::Redirect { code, location, .. } => {
            assert_eq!(code, 301, "expected 301");
            assert!(location.ends_with("/landed"), "location was {location}");
        }
        other => panic!("expected Redirect, got {other:?}"),
    }
}

#[test]
fn front_controller_rewrites_unknown_path() {
    match eval("/some/spa/route") {
        RewriteOutcome::Rewritten { new_uri, .. } => {
            assert!(new_uri.ends_with("index.php"), "new_uri was {new_uri}");
        }
        other => panic!("expected Rewritten to index.php, got {other:?}"),
    }
}

fn eval_with(ht: &str, uri: &str) -> RewriteOutcome {
    let rs = RuleSet::parse(ht).expect("parse");
    let input = RewriteInput::new(uri.to_string(), "/tmp/doc")
        .method("GET")
        .host("php.test");
    evaluate(&rs, &input)
}

fn redirect_of(ht: &str, uri: &str) -> (u16, String) {
    match eval_with(ht, uri) {
        RewriteOutcome::Redirect { code, location, .. } => (code, location),
        other => panic!("expected Redirect, got {other:?}"),
    }
}

/// OLS `processRule` records an `[R]` without `[L]` and `processRuleSet` moves on:
/// later rules see the redirect's target, and the final URL is what is sent.
#[test]
fn r_without_l_keeps_processing_later_rules() {
    let ht = "RewriteEngine On\n\
              RewriteRule ^a$ /b [R=301]\n\
              RewriteRule ^b$ /c [L]\n";
    assert_eq!(
        redirect_of(ht, "/a"),
        (301, "http://php.test/c".to_string())
    );
    // Nothing later matches: the redirect goes where its own rule said.
    let alone = "RewriteEngine On\n\
                 RewriteRule ^a$ /b?x=1 [R=301]\n\
                 RewriteRule ^zzz$ /c [L]\n";
    assert_eq!(
        redirect_of(alone, "/a"),
        (301, "http://php.test/b?x=1".to_string())
    );
    // With [L] the later rule is never consulted.
    let last = "RewriteEngine On\n\
                RewriteRule ^a$ /b [R=301,L]\n\
                RewriteRule ^b$ /c [L]\n";
    assert_eq!(
        redirect_of(last, "/a"),
        (301, "http://php.test/b".to_string())
    );
}

#[test]
fn a_later_terminal_rule_overrides_a_pending_redirect() {
    let ht = "RewriteEngine On\n\
              RewriteRule ^a$ /b [R=301]\n\
              RewriteRule ^b$ - [F]\n";
    assert!(matches!(
        eval_with(ht, "/a"),
        RewriteOutcome::Forbidden { .. }
    ));
    let second = "RewriteEngine On\n\
                  RewriteRule ^a$ /b [R=301]\n\
                  RewriteRule ^b$ /d [R=307,L]\n";
    assert_eq!(
        redirect_of(second, "/a"),
        (307, "http://php.test/d".to_string())
    );
}

fn cookies_of(outcome: &RewriteOutcome) -> Vec<String> {
    let env = match outcome {
        RewriteOutcome::Unchanged { env, .. }
        | RewriteOutcome::Rewritten { env, .. }
        | RewriteOutcome::Redirect { env, .. } => env,
        other => panic!("unexpected outcome {other:?}"),
    };
    env.iter()
        .filter(|(k, _)| k.starts_with(hj_rewrite::REWRITE_COOKIE_KEY_PREFIX))
        .map(|(_, v)| v.clone())
        .collect()
}

#[test]
fn co_flag_sets_a_cookie() {
    let ht = "RewriteEngine On\n\
              RewriteRule ^lang/(\\w+)$ /index.php [L,CO=lang:$1:.example.com:60:/app:secure:httponly:Lax]\n\
              RewriteRule ^plain$ - [CO=seen:1]\n\
              RewriteRule ^go$ /there [R=302,L,cookie=from:go:]\n";
    assert_eq!(
        cookies_of(&eval_with(ht, "/lang/fr")),
        ["lang=fr; Path=/app; Domain=.example.com; Max-Age=3600; Secure; HttpOnly; SameSite=Lax"]
    );
    assert_eq!(cookies_of(&eval_with(ht, "/plain")), ["seen=1; Path=/"]);
    assert_eq!(cookies_of(&eval_with(ht, "/go")), ["from=go; Path=/"]);
    assert!(cookies_of(&eval_with(ht, "/other")).is_empty());
    assert!(
        !RuleSet::parse(ht).unwrap().path_cacheable,
        "a ruleset that sets cookies is not replayed from an outcome cache"
    );
}

/// A cookie field taken from the request cannot start another attribute or header.
#[test]
fn co_flag_refuses_request_text_that_would_add_attributes() {
    let ht = "RewriteEngine On\n\
              RewriteRule ^v/(.*)$ - [CO=pick:$1:]\n\
              RewriteRule ^d/(.*)$ - [CO=pick:1:$1]\n";
    assert_eq!(cookies_of(&eval_with(ht, "/v/ok-1")), ["pick=ok-1; Path=/"]);
    for bad in [
        "/v/a;Domain=evil.example",
        "/v/a b",
        "/v/a,b",
        "/d/evil.example;x",
    ] {
        assert!(cookies_of(&eval_with(ht, bad)).is_empty(), "{bad}");
    }
}

/// An `[R]` without `[L]` can be followed by a `[P]` that answers through the page
/// cache, so what its conditions read is not exempt from the cache-key analysis.
#[test]
fn a_non_final_redirect_rule_counts_for_the_page_cache_key() {
    let open = "RewriteEngine On\n\
                RewriteCond %{REMOTE_ADDR} ^10\\.\n\
                RewriteRule ^(.*)$ /internal/$1 [R=302]\n";
    assert!(RuleSet::parse(open).unwrap().page_cache_unkeyed.is_some());
    let closed = "RewriteEngine On\n\
                  RewriteCond %{REMOTE_ADDR} ^10\\.\n\
                  RewriteRule ^(.*)$ /internal/$1 [R=302,L]\n";
    assert!(RuleSet::parse(closed).unwrap().page_cache_unkeyed.is_none());
}

#[test]
fn r_with_n_redirects_once() {
    let ht = "RewriteEngine On\nRewriteRule ^(.*)$ /x/$1 [R=302,N]\n";
    assert_eq!(
        redirect_of(ht, "/a"),
        (302, "http://php.test/x/a".to_string())
    );
}
