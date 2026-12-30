//! Regression (#940): vhostMap domains follow OLS `mapDomainList` — a configured `www.` is
//! stripped for the lookup key (so the bare apex routes too), a `:port` is ignored, and a
//! domain mapped twice keeps its FIRST vhost.

use std::collections::BTreeMap;

use hj_core::Router;
use hj_core::config::{Listener, VhostMap};

mod common;
use common::{make_server, make_vhost_decl};

fn router(maps: &[(&str, &[&str])]) -> Router {
    let listener = Listener {
        name: "l".into(),
        address: "*:80".into(),
        secure: false,
        proxy_protocol: false,
        proxy_protocol_peers: vec![],
        uds_path: None,
        vhost_map: maps
            .iter()
            .map(|(vhost, domains)| VhostMap {
                vhost: (*vhost).into(),
                domains: domains.iter().map(|d| (*d).to_string()).collect(),
            })
            .collect(),
        tls: None,
    };
    let mut vhosts = BTreeMap::new();
    for (vhost, _) in maps {
        vhosts.insert((*vhost).to_string(), make_vhost_decl(vhost));
    }
    Router::build(make_server(vec![listener], vhosts))
}

fn resolved(r: &Router, host: &str) -> String {
    r.resolve("l", Some(host)).unwrap().name
}

#[test]
fn configured_www_also_maps_the_bare_domain() {
    let r = router(&[("b", &["www.b.test"]), ("d", &["*"])]);
    assert_eq!(resolved(&r, "b.test"), "b");
    assert_eq!(resolved(&r, "www.b.test"), "b");
    // Both spellings are configured mappings, not catch-all fallbacks.
    assert!(r.host_is_exact("l", "b.test"));
    assert!(r.host_is_exact("l", "www.b.test"));
    assert!(r.host_maps_to_vhost("b.test", "b"));
}

#[test]
fn unconfigured_www_of_a_mapped_apex_stays_a_fallback() {
    let r = router(&[("a", &["a.test"]), ("d", &["*"])]);
    assert_eq!(resolved(&r, "www.a.test"), "a");
    assert!(!r.host_is_exact("l", "www.a.test"));
}

#[test]
fn configured_port_is_ignored() {
    let r = router(&[("c", &["csite.test:8080"]), ("d", &["*"])]);
    assert_eq!(resolved(&r, "csite.test"), "c");
    assert_eq!(resolved(&r, "csite.test:8080"), "c");
    assert!(r.host_is_exact("l", "csite.test"));
}

#[test]
fn duplicate_exact_domain_keeps_the_first_mapping() {
    let r = router(&[
        ("first", &["dup.test"]),
        ("second", &["dup.test"]),
        ("third", &["www.dup.test"]),
        ("d", &["*"]),
    ]);
    assert_eq!(resolved(&r, "dup.test"), "first");
    assert_eq!(resolved(&r, "www.dup.test"), "first");
    assert!(!r.host_maps_to_vhost("www.dup.test", "third"));
}

#[test]
fn suffix_wildcards_follow_exact_and_precede_parent_fallback() {
    let r = router(&[
        ("apex", &["example.test"]),
        ("wild", &["*.example.test"]),
        ("nested", &["*.nested.example.test"]),
        ("exact", &["a.nested.example.test"]),
        ("default", &["*"]),
    ]);
    assert_eq!(resolved(&r, "example.test"), "apex");
    assert_eq!(resolved(&r, "a.example.test"), "wild");
    assert_eq!(resolved(&r, "a.b.example.test"), "wild");
    assert_eq!(resolved(&r, "b.nested.example.test"), "nested");
    assert_eq!(resolved(&r, "a.nested.example.test"), "exact");
    assert_eq!(resolved(&r, "otherexample.test"), "default");
    assert!(
        r.resolve_with_match("l", Some("A.EXAMPLE.TEST:443"))
            .unwrap()
            .1
            .is_configured()
    );
    assert!(r.host_maps_to_vhost("a.example.test", "wild"));
    assert!(!r.host_maps_to_vhost("a.nested.example.test", "wild"));
}

#[test]
fn suffix_wildcard_duplicate_keeps_first_mapping() {
    let r = router(&[
        ("first", &["*.example.test"]),
        ("second", &["*.example.test"]),
    ]);
    assert_eq!(resolved(&r, "a.example.test"), "first");
    assert!(r.resolve("missing", Some("a.example.test")).is_none());
}

#[test]
fn compiled_sender_ranges_follow_their_own_listener_generation() {
    let source = router(&[("app", &["example.test", "*.example.test"])]);
    let mut listener = source.server().listeners[0].clone();
    listener.proxy_protocol = true;
    listener.proxy_protocol_peers = vec![
        "192.0.2.10".into(),
        "2001:db8::/48".into(),
        "::ffff:198.51.100.0/120".into(),
    ];
    let build = |listeners| Router::build(make_server(listeners, BTreeMap::new()));
    let first = build(vec![listener.clone()]);
    let mut replacement = listener.clone();
    replacement.proxy_protocol_peers = vec!["203.0.113.90".into()];
    let second = build(vec![replacement.clone()]);
    let duplicate = build(vec![listener.clone(), replacement.clone()]);
    for ip in [
        "192.0.2.10",
        "::ffff:192.0.2.10",
        "2001:db8::7",
        "2001:db8:1::",
        "198.51.100.201",
        "203.0.113.90",
    ] {
        let peer = ip.parse().unwrap();
        assert_eq!(
            first.proxy_sender_allowed("l", peer),
            listener.proxy_sender_allowed(peer)
        );
        assert_eq!(
            duplicate.proxy_sender_allowed("l", peer),
            listener.proxy_sender_allowed(peer)
        );
        assert_eq!(
            second.proxy_sender_allowed("l", peer),
            replacement.proxy_sender_allowed(peer)
        );
        assert!(!first.proxy_sender_allowed("other", peer));
        assert!(!source.proxy_sender_allowed("l", peer));
    }
}
