//! mod_alias `Redirect` / `RedirectMatch` with an error status deny the URLs they
//! match. They used to be dropped as unknown directives, so `RedirectMatch 403
//! ^/backup/` protected nothing.

use std::net::IpAddr;

use hj_rewrite::{AccessDecision, AccessSubject, Htaccess};

fn decision(h: &Htaccess, path: &str) -> AccessDecision {
    let subject = AccessSubject {
        client_ip: Some("198.51.100.1".parse::<IpAddr>().unwrap()),
        env_set: None,
    };
    h.access_decision_for_request(path.trim_end_matches('/'), path, "GET", &subject)
}

#[test]
fn redirectmatch_with_an_error_status_denies_what_it_matches() {
    for status in ["403", "404", "410", "gone", "500"] {
        let h = Htaccess::parse(&format!("RedirectMatch {status} ^/backup/\n")).unwrap();
        assert_eq!(
            decision(&h, "/backup/db.sql"),
            AccessDecision::Denied,
            "{status}"
        );
        assert_ne!(
            decision(&h, "/index.html"),
            AccessDecision::Denied,
            "{status}"
        );
    }
    let h = Htaccess::parse("RedirectMatch 404 \"/\\.(svn|hg|DS_Store)\"\n").unwrap();
    assert_eq!(decision(&h, "/a/.svn/entries"), AccessDecision::Denied);
    assert_ne!(decision(&h, "/a/svn/entries"), AccessDecision::Denied);
}

#[test]
fn redirect_with_an_error_status_denies_the_path_and_everything_under_it() {
    let h = Htaccess::parse("Redirect 410 /old-admin\n").unwrap();
    assert_eq!(decision(&h, "/old-admin"), AccessDecision::Denied);
    assert_eq!(decision(&h, "/old-admin/"), AccessDecision::Denied);
    assert_eq!(decision(&h, "/old-admin/login.php"), AccessDecision::Denied);
    assert_ne!(decision(&h, "/old-administrator"), AccessDecision::Denied);
}

#[test]
fn no_grant_lifts_an_alias_denial() {
    let h = Htaccess::parse(
        "RedirectMatch 403 ^/backup/\nRequire all granted\n\
         <Files \"db.sql\">\nRequire all granted\nOrder allow,deny\nAllow from all\n</Files>\n",
    )
    .unwrap();
    assert_eq!(decision(&h, "/backup/db.sql"), AccessDecision::Denied);
    assert_eq!(decision(&h, "/public/db.sql"), AccessDecision::Granted);
}

#[test]
fn an_uncompilable_error_redirectmatch_fails_the_file_closed() {
    assert!(Htaccess::parse("RedirectMatch 403 ^/backup/(\n").is_err());
}

fn plain(s: &str) -> String {
    s.replace(' ', "%20")
}

#[test]
fn redirect_to_a_url_carries_the_rest_of_the_path() {
    let h = Htaccess::parse(
        "Redirect 301 /old https://new.example/fresh\nRedirect /temp /elsewhere\n\
         RedirectPermanent /p /q\nRedirect seeother /s /t\n",
    )
    .unwrap();
    assert!(h.has_alias_redirects());
    let at = |path: &str| h.alias_redirect(path, "GET", plain);
    assert_eq!(at("/old"), Some((301, "https://new.example/fresh".into())));
    assert_eq!(
        at("/old/a b.html"),
        Some((301, "https://new.example/fresh/a%20b.html".into()))
    );
    assert_eq!(at("/older"), None);
    assert_eq!(at("/temp/x"), Some((302, "/elsewhere/x".into())));
    assert_eq!(at("/p"), Some((301, "/q".into())));
    assert_eq!(at("/s"), Some((303, "/t".into())));
    assert_ne!(decision(&h, "/old"), AccessDecision::Denied);
}

#[test]
fn redirectmatch_to_a_url_substitutes_its_captures() {
    let h = Htaccess::parse("RedirectMatch 301 ^/docs/(.*)\\.html$ /manual/$1\n").unwrap();
    assert_eq!(
        h.alias_redirect("/docs/a b.html", "GET", plain),
        Some((301, "/manual/a%20b".into()))
    );
    assert_eq!(h.alias_redirect("/docs/a.txt", "GET", plain), None);
}

#[test]
fn a_redirect_inside_a_section_applies_inside_that_section_only() {
    let h = Htaccess::parse(
        "<Files \"x.html\">\nRedirect 301 / https://moved.example/\n</Files>\n\
         <Limit POST>\nRedirectMatch 303 ^/form$ /thanks\n</Limit>\n",
    )
    .unwrap();
    assert_eq!(
        h.alias_redirect("/dir/x.html", "GET", plain),
        Some((301, "https://moved.example/dir/x.html".into()))
    );
    assert_eq!(h.alias_redirect("/dir/y.html", "GET", plain), None);
    assert_eq!(h.alias_redirect("/form", "GET", plain), None);
    assert_eq!(
        h.alias_redirect("/form", "POST", plain),
        Some((303, "/thanks".into()))
    );
}

#[test]
fn mixed_options_lists_keep_their_withdrawals() {
    let parse = |text: &str| Htaccess::parse(text).unwrap();
    let h = parse("Options All -Indexes\n");
    assert_eq!(h.indexes, Some(false));
    assert_eq!(h.follow_symlinks, Some(true));
    let h = parse("Options All -FollowSymLinks\n");
    assert_eq!(h.follow_symlinks, Some(false));
    assert_eq!(h.indexes, Some(true));
    let h = parse("Options Indexes FollowSymLinks\n");
    assert_eq!((h.indexes, h.follow_symlinks), (Some(true), Some(true)));
    for line in ["Options -All\n", "Options Indexes FollowSymLinks -All\n"] {
        let h = parse(line);
        assert_eq!(
            (h.indexes, h.follow_symlinks),
            (Some(false), Some(false)),
            "{line}"
        );
    }
    let many: String = (0..500).map(|i| format!("IndexIgnore p{i}*\n")).collect();
    let h = parse(&many);
    assert!(
        h.index_ignores("p1.txt") && h.index_ignores("unlisted.txt"),
        "past the cap everything is hidden"
    );
    let h = parse("IndexIgnore *.bak README*\n");
    assert!(h.index_ignores("notes.bak"));
    assert!(h.index_ignores("README.md"));
    assert!(!h.index_ignores("notes.txt"));
    let h = parse("IndexIgnore a*\n");
    assert!(
        h.index_ignores("a*b"),
        "a literal '*' in a name is matched by the wildcard"
    );
}

#[test]
fn options_record_whether_symlinks_are_followed() {
    let follow = |text: &str| Htaccess::parse(text).unwrap().follow_symlinks;
    assert_eq!(follow("Options -Indexes\n"), None);
    assert_eq!(follow("Options +Indexes\n"), None);
    for line in [
        "Options -FollowSymLinks",
        "Options +SymLinksIfOwnerMatch",
        "Options SymLinksIfOwnerMatch",
        "Options None",
        // A list without `+`/`-` replaces the set, dropping FollowSymLinks.
        "Options Indexes",
    ] {
        assert_eq!(follow(line), Some(false), "{line}");
    }
    for line in [
        "Options +FollowSymLinks",
        "Options All",
        "Options Indexes FollowSymLinks",
    ] {
        assert_eq!(follow(line), Some(true), "{line}");
    }
    // Inside a section it is neither a withdrawal nor a grant for the directory.
    assert_eq!(
        follow(
            "<Files \"x\">\nOptions +FollowSymLinks\n</Files>\n<If \"true\">\nOptions -FollowSymLinks\n</If>\n"
        ),
        None
    );
}

/// A path target plus the carried rest must stay a path: `//host` is another host.
#[test]
fn a_redirect_to_a_path_never_yields_a_network_path() {
    let h = Htaccess::parse("Redirect 301 /old /\nRedirectMatch 302 ^/m(.*)$ /$1\n").unwrap();
    for path in ["/old/evil.example", "/old//evil.example/x"] {
        let (_, location) = h.alias_redirect(path, "GET", plain).unwrap();
        assert!(
            location.starts_with('/') && !location.starts_with("//"),
            "{path} -> {location}"
        );
    }
    let (_, location) = h.alias_redirect("/m/evil.example", "GET", plain).unwrap();
    assert_eq!(location, "/evil.example");
    let (_, location) = h.alias_redirect("/m//evil.example", "GET", plain).unwrap();
    assert_eq!(location, "/evil.example");
    // An absolute target keeps its own authority.
    let h = Htaccess::parse("Redirect 301 /old https://new.example\n").unwrap();
    assert_eq!(
        h.alias_redirect("/old/x", "GET", plain).unwrap().1,
        "https://new.example/x"
    );
}

/// A URL redirect that cannot be used is skipped, as every such line was before
/// redirects were implemented; it must not turn the directory into a 403.
#[test]
fn an_unusable_url_redirect_is_skipped_not_fatal() {
    for line in [
        "Redirect 301 /old",
        "Redirect",
        "Redirect 301 old /new",
        "Redirect 301 /a /b extra",
        "RedirectMatch 301 ^/a/( /b",
        "RedirectPermanent /only",
    ] {
        let h = Htaccess::parse(line).unwrap_or_else(|e| panic!("{line}: {e}"));
        assert!(!h.has_alias_redirects(), "{line}");
        assert_ne!(decision(&h, "/old"), AccessDecision::Denied, "{line}");
    }
}

/// What the request carries can never extend the target's host name or add userinfo.
#[test]
fn a_carried_path_cannot_extend_an_absolute_targets_authority() {
    let h = Htaccess::parse(
        "Redirect 301 /go/ https://www.example.com\nRedirectMatch 302 ^/m(.*)$ https://site.example$1\n",
    )
    .unwrap();
    for (path, want) in [
        ("/go/.evil.example", "https://www.example.com/.evil.example"),
        ("/go/@evil.example", "https://www.example.com/@evil.example"),
        ("/go/page", "https://www.example.com/page"),
        ("/m.evil.example", "https://site.example/.evil.example"),
        ("/m@evil.example/x", "https://site.example/@evil.example/x"),
        ("/m/ok", "https://site.example/ok"),
    ] {
        assert_eq!(
            h.alias_redirect(path, "GET", plain).unwrap().1,
            want,
            "{path}"
        );
    }
    // A target that already has a path is joined as written.
    let h = Htaccess::parse("Redirect 301 /a https://x.example/base\n").unwrap();
    assert_eq!(
        h.alias_redirect("/a/b", "GET", plain).unwrap().1,
        "https://x.example/base/b"
    );
}

/// Where a capture may write is decided by the operator's template alone. Where the
/// template begins a host label and literal host text follows, it fills that one
/// label. After a finished host it is a path. Anywhere else the request would choose
/// the host, and the redirect does not apply.
#[test]
fn redirectmatch_captures_follow_the_template_never_their_content() {
    let h = Htaccess::parse(
        "RedirectMatch 302 ^/u/(.+)$ https://www.$1.example.com/\n\
         RedirectMatch 302 ^/v/(.+)$ https://$1.example.com/\n\
         RedirectMatch 302 ^/s/(.+)$ https://shard$1.example.com/\n\
         RedirectMatch 302 ^/a(.*?)(x?)$ https://site.example$1$2\n\
         RedirectMatch 302 ^/b(.*)$ https://site.example$1.html\n\
         RedirectMatch 302 ^/p/(.+)$ https://site.example:$1\n\
         RedirectMatch 302 ^/go/([a-z]*)/(.*)$ https://$1/$2\n\
         RedirectMatch 302 ^/h/(.+)$ https://$1:8443/\n\
         RedirectMatch 302 ^/k(.*)$ https://site.example$1:8443/\n\
         RedirectMatch 302 ^/w(.*)$ https://www$1.example.com/\n\
         RedirectMatch 302 ^/q/(.*)$ /out?to=https://partner.example$1\n",
    )
    .unwrap();
    let to = |path: &str| {
        h.alias_redirect(path, "GET", plain)
            .map(|(_, location)| location)
    };
    // One label, where the template begins one.
    assert_eq!(
        to("/u/name").as_deref(),
        Some("https://www.name.example.com/")
    );
    assert_eq!(to("/v/name").as_deref(), Some("https://name.example.com/"));
    for path in ["/u/x@evil.example", "/u/a/b", "/u/a.b", "/v/evil.com"] {
        assert_eq!(to(path), None, "{path}");
    }
    // Never glued onto text that already reads as a host.
    assert_eq!(to("/s/7"), None);
    for path in ["/bevil", "/b.evil", "/b@evil.example"] {
        assert_eq!(to(path), None, "{path}");
    }
    // After a finished host: a path, whatever the capture holds.
    for path in ["/a.evil.example", "/a@evil.example"] {
        let location = to(path).unwrap();
        assert!(
            location.starts_with("https://site.example/"),
            "{path} -> {location}"
        );
    }
    // Where the template continues with a host label, a capture is never a path:
    // `/x` there would leave the host at the template's prefix.
    assert_eq!(to("/b/page"), None);
    assert_eq!(to("/w/x"), None);
    assert_eq!(to("/s/x"), None);
    // A port after the capture does not anchor it.
    assert_eq!(to("/h/evil"), None);
    assert_eq!(to("/h/evil.com"), None);
    assert_eq!(
        to("/k.evil.com").as_deref(),
        Some("https://site.example/.evil.com:8443/")
    );
    assert_eq!(to("/a/x/y").as_deref(), Some("https://site.example/x/y"));
    // A port or a whole host taken from the request is not supported.
    assert_eq!(to("/p/8443"), None);
    assert_eq!(to("/go/site/x"), None);
    assert_eq!(to("/go//evil.com/x"), None);
    // A URL inside a relative target's query is not an authority.
    assert_eq!(
        to("/q/.evil").as_deref(),
        Some("/out?to=https://partner.example.evil")
    );
}

/// Targets that name a host in a form the substitution rules do not see are not
/// honoured at all, and a capture never lands in userinfo.
#[test]
fn unusual_target_forms_are_not_honoured() {
    for line in [
        "RedirectMatch 302 ^/go/(.*)$ $1",
        "RedirectMatch 302 ^/go/(.*)$ $1.html",
        "Redirect 302 /a/ /\\site",
        "RedirectMatch 302 ^/a/(.*)$ /\\site$1",
        "RedirectMatch 302 ^/a/(.*)$ https:\\\\site$1",
        "RedirectMatch 302 ^/a/(.*)$ https:/site$1",
        "RedirectMatch 302 ^/a/(.*)$ https:site$1",
        "Redirect 302 /a //cdn.example/b",
        "Redirect 302 /a relative/path",
    ] {
        let h = Htaccess::parse(line).unwrap();
        assert!(!h.has_alias_redirects(), "{line}");
    }
    let h = Htaccess::parse(
        "RedirectMatch 302 ^/u(.*)$ https://user$1@site.example/\n\
         RedirectMatch 302 ^/p(.*)$ https://user:1234$1@site.example/\n",
    )
    .unwrap();
    for path in ["/u/x", "/u", "/p/x"] {
        assert_eq!(h.alias_redirect(path, "GET", plain), None, "{path}");
    }
}
