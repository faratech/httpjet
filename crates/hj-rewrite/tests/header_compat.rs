//! Executable inventory for the current `Header`/`RequestHeader` compatibility
//! boundary. These tests deliberately pin gaps; changing an assertion requires
//! updating `docs/header-directive-compatibility.md` in the same review.

use hj_rewrite::{HeaderOp, Htaccess, PreparedResponseOp, for_each_response_header};

const SUPPORTED: &str = include_str!("fixtures/header_compat/supported.htaccess");
const IGNORED: &str = include_str!("fixtures/header_compat/ignored-actions.htaccess");
const SEMANTIC_GAPS: &str = include_str!("fixtures/header_compat/semantic-gaps.htaccess");

#[test]
fn implemented_response_actions_are_emitted_in_source_order() {
    let ht = Htaccess::parse(SUPPORTED).unwrap();
    let env = vec![("FEATURE".to_string(), "enabled".to_string())];
    assert_eq!(
        ht.response_headers("/index.html", 200, &env),
        vec![
            HeaderOp::Set {
                name: "X-Set".into(),
                value: "replacement".into(),
            },
            HeaderOp::Add {
                name: "Set-Cookie".into(),
                value: "a=1".into(),
            },
            HeaderOp::Append {
                name: "Vary".into(),
                value: "Accept-Encoding".into(),
            },
            HeaderOp::Merge {
                name: "Cache-Control".into(),
                value: "no-store".into(),
            },
            HeaderOp::Unset {
                name: "X-Remove".into(),
            },
            HeaderOp::Set {
                name: "X-Always".into(),
                value: "present".into(),
            },
            HeaderOp::Set {
                name: "X-Env".into(),
                value: "enabled".into(),
            },
        ]
    );
}

#[test]
fn onsuccess_is_status_gated_while_always_survives_an_error() {
    let ht = Htaccess::parse(SUPPORTED).unwrap();
    assert_eq!(
        ht.response_headers("/index.html", 500, &[]),
        vec![HeaderOp::Set {
            name: "X-Always".into(),
            value: "present".into(),
        }]
    );
}

#[test]
fn supported_actions_are_emitted_among_unimplemented_actions() {
    let ht = Htaccess::parse(IGNORED).unwrap();
    assert!(ht.has_resp_op);
    assert!(ht.has_request_headers());
    let operations = ht.response_headers("/index.html", 200, &[]);
    assert_eq!(operations.len(), 3);
    assert_eq!(
        operations[0],
        HeaderOp::SetIfEmpty {
            name: "X-Default".into(),
            value: "fallback".into()
        }
    );
    assert!(matches!(
        &operations[1],
        HeaderOp::RegexEdit { all: false, .. }
    ));
    assert!(matches!(
        &operations[2],
        HeaderOp::RegexEdit { all: true, .. }
    ));
}

#[test]
fn parsed_semantic_gaps_remain_explicit() {
    let ht = Htaccess::parse(SEMANTIC_GAPS).unwrap();

    let success = ht.response_headers("/index.html", 200, &[]);
    assert!(success.contains(&HeaderOp::Merge {
        name: "X-List".into(),
        value: "no-cache".into(),
    }));
    let mut echoed = false;
    for_each_response_header([&ht], "/index.html", None, "/index.html", 200, &[], |op| {
        if let PreparedResponseOp::Echo(pattern) = op {
            echoed = pattern.matches("x-request-test");
        }
    });
    assert!(echoed);
    assert!(!ht.page_cache_keyed());
    assert!(success.contains(&HeaderOp::Set {
        name: "X-Early".into(),
        value: "late-only".into(),
    }));
    assert!(success.contains(&HeaderOp::Set {
        name: "X-Colon".into(),
        value: "value".into(),
    }));
}

#[test]
fn unsupported_header_guards_reject_the_access_file() {
    for guard in [
        "%{HTTP_COOKIE} == ''",
        "%{REQUEST_STATUS} == 0200",
        "",
        "%{REQUEST_URI} =~ m#^/# && %{HTTP_COOKIE} == ''",
        "%{REQUEST_URI} =~ m#^/# || %{HTTP_COOKIE} == ''",
        "(%{HTTP_COOKIE} == '')",
    ] {
        let text = format!("Header set X-LiteSpeed-Cache-Control public \"expr={guard}\"\n");
        assert!(Htaccess::parse(&text).is_err(), "{guard}");
    }
}

#[test]
fn supported_header_guards_preserve_conjunctions_and_regex_operators() {
    let ht = Htaccess::parse(r##"Header set Cache-Control public "expr=%{REQUEST_URI} =~ m#^/public/# && %{REQUEST_URI} !~ m#private#""##).unwrap();
    assert_eq!(ht.response_headers("/public/file", 200, &[]).len(), 1);
    assert!(ht.response_headers("/public/private", 200, &[]).is_empty());
    assert!(ht.response_headers("/other", 200, &[]).is_empty());
}

#[test]
fn unsupported_enclosing_expression_cannot_mutate_headers() {
    assert!(
        Htaccess::parse("<If \"%{HTTP_COOKIE} == ''\">\nHeader set Cache-Control public\n</If>\n")
            .is_err()
    );
    assert!(Htaccess::parse("Header set Cache-Control public env=A env=B").is_err());
}

#[test]
fn either_quote_style_and_malformed_guards_fail_closed() {
    for text in [
        "Header set X-Review guarded 'expr=%{REQUEST_STATUS} == nonsense'",
        "Header set X-Review guarded \"expr=%{REQUEST_STATUS} == 200",
        "Header set X-Review guarded 'expr=%{REQUEST_URI} =~ m#^/# && %{HTTP_COOKIE} == 1'",
        "Header set X-Review guarded Expr=%{REQUEST_STATUS}",
    ] {
        assert!(Htaccess::parse(text).is_err(), "{text}");
    }
    let ht = Htaccess::parse("Header set X-Review guarded 'expr=%{REQUEST_URI} =~ m#^/public/#'")
        .unwrap();
    assert_eq!(ht.response_headers("/public/file", 200, &[]).len(), 1);
    assert!(ht.response_headers("/other", 200, &[]).is_empty());
}

#[test]
fn unsupported_header_diagnostics_include_logical_source_lines() {
    let findings = Htaccess::header_compatibility_diagnostics(
        "# ignored\nHeader unknown X-Request\nHeader echo ^x-request-\nRequestHeader note X-Backend backend\nHeader note X-Backend backend\n",
    );
    assert_eq!(findings.len(), 2);
    assert_eq!(findings[0].line, 2);
    assert_eq!(findings[0].directive, "Header");
    assert_eq!(findings[1].line, 4);
    assert_eq!(findings[1].directive, "RequestHeader");
    assert_eq!(findings[1].action, "note");
}

#[test]
fn request_header_mutations_preserve_order_scopes_and_atomicity() {
    let ht = Htaccess::parse("RequestHeader set X-Test original\nRequestHeader append X-Test second\n<Files secret.txt>\nRequestHeader unset Authorization\nRequestHeader edit* X-Test original replaced\n</Files>\n").unwrap();
    let mut headers = http::HeaderMap::new();
    headers.insert(
        http::header::AUTHORIZATION,
        "Bearer client".parse().unwrap(),
    );
    let sensitive = hj_rewrite::apply_request_headers(
        std::iter::once(&ht),
        "/secret.txt",
        None,
        "/secret.txt",
        &[],
        &mut headers,
        16380,
    )
    .unwrap();
    assert!(sensitive);
    assert!(!headers.contains_key(http::header::AUTHORIZATION));
    assert_eq!(headers["x-test"], "replaced, second");
    assert!(!ht.memo.eligible);
    assert!(!ht.page_cache_keyed());
    let original = headers.clone();
    assert!(
        hj_rewrite::apply_request_headers(
            std::iter::once(&ht),
            "/secret.txt",
            None,
            "/secret.txt",
            &[],
            &mut headers,
            1
        )
        .is_err()
    );
    assert_eq!(headers, original);
}

#[test]
fn request_header_rejects_transport_owned_fields() {
    for name in [
        "Host",
        "Content-Length",
        "Transfer-Encoding",
        "Connection",
        "X-Forwarded-For",
        "CF-Connecting-IP",
        "Accept-Encoding",
        "Sec-WebSocket-Key",
        ":authority",
    ] {
        let source = format!("RequestHeader set {name} override\n");
        assert!(Htaccess::parse(&source).is_err(), "{name}");
        assert_eq!(Htaccess::header_compatibility_diagnostics(&source).len(), 1);
    }
}

#[test]
fn unsupported_apache_formatters_are_visible_to_strict_migration_checks() {
    for value in [
        "%i",
        "%b",
        "%{SSL_UNAVAILABLE}s",
        "%{User-Agent}i",
        "expr=%{unsupported:unmodelled}",
    ] {
        let source = format!("Header set X-Diagnostic \"{value}\"\n");
        let findings = Htaccess::header_compatibility_diagnostics(&source);
        assert_eq!(findings.len(), 1, "{value}");
        assert_eq!(findings[0].line, 1);
    }
    for value in [
        "%D",
        "%t",
        "%l",
        "%{SSL_PROTOCOL}s",
        "%%i",
        "expr=literal",
        "expr=%{md5:foo}",
        "%{FOO}e",
    ] {
        let source = format!("Header set X-Supported \"{value}\"\n");
        assert!(
            Htaccess::header_compatibility_diagnostics(&source).is_empty(),
            "{value}"
        );
    }
}

#[test]
fn strict_header_diagnostics_distinguish_early_values_from_processing_options() {
    assert!(
        Htaccess::header_compatibility_diagnostics(
            "Header set X-Word early\nHeader edit X-Word early replacement\n"
        )
        .is_empty()
    );
    for line in [
        "Header set X-Word value early",
        "RequestHeader unset X-Word early",
        "Header edit X-Word pattern replacement early",
        "Header set X-Missing",
    ] {
        assert_eq!(
            Htaccess::header_compatibility_diagnostics(line).len(),
            1,
            "{line}"
        );
    }
}

#[test]
fn contextual_request_templates_read_the_preceding_mutations() {
    let ht = Htaccess::parse(
        "RequestHeader set X-Value MiXeD\n\
         RequestHeader set X-Result \"expr=%{tolower:%{req:X-Value}}:%{REQUEST_URI}\"\n\
         RequestHeader set X-Clock \"%t,%D,%%\"\n",
    )
    .unwrap();
    let mut headers = http::HeaderMap::new();
    let mut context = hj_rewrite::HeaderValueContext::new(&[], "/sample");
    context.request_time =
        Some(std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1));
    hj_rewrite::apply_request_headers_with_context(
        [&ht],
        "/sample",
        None,
        "/sample",
        &[],
        &mut headers,
        8192,
        Some(&context),
    )
    .unwrap();
    assert_eq!(headers["x-result"], "mixed:/sample");
    let clock = headers["x-clock"].to_str().unwrap();
    assert!(
        clock.starts_with("t=1000000,D=") && clock.ends_with(",%"),
        "{clock}"
    );
}

#[test]
fn status_header_guard_uses_the_exact_status_inside_a_memoized_scope() {
    let ht = Htaccess::parse(
        r#"
Header always set X-Exact matched "expr=%{REQUEST_URI} =~ m#^/file# && %{REQUEST_STATUS} == 201"
Header always set X-Other matched "expr=%{REQUEST_STATUS} -ne 201"
"#,
    )
    .unwrap();
    for (status, expected) in [
        (200, "X-Other"),
        (201, "X-Exact"),
        (202, "X-Other"),
        (201, "X-Exact"),
    ] {
        let ops = ht.response_headers("/file", status, &[]);
        assert_eq!(ops.len(), 1);
        assert_eq!(ops[0].name(), expected);
    }
    assert!(
        Htaccess::parse(r#"RequestHeader set X-Invalid value "expr=%{REQUEST_STATUS} == 200""#)
            .is_err()
    );
}

#[test]
fn request_header_presence_guards_observe_prior_edits() {
    let ht = Htaccess::parse(
        r#"
RequestHeader set X-Realm enabled "expr=-z %{req:X-Realm} && %{REQUEST_URI} =~ m#^/#"
RequestHeader set X-Outcome matched "expr=-n %{req:X-Realm}"
RequestHeader set X-Wrong unexpected "expr=-z %{req:X-Realm}"
"#,
    )
    .unwrap();
    let mut request = http::HeaderMap::new();
    hj_rewrite::apply_request_headers([&ht], "/", None, "/", &[], &mut request, 2048).unwrap();
    assert_eq!(request["x-outcome"], "matched");
    assert!(!request.contains_key("x-wrong"));
    assert!(!ht.page_cache_keyed());
}
