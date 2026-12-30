use super::*;

fn response_with_content_type() -> Response {
    let mut resp = Response::new(Body::Empty);
    *resp.status_mut() = StatusCode::OK;
    resp.headers_mut().insert(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static("text/plain"),
    );
    resp
}

#[test]
fn existing_expires_suppresses_the_entire_generated_pair() {
    let rules = hj_compress::ExpiresRules::from_pairs([("text/plain", "A604800")]);
    let mut resp = response_with_content_type();
    resp.headers_mut().insert(
        http::header::EXPIRES,
        http::HeaderValue::from_static("Thu, 01 Jan 1970 00:00:01 GMT"),
    );

    apply_expires(&rules, 1_700_000_000, &mut resp);

    assert_eq!(
        resp.headers().get(http::header::EXPIRES).unwrap(),
        "Thu, 01 Jan 1970 00:00:01 GMT"
    );
    assert!(
        !resp.headers().contains_key(http::header::CACHE_CONTROL),
        "an existing Expires header must suppress Cache-Control generation too"
    );
}

#[test]
fn authenticated_expiry_preserves_explicit_application_policies() {
    let rules = hj_compress::ExpiresRules::from_pairs([("text/plain", "A604800")]);
    for policy in ["private, max-age=60", "no-store", "public, max-age=60"] {
        let mut resp = response_with_content_type();
        resp.extensions_mut().insert(AuthSensitiveResponse);
        resp.headers_mut()
            .insert(http::header::CACHE_CONTROL, policy.parse().unwrap());
        apply_expires(&rules, 1_700_000_000, &mut resp);
        assert_eq!(resp.headers()[http::header::CACHE_CONTROL], policy);
        assert!(!resp.headers().contains_key(http::header::EXPIRES));
    }
    let mut resp = response_with_content_type();
    resp.extensions_mut().insert(AuthSensitiveResponse);
    resp.headers_mut().insert(
        http::header::EXPIRES,
        "Thu, 01 Jan 1970 00:00:01 GMT".parse().unwrap(),
    );
    apply_expires(&rules, 1_700_000_000, &mut resp);
    assert!(!resp.headers().contains_key(http::header::CACHE_CONTROL));
    assert_eq!(
        resp.headers()[http::header::EXPIRES],
        "Thu, 01 Jan 1970 00:00:01 GMT"
    );
}

#[test]
fn huge_accepted_rules_render_a_bounded_coherent_header_pair() {
    let now = 1_700_000_000;
    for value in [
        "A9223372036854775807",
        "A315360000000",
        "access plus 315360000000 seconds",
    ] {
        let rules = hj_compress::ExpiresRules::from_pairs([("text/plain", value)]);
        let mut resp = response_with_content_type();

        apply_expires(&rules, now, &mut resp);

        assert_eq!(
            resp.headers().get(http::header::EXPIRES).unwrap(),
            "Fri, 31 Dec 9999 23:59:59 GMT",
            "rule {value} must remain within IMF-fixdate's supported range"
        );
        assert_eq!(
            resp.headers().get(http::header::CACHE_CONTROL).unwrap(),
            "public, max-age=251702300799",
            "Cache-Control must describe the same clamped instant for {value}"
        );
    }
}

/// Regression (#943): a 304 gets the same generated pair its 200 would.
#[test]
fn not_modified_gets_the_generated_pair() {
    let rules = hj_compress::ExpiresRules::from_pairs([("text/plain", "A604800")]);
    let mut ok = response_with_content_type();
    apply_expires(&rules, 1_700_000_000, &mut ok);
    let mut not_modified = response_with_content_type();
    *not_modified.status_mut() = StatusCode::NOT_MODIFIED;
    apply_expires(&rules, 1_700_000_000, &mut not_modified);
    for name in [http::header::CACHE_CONTROL, http::header::EXPIRES] {
        assert_eq!(not_modified.headers().get(&name), ok.headers().get(&name));
        assert!(ok.headers().contains_key(&name));
    }
}

#[test]
fn last_modified_only_changes_modification_relative_expiry() {
    for status in [
        StatusCode::OK,
        StatusCode::PARTIAL_CONTENT,
        StatusCode::NOT_MODIFIED,
    ] {
        for (date, modified_age) in [
            (Some("Thu, 01 Jan 1970 00:00:01 GMT"), 51),
            (Some("invalid"), 60),
            (None, 60),
        ] {
            for (base, age) in [
                (ExpiresBase::Access, 60),
                (ExpiresBase::Modify, modified_age),
            ] {
                let mut resp = response_with_content_type();
                *resp.status_mut() = status;
                if let Some(value) = date {
                    resp.headers_mut()
                        .insert(http::header::LAST_MODIFIED, HeaderValue::from_static(value));
                }
                let rule = hj_compress::ExpiresRule { base, age_secs: 60 };
                apply_selected_expires(Some(rule), 10, &mut resp);
                assert_eq!(
                    resp.headers()[http::header::CACHE_CONTROL],
                    format!("public, max-age={age}")
                );
                assert_eq!(
                    resp.headers()[http::header::EXPIRES],
                    httpdate::fmt_http_date(
                        std::time::UNIX_EPOCH + std::time::Duration::from_secs(10 + age)
                    )
                );
            }
        }
    }
}
