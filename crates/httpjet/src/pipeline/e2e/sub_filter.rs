use super::*;

#[async_trait::async_trait]
impl hj_core::ResponseTransform for ExtensionHeader {
    async fn transform(&self, _ctx: &hj_core::ReqCtx, response: &mut Response) {
        response
            .headers_mut()
            .insert("x-compile-extension", http::HeaderValue::from_static("ran"));
    }
}

// ─── (Tier 2) sub_filter: literal response-body substitution ───

fn sub_filter_context(uri: &str, rules: &[(&str, &str)], once: bool) -> Context {
    Context {
        kind: ContextKind::Static,
        uri: uri.into(),
        location: None,
        handler: None,
        enabled: true,
        allow_browse: true,
        extra_headers: Vec::new(),
        inherit_extra_headers: true,
        add_default_charset: None,
        charset: None,
        cache_policy: None,
        bandwidth_limit: 0,
        max_body_override: None,
        timeout_override: None,
        sub_filter: Some(Box::new(hj_core::config::SubFilterConfig {
            rules: rules
                .iter()
                .map(|(s, r)| (s.to_string(), r.to_string()))
                .collect(),
            once,
            ..hj_core::config::SubFilterConfig::default()
        })),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sub_filter_rewrites_matching_type_and_recomputes_headers() {
    let doc_root = temp_root("subfilter");
    std::fs::write(
        doc_root.join("page.html"),
        b"<html>hello world hello</html>",
    )
    .unwrap();
    std::fs::write(doc_root.join("data.txt"), b"hello world").unwrap();
    let state = build_state_with(
        doc_root,
        vec![sub_filter_context("/", &[("hello", "goodbye")], false)],
        Vec::new(),
    );

    let resp = run(&state, get(CANON_HOST, "/page.html", None)).await;
    assert_eq!(resp.status(), 200);
    assert_eq!(
        body_bytes(resp.into_body()),
        "<html>goodbye world goodbye</html>"
    );
    let resp = run(&state, get(CANON_HOST, "/page.html", None)).await;
    assert!(
        resp.headers().get(header::ETAG).is_none(),
        "the entity changed: ETag must drop"
    );
    assert!(
        resp.headers().get(header::LAST_MODIFIED).is_none(),
        "Last-Modified defaults off (nginx sub_filter_last_modified)"
    );
    assert_eq!(resp.headers()[header::CONTENT_LENGTH], "34");

    let conditional = run(&state, get(CANON_HOST, "/page.html", Some("*"))).await;
    assert_eq!(conditional.status(), 304);
    assert!(!conditional.headers().contains_key(header::ETAG));
    assert!(!conditional.headers().contains_key(header::LAST_MODIFIED));
    assert!(!conditional.headers().contains_key(header::ACCEPT_RANGES));

    // Non-matching Content-Type is untouched.
    let resp = run(&state, get(CANON_HOST, "/data.txt", None)).await;
    assert_eq!(body_bytes(resp.into_body()), "hello world");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sub_filter_once_replaces_first_occurrence_only() {
    let doc_root = temp_root("subfilter-once");
    std::fs::write(doc_root.join("page.html"), b"<html>aaa and aaa</html>").unwrap();
    let state = build_state_with(
        doc_root,
        vec![sub_filter_context("/", &[("aaa", "bbb")], true)],
        Vec::new(),
    );
    let resp = run(&state, get(CANON_HOST, "/page.html", None)).await;
    assert_eq!(body_bytes(resp.into_body()), "<html>bbb and aaa</html>");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sub_filter_paths_memoize_final_bytes_without_double_substitution() {
    // The memo stores the final response and replays it without transforms. A
    // non-idempotent replacement proves a hit cannot apply the filter twice.
    let doc_root = temp_root("subfilter-memo");
    std::fs::create_dir_all(doc_root.join("sub")).unwrap();
    std::fs::write(doc_root.join("sub/index.html"), b"a b a").unwrap();
    let state = build_state_inner(
        doc_root,
        vec![sub_filter_context("/sub", &[("a", "ab")], false)],
        Vec::new(),
        true, // htaccess-loading vhost: the memo path is live
        None,
        None,
        |_| {},
    );

    let stores = || {
        state
            .metrics
            .fast_memo_stores
            .load(std::sync::atomic::Ordering::Relaxed)
    };
    let hits = || {
        state
            .metrics
            .fast_memo_hits
            .load(std::sync::atomic::Ordering::Relaxed)
    };
    let stores_before = stores();
    let hits_before = hits();
    let first = fast_serve_get(&state, "/sub/").await;
    let first = first.expect("first serve");
    assert_eq!(body_bytes(first.into_body()), "ab b ab");
    assert!(
        stores() > stores_before,
        "filtered response was not memoized"
    );
    let second = fast_serve_get(&state, "/sub/").await;
    let second = second.expect("second serve");
    assert_eq!(
        body_bytes(second.into_body()),
        "ab b ab",
        "memo hit must replay final bytes without filtering twice"
    );
    assert!(hits() > hits_before, "second serve did not hit fast memo");
}

#[test]
fn apply_sub_filter_rules_are_ordered_and_literal() {
    use super::apply_sub_filter;
    let plan = |rules: &[(&str, &str)], once: bool| hj_core::config::SubFilterConfig {
        rules: rules
            .iter()
            .map(|(s, r)| (s.to_string(), r.to_string()))
            .collect(),
        once,
        ..hj_core::config::SubFilterConfig::default()
    };
    // Rules apply in order; each sees the PREVIOUS rule's output.
    let out = apply_sub_filter(
        &plan(&[("aaa", "aba"), ("aba", "XYZ")], false),
        "aaa".into(),
    )
    .unwrap();
    assert_eq!(&out[..], b"XYZ");

    // once replaces only the first occurrence.
    let out = apply_sub_filter(&plan(&[("a", "b")], true), "aa".into()).unwrap();
    assert_eq!(&out[..], b"ba");

    // An empty search string would insert everywhere — skipped by design.
    let out = apply_sub_filter(&plan(&[("", "x")], false), "ab".into()).unwrap();
    assert_eq!(&out[..], b"ab");

    // Matches never overlap.
    let out = apply_sub_filter(&plan(&[("aa", "b")], false), "aaaaa".into()).unwrap();
    assert_eq!(&out[..], b"bba");

    // A non-idempotent shape proves memo hits must replay finalized bytes without
    // rerunning transforms: a replacement containing its search grows if reapplied.
    let plan = plan(&[("a", "ab")], false);
    let once = apply_sub_filter(&plan, "a".into()).unwrap();
    let twice = apply_sub_filter(&plan, once.clone()).unwrap();
    assert_ne!(&once[..], &twice[..]);
}

/// Regression (#1141): every rule's output is sized before it is built, so an
/// expanding rule (or rules compounding) past `max_body` yields `None` and the
/// entity is served unfiltered instead of growing without bound.
#[test]
fn apply_sub_filter_refuses_output_past_the_cap() {
    use super::apply_sub_filter;
    let plan = |rules: &[(&str, &str)], max_body: u64| hj_core::config::SubFilterConfig {
        rules: rules
            .iter()
            .map(|(s, r)| (s.to_string(), r.to_string()))
            .collect(),
        max_body,
        ..hj_core::config::SubFilterConfig::default()
    };
    let expand = plan(&[("a", "aaaa")], 16);
    assert_eq!(
        &apply_sub_filter(&expand, "aaaa".into()).unwrap()[..],
        b"aaaaaaaaaaaaaaaa"
    );
    assert!(apply_sub_filter(&expand, "aaaaa".into()).is_none());
    // Each rule fits on its own; together they would pass the cap.
    let compound = plan(&[("a", "aa"), ("a", "aa")], 10);
    assert!(apply_sub_filter(&compound, "aaa".into()).is_none());
    assert_eq!(
        &apply_sub_filter(&compound, "aa".into()).unwrap()[..],
        b"aaaaaaaa"
    );
    // A shrinking rule is never refused.
    let shrink = plan(&[("aaaa", "")], 4);
    assert_eq!(
        &apply_sub_filter(&shrink, "aaaab".into()).unwrap()[..],
        b"b"
    );
}

/// Regression (#1141): a Full body over `max_body`, or one whose filtered output
/// would pass it, is served unfiltered with its headers untouched.
#[tokio::test]
async fn sub_filter_full_body_past_the_cap_is_served_raw() {
    use hj_core::ResponseTransform;
    for (body, max_body, expect) in [
        (&b"SEND"[..], 8, &b"RECEIVED"[..]),
        (&b"SEND SEND"[..], 8, &b"SEND SEND"[..]),
        (&b"SEND"[..], 7, &b"SEND"[..]),
        (&b"xxxxxxxxxxSEND"[..], 8, &b"xxxxxxxxxxSEND"[..]),
    ] {
        let mut resp = http::Response::builder()
            .status(200)
            .header(header::CONTENT_TYPE, "text/html")
            .header(header::CONTENT_LENGTH, body.len().to_string())
            .header(header::ETAG, "\"e\"")
            .body(hj_core::Body::Full(bytes::Bytes::copy_from_slice(body)))
            .unwrap();
        resp.extensions_mut().insert(html_plan(max_body));
        crate::pipeline::SubFilterTransform
            .transform(&ctx_for_transform(), &mut resp)
            .await;
        let filtered = expect != body;
        assert_eq!(
            resp.headers().contains_key(header::ETAG),
            !filtered,
            "{body:?}"
        );
        assert_eq!(
            resp.headers()[header::CONTENT_LENGTH],
            expect.len().to_string()
        );
        assert_eq!(
            frames_of(resp.into_body()),
            expect,
            "{body:?} cap {max_body}"
        );
    }
}

/// Regression (#1141): a stream buffered within the cap whose filtered output
/// would pass it replays unfiltered.
#[tokio::test]
async fn sub_filter_stream_expanding_past_the_cap_is_served_raw() {
    use hj_core::ResponseTransform;
    use http_body_util::BodyExt;
    let mut resp = stream_response(hj_core::StreamBody::boxed(
        http_body_util::Full::new(bytes::Bytes::from_static(b"SEND SEND"))
            .map_err(|e: std::convert::Infallible| match e {})
            .boxed(),
    ));
    resp.extensions_mut().insert(html_plan(12));
    crate::pipeline::SubFilterTransform
        .transform(&ctx_for_transform(), &mut resp)
        .await;
    assert_eq!(frames_of(resp.into_body()), b"SEND SEND");
}

fn stream_response(body: hj_core::StreamBody) -> Response {
    http::Response::builder()
        .status(200)
        .header(header::CONTENT_TYPE, "text/html")
        .body(hj_core::Body::Stream(body))
        .unwrap()
}

fn html_plan(max_body: u64) -> super::SubFilterPlan {
    super::SubFilterPlan(Arc::new(hj_core::config::SubFilterConfig {
        rules: vec![("SEND".to_string(), "RECEIVED".to_string())],
        max_body,
        ..hj_core::config::SubFilterConfig::default()
    }))
}

fn frames_of(body: Body) -> Vec<u8> {
    match body {
        Body::Full(b) => b.to_vec(),
        Body::Stream(mut s) => {
            use http_body_util::BodyExt;
            let mut out = Vec::new();
            futures_executor_block(async {
                while let Some(frame) = s.frame().await {
                    out.extend_from_slice(
                        frame.expect("frame").into_data().expect("data").as_ref(),
                    );
                }
            });
            out
        }
        _other => panic!("unexpected body variant"),
    }
}

// The pipeline is tokio-native; block inline so the unit test stays sync.
fn futures_executor_block<F: std::future::Future<Output = ()>>(fut: F) {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(fut);
}

#[tokio::test]
async fn sub_filter_stream_within_cap_is_buffered_and_filtered() {
    use http_body_util::BodyExt;
    let mut resp = stream_response(hj_core::StreamBody::boxed(
        http_body_util::Full::new(bytes::Bytes::from_static(b"<p>SEND a</p>SEND"))
            .map_err(|e: std::convert::Infallible| match e {})
            .boxed(),
    ));
    resp.extensions_mut().insert(html_plan(1024));
    let ctx = ctx_for_transform();
    use hj_core::ResponseTransform;
    crate::pipeline::SubFilterTransform
        .transform(&ctx, &mut resp)
        .await;
    assert_eq!(resp.status(), 200);
    assert_eq!(frames_of(resp.into_body()), b"<p>RECEIVED a</p>RECEIVED");
}

#[tokio::test]
async fn sub_filter_stream_over_cap_passes_through_raw_untouched() {
    use http_body_util::BodyExt;
    // Two frames totaling > the 8-byte cap; the SEARCH token appears in the
    // buffered prefix — the response must still pass through UNFILTERED.
    let frames = vec![
        bytes::Bytes::from_static(b"SEND a"),
        bytes::Bytes::from_static(b"SEND b"),
    ];
    let mut resp = stream_response(hj_core::StreamBody::boxed(
        VecBody {
            frames: frames.clone().into(),
        }
        .boxed(),
    ));
    resp.extensions_mut().insert(html_plan(8));
    let ctx = ctx_for_transform();
    use hj_core::ResponseTransform;
    crate::pipeline::SubFilterTransform
        .transform(&ctx, &mut resp)
        .await;

    let body = match resp.into_body() {
        Body::Stream(s) => s,
        _ => panic!("over-cap stream must stay a stream"),
    };
    let mut got = Vec::new();
    let mut s = body;
    while let Some(frame) = s.frame().await {
        got.extend_from_slice(frame.expect("frame").into_data().expect("data").as_ref());
    }
    assert_eq!(
        got, b"SEND aSEND b",
        "raw passthrough: prefix + remainder, unfiltered"
    );
}

#[test]
fn sub_filter_no_extension_is_a_no_op() {
    // The transform must leave responses WITHOUT a plan untouched (every serve
    // path runs it; only stamped responses may change).
    let mut resp = http::Response::builder()
        .status(200)
        .header(header::CONTENT_TYPE, "text/html")
        .body(Body::Full(bytes::Bytes::from_static(b"SEND")))
        .unwrap();
    let ctx = ctx_for_transform();
    use hj_core::ResponseTransform;
    futures_executor_block(async {
        crate::pipeline::SubFilterTransform
            .transform(&ctx, &mut resp)
            .await;
    });
    assert_eq!(frames_of(resp.into_body()), b"SEND");
}

#[tokio::test]
async fn sub_filter_stream_error_preserves_raw_prefix_and_error() {
    use hj_core::ResponseTransform;
    use http_body_util::BodyExt;

    let scripted = ScriptedBody {
        frames: vec![
            Ok(http_body::Frame::data(bytes::Bytes::from_static(
                b"prefix ",
            ))),
            Ok(http_body::Frame::data(bytes::Bytes::from_static(b"SEND"))),
            Err(Box::new(std::io::Error::other("scripted stream failure")) as hj_core::BoxError),
        ]
        .into(),
    };
    let mut resp = stream_response(scripted.boxed());
    resp.extensions_mut().insert(html_plan(1024));
    crate::pipeline::SubFilterTransform
        .transform(&ctx_for_transform(), &mut resp)
        .await;

    let Body::Stream(mut body) = resp.into_body() else {
        panic!("a failed source stream must remain a stream");
    };
    let prefix = body
        .frame()
        .await
        .expect("prefix frame")
        .expect("prefix remains successful")
        .into_data()
        .expect("prefix data");
    assert_eq!(prefix, "prefix SEND", "partial data stays unfiltered");
    let err = body
        .frame()
        .await
        .expect("error frame")
        .expect_err("the original stream failure must reach the transport");
    assert_eq!(err.to_string(), "scripted stream failure");
}

#[tokio::test]
async fn sub_filter_stream_preserves_trailers_after_filtering() {
    use hj_core::ResponseTransform;
    use http_body_util::BodyExt;

    let mut trailers = http::HeaderMap::new();
    trailers.insert(
        http::HeaderName::from_static("x-body-checksum"),
        http::HeaderValue::from_static("present"),
    );
    let scripted = ScriptedBody {
        frames: vec![
            Ok(http_body::Frame::data(bytes::Bytes::from_static(b"SEND"))),
            Ok(http_body::Frame::trailers(trailers)),
        ]
        .into(),
    };
    let mut resp = stream_response(scripted.boxed());
    resp.extensions_mut().insert(html_plan(1024));
    crate::pipeline::SubFilterTransform
        .transform(&ctx_for_transform(), &mut resp)
        .await;

    assert!(
        resp.headers().get(header::CONTENT_LENGTH).is_none(),
        "HTTP/1 trailers require streamed framing"
    );
    let Body::Stream(mut body) = resp.into_body() else {
        panic!("trailers require the filtered response to remain a stream");
    };
    let data = body
        .frame()
        .await
        .expect("data frame")
        .expect("successful data")
        .into_data()
        .expect("filtered data");
    assert_eq!(data, "RECEIVED");
    let trailers = body
        .frame()
        .await
        .expect("trailer frame")
        .expect("successful trailers")
        .into_trailers()
        .expect("trailers preserved");
    assert_eq!(trailers["x-body-checksum"], "present");
}

#[tokio::test]
async fn sub_filter_file_uses_selected_pinned_or_cached_bytes() {
    use hj_core::ResponseTransform;

    fn file_response(file: hj_core::FileBody) -> Response {
        http::Response::builder()
            .status(200)
            .header(header::CONTENT_TYPE, "text/html")
            .body(Body::File(file))
            .unwrap()
    }

    let root = temp_root("subfilter-file-version");
    let selected = root.join("page.html");
    let archived = root.join("selected-version.html");
    std::fs::write(&selected, b"PINNED SEND").unwrap();
    let pinned = std::fs::File::open(&selected).unwrap();
    std::fs::rename(&selected, &archived).unwrap();
    std::fs::write(&selected, b"REPLACEMENT SEND").unwrap();

    let mut pinned_resp = file_response(hj_core::FileBody {
        path: selected.clone(),
        file: Some(pinned),
        len: 11,
        range: None,
        cached: None,
    });
    pinned_resp.extensions_mut().insert(html_plan(1024));
    crate::pipeline::SubFilterTransform
        .transform(&ctx_for_transform(), &mut pinned_resp)
        .await;
    assert_eq!(frames_of(pinned_resp.into_body()), b"PINNED RECEIVED");

    std::fs::write(&selected, b"DISK SEND").unwrap();
    let mut cached_resp = file_response(hj_core::FileBody {
        path: selected,
        file: None,
        len: 11,
        range: None,
        cached: Some(bytes::Bytes::from_static(b"CACHED SEND")),
    });
    cached_resp.extensions_mut().insert(html_plan(1024));
    crate::pipeline::SubFilterTransform
        .transform(&ctx_for_transform(), &mut cached_resp)
        .await;
    assert_eq!(frames_of(cached_resp.into_body()), b"CACHED RECEIVED");

    std::fs::remove_dir_all(root).ok();
}

#[test]
fn apply_sub_filter_preserves_non_utf8_bytes() {
    use super::apply_sub_filter;

    let plan = hj_core::config::SubFilterConfig {
        rules: vec![("SEND".to_string(), "RECEIVED".to_string())],
        ..hj_core::config::SubFilterConfig::default()
    };
    let out = apply_sub_filter(
        &plan,
        bytes::Bytes::from_static(b"\xff prefix SEND suffix \xfe"),
    )
    .unwrap();
    assert_eq!(&out[..], b"\xff prefix RECEIVED suffix \xfe");

    let untouched = bytes::Bytes::from_static(b"\xff no match \xfe");
    assert_eq!(apply_sub_filter(&plan, untouched.clone()), Some(untouched));
}

/// sub_filter and the context egress rate match the same decoded, dot-normalized path as
/// every other context matcher on the bridged pipeline.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sub_filter_and_bandwidth_match_the_normalized_request_path() {
    let root = temp_root("subfilter-normalized");
    std::fs::create_dir_all(root.join("sub")).unwrap();
    std::fs::write(root.join("sub/page.html"), b"<html>hello</html>").unwrap();
    let mut context = sub_filter_context("/sub", &[("hello", "goodbye")], false);
    context.bandwidth_limit = 1000;
    let state = build_state_with(root.clone(), vec![context], Vec::new());
    for path in [
        "/sub/page.html",
        "/%73ub/page.html",
        "/x/../sub/page.html",
        "//sub/page.html",
    ] {
        let resp = run(&state, get(CANON_HOST, path, None)).await;
        assert_eq!(
            resp.extensions()
                .get::<super::PerConnBandwidth>()
                .map(|b| b.0),
            Some(1000),
            "{path}"
        );
        assert_eq!(
            body_bytes(resp.into_body()).as_ref(),
            b"<html>goodbye</html>",
            "{path}"
        );
    }
    std::fs::remove_dir_all(root).ok();
}

/// HEAD on a sub_filter path advertises the filtered GET's length and no
/// validator the GET representation does not carry.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sub_filter_head_matches_get_framing() {
    let doc_root = temp_root("subfilter-head");
    std::fs::write(
        doc_root.join("page.html"),
        b"<html>hello world hello</html>",
    )
    .unwrap();
    let state = build_state_with(
        doc_root.clone(),
        vec![sub_filter_context("/", &[("hello", "goodbye")], false)],
        Vec::new(),
    );
    let g = run(&state, get(CANON_HOST, "/page.html", None)).await;
    let mut h = get(CANON_HOST, "/page.html", None);
    *h.method_mut() = http::Method::HEAD;
    let h = run(&state, h).await;
    assert_eq!(h.status(), 200);
    assert_eq!(
        g.headers().get(header::CONTENT_LENGTH),
        h.headers().get(header::CONTENT_LENGTH)
    );
    assert_eq!(g.headers()[header::CONTENT_LENGTH], "34");
    assert!(h.headers().get(header::ETAG).is_none());
    assert!(g.headers().get(header::ETAG).is_none());
    std::fs::remove_dir_all(doc_root).ok();
}

/// (#784) A Range on a sub_filter path is served as the full filtered 200:
/// the raw source bytes the filter replaces never leave as a 206, and the
/// filtered entity advertises no byte ranges.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sub_filter_range_serves_full_filtered_entity() {
    let doc_root = temp_root("subfilter-range");
    std::fs::write(
        doc_root.join("page.html"),
        b"<html>SECRET-TOKEN world</html>",
    )
    .unwrap();
    let state = build_state_with(
        doc_root.clone(),
        vec![sub_filter_context(
            "/",
            &[("SECRET-TOKEN", "redacted")],
            false,
        )],
        Vec::new(),
    );
    for headers in [
        &[("range", "bytes=6-17")][..],
        &[("range", "bytes=6-17"), ("if-range", "\"anything\"")][..],
        &[][..],
    ] {
        let resp = run(&state, get_with(CANON_HOST, "/page.html", headers)).await;
        assert_eq!(resp.status(), 200, "{headers:?}");
        assert!(resp.headers().get(header::CONTENT_RANGE).is_none());
        assert!(resp.headers().get(header::ACCEPT_RANGES).is_none());
        assert_eq!(
            body_bytes(resp.into_body()).as_ref(),
            b"<html>redacted world</html>"
        );
    }
    std::fs::remove_dir_all(doc_root).ok();
}

/// No request under a filtered context reaches its handler with `Range`, so no
/// response there may advertise byte ranges, whether its body was filtered or not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sub_filter_context_never_advertises_ranges_it_ignores() {
    let doc_root = temp_root("subfilter-no-ranges");
    std::fs::write(doc_root.join("clip.bin"), vec![7_u8; 4096]).unwrap();
    let state = build_state_with(
        doc_root.clone(),
        vec![sub_filter_context(
            "/",
            &[("SECRET-TOKEN", "redacted")],
            false,
        )],
        Vec::new(),
    );
    let resp = run(
        &state,
        get_with(CANON_HOST, "/clip.bin", &[("range", "bytes=0-1")]),
    )
    .await;
    assert_eq!(resp.status(), 200);
    assert!(resp.headers().get(header::ACCEPT_RANGES).is_none());
    assert_eq!(body_bytes(resp.into_body()).len(), 4096);
    std::fs::remove_dir_all(doc_root).ok();
}

/// Upstream that, like any real backend, compresses when the request allows it and
/// reports the `Accept-Encoding` values it was sent.
async fn spawn_compressing_upstream() -> (
    SocketAddr,
    Arc<std::sync::Mutex<Vec<String>>>,
    tokio::task::JoinHandle<()>,
) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let record = seen.clone();
    let task = tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut head = Vec::new();
            let mut buf = [0_u8; 1024];
            while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                let read = stream.read(&mut buf).await.unwrap();
                if read == 0 {
                    break;
                }
                head.extend_from_slice(&buf[..read]);
            }
            let head = String::from_utf8_lossy(&head).to_ascii_lowercase();
            let accept = head
                .lines()
                .find_map(|line| line.strip_prefix("accept-encoding:"))
                .map(|value| value.trim().to_string())
                .unwrap_or_default();
            let compress = accept.contains("gzip");
            record.lock().unwrap().push(accept);
            let body: &[u8] = if head.starts_with("head ") {
                b""
            } else if compress {
                b"\x1f\x8bopaque"
            } else {
                b"SECRET-TOKEN world"
            };
            let encoding = if compress {
                "Content-Encoding: gzip\r\n"
            } else {
                ""
            };
            let length = if compress { 8 } else { 18 };
            let reply = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n{encoding}Content-Length: {length}\r\n\
                 ETag: \"upstream\"\r\nConnection: close\r\n\r\n"
            );
            let _ = stream.write_all(reply.as_bytes()).await;
            let _ = stream.write_all(body).await;
        }
    });
    (address, seen, task)
}

fn sub_filter_proxy_state(tag: &str, address: SocketAddr) -> Arc<ServerState> {
    let mut context = sub_filter_context("/", &[("SECRET-TOKEN", "redacted")], false);
    context.kind = ContextKind::Proxy;
    context.handler = Some("test-upstream".into());
    build_state_inner(
        temp_root(tag),
        vec![context],
        Vec::new(),
        false,
        None,
        None,
        |server| register_upstream(server, address),
    )
}

/// The client chooses `Accept-Encoding`. Forwarded as sent, it made the upstream
/// answer with compressed bytes, which the filter passes through untouched.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sub_filter_asks_a_proxied_upstream_for_the_identity_entity() {
    let (address, seen, upstream) = spawn_compressing_upstream().await;
    let state = sub_filter_proxy_state("subfilter-proxy-identity", address);
    let resp = run(
        &state,
        get_with(CANON_HOST, "/page", &[("accept-encoding", "gzip")]),
    )
    .await;
    assert_eq!(resp.status(), 200);
    assert_eq!(seen.lock().unwrap().as_slice(), ["identity"]);
    assert!(resp.headers().get(header::CONTENT_ENCODING).is_none());
    assert_eq!(response_text(resp).await, "redacted world");
    upstream.abort();
}

/// A proxied HEAD has an empty stream for a body. Filtering "it" replaced the
/// upstream's length with zero.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sub_filter_does_not_measure_the_missing_body_of_a_backend_head() {
    let (address, _seen, upstream) = spawn_compressing_upstream().await;
    let state = sub_filter_proxy_state("subfilter-proxy-head", address);
    let head = http::Request::builder()
        .method("HEAD")
        .uri("/page")
        .header(header::HOST, CANON_HOST)
        .body(hj_core::empty_incoming())
        .unwrap();
    let resp = run(&state, head).await;
    assert_eq!(resp.status(), 200);
    assert!(
        resp.headers().get(header::CONTENT_LENGTH).is_none(),
        "the filtered length of the GET is unknown: {:?}",
        resp.headers().get(header::CONTENT_LENGTH)
    );
    assert!(resp.headers().get(header::ETAG).is_none());
    upstream.abort();
}

/// (#784) A precompressed sibling would bypass sub_filter; filtered paths
/// always select the identity file (then compress the filtered body).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sub_filter_ignores_precompressed_sibling() {
    let doc_root = temp_root("subfilter-sibling");
    let page = format!("<html>SECRET-TOKEN {}</html>", "a".repeat(400));
    std::fs::write(doc_root.join("page.html"), page.as_bytes()).unwrap();
    std::fs::write(
        doc_root.join("page.html.gz"),
        hj_compress::encode_bytes(
            hj_compress::Encoding::Gzip,
            page.as_bytes(),
            &hj_compress::Levels::default(),
        )
        .unwrap(),
    )
    .unwrap();
    let state = build_state_with(
        doc_root.clone(),
        vec![sub_filter_context(
            "/",
            &[("SECRET-TOKEN", "redacted")],
            false,
        )],
        Vec::new(),
    );
    let gz = || get_with(CANON_HOST, "/page.html", &[("accept-encoding", "gzip")]);
    let bridged = run(&state, gz()).await;
    let req = gz();
    let fast = fast_serve_req(&state, &req).await;
    for resp in std::iter::once(bridged).chain(fast) {
        assert_eq!(resp.status(), 200);
        let encoded = resp.headers().get(header::CONTENT_ENCODING).cloned();
        let body = body_bytes(resp.into_body());
        let plain = match encoded {
            Some(_) => hj_compress::decode_bytes(hj_compress::Encoding::Gzip, &body).unwrap(),
            None => body.to_vec(),
        };
        let plain = String::from_utf8(plain).unwrap();
        assert!(plain.contains("redacted"), "{plain}");
        assert!(!plain.contains("SECRET-TOKEN"));
    }
    std::fs::remove_dir_all(doc_root).ok();
}

/// (#788) A sub_filter GET above the static cap is still buffered (and so
/// compressed) by the filter; its HEAD must advertise the same encoding.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sub_filter_head_above_static_cap_matches_get_encoding() {
    let root = temp_root("subfilter-head-cap");
    let mut page = b"<html>SECRET ".to_vec();
    page.extend(std::iter::repeat_n(b'x', 5 * 1024 * 1024));
    page.extend_from_slice(b"</html>");
    std::fs::write(root.join("page.html"), &page).unwrap();
    let mut ctx = sub_filter_context("/", &[("SECRET", "public")], false);
    if let Some(sf) = ctx.sub_filter.as_mut() {
        sf.max_body = 8 * 1024 * 1024;
    }
    let state = build_state_with(root.clone(), vec![ctx], Vec::new());
    assert!(
        (page.len() as u64) > state.static_cache.config().max_static_obj_bytes,
        "fixture must exceed the static object cap"
    );
    let ae = ("accept-encoding", "gzip");
    let get = run(&state, get_with(CANON_HOST, "/page.html", &[ae])).await;
    let head = run(&state, head_with("/page.html", &[ae])).await;
    assert_eq!(
        get.headers()
            .get(header::CONTENT_ENCODING)
            .map(|v| v.as_bytes()),
        Some(&b"gzip"[..])
    );
    let [ce, _, vary, ranges, _] = encoding_headers(&head);
    let [gce, _, gvary, granges, _] = encoding_headers(&get);
    assert_eq!((ce, vary, ranges), (gce, gvary, granges));
    std::fs::remove_dir_all(root).ok();
}

/// The filter and the bandwidth cap come from the requested path, the headers and
/// the body limit from the rewrite target, on the pipeline and the fast path alike.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rewrite_keeps_the_source_filter_and_the_destination_limits() {
    let root = temp_root("rewrite-context-scope");
    std::fs::write(root.join("target.html"), b"initial").unwrap();
    std::fs::write(
        root.join(".htaccess"),
        "RewriteEngine On\nRewriteRule ^alias$ target.html [L]\n\
         RewriteRule ^blocked$ denied.html [L]\n",
    )
    .unwrap();
    let mut source = sub_filter_context("/alias", &[("initial", "source")], false);
    source.bandwidth_limit = 250;
    let mut target = sub_filter_context("/target.html", &[("initial", "destination")], false);
    target
        .extra_headers
        .push(("X-Route".into(), "target".into()));
    target.max_body_override = Some(4);
    target.bandwidth_limit = 10;
    let mut denied = plain_context(ContextKind::Static, "/denied.html");
    denied.allow_browse = false;
    let contexts = vec![source, target, denied];
    let state = build_state_inner(root.clone(), contexts, vec![], true, None, None, |_| {});
    let full = run(&state, get(CANON_HOST, "/alias", None)).await;
    let fast = fast_serve_get(&state, "/alias")
        .await
        .expect("warm static rewrite");
    for resp in [full, fast] {
        assert_eq!(resp.status(), 200);
        assert_eq!(resp.headers()["x-route"], "target");
        assert_eq!(resp.extensions().get::<PerConnBandwidth>().unwrap().0, 250);
        assert_eq!(body_bytes(resp.into_body()), "source");
    }
    let upload = get_with_body("/alias", b"12345");
    assert_eq!(run(&state, upload).await.status(), 413);
    let blocked = get(CANON_HOST, "/blocked", None);
    assert_eq!(run(&state, blocked).await.status(), 403);
    assert!(fast_serve_get(&state, "/blocked").await.is_none());
    let mut ctx = ctx_for_transform();
    ctx.vhost = state
        .router
        .resolve(LISTENER, Some(CANON_HOST))
        .unwrap()
        .config;
    assert!(oncore_lsapi::post_body_capped(
        &ctx,
        "/alias",
        "/target.html"
    ));
    std::fs::remove_dir_all(root).unwrap();
}
