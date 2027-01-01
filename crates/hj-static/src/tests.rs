//! Unit tests for hj-static: path cleaning/traversal, range parsing,
//! conditional logic, and end-to-end handler behavior against temp files.

use super::*;

use std::collections::BTreeMap;
use std::fs;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use hj_core::config::{MimeMap, ServerConfig, Tuning, VHostConfig};
use hj_core::{Body, HandlerError, Proto, ReqCtx};
use http::header::ACCEPT_ENCODING;
use http::{Method, StatusCode};

async fn head_snapshot(
    result: Result<Response<Body>, HandlerError>,
) -> Result<(StatusCode, http::HeaderMap, Vec<u8>, Option<PathBuf>, bool), StatusCode> {
    use http_body_util::BodyExt;
    let response = result.map_err(|error| error.status())?;
    let status = response.status();
    let headers = response.headers().clone();
    let target = response
        .extensions()
        .get::<ResolvedTargetPath>()
        .map(|p| p.0.clone());
    let sibling = response
        .extensions()
        .get::<PrecompressedSiblingSelected>()
        .is_some();
    let bytes = match response.into_body() {
        Body::Empty => Vec::new(),
        Body::Full(bytes) => bytes.to_vec(),
        body @ Body::File(_) => read_file_body(&body),
        Body::Stream(body) => body.collect().await.unwrap().to_bytes().to_vec(),
    };
    Ok((status, headers, bytes, target, sibling))
}

#[tokio::test]
async fn borrowed_static_head_matches_request_wrapper_without_mutating_headers() {
    let root = temp_root("borrowed-head");
    fs::write(root.join("file.txt"), b"0123456789abcdef").unwrap();
    fs::write(root.join("file.txt.br"), b"BR-FIXTURE").unwrap();
    fs::write(root.join("file.txt.gz"), b"GZIP-FIXTURE").unwrap();
    let mut ctx = make_ctx(
        Arc::new(make_server()),
        Arc::new(VHostConfig {
            doc_root: root.clone(),
            allow_symbol_link: false,
            ..Default::default()
        }),
    );
    let handler = StaticFiles::new();
    let cases = [
        (Method::GET, Vec::new(), false),
        (Method::GET, vec![("accept-encoding", "br, gzip")], false),
        (
            Method::HEAD,
            vec![("accept-encoding", "br"), ("range", "bytes=1-3")],
            false,
        ),
        (
            Method::GET,
            vec![("accept-encoding", "br"), ("range", "bytes=1-3")],
            false,
        ),
        (
            Method::GET,
            vec![("accept-encoding", "gzip"), ("if-none-match", "*")],
            false,
        ),
        (Method::GET, vec![("if-match", "\"wrong\"")], false),
        (
            Method::GET,
            vec![("range", "bytes=1-3"), ("if-range", "\"wrong\"")],
            false,
        ),
        (
            Method::GET,
            vec![("accept-encoding", "br"), ("range", "bytes=1-3")],
            true,
        ),
    ];
    for (method, headers, filtered) in cases {
        let mut original = req(method.clone(), "/file.txt?q=original");
        for (name, value) in headers {
            original.headers_mut().insert(
                http::header::HeaderName::from_bytes(name.as_bytes()).unwrap(),
                HeaderValue::from_static(value),
            );
        }
        for index in 0..256 {
            original.headers_mut().insert(
                http::header::HeaderName::from_bytes(format!("x-view-{index}").as_bytes()).unwrap(),
                HeaderValue::from_static("retained-header"),
            );
        }
        let saved = original.headers().clone();
        let mut legacy = req(method, "/file.txt?q=original");
        *legacy.headers_mut() = saved.clone();
        if filtered {
            legacy.headers_mut().remove(RANGE);
            legacy.headers_mut().remove(IF_RANGE);
            legacy.extensions_mut().insert(NoPrecompressedSibling);
        }
        let expected = head_snapshot(handler.handle_borrowed(&mut ctx, &mut legacy).await).await;
        let actual = head_snapshot(
            handler
                .handle_head(
                    &ctx,
                    StaticRequestHead::new(original.method(), original.uri(), original.headers()),
                    StaticRequestOverrides {
                        no_precompressed_sibling: filtered,
                        ignore_range: filtered,
                        ..Default::default()
                    },
                )
                .await,
        )
        .await;
        assert_eq!(actual, expected);
        assert_eq!(original.headers(), &saved);
        assert_eq!(original.uri(), "/file.txt?q=original");
    }
    println!("static_head_probe cases=8 retained_extra_headers=256 inbound_header_mutations=0");
    fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn borrowed_static_overrides_preserve_context_index_charset_and_mime() {
    let root = temp_root("borrowed-alias");
    let alias = root.join("alias");
    fs::create_dir(&alias).unwrap();
    fs::write(alias.join("landing.custom"), b"alias bytes").unwrap();
    let mut ctx = make_ctx(
        Arc::new(make_server()),
        Arc::new(VHostConfig {
            doc_root: root.clone(),
            ..Default::default()
        }),
    );
    let handler = StaticFiles::new();
    let index = vec!["landing.custom".to_owned()];
    let mime = ContentTypeOverride::ByName(Arc::new(|name| {
        (name == "landing.custom").then(|| "application/json".to_owned())
    }));
    let mut original = req(Method::GET, "/mount/?q=retained");
    original
        .extensions_mut()
        .insert(DocRootOverride(alias.clone(), "/mount/".into()));
    original
        .extensions_mut()
        .insert(IndexFilesOverride(index.clone()));
    original
        .extensions_mut()
        .insert(DefaultCharsetOverride("UTF-8".into()));
    original.extensions_mut().insert(mime.clone());
    let expected = head_snapshot(handler.handle_borrowed(&mut ctx, &mut original).await).await;
    let actual = head_snapshot(
        handler
            .handle_head(
                &ctx,
                StaticRequestHead::new(original.method(), original.uri(), original.headers()),
                StaticRequestOverrides {
                    doc_root: Some((alias.as_path(), "/mount/")),
                    index_files: Some(&index),
                    default_charset: Some("UTF-8"),
                    content_type: Some(&mime),
                    ..Default::default()
                },
            )
            .await,
    )
    .await;
    assert_eq!(actual, expected);
    let (_, headers, body, _, _) = actual.unwrap();
    assert_eq!(headers[CONTENT_TYPE], "application/json; charset=UTF-8");
    assert_eq!(body, b"alias bytes");
    fs::remove_dir_all(root).unwrap();
}

// ----------------------------------------------------------------------------
// Pure-function tests: path cleaning / traversal
// ----------------------------------------------------------------------------

#[test]
fn clean_basic_paths() {
    assert_eq!(clean_request_path("/").unwrap(), PathBuf::from(""));
    assert_eq!(
        clean_request_path("/index.html").unwrap(),
        PathBuf::from("index.html")
    );
    assert_eq!(
        clean_request_path("/a/b/c.css").unwrap(),
        PathBuf::from("a/b/c.css")
    );
    // Redundant slashes and "." segments collapse.
    assert_eq!(
        clean_request_path("/a//b/./c").unwrap(),
        PathBuf::from("a/b/c")
    );
}

#[test]
fn clean_resolves_interior_dotdot() {
    // a/b/../c == a/c (stays beneath root).
    assert_eq!(
        clean_request_path("/a/b/../c").unwrap(),
        PathBuf::from("a/c")
    );
}

#[test]
fn clean_rejects_escape() {
    assert!(clean_request_path("/../etc/passwd").is_none());
    assert!(clean_request_path("/a/../../x").is_none());
    assert!(clean_request_path("/..").is_none());
}

#[test]
fn clean_percent_decoding() {
    // %2e%2e == ".." — must still be caught as traversal after decode.
    assert!(clean_request_path("/%2e%2e/secret").is_none());
    // Space and normal chars decode.
    assert_eq!(
        clean_request_path("/my%20file.txt").unwrap(),
        PathBuf::from("my file.txt")
    );
    // Encoded slash %2f does NOT act as a separator inside a segment; it
    // becomes a literal '/' in the decoded string, which we then split on.
    // The key safety property is no escape: %2e%2e%2f == "../"
    assert!(clean_request_path("/%2e%2e%2fpasswd").is_none());
}

#[test]
fn clean_rejects_nul() {
    assert!(clean_request_path("/foo%00bar").is_none());
}

#[test]
fn clean_rejects_bad_escape() {
    assert!(clean_request_path("/foo%zz").is_none());
    assert!(clean_request_path("/foo%2").is_none());
}

// ----------------------------------------------------------------------------
// Pure-function tests: range parsing
// ----------------------------------------------------------------------------

fn single(o: RangeOutcome) -> (u64, u64) {
    match o {
        RangeOutcome::Single(s, e) => (s, e),
        RangeOutcome::Multi(r) => panic!("expected single, got multi {r:?}"),
        RangeOutcome::Unsatisfiable => panic!("expected single, got unsatisfiable"),
        RangeOutcome::Ignore => panic!("expected single, got ignore"),
    }
}

#[test]
fn range_full_explicit() {
    assert_eq!(single(parse_range(b"bytes=0-99", 100)), (0, 99));
    assert_eq!(single(parse_range(b"bytes=10-20", 100)), (10, 20));
}

#[test]
fn range_open_ended() {
    assert_eq!(single(parse_range(b"bytes=50-", 100)), (50, 99));
}

#[test]
fn range_suffix() {
    assert_eq!(single(parse_range(b"bytes=-20", 100)), (80, 99));
    // Suffix larger than file clamps to whole file.
    assert_eq!(single(parse_range(b"bytes=-500", 100)), (0, 99));
}

#[test]
fn range_end_clamped() {
    // End beyond EOF clamps to len-1.
    assert_eq!(single(parse_range(b"bytes=90-200", 100)), (90, 99));
}

#[test]
fn range_unsatisfiable() {
    assert!(matches!(
        parse_range(b"bytes=100-", 100),
        RangeOutcome::Unsatisfiable
    ));
    assert!(matches!(
        parse_range(b"bytes=200-300", 100),
        RangeOutcome::Unsatisfiable
    ));
    // bytes=-0 is invalid (not unsatisfiable) per RFC 9110 §14.1.1 — see
    // single_range_invalid_forms_are_ignored_not_unsatisfiable (#630).
}

#[test]
fn range_ignored_forms() {
    // Non-bytes unit.
    assert!(matches!(
        parse_range(b"items=0-10", 100),
        RangeOutcome::Ignore
    ));
    // Multi-range.
    assert!(matches!(
        parse_range(b"bytes=0-10,20-30", 100),
        RangeOutcome::Ignore
    ));
    // Garbage.
    assert!(matches!(
        parse_range(b"bytes=abc", 100),
        RangeOutcome::Ignore
    ));
    assert!(matches!(parse_range(b"", 100), RangeOutcome::Ignore));
}

// ----------------------------------------------------------------------------
// (Tier 2) Multi-range parsing → multipart/byteranges
// ----------------------------------------------------------------------------

fn multi(o: RangeOutcome) -> Vec<(u64, u64)> {
    match o {
        RangeOutcome::Multi(r) => r,
        other => panic!("expected multi, got unsatisfiable/ignore ({other:?})"),
    }
}

#[test]
fn multi_range_parses_clamps_and_orders() {
    assert_eq!(
        multi(parse_ranges(b"bytes=20-29,0-9", 1000)),
        vec![(0, 9), (20, 29)]
    );
    // Open-ended and suffix forms join the set; end beyond EOF clamps.
    assert_eq!(
        multi(parse_ranges(b"bytes=10-19,-5,900-989", 1000)),
        vec![(10, 19), (900, 989), (995, 999)]
    );
}

#[test]
fn multi_range_unsatisfiable_components_are_dropped() {
    // start beyond EOF is skipped, not fatal; the sole survivor downgrades to
    // the plain single-range 206.
    assert_eq!(single(parse_ranges(b"bytes=2000-2100,0-9", 1000)), (0, 9));
    // ... and when nothing is satisfiable the request is a 416, not a 200.
    assert!(matches!(
        parse_ranges(b"bytes=2000-2100,3000-", 1000),
        RangeOutcome::Unsatisfiable
    ));
}

#[test]
fn multi_range_invalid_component_poisons_the_whole_header() {
    // last-byte-pos < first-byte-pos is INVALID (RFC 9110 §14.1.1), and one
    // invalid range-spec invalidates the entire header → 200 full entity.
    assert!(matches!(
        parse_ranges(b"bytes=0-9,20-10", 1000),
        RangeOutcome::Ignore
    ));
    // A non-numeric component is equally invalid.
    assert!(matches!(
        parse_ranges(b"bytes=0-9,abc", 1000),
        RangeOutcome::Ignore
    ));
    // Zero suffix-length is an invalid suffix-byte-range-spec.
    assert!(matches!(
        parse_ranges(b"bytes=0-9,-0", 1000),
        RangeOutcome::Ignore
    ));
}

#[test]
fn multi_range_coalesces_overlapping_and_adjacent() {
    // Overlap merges to one range → downgrade to the plain single-range 206.
    assert_eq!(single(parse_ranges(b"bytes=0-9,5-14", 1000)), (0, 14));
    // Adjacent (9, 10) merges; a real gap keeps two parts.
    assert_eq!(single(parse_ranges(b"bytes=0-9,10-19", 1000)), (0, 19));
    assert_eq!(
        multi(parse_ranges(b"bytes=0-9,20-29", 1000)),
        vec![(0, 9), (20, 29)]
    );
}

#[test]
fn multi_range_count_cap_falls_back_to_ignore() {
    let spec = |n: usize| {
        format!(
            "bytes={}",
            (0..n)
                .map(|i| format!("{}-{}", i * 10, i * 10 + 5))
                .collect::<Vec<_>>()
                .join(",")
        )
    };
    assert!(matches!(
        parse_ranges(spec(9).as_bytes(), 1000),
        RangeOutcome::Ignore
    ));
    // Exactly the cap is fine.
    assert_eq!(multi(parse_ranges(spec(8).as_bytes(), 1000)).len(), 8);
}

/// splitmix64 with a fixed seed: the sweep below generates the same headers on every run.
struct RangeGen(u64);

impl RangeGen {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }

    fn pick<'a>(&mut self, items: &[&'a str]) -> &'a str {
        items[self.below(items.len() as u64) as usize]
    }

    fn entity_len(&mut self) -> u64 {
        match self.below(12) {
            0 => 0,
            1 => 1,
            2 => 2,
            3 => 10,
            4 => 1000,
            5 => u64::MAX,
            6 => u64::MAX - 1,
            7 => 1 << 32,
            _ => 1 + self.below(5000),
        }
    }

    /// A byte position: mostly inside the entity, often on or just past its edges.
    fn position(&mut self, len: u64) -> u64 {
        match self.below(12) {
            0 => 0,
            1 => len.wrapping_sub(1),
            2 => len,
            3 => len.saturating_add(1),
            4 => u64::MAX,
            5 => self.next(),
            _ => self.below(len.max(1)),
        }
    }

    /// One range-spec. A `clean` one is syntactically valid; otherwise it may be anything.
    fn component(&mut self, len: u64, clean: bool) -> String {
        if !clean && self.below(3) == 0 {
            return self
                .pick(&[
                    "",
                    "x",
                    "5",
                    "1-2-3",
                    "-",
                    "--1",
                    "1e3-2",
                    "-0",
                    "9-1",
                    "+1-+2",
                    "007-0010",
                    "18446744073709551616-",
                ])
                .to_owned();
        }
        let pad = self.pick(&["", "", "", " ", "\t"]);
        match self.below(6) {
            0 => format!("{pad}{}-", self.position(len)),
            1 => format!("-{}{pad}", self.position(len).max(1)),
            _ => {
                let start = self.position(len);
                let end = match self.below(4) {
                    0 => self.position(len).max(start),
                    _ => start.saturating_add(self.below(40)),
                };
                format!("{start}{pad}-{pad}{end}")
            }
        }
    }

    fn header(&mut self, len: u64) -> Vec<u8> {
        let unit = match self.below(24) {
            0 => return (0..self.below(24)).map(|_| self.next() as u8).collect(),
            1 => self.pick(&["items=", "", "Bytes=", "bytes =", "bytes"]),
            2 => " bytes= ",
            _ => "bytes=",
        };
        let clean = self.below(5) != 0;
        let parts: Vec<String> = (0..1 + self.below(10))
            .map(|_| self.component(len, clean))
            .collect();
        let mut value = format!("{unit}{}", parts.join(self.pick(&[",", ",", ", ", " ,"])));
        if !clean && self.below(8) == 0 {
            value.push(',');
        }
        value.into_bytes()
    }
}

/// What `RangeOutcome` documents, for any header: a single range lies inside the entity;
/// a multi-range set has 2..=MAX_RANGES in-bounds ranges, ascending, with a gap of at
/// least one byte between neighbours (overlapping and adjacent ranges are coalesced).
#[test]
fn generated_range_headers_only_yield_in_bounds_coalesced_ranges() {
    let mut generator = RangeGen(0x6a09_e667_f3bc_c908);
    let (mut singles, mut multis, mut unsatisfiable, mut ignored) = (0u32, 0u32, 0u32, 0u32);
    for _ in 0..20_000 {
        let len = generator.entity_len();
        let value = generator.header(len);
        let shown = String::from_utf8_lossy(&value).into_owned();
        let in_bounds = |&(start, end): &(u64, u64)| start <= end && end < len;
        match parse_ranges(&value, len) {
            RangeOutcome::Single(start, end) => {
                singles += 1;
                assert!(
                    in_bounds(&(start, end)),
                    "{shown:?} on {len} bytes gave {start}-{end}"
                );
            }
            RangeOutcome::Multi(ranges) => {
                multis += 1;
                assert!(
                    (2..=MAX_RANGES).contains(&ranges.len()),
                    "{shown:?} on {len} bytes gave {} ranges",
                    ranges.len()
                );
                assert!(
                    ranges.iter().all(in_bounds),
                    "{shown:?} on {len} bytes gave {ranges:?}"
                );
                assert!(
                    ranges
                        .windows(2)
                        .all(|pair| pair[0].1 < pair[1].0 && pair[1].0 - pair[0].1 > 1),
                    "{shown:?} on {len} bytes gave uncoalesced {ranges:?}"
                );
            }
            RangeOutcome::Unsatisfiable => unsatisfiable += 1,
            RangeOutcome::Ignore => ignored += 1,
        }
    }
    // The seed is fixed, so these only fail if the generator stops reaching an outcome.
    assert!(
        singles > 1000 && multis > 1000 && unsatisfiable > 500 && ignored > 1000,
        "outcomes: {singles} single, {multis} multi, {unsatisfiable} unsatisfiable, {ignored} ignored"
    );
}

#[tokio::test]
async fn multipart_body_framing_is_byte_exact() {
    let root = temp_root("multipart-framing");
    fs::write(root.join("file"), b"0123456789").unwrap();
    let file = fs::File::open(root.join("file")).unwrap();
    let ranges = [(0u64, 3u64), (6u64, 9u64)];
    let (Body::Full(body), length) =
        materialize_multipart("BOUND", "text/plain", 10, &ranges, Some(&file), false)
            .await
            .unwrap()
    else {
        panic!("expected full body");
    };
    assert_eq!(body.len(), length);
    fs::remove_dir_all(root).unwrap();
    assert_eq!(
        &body[..],
        b"\r\n--BOUND\r\nContent-Type: text/plain\r\nContent-Range: bytes 0-3/10\r\n\r\n0123\
          \r\n--BOUND\r\nContent-Type: text/plain\r\nContent-Range: bytes 6-9/10\r\n\r\n6789\
          \r\n--BOUND--\r\n"
    );
}

// ----------------------------------------------------------------------------
// Pure-function tests: conditional logic
// ----------------------------------------------------------------------------

#[test]
fn inm_star_and_match() {
    assert!(if_none_match_matches(b"*", "\"5-1a\""));
    assert!(if_none_match_matches(b"\"5-1a\"", "\"5-1a\""));
    assert!(if_none_match_matches(b"\"x\", \"5-1a\"", "\"5-1a\""));
    assert!(if_none_match_matches(b"W/\"5-1a\"", "\"5-1a\""));
    assert!(!if_none_match_matches(b"\"other\"", "\"5-1a\""));
}

#[test]
fn ims_logic() {
    let base = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
    let later = base + Duration::from_secs(3600);
    let earlier = base - Duration::from_secs(3600);

    let hv_base = http::HeaderValue::from_str(&httpdate::fmt_http_date(base)).unwrap();
    let hv_later = http::HeaderValue::from_str(&httpdate::fmt_http_date(later)).unwrap();
    let hv_earlier = http::HeaderValue::from_str(&httpdate::fmt_http_date(earlier)).unwrap();

    // mtime == since → not modified (304).
    assert!(if_modified_since_not_modified(
        &hv_base,
        base,
        SystemTime::now()
    ));
    // mtime < since → not modified.
    assert!(if_modified_since_not_modified(
        &hv_later,
        base,
        SystemTime::now()
    ));
    // mtime > since → modified (serve 200).
    assert!(!if_modified_since_not_modified(
        &hv_earlier,
        base,
        SystemTime::now()
    ));
}

#[test]
fn if_range_etag_and_date() {
    let mtime = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
    let etag = "\"a-b\"";
    let good_etag = http::HeaderValue::from_static("\"a-b\"");
    let bad_etag = http::HeaderValue::from_static("\"x-y\"");
    assert!(if_range_matches(
        &good_etag,
        Some(etag),
        mtime,
        SystemTime::now()
    ));
    assert!(!if_range_matches(
        &bad_etag,
        Some(etag),
        mtime,
        SystemTime::now()
    ));
    // No ETag on the entity: an ETag-form If-Range can never match.
    assert!(!if_range_matches(
        &good_etag,
        None,
        mtime,
        SystemTime::now()
    ));

    let good_date = http::HeaderValue::from_str(&httpdate::fmt_http_date(mtime)).unwrap();
    assert!(if_range_matches(
        &good_date,
        Some(etag),
        mtime,
        SystemTime::now()
    ));
    // Date-form If-Range matches purely on mtime, regardless of ETag presence.
    assert!(if_range_matches(&good_date, None, mtime, SystemTime::now()));
    let bad_date =
        http::HeaderValue::from_str(&httpdate::fmt_http_date(mtime + Duration::from_secs(10)))
            .unwrap();
    assert!(!if_range_matches(
        &bad_date,
        Some(etag),
        mtime,
        SystemTime::now()
    ));
}

#[test]
fn etag_format_with_all_components() {
    // fileETag=28 = Size|MTime|INode (all three), order Size-MTime-INode, then
    // ";;;" inside the quotes. Whole-second mtimes also carry a fraction.
    let rf = ResolvedFile {
        path: PathBuf::from("/tmp/x").into(),
        len: 0x4a,
        mtime: SystemTime::UNIX_EPOCH + Duration::from_secs(0x69b4b394),
        inode: 0x4db0_94e9_ecec_531e,
        dev: 0,
        ctime: (0, 0),
        resolved_path: PathBuf::from("/tmp/x").into(),
        file: None,
    };
    assert_eq!(
        rf.etag(28).unwrap(),
        "\"4a-69b4b394.0-4db094e9ecec531e;;;\""
    );
}

#[test]
fn etag_format_bitmask_variants() {
    let rf = ResolvedFile {
        path: PathBuf::from("/tmp/x").into(),
        len: 255,
        mtime: SystemTime::UNIX_EPOCH + Duration::from_secs(0x1234),
        inode: 0xabcd,
        dev: 0,
        ctime: (0, 0),
        resolved_path: PathBuf::from("/tmp/x").into(),
        file: None,
    };
    // Size only (16).
    assert_eq!(rf.etag(16).unwrap(), "\"ff;;;\"");
    // MTime only (8).
    assert_eq!(rf.etag(8).unwrap(), "\"1234.0;;;\"");
    // INode only (4).
    assert_eq!(rf.etag(4).unwrap(), "\"abcd;;;\"");
    // Size|MTime (24): no inode component, but order is still Size then MTime.
    assert_eq!(rf.etag(24).unwrap(), "\"ff-1234.0;;;\"");
    // MTime|INode (12).
    assert_eq!(rf.etag(12).unwrap(), "\"1234.0-abcd;;;\"");
    // All three via ETAG_ALL constant value 28.
    assert_eq!(rf.etag(28).unwrap(), "\"ff-1234.0-abcd;;;\"");
    // NONE (0): no ETag at all.
    assert!(rf.etag(0).is_none());
    // Mod bits (>=32) without any base bit also produce no ETag.
    assert!(rf.etag(32 | 64 | 128).is_none());
    // Mod bits combined with base bits: only base bits count.
    assert_eq!(
        rf.etag(28 | 32 | 64 | 128).unwrap(),
        "\"ff-1234.0-abcd;;;\""
    );

    let mut before_epoch = rf;
    before_epoch.mtime = UNIX_EPOCH - Duration::from_nanos(1);
    assert_eq!(before_epoch.etag(8).unwrap(), "\"n0.1;;;\"");
}

#[test]
fn needs_charset_matches_ols() {
    // text/* always.
    assert!(needs_charset("text/html"));
    assert!(needs_charset("text/plain"));
    assert!(needs_charset("text/css"));
    // application javascript/json subtypes (case-insensitive).
    assert!(needs_charset("application/javascript"));
    assert!(needs_charset("application/x-javascript"));
    assert!(needs_charset("application/json"));
    assert!(needs_charset("application/JSON"));
    // Not these.
    assert!(!needs_charset("application/octet-stream"));
    assert!(!needs_charset("application/xml"));
    assert!(!needs_charset("image/png"));
    assert!(!needs_charset("audio/mpeg"));
}

// ----------------------------------------------------------------------------
// End-to-end handler tests against temp files
// ----------------------------------------------------------------------------

fn test_mime() -> MimeMap {
    let mut by_suffix = BTreeMap::new();
    by_suffix.insert("html".to_string(), "text/html".to_string());
    by_suffix.insert("txt".to_string(), "text/plain".to_string());
    by_suffix.insert("css".to_string(), "text/css".to_string());
    MimeMap {
        by_suffix,
        default_type: None,
    }
}

fn make_server() -> ServerConfig {
    ServerConfig {
        server_root: PathBuf::from("/tmp"),
        server_name: "test".into(),
        user: "nobody".into(),
        group: "nobody".into(),
        index_files: vec!["index.html".into()],
        tuning: Tuning::default(),
        quic_enable: false,
        use_ip_in_proxy_header: 0,
        expires: Default::default(),
        cache: Default::default(),
        security: Default::default(),
        suexec: Default::default(),
        ext_processors: vec![],
        php_config: None,
        listeners: vec![],
        vhosts: BTreeMap::new(),
        vhost_order: vec![],
        mime: test_mime(),
        ..ServerConfig::default()
    }
}

fn make_ctx(server: Arc<ServerConfig>, vhost: Arc<VHostConfig>) -> ReqCtx {
    ReqCtx {
        server,
        vhost_name: "test".into(),
        vhost,
        peer_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        client_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        is_tls: false,
        protocol: Proto::Http1,
        trusted_proxy: false,
        forwarding_trusted: false,
        env: vec![],
        local_addr: "127.0.0.1:8080".parse().unwrap(),
        peer_port: 0,
        peer_unix: false,
        request_time: SystemTime::now(),
        request_id: Default::default(),
        tls: None,
        redirect_guard: None,
    }
}

/// Build a unique temp doc-root under the system temp dir.
fn temp_root(tag: &str) -> PathBuf {
    let mut p = std::env::temp_dir();
    let nanos = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    p.push(format!(
        "hj-static-test-{}-{}-{}",
        tag,
        std::process::id(),
        nanos
    ));
    fs::create_dir_all(&p).unwrap();
    p
}

fn empty_body() -> hj_core::IncomingBody {
    use http_body_util::{BodyExt, Empty, combinators::BoxBody};
    BoxBody::new(Empty::<bytes::Bytes>::new().map_err(|e| -> hj_core::BoxError { match e {} }))
}

fn req(method: Method, uri: &str) -> http::Request<hj_core::IncomingBody> {
    http::Request::builder()
        .method(method)
        .uri(uri)
        .body(empty_body())
        .unwrap()
}

fn body_is_file(b: &Body) -> Option<(PathBuf, Option<(u64, u64)>)> {
    match b {
        Body::File(f) => Some((f.path.clone(), f.range)),
        _ => None,
    }
}

fn read_file_body(b: &Body) -> Vec<u8> {
    let Body::File(file) = b else {
        panic!("expected Body::File");
    };
    if let Some(bytes) = file.cached_ranged() {
        return bytes.to_vec();
    }
    if let Some(selected) = file.file.as_ref() {
        use std::os::unix::fs::FileExt;
        let (offset, len) = match file.range {
            Some((start, end)) => (start, (end - start + 1) as usize),
            None => (0, file.len as usize),
        };
        let mut bytes = vec![0; len];
        selected.read_exact_at(&mut bytes, offset).unwrap();
        return bytes;
    }
    let bytes = fs::read(&file.path).unwrap();
    match file.range {
        Some((start, end)) => bytes[start as usize..=end as usize].to_vec(),
        None => bytes,
    }
}

async fn serve(
    ctx: &mut ReqCtx,
    request: http::Request<hj_core::IncomingBody>,
) -> Result<Response<Body>, HandlerError> {
    StaticFiles::new().handle(ctx, request).await
}

/// `Body` has no `Debug` impl, so `Result::unwrap_err` is unavailable; extract
/// the error explicitly.
fn expect_err(r: Result<Response<Body>, HandlerError>) -> HandlerError {
    match r {
        Ok(_) => panic!("expected error, got Ok response"),
        Err(e) => e,
    }
}

#[tokio::test]
async fn serves_existing_file_200() {
    let root = temp_root("serve200");
    fs::write(root.join("hello.txt"), b"hello world").unwrap();

    let vhost = Arc::new(VHostConfig {
        doc_root: root.clone(),
        ..Default::default()
    });
    let mut ctx = make_ctx(Arc::new(make_server()), vhost);

    let resp = serve(&mut ctx, req(Method::GET, "/hello.txt"))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers()[CONTENT_TYPE], "text/plain");
    assert_eq!(resp.headers()[CONTENT_LENGTH], "11");
    assert!(resp.headers().contains_key(LAST_MODIFIED));
    assert_eq!(resp.headers()[ACCEPT_RANGES], "bytes");
    assert!(resp.headers().contains_key(ETAG));
    let (path, range) = body_is_file(resp.body()).expect("file body");
    assert_eq!(path, root.join("hello.txt"));
    assert_eq!(range, None);

    fs::remove_dir_all(&root).ok();
}

#[tokio::test]
async fn range_on_symlink_off_vhost_serves_only_the_slice() {
    // With `followSymbolLink off` the handler streams the selected range from the
    // pinned descriptor. It must not materialize either the range or whole entity.
    let root = temp_root("rangesymoff");
    let data: Vec<u8> = (0u32..1000).map(|i| (i % 251) as u8).collect();
    fs::write(root.join("blob.bin"), &data).unwrap();
    let vhost = Arc::new(VHostConfig {
        doc_root: root.clone(),
        allow_symbol_link: false,
        ..Default::default()
    });
    let mut ctx = make_ctx(Arc::new(make_server()), vhost);
    let request = http::Request::builder()
        .method(Method::GET)
        .uri("/blob.bin")
        .header(RANGE, "bytes=10-19")
        .body(empty_body())
        .unwrap();
    let resp = serve(&mut ctx, request).await.unwrap();
    assert_eq!(resp.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(resp.headers()[CONTENT_LENGTH], "10");
    assert_eq!(resp.headers()[CONTENT_RANGE], "bytes 10-19/1000");
    let Body::File(file) = resp.body() else {
        panic!("expected a pinned file range body")
    };
    assert!(file.file.is_some());
    assert!(file.cached.is_none());
    assert_eq!(file.range, Some((10, 19)));
    assert_eq!(read_file_body(resp.body()), data[10..=19]);
    fs::remove_dir_all(&root).ok();
}

#[tokio::test]
async fn tiny_verified_range_does_not_buffer_oversized_sparse_entity() {
    use std::io::{Seek, SeekFrom, Write};

    let root = temp_root("rangesymoff_sparse");
    let path = root.join("huge.bin");
    let mut file = fs::File::create(&path).unwrap();
    file.set_len(513 * 1024 * 1024).unwrap();
    file.seek(SeekFrom::End(-1)).unwrap();
    file.write_all(b"Z").unwrap();
    drop(file);
    let vhost = Arc::new(VHostConfig {
        doc_root: root.clone(),
        allow_symbol_link: false,
        ..Default::default()
    });
    let mut ctx = make_ctx(Arc::new(make_server()), vhost);
    let request = http::Request::builder()
        .method(Method::GET)
        .uri("/huge.bin")
        .header(RANGE, "bytes=-1")
        .body(empty_body())
        .unwrap();
    let resp = serve(&mut ctx, request).await.unwrap();
    assert_eq!(resp.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(resp.headers()[CONTENT_LENGTH], "1");
    let Body::File(file) = resp.body() else {
        panic!("verified range must retain its pinned descriptor")
    };
    assert!(file.file.is_some());
    assert!(file.cached.is_none());
    assert_eq!(
        file.range,
        Some((513 * 1024 * 1024 - 1, 513 * 1024 * 1024 - 1))
    );
    assert_eq!(read_file_body(resp.body()), b"Z");
    fs::remove_dir_all(&root).ok();
}

#[tokio::test]
async fn same_second_static_edit_changes_the_cached_etag() {
    // Keep size and inode stable, and edit the file within the same mtime second.
    // Reuse the handler so this exercises both the resolution and header caches.
    use std::os::unix::fs::MetadataExt;
    let root = temp_root("etaglive");
    let file = root.join("e.txt");
    fs::write(&file, b"hello world").unwrap(); // 11 bytes = 0xb
    let mtime = SystemTime::UNIX_EPOCH + Duration::from_secs(0x69b4b394);
    set_mtime(&file, filetime_from(mtime));

    let meta = fs::metadata(&file).unwrap();
    let inode = meta.ino();
    let old_format = format!("\"b-69b4b394-{inode:x};;;\"");
    let expected = format!("\"b-69b4b394.0-{inode:x};;;\"");

    let vhost = Arc::new(VHostConfig {
        doc_root: root.clone(),
        ..Default::default()
    });
    let mut ctx = make_ctx(Arc::new(make_server()), vhost);
    let handler = StaticFiles::new();
    let resp = handler
        .handle(&mut ctx, req(Method::GET, "/e.txt"))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers()[ETAG].to_str().unwrap(), expected);
    // No charset suffix by default (addDefaultCharset off in production).
    assert_eq!(resp.headers()[CONTENT_TYPE], "text/plain");
    let last_modified = resp.headers()[LAST_MODIFIED].clone();
    drop(resp);

    fs::write(&file, b"hello edits").unwrap();
    let updated_mtime = mtime + Duration::from_millis(500);
    File::open(&file)
        .unwrap()
        .set_modified(updated_mtime)
        .unwrap();
    assert_eq!(
        fs::metadata(&file).unwrap().modified().unwrap(),
        updated_mtime
    );
    for prior_tag in [expected, old_format] {
        let mut request = req(Method::GET, "/e.txt");
        request
            .headers_mut()
            .insert(IF_NONE_MATCH, prior_tag.parse().unwrap());
        let resp = handler.handle(&mut ctx, request).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(
            resp.headers()[ETAG],
            format!("\"b-69b4b394.1dcd6500-{inode:x};;;\"")
        );
        assert_eq!(resp.headers()[LAST_MODIFIED], last_modified);
        assert_eq!(read_file_body(resp.body()), b"hello edits");
    }
    fs::remove_dir_all(&root).ok();
}

#[tokio::test]
async fn configured_default_charset_is_applied_to_eligible_types() {
    let root = temp_root("charset");
    fs::write(root.join("a.txt"), b"text").unwrap();
    fs::write(root.join("a.bin"), b"binary").unwrap();
    let vhost = Arc::new(VHostConfig {
        doc_root: root.clone(),
        ..Default::default()
    });
    let server = Arc::new(make_server());

    let mut text_req = req(Method::GET, "/a.txt");
    text_req
        .extensions_mut()
        .insert(DefaultCharsetOverride("ISO-8859-1".to_string()));
    let mut text_ctx = make_ctx(server.clone(), vhost.clone());
    let text = serve(&mut text_ctx, text_req).await.unwrap();
    assert_eq!(
        text.headers()[CONTENT_TYPE],
        "text/plain; charset=ISO-8859-1"
    );

    let mut binary_req = req(Method::GET, "/a.bin");
    binary_req
        .extensions_mut()
        .insert(DefaultCharsetOverride("UTF-8".to_string()));
    let mut binary_ctx = make_ctx(server, vhost);
    let binary = serve(&mut binary_ctx, binary_req).await.unwrap();
    assert_eq!(binary.headers()[CONTENT_TYPE], "application/octet-stream");

    fs::remove_dir_all(&root).ok();
}

#[tokio::test]
async fn header_cache_hit_is_byte_identical() {
    // Two requests for the same file through ONE shared handler must produce
    // identical ETag / Last-Modified / Content-Type / Content-Length — the
    // second served from the per-file header cache, byte-identical to the first.
    let root = temp_root("hdrcache");
    fs::write(root.join("a.txt"), b"abcdefghij".repeat(30)).unwrap();
    let vhost = Arc::new(VHostConfig {
        doc_root: root.clone(),
        ..Default::default()
    });
    let server = Arc::new(make_server());
    let handler = StaticFiles::new();

    let pull = |h: &http::HeaderMap| {
        (
            h[ETAG].clone(),
            h[LAST_MODIFIED].clone(),
            h[CONTENT_TYPE].clone(),
            h[CONTENT_LENGTH].clone(),
        )
    };

    let mut ctx1 = make_ctx(server.clone(), vhost.clone());
    let r1 = handler
        .handle(&mut ctx1, req(Method::GET, "/a.txt"))
        .await
        .unwrap();
    let mut ctx2 = make_ctx(server.clone(), vhost.clone());
    let r2 = handler
        .handle(&mut ctx2, req(Method::GET, "/a.txt"))
        .await
        .unwrap();

    assert_eq!(r1.status(), StatusCode::OK);
    assert_eq!(r2.status(), StatusCode::OK);
    assert_eq!(
        pull(r1.headers()),
        pull(r2.headers()),
        "cache hit must be byte-identical"
    );
    assert_eq!(r1.headers()[CONTENT_TYPE], "text/plain");
    assert_eq!(r1.headers()[CONTENT_LENGTH], "300");
    assert!(r1.headers()[ETAG].to_str().unwrap().ends_with(";;;\""));

    fs::remove_dir_all(&root).ok();
}

#[tokio::test]
async fn repeated_requests_keep_distinct_files_apart() {
    // Two distinct files and a directory index, served twice through one shared handler,
    // must each keep their own resolved path and Content-Length.
    let root = temp_root("resolvecache");
    fs::write(root.join("a.txt"), b"aaaa").unwrap(); // len 4
    fs::write(root.join("b.txt"), b"bbbbbbb").unwrap(); // len 7
    fs::create_dir_all(root.join("d")).unwrap();
    fs::write(root.join("d/index.html"), b"<i>idx</i>").unwrap(); // len 10
    let vhost = Arc::new(VHostConfig {
        doc_root: root.clone(),
        ..Default::default()
    });
    let server = Arc::new(make_server());
    let handler = StaticFiles::new();

    // Prime both files + the directory index, then hit each again from the cache.
    for uri in ["/a.txt", "/b.txt", "/d/", "/a.txt", "/b.txt", "/d/"] {
        let mut ctx = make_ctx(server.clone(), vhost.clone());
        let resp = handler
            .handle(&mut ctx, req(Method::GET, uri))
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "{uri}");
        let want_path = match uri {
            "/a.txt" => root.join("a.txt"),
            "/b.txt" => root.join("b.txt"),
            "/d/" => root.join("d/index.html"),
            _ => unreachable!(),
        };
        let want_len = match uri {
            "/a.txt" => "4",
            "/b.txt" => "7",
            _ => "10",
        };
        assert_eq!(
            resp.headers()[CONTENT_LENGTH],
            want_len,
            "{uri} content-length"
        );
        let (path, range) = body_is_file(resp.body()).expect("file body");
        assert_eq!(
            path, want_path,
            "{uri} resolved to wrong file (cache key collision?)"
        );
        assert_eq!(range, None);
    }

    fs::remove_dir_all(&root).ok();
}

#[tokio::test]
async fn an_atomically_replaced_file_is_served_at_once() {
    let root = temp_root("resolve-replace");
    let path = root.join("a.txt");
    fs::write(&path, b"old").unwrap();
    let vhost = Arc::new(VHostConfig {
        doc_root: root.clone(),
        allow_symbol_link: true,
        ..Default::default()
    });
    let server = Arc::new(make_server());
    let handler = StaticFiles::new();

    let mut first_ctx = make_ctx(server.clone(), vhost.clone());
    let first = handler
        .handle(&mut first_ctx, req(Method::GET, "/a.txt"))
        .await
        .unwrap();
    let old_etag = first.headers()[ETAG].clone();
    assert_eq!(first.headers()[CONTENT_LENGTH], "3");

    let replacement = root.join("replacement.txt");
    fs::write(&replacement, b"replacement-body").unwrap();
    fs::rename(&replacement, &path).unwrap();

    let mut conditional = req(Method::GET, "/a.txt");
    conditional
        .headers_mut()
        .insert(IF_NONE_MATCH, old_etag.clone());
    let mut second_ctx = make_ctx(server.clone(), vhost.clone());
    let second = handler.handle(&mut second_ctx, conditional).await.unwrap();
    assert_eq!(second.status(), StatusCode::OK);
    assert_eq!(second.headers()[CONTENT_LENGTH], "16");
    assert_ne!(second.headers()[ETAG], old_etag);
    match second.body() {
        Body::File(f) => assert_eq!(f.len, 16),
        _ => panic!("expected file body"),
    }
    assert_eq!(read_file_body(second.body()), b"replacement-body");

    let same_size = root.join("same-size.txt");
    fs::write(&same_size, b"different-body!!").unwrap();
    let second_etag = second.headers()[ETAG].clone();
    fs::rename(&same_size, &path).unwrap();
    let mut third_req = req(Method::GET, "/a.txt");
    third_req
        .headers_mut()
        .insert(IF_NONE_MATCH, second_etag.clone());
    let mut third_ctx = make_ctx(server, vhost);
    let third = handler.handle(&mut third_ctx, third_req).await.unwrap();
    assert_eq!(third.status(), StatusCode::OK);
    assert_eq!(third.headers()[CONTENT_LENGTH], "16");
    assert_ne!(third.headers()[ETAG], second_etag);
    assert_eq!(read_file_body(third.body()), b"different-body!!");

    fs::remove_dir_all(&root).ok();
}

#[test]
fn a_resolved_file_carries_the_identity_of_its_descriptor() {
    let root = temp_root("resolve-change");
    let path = root.join("a.txt");
    fs::write(&path, b"example").unwrap();
    let dir = StaticFiles::new().open_root(&root).unwrap();
    let Resolved::File(file) = resolve_file(
        &dir,
        &root,
        Path::new("a.txt"),
        false,
        &[],
        false,
        false,
        false,
    )
    .unwrap() else {
        panic!("regular file expected");
    };
    let verified = VerifiedFileId::from_resolved(&file);
    let md = file.file.as_ref().unwrap().metadata().unwrap();
    assert_eq!(verified.device, md.dev());
    assert_eq!(verified.ctime_secs, md.ctime());
    assert_eq!(verified.ctime_nanos, md.ctime_nsec() as u32);
    fs::remove_dir_all(&root).unwrap();
}

#[tokio::test]
async fn a_repeated_file_response_carries_its_descriptor() {
    use std::io::Read as _;

    let root = temp_root("resolve-cache-fd");
    fs::write(root.join("a.txt"), b"selected bytes").unwrap();
    let vhost = Arc::new(VHostConfig {
        doc_root: root.clone(),
        allow_symbol_link: true,
        ..Default::default()
    });
    let server = Arc::new(make_server());
    let handler = StaticFiles::new();

    let mut first_ctx = make_ctx(server.clone(), vhost.clone());
    let first = handler
        .handle(&mut first_ctx, req(Method::GET, "/a.txt"))
        .await
        .unwrap();
    assert!(matches!(first.body(), Body::File(f) if f.file.is_some()));

    let mut second_ctx = make_ctx(server, vhost);
    let second = handler
        .handle(&mut second_ctx, req(Method::GET, "/a.txt"))
        .await
        .unwrap();
    let Body::File(mut body) = second.into_body() else {
        panic!("the second response must be a file body");
    };
    let mut pinned = body
        .file
        .take()
        .expect("the second response must carry its descriptor");
    let mut bytes = Vec::new();
    pinned.read_to_end(&mut bytes).unwrap();
    assert_eq!(bytes, b"selected bytes");

    fs::remove_dir_all(&root).ok();
}

#[tokio::test]
async fn head_has_no_body() {
    let root = temp_root("head");
    fs::write(root.join("a.txt"), b"abcdef").unwrap();
    let vhost = Arc::new(VHostConfig {
        doc_root: root.clone(),
        ..Default::default()
    });
    let mut ctx = make_ctx(Arc::new(make_server()), vhost);

    let resp = serve(&mut ctx, req(Method::HEAD, "/a.txt")).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers()[CONTENT_LENGTH], "6");
    assert!(matches!(resp.body(), Body::Empty));
    fs::remove_dir_all(&root).ok();
}

#[tokio::test]
async fn head_ignores_range_and_keeps_full_representation_length() {
    let root = temp_root("headrange");
    fs::write(root.join("a.txt"), b"abcdef").unwrap();
    let vhost = Arc::new(VHostConfig {
        doc_root: root.clone(),
        ..Default::default()
    });
    let mut ctx = make_ctx(Arc::new(make_server()), vhost);
    let mut request = req(Method::HEAD, "/a.txt");
    request
        .headers_mut()
        .insert(RANGE, HeaderValue::from_static("bytes=0-2"));

    let resp = serve(&mut ctx, request).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers()[CONTENT_LENGTH], "6");
    assert!(!resp.headers().contains_key(CONTENT_RANGE));
    assert!(matches!(resp.body(), Body::Empty));
    fs::remove_dir_all(&root).ok();
}

#[tokio::test]
async fn missing_file_404() {
    let root = temp_root("404");
    let vhost = Arc::new(VHostConfig {
        doc_root: root.clone(),
        ..Default::default()
    });
    let mut ctx = make_ctx(Arc::new(make_server()), vhost);

    let err = expect_err(serve(&mut ctx, req(Method::GET, "/nope.txt")).await);
    assert!(matches!(err, HandlerError::NotFound));
    assert_eq!(err.status(), StatusCode::NOT_FOUND);
    fs::remove_dir_all(&root).ok();
}

#[tokio::test]
async fn directory_index_served() {
    let root = temp_root("index");
    fs::write(root.join("index.html"), b"<h1>hi</h1>").unwrap();
    // vhost has no index_files -> falls back to server index_files.
    let vhost = Arc::new(VHostConfig {
        doc_root: root.clone(),
        ..Default::default()
    });
    let mut ctx = make_ctx(Arc::new(make_server()), vhost);

    let resp = serve(&mut ctx, req(Method::GET, "/")).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers()[CONTENT_TYPE], "text/html");
    let (path, _) = body_is_file(resp.body()).unwrap();
    assert_eq!(path, root.join("index.html"));
    fs::remove_dir_all(&root).ok();
}

#[tokio::test]
async fn directory_no_index_404() {
    // OLS parity: a directory (trailing slash) with no index file and autoindex
    // off returns SC_404, not 403. 403 is reserved for EACCES.
    let root = temp_root("noindex");
    fs::create_dir_all(root.join("sub")).unwrap();
    let vhost = Arc::new(VHostConfig {
        doc_root: root.clone(),
        ..Default::default()
    });
    let mut ctx = make_ctx(Arc::new(make_server()), vhost);

    let err = expect_err(serve(&mut ctx, req(Method::GET, "/sub/")).await);
    assert!(matches!(err, HandlerError::DirWithoutIndex));
    assert_eq!(err.status(), StatusCode::NOT_FOUND);
    assert_eq!(err.status(), StatusCode::NOT_FOUND);
    fs::remove_dir_all(&root).ok();
}

#[tokio::test]
async fn traversal_rejected() {
    let root = temp_root("traverse");
    fs::create_dir_all(root.join("pub")).unwrap();
    fs::write(root.join("secret.txt"), b"TOP SECRET").unwrap();
    fs::write(root.join("pub/ok.txt"), b"ok").unwrap();

    // doc_root is the "pub" subdir; ../secret.txt must not be reachable.
    let vhost = Arc::new(VHostConfig {
        doc_root: root.join("pub"),
        ..Default::default()
    });
    let mut ctx = make_ctx(Arc::new(make_server()), vhost);

    // Lexical escape is caught by clean_request_path -> Forbidden.
    let err = expect_err(serve(&mut ctx, req(Method::GET, "/../secret.txt")).await);
    assert!(matches!(
        err,
        HandlerError::Forbidden | HandlerError::NotFound
    ));

    // Sanity: a legit file under doc_root still works.
    let ok = serve(&mut ctx, req(Method::GET, "/ok.txt")).await.unwrap();
    assert_eq!(ok.status(), StatusCode::OK);
    fs::remove_dir_all(&root).ok();
}

#[tokio::test]
async fn directory_index_traversal_rejected() {
    // (#244) A .htaccess/vhost DirectoryIndex entry is config-controlled, not
    // the lexically-cleaned request path. Entries carrying `..` (or absolute)
    // must be skipped fail-closed, never opened beneath-or-beyond the docroot.
    let root = temp_root("idxtv");
    fs::create_dir_all(root.join("sub")).unwrap();
    fs::write(root.join("sub/index.html"), b"safe").unwrap();
    fs::write(root.join("index.html"), b"root-safe").unwrap();
    fs::write(root.join("secret.txt"), b"TOP SECRET").unwrap();

    let vhost = Arc::new(VHostConfig {
        doc_root: root.join("sub"),
        index_files: vec![
            "../../secret.txt".to_string(),
            "../secret.txt".to_string(),
            "/etc/passwd".to_string(),
            "..\\secret.txt".to_string(),
            "index.html".to_string(),
        ],
        ..Default::default()
    });
    let mut ctx = make_ctx(Arc::new(make_server()), vhost);

    // doc_root IS the "sub" dir: GET / resolves its index. Hostile entries must
    // be skipped; only index.html may answer.
    let resp = serve(&mut ctx, req(Method::GET, "/")).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let (path, _) = body_is_file(resp.body()).unwrap();
    assert_eq!(path, root.join("sub/index.html"));
    assert!(
        !read_file_body(resp.body())
            .windows(10)
            .any(|w| w == b"TOP SECRET")
    );

    // Root-dir request with the same hostile list: still serves index.html.
    let vhost = Arc::new(VHostConfig {
        doc_root: root.clone(),
        index_files: vec!["../sub/index.html".to_string(), "index.html".to_string()],
        ..Default::default()
    });
    let mut ctx = make_ctx(Arc::new(make_server()), vhost);
    let resp = serve(&mut ctx, req(Method::GET, "/")).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let (path, _) = body_is_file(resp.body()).unwrap();
    assert_eq!(path, root.join("index.html"));
    fs::remove_dir_all(&root).ok();
}

#[tokio::test]
async fn no_symlink_vhost_pins_selected_inode_without_buffering() {
    // With followSymbolLink off, the response body carries the exact descriptor selected by the
    // confined open. Replacing the pathname after resolution cannot change the served bytes, and
    // the handler does not allocate a whole-file cache entry per request.
    let root = temp_root("nosym-cached");
    fs::write(root.join("hello.txt"), b"verified-bytes").unwrap();

    let vhost = Arc::new(VHostConfig {
        doc_root: root.clone(),
        allow_symbol_link: false,
        ..Default::default()
    });
    let mut ctx = make_ctx(Arc::new(make_server()), vhost);
    let resp = serve(&mut ctx, req(Method::GET, "/hello.txt"))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let Body::File(file) = resp.body() else {
        panic!("expected Body::File")
    };
    assert!(file.file.is_some(), "selected inode must remain pinned");
    assert!(
        file.cached.is_none(),
        "handler must not buffer the whole file"
    );
    fs::write(root.join("replacement.txt"), b"new-path-bytes").unwrap();
    fs::rename(root.join("replacement.txt"), root.join("hello.txt")).unwrap();
    assert_eq!(fs::read(root.join("hello.txt")).unwrap(), b"new-path-bytes");
    assert_eq!(read_file_body(resp.body()), b"verified-bytes");

    // Symlink-following mode also carries its selected descriptor and no duplicate body.
    let vhost2 = Arc::new(VHostConfig {
        doc_root: root.clone(),
        allow_symbol_link: true,
        ..Default::default()
    });
    let mut ctx2 = make_ctx(Arc::new(make_server()), vhost2);
    let resp2 = serve(&mut ctx2, req(Method::GET, "/hello.txt"))
        .await
        .unwrap();
    match resp2.body() {
        Body::File(f) => {
            assert!(f.file.is_some());
            assert!(f.cached.is_none());
        }
        _ => panic!("expected Body::File"),
    }

    fs::remove_dir_all(&root).ok();
}

#[tokio::test]
async fn symlink_escape_blocked_when_disallowed() {
    let root = temp_root("symesc");
    fs::create_dir_all(root.join("pub")).unwrap();
    fs::write(root.join("outside.txt"), b"SECRET").unwrap();
    // symlink pub/leak -> ../outside.txt (escapes doc_root via symlink)
    std::os::unix::fs::symlink(root.join("outside.txt"), root.join("pub/leak.txt")).unwrap();

    // allow_symbol_link = false (default): RESOLVE_NO_SYMLINKS must block it.
    let vhost = Arc::new(VHostConfig {
        doc_root: root.join("pub"),
        allow_symbol_link: false,
        ..Default::default()
    });
    let mut ctx = make_ctx(Arc::new(make_server()), vhost);
    let res = serve(&mut ctx, req(Method::GET, "/leak.txt")).await;
    assert!(
        res.is_err(),
        "symlink escape should be blocked when symlinks disallowed"
    );

    fs::remove_dir_all(&root).ok();
}

#[tokio::test]
async fn symlink_followed_when_allowed() {
    let root = temp_root("symok");
    fs::create_dir_all(root.join("pub")).unwrap();
    fs::write(root.join("pub/real.txt"), b"data123").unwrap();
    // symlink within the tree, target stays beneath doc_root.
    std::os::unix::fs::symlink(root.join("pub/real.txt"), root.join("pub/alias.txt")).unwrap();

    let vhost = Arc::new(VHostConfig {
        doc_root: root.join("pub"),
        allow_symbol_link: true,
        ..Default::default()
    });
    let mut ctx = make_ctx(Arc::new(make_server()), vhost);
    let resp = serve(&mut ctx, req(Method::GET, "/alias.txt"))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers()[CONTENT_LENGTH], "7");
    let target = resp
        .extensions()
        .get::<ResolvedTargetPath>()
        .expect("resolved target extension");
    assert_eq!(
        target.0,
        fs::canonicalize(root.join("pub/real.txt")).unwrap()
    );
    let lexical = resp
        .extensions()
        .get::<LexicalTargetPath>()
        .expect("lexical symlink target extension");
    assert_eq!(lexical.0, root.join("pub/alias.txt"));
    fs::remove_dir_all(&root).ok();
}

#[tokio::test]
async fn symlink_target_is_pinned_into_file_body_before_consumption() {
    let root = temp_root("sym-pin");
    let first_target = root.join("first.txt");
    let second_target = root.join("second.txt");
    let alias = root.join("alias.txt");
    fs::write(&first_target, b"first-target").unwrap();
    fs::write(&second_target, b"second-target").unwrap();
    std::os::unix::fs::symlink(&first_target, &alias).unwrap();

    let vhost = Arc::new(VHostConfig {
        doc_root: root.clone(),
        allow_symbol_link: true,
        ..Default::default()
    });
    let mut server = make_server();
    server.security.access_deny_dir = vec!["/nonexistent-denied/*".into()];
    let server = Arc::new(server);
    let handler = StaticFiles::new();
    let mut first_ctx = make_ctx(server.clone(), vhost.clone());
    let first = handler
        .handle(&mut first_ctx, req(Method::GET, "/alias.txt"))
        .await
        .unwrap();
    let Body::File(first_body) = first.body() else {
        panic!("expected file body");
    };
    assert_eq!(first_body.path, fs::canonicalize(&first_target).unwrap());

    fs::remove_file(&alias).unwrap();
    std::os::unix::fs::symlink(&second_target, &alias).unwrap();
    assert_eq!(read_file_body(first.body()), b"first-target");

    let mut second_ctx = make_ctx(server, vhost);
    let second = handler
        .handle(&mut second_ctx, req(Method::GET, "/alias.txt"))
        .await
        .unwrap();
    assert_eq!(read_file_body(second.body()), b"second-target");
    fs::remove_dir_all(&root).ok();
}

#[tokio::test]
async fn range_request_206() {
    let root = temp_root("range");
    fs::write(root.join("data.txt"), b"0123456789").unwrap();
    let vhost = Arc::new(VHostConfig {
        doc_root: root.clone(),
        ..Default::default()
    });
    let mut ctx = make_ctx(Arc::new(make_server()), vhost);

    let mut request = req(Method::GET, "/data.txt");
    request
        .headers_mut()
        .insert(RANGE, HeaderValue::from_static("bytes=2-5"));
    let resp = serve(&mut ctx, request).await.unwrap();
    assert_eq!(resp.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(resp.headers()[CONTENT_RANGE], "bytes 2-5/10");
    assert_eq!(resp.headers()[CONTENT_LENGTH], "4");
    match resp.into_body() {
        Body::Full(body) => assert_eq!(&body[..], b"2345"),
        Body::File(body) => assert_eq!(body.range, Some((2, 5))),
        _ => panic!("range response must have a bounded body"),
    }
    fs::remove_dir_all(&root).ok();
}

#[tokio::test]
async fn range_unsatisfiable_416() {
    let root = temp_root("range416");
    fs::write(root.join("data.txt"), b"0123456789").unwrap();
    let vhost = Arc::new(VHostConfig {
        doc_root: root.clone(),
        ..Default::default()
    });
    let mut ctx = make_ctx(Arc::new(make_server()), vhost);

    let mut request = req(Method::GET, "/data.txt");
    request
        .headers_mut()
        .insert(RANGE, HeaderValue::from_static("bytes=50-60"));
    let resp = serve(&mut ctx, request).await.unwrap();
    assert_eq!(resp.status(), StatusCode::RANGE_NOT_SATISFIABLE);
    assert_eq!(resp.headers()[CONTENT_RANGE], "bytes */10");
    fs::remove_dir_all(&root).ok();
}

#[tokio::test]
async fn conditional_inm_304() {
    let root = temp_root("inm");
    fs::write(root.join("c.txt"), b"cacheable").unwrap();
    let vhost = Arc::new(VHostConfig {
        doc_root: root.clone(),
        ..Default::default()
    });
    let mut ctx = make_ctx(Arc::new(make_server()), vhost);

    // First fetch to learn the ETag.
    let first = serve(&mut ctx, req(Method::GET, "/c.txt")).await.unwrap();
    let etag = first.headers()[ETAG].to_str().unwrap().to_string();

    // Re-request with If-None-Match.
    let mut request = req(Method::GET, "/c.txt");
    request
        .headers_mut()
        .insert(IF_NONE_MATCH, HeaderValue::from_str(&etag).unwrap());
    let resp = serve(&mut ctx, request).await.unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_MODIFIED);
    assert!(matches!(resp.body(), Body::Empty));
    // ETag still present on 304.
    assert_eq!(resp.headers()[ETAG], etag.as_str());
    fs::remove_dir_all(&root).ok();
}

#[tokio::test]
async fn conditional_inm_star_works_when_etags_are_disabled() {
    let root = temp_root("inm-star-no-etag");
    fs::write(root.join("c.txt"), b"cacheable").unwrap();
    let vhost = Arc::new(VHostConfig {
        doc_root: root.clone(),
        ..Default::default()
    });
    let mut server = make_server();
    server.tuning.file_etag = 0;
    let mut ctx = make_ctx(Arc::new(server), vhost);

    let mut request = req(Method::GET, "/c.txt");
    request
        .headers_mut()
        .insert(IF_NONE_MATCH, HeaderValue::from_static("*"));
    let resp = serve(&mut ctx, request).await.unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_MODIFIED);
    assert!(!resp.headers().contains_key(ETAG));
    assert!(matches!(resp.body(), Body::Empty));
    fs::remove_dir_all(&root).ok();
}

#[tokio::test]
async fn conditional_ims_304() {
    let root = temp_root("ims");
    let file = root.join("c.txt");
    fs::write(&file, b"cacheable").unwrap();
    // Pin mtime well in the past so "now" If-Modified-Since yields 304.
    let mtime = SystemTime::now() - Duration::from_secs(3600);
    let ft = filetime_from(mtime);
    set_mtime(&file, ft);

    let vhost = Arc::new(VHostConfig {
        doc_root: root.clone(),
        ..Default::default()
    });
    let mut ctx = make_ctx(Arc::new(make_server()), vhost);

    let mut request = req(Method::GET, "/c.txt");
    let now = httpdate::fmt_http_date(SystemTime::now());
    request
        .headers_mut()
        .insert(IF_MODIFIED_SINCE, HeaderValue::from_str(&now).unwrap());
    let resp = serve(&mut ctx, request).await.unwrap();
    assert_eq!(resp.status(), StatusCode::NOT_MODIFIED);
    fs::remove_dir_all(&root).ok();
}

#[tokio::test]
async fn if_match_mismatch_returns_412() {
    let root = temp_root("ifmatch");
    fs::write(root.join("c.txt"), b"cacheable").unwrap();
    let vhost = Arc::new(VHostConfig {
        doc_root: root.clone(),
        ..Default::default()
    });
    let mut ctx = make_ctx(Arc::new(make_server()), vhost);

    let mut request = req(Method::GET, "/c.txt");
    request
        .headers_mut()
        .insert(IF_MATCH, HeaderValue::from_static("\"bogus\""));
    let resp = serve(&mut ctx, request).await.unwrap();
    assert_eq!(resp.status(), StatusCode::PRECONDITION_FAILED);
    assert!(matches!(resp.body(), Body::Empty));
    fs::remove_dir_all(&root).ok();
}

#[tokio::test]
async fn if_unmodified_since_stale_returns_412() {
    let root = temp_root("ius");
    let file = root.join("c.txt");
    fs::write(&file, b"cacheable").unwrap();
    let mtime = SystemTime::now();
    set_mtime(&file, filetime_from(mtime));
    let vhost = Arc::new(VHostConfig {
        doc_root: root.clone(),
        ..Default::default()
    });
    let mut ctx = make_ctx(Arc::new(make_server()), vhost);

    let mut request = req(Method::GET, "/c.txt");
    let stale = httpdate::fmt_http_date(mtime - Duration::from_secs(3600));
    request
        .headers_mut()
        .insert(IF_UNMODIFIED_SINCE, HeaderValue::from_str(&stale).unwrap());
    let resp = serve(&mut ctx, request).await.unwrap();
    assert_eq!(resp.status(), StatusCode::PRECONDITION_FAILED);
    assert!(matches!(resp.body(), Body::Empty));
    fs::remove_dir_all(&root).ok();
}

#[tokio::test]
async fn if_range_mismatch_serves_full() {
    let root = temp_root("ifrange");
    fs::write(root.join("d.txt"), b"0123456789").unwrap();
    let vhost = Arc::new(VHostConfig {
        doc_root: root.clone(),
        ..Default::default()
    });
    let mut ctx = make_ctx(Arc::new(make_server()), vhost);

    let mut request = req(Method::GET, "/d.txt");
    request
        .headers_mut()
        .insert(RANGE, HeaderValue::from_static("bytes=2-5"));
    // If-Range with a stale ETag → must ignore Range and return full 200.
    request
        .headers_mut()
        .insert(IF_RANGE, HeaderValue::from_static("\"stale-etag\""));
    let resp = serve(&mut ctx, request).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let (_, range) = body_is_file(resp.body()).unwrap();
    assert_eq!(range, None);
    fs::remove_dir_all(&root).ok();
}

#[tokio::test]
async fn post_method_405() {
    let root = temp_root("post");
    fs::write(root.join("x.txt"), b"x").unwrap();
    let vhost = Arc::new(VHostConfig {
        doc_root: root.clone(),
        ..Default::default()
    });
    let mut ctx = make_ctx(Arc::new(make_server()), vhost);

    let resp = serve(&mut ctx, req(Method::POST, "/x.txt")).await.unwrap();
    assert_eq!(resp.status(), StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(resp.headers()[http::header::ALLOW], "GET, HEAD");
    fs::remove_dir_all(&root).ok();
}

// ----------------------------------------------------------------------------
// Read-only smoke test against the live /web tree. Ignored by default (touches
// the production filesystem read-only); run with `--ignored` to exercise it.
// ----------------------------------------------------------------------------

#[tokio::test]
#[ignore = "reads the live /web production tree; run explicitly with --ignored"]
async fn real_web_public_html_index() {
    let root = PathBuf::from("/web/public_html");
    if !root.join("index.html").exists() {
        eprintln!("skipping: /web/public_html/index.html not present");
        return;
    }
    // Mirror the live install: vhost allows symlinks under public_html.
    let vhost = Arc::new(VHostConfig {
        doc_root: root.clone(),
        allow_symbol_link: true,
        ..Default::default()
    });
    let mut server = make_server();
    // Use a realistic html mime mapping.
    server
        .mime
        .by_suffix
        .insert("html".into(), "text/html".into());
    let mut ctx = make_ctx(Arc::new(server), vhost);

    // Directory -> index.html
    let resp = serve(&mut ctx, req(Method::GET, "/")).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let (path, _) = body_is_file(resp.body()).unwrap();
    assert_eq!(path, root.join("index.html"));
    assert!(resp.headers().contains_key(ETAG));
    assert!(resp.headers().contains_key(LAST_MODIFIED));

    // A traversal attempt must never reach /etc/passwd.
    let escaped = serve(&mut ctx, req(Method::GET, "/../../etc/passwd")).await;
    assert!(escaped.is_err(), "traversal out of /web must fail");

    // robots.txt is a real file in this tree.
    if root.join("robots.txt").exists() {
        let r = serve(&mut ctx, req(Method::GET, "/robots.txt"))
            .await
            .unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(r.headers()[ACCEPT_RANGES], "bytes");
    }
}

// --- small mtime helpers (avoid extra deps; use libc utimensat via std) ----

/// We only need to push mtime into the past; do it with a direct utimensat
/// through rustix to avoid pulling in the `filetime` crate.
struct Ft {
    secs: i64,
}

fn filetime_from(t: SystemTime) -> Ft {
    let secs = t
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    Ft { secs }
}

fn set_mtime(path: &Path, ft: Ft) {
    use rustix::fs::Timespec;
    use rustix::fs::{AtFlags, Timestamps, utimensat};
    let ts = Timestamps {
        last_access: Timespec {
            tv_sec: ft.secs,
            tv_nsec: 0,
        },
        last_modification: Timespec {
            tv_sec: ft.secs,
            tv_nsec: 0,
        },
    };
    let dir = rustix::fs::open(
        path.parent().unwrap(),
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .unwrap();
    let name = path.file_name().unwrap().to_string_lossy().to_string();
    utimensat(&dir, name, &ts, AtFlags::empty()).unwrap();
}

// ---- DirectorySlash (Apache mod_dir / OLS redirectDir) ----------------------

/// A directory requested WITHOUT a trailing slash 301-redirects to add it,
/// regardless of whether an index exists (the index resolves on the re-request).
#[tokio::test]
async fn directory_no_slash_redirects_301() {
    let root = temp_root("dirslash");
    fs::create_dir(root.join("sub")).unwrap();
    fs::write(root.join("sub/index.html"), b"<h1>hi</h1>").unwrap();
    let vhost = Arc::new(VHostConfig {
        doc_root: root.clone(),
        ..Default::default()
    });
    let mut ctx = make_ctx(Arc::new(make_server()), vhost);

    let resp = serve(&mut ctx, req(Method::GET, "/sub")).await.unwrap();
    assert_eq!(resp.status(), StatusCode::MOVED_PERMANENTLY);
    assert_eq!(resp.headers()[LOCATION], "/sub/");
    fs::remove_dir_all(&root).ok();
}

/// The slashed form serves the index (200) — the redirect target works.
#[tokio::test]
async fn directory_with_slash_serves_index_200() {
    let root = temp_root("dirslash_idx");
    fs::create_dir(root.join("sub")).unwrap();
    fs::write(root.join("sub/index.html"), b"<h1>hi</h1>").unwrap();
    let vhost = Arc::new(VHostConfig {
        doc_root: root.clone(),
        ..Default::default()
    });
    let mut ctx = make_ctx(Arc::new(make_server()), vhost);

    let resp = serve(&mut ctx, req(Method::GET, "/sub/")).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let (path, _) = body_is_file(resp.body()).expect("file body");
    assert_eq!(path, root.join("sub/index.html"));
    fs::remove_dir_all(&root).ok();
}

/// The DirectorySlash redirect preserves the query string.
#[tokio::test]
async fn directory_no_slash_preserves_query() {
    let root = temp_root("dirslash_q");
    fs::create_dir(root.join("builds")).unwrap();
    let vhost = Arc::new(VHostConfig {
        doc_root: root.clone(),
        ..Default::default()
    });
    let mut ctx = make_ctx(Arc::new(make_server()), vhost);

    let resp = serve(&mut ctx, req(Method::GET, "/builds?a=1&b=2"))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::MOVED_PERMANENTLY);
    assert_eq!(resp.headers()[LOCATION], "/builds/?a=1&b=2");
    fs::remove_dir_all(&root).ok();
}

/// Regression (#93): the DirectorySlash 301 Location is built from the lexically-normalized
/// path, not the raw `uri().path()` — redundant `.`/`..`/`//` segments collapse so the redirect
/// is canonical, and with exactly one leading slash it can never become a protocol-relative
/// (`//host`) off-origin redirect.
#[tokio::test]
async fn directory_no_slash_location_is_canonical() {
    let root = temp_root("dirslash_canon");
    fs::create_dir(root.join("sub")).unwrap();
    let vhost = Arc::new(VHostConfig {
        doc_root: root.clone(),
        ..Default::default()
    });
    let mut ctx = make_ctx(Arc::new(make_server()), vhost);

    // Each raw form resolves to the "sub" directory; the Location must be the canonical "/sub/".
    // (A leading `//` is parsed as a URI authority, not a path, so it's exercised by the unit
    // test on `directory_slash_redirect` rather than end-to-end here.)
    for raw in ["/./sub", "/a/../sub", "/sub/."] {
        let resp = serve(&mut ctx, req(Method::GET, raw)).await.unwrap();
        // "/sub/." has no trailing slash and maps to the dir → DirectorySlash like the others.
        assert_eq!(resp.status(), StatusCode::MOVED_PERMANENTLY, "{raw}");
        assert_eq!(
            resp.headers()[LOCATION],
            "/sub/",
            "{raw}: Location must be canonical + same-origin"
        );
    }
    fs::remove_dir_all(&root).ok();
}

/// A slashless directory with NO index still redirects (Apache order: add the
/// slash first; the 404-for-no-index happens on the slashed re-request).
#[tokio::test]
async fn directory_no_slash_no_index_still_redirects() {
    let root = temp_root("dirslash_noidx");
    fs::create_dir(root.join("data")).unwrap();
    fs::write(root.join("data/x.bin"), b"x").unwrap(); // non-index file present
    let vhost = Arc::new(VHostConfig {
        doc_root: root.clone(),
        ..Default::default()
    });
    let mut ctx = make_ctx(Arc::new(make_server()), vhost);

    let resp = serve(&mut ctx, req(Method::GET, "/data")).await.unwrap();
    assert_eq!(resp.status(), StatusCode::MOVED_PERMANENTLY);
    assert_eq!(resp.headers()[LOCATION], "/data/");
    // ...and the slashed form with no index 404s (autoindex off).
    let resp2 = serve(&mut ctx, req(Method::GET, "/data/")).await;
    let err = expect_err(resp2);
    assert!(matches!(err, HandlerError::DirWithoutIndex));
    assert_eq!(err.status(), StatusCode::NOT_FOUND);
    fs::remove_dir_all(&root).ok();
}

/// Nested directories redirect at the full path.
#[tokio::test]
async fn nested_directory_no_slash_redirects() {
    let root = temp_root("dirslash_nested");
    fs::create_dir_all(root.join("a/b")).unwrap();
    let vhost = Arc::new(VHostConfig {
        doc_root: root.clone(),
        ..Default::default()
    });
    let mut ctx = make_ctx(Arc::new(make_server()), vhost);

    let resp = serve(&mut ctx, req(Method::GET, "/a/b")).await.unwrap();
    assert_eq!(resp.status(), StatusCode::MOVED_PERMANENTLY);
    assert_eq!(resp.headers()[LOCATION], "/a/b/");
    fs::remove_dir_all(&root).ok();
}

/// A regular file is served normally — no spurious redirect.
#[tokio::test]
async fn file_request_not_redirected() {
    let root = temp_root("dirslash_file");
    fs::write(root.join("page.html"), b"<h1>p</h1>").unwrap();
    let vhost = Arc::new(VHostConfig {
        doc_root: root.clone(),
        ..Default::default()
    });
    let mut ctx = make_ctx(Arc::new(make_server()), vhost);

    let resp = serve(&mut ctx, req(Method::GET, "/page.html"))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    fs::remove_dir_all(&root).ok();
}

// ----------------------------------------------------------------------------
// Intermediate-component symlink traversal (item 17)
// ----------------------------------------------------------------------------
//
// With allow_symbol_link=false the resolver uses
// openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS). When openat2 is unsupported by
// the kernel *or filesystem* (ENOSYS/EOPNOTSUPP — overlayfs/Docker, some
// FUSE/NFS) the resolver now FAILS CLOSED instead of falling back to a single
// openat(O_NOFOLLOW), which would only guard the final component and let an
// in-docroot intermediate symlink (`link -> /etc`, request `link/passwd`)
// escape the tree. These tests assert the escape is refused end-to-end; the
// fallback branch itself is unreachable on a normal kernel, but its removal
// means no path can degrade to the weaker check.

/// `link -> /etc` is an in-docroot intermediate symlink with an absolute target;
/// `link/passwd` must be refused, never served, with symlinks disallowed.
#[tokio::test]
async fn intermediate_symlink_absolute_target_refused() {
    let root = temp_root("symint_abs");
    std::os::unix::fs::symlink("/etc", root.join("link")).unwrap();

    let vhost = Arc::new(VHostConfig {
        doc_root: root.clone(),
        allow_symbol_link: false,
        ..Default::default()
    });
    let mut ctx = make_ctx(Arc::new(make_server()), vhost);

    let res = serve(&mut ctx, req(Method::GET, "/link/passwd")).await;
    match res {
        Err(HandlerError::NotFound) | Err(HandlerError::Forbidden) => {}
        Err(other) => panic!("expected NotFound/Forbidden, got {other:?}"),
        Ok(resp) => panic!("intermediate symlink traversed; status {}", resp.status()),
    }
    fs::remove_dir_all(&root).ok();
}

/// `docroot/link -> ../outside` (relative target escaping the docroot through an
/// intermediate component); `link/secret.txt` must also be refused.
#[tokio::test]
async fn intermediate_symlink_sibling_target_refused() {
    let base = temp_root("symint_sib");
    let root = base.join("docroot");
    let outside = base.join("outside");
    fs::create_dir_all(&root).unwrap();
    fs::create_dir_all(&outside).unwrap();
    fs::write(outside.join("secret.txt"), b"SECRET").unwrap();
    std::os::unix::fs::symlink("../outside", root.join("link")).unwrap();

    let vhost = Arc::new(VHostConfig {
        doc_root: root.clone(),
        allow_symbol_link: false,
        ..Default::default()
    });
    let mut ctx = make_ctx(Arc::new(make_server()), vhost);

    let res = serve(&mut ctx, req(Method::GET, "/link/secret.txt")).await;
    match res {
        Err(HandlerError::NotFound) | Err(HandlerError::Forbidden) => {}
        Err(other) => panic!("expected NotFound/Forbidden, got {other:?}"),
        Ok(resp) => panic!("intermediate symlink traversed; status {}", resp.status()),
    }
    fs::remove_dir_all(&base).ok();
}

/// Directly exercise the resolver primitive: opening a path whose *intermediate*
/// component is a symlink out of the tree must error, never return the escaped
/// file's metadata, when symlinks are disallowed.
#[test]
fn open_beneath_refuses_intermediate_symlink() {
    let root = temp_root("symint_unit");
    std::os::unix::fs::symlink("/etc", root.join("link")).unwrap();
    let root_fd = open_dir(&root).unwrap();

    let res = open_beneath(&root_fd, "link/passwd", false);
    assert!(
        res.is_err(),
        "open_beneath must refuse an intermediate symlink when allow_symlink=false"
    );
    fs::remove_dir_all(&root).ok();
}

/// (audit M3) A FIFO planted in the served tree must not block the caller: the
/// resolver opens with O_NONBLOCK, fstats what actually came back, and refuses
/// non-regular files. Without NONBLOCK a reader-less FIFO parks the thread inside
/// open(2) forever — one stalled executor thread per request. This test doubles as
/// that regression gate: a hang here IS the bug.
#[test]
fn open_beneath_refuses_fifo_without_blocking() {
    let root = temp_root("fifo_unit");
    // std's mkfifo is still unstable and rustix doesn't expose mknod here; the
    // coreutils binary is fine for a test fixture.
    assert!(
        std::process::Command::new("mkfifo")
            .arg(root.join("stall"))
            .status()
            .expect("mkfifo")
            .success()
    );
    let root_fd = open_dir(&root).unwrap();

    // allow_symlink=true permits the fallback arm, but the no-symlink openat2
    // attempt still uses O_NONBLOCK; no writer exists, so a blocking open would
    // never return.
    let res = open_beneath(&root_fd, "stall", true);
    assert!(res.is_err(), "a FIFO must be refused, not served");
    fs::remove_dir_all(&root).ok();
}

/// Open-redirect guard: a path with extra leading slashes is normalized to a
/// single leading slash so the Location can't become protocol-relative.
#[test]
fn directory_slash_redirect_normalizes_leading_slashes() {
    use http::uri::{Authority, Parts, PathAndQuery, Scheme, Uri};
    // Force an origin path of "//evil.com" (can't go through normal parsing,
    // which would treat "//" as an authority) via Uri::from_parts.
    let mut parts = Parts::default();
    parts.scheme = Some(Scheme::HTTPS);
    parts.authority = Some(Authority::from_static("forum.example"));
    parts.path_and_query = Some(PathAndQuery::from_static("//evil.com"));
    let uri = Uri::from_parts(parts).unwrap();
    let resp = directory_slash_redirect(&uri);
    assert_eq!(resp.status(), StatusCode::MOVED_PERMANENTLY);
    // single leading slash → same-origin, NOT protocol-relative "//evil.com/"
    assert_eq!(resp.headers()[LOCATION], "/evil.com/");
}

/// Open-redirect guard (#93): a LITERAL backslash in the path (passed through by the
/// http/httparse parsers — NOT rejected) must be treated as a path separator, so a
/// "/\evil.com" request cannot yield a "/\evil.com/" Location that WHATWG browsers fold
/// to the off-origin "//evil.com/".
#[test]
fn directory_slash_redirect_neutralizes_backslash() {
    use http::uri::{Authority, Parts, PathAndQuery, Scheme, Uri};
    let pq = PathAndQuery::try_from("/\\evil.com")
        .expect("http accepts a literal backslash in the path (the reachability premise of #93)");
    let mut parts = Parts::default();
    parts.scheme = Some(Scheme::HTTPS);
    parts.authority = Some(Authority::from_static("forum.example"));
    parts.path_and_query = Some(pq);
    let uri = Uri::from_parts(parts).unwrap();
    let resp = directory_slash_redirect(&uri);
    assert_eq!(resp.status(), StatusCode::MOVED_PERMANENTLY);
    let loc = resp.headers()[LOCATION].to_str().unwrap();
    // The backslash is a separator now → "/evil.com/", same-origin (NOT "/\evil.com/").
    assert_eq!(
        loc, "/evil.com/",
        "a literal backslash must be neutralized to a same-origin Location"
    );
    assert!(
        !loc.contains('\\'),
        "the Location must contain no literal backslash"
    );
}

// (Tier 2) Precompressed sibling serving: a `.gz`/`.br` sibling is served with
// Content-Encoding when the client accepts it, and the plain file otherwise.
#[tokio::test]
async fn precompressed_sibling_served_with_content_encoding() {
    use std::io::{Read as _, Seek as _, Write as _};

    let root = temp_root("precomp");
    fs::write(root.join("style.css"), b"body{color:red}").unwrap();
    let mut gz = fs::File::create(root.join("style.css.gz")).unwrap();
    gz.write_all(b"\x1f\x8bGZ-BYTES").unwrap();
    drop(gz);
    fs::write(root.join("style.css.br"), b"BR-BYTES").unwrap();

    let vhost = Arc::new(VHostConfig {
        doc_root: root.clone(),
        ..Default::default()
    });
    // Keep canonical target reporting enabled with a benign, nonmatching rule.
    // All fixtures are ordinary regular files inside the temporary docroot.
    let mut server = make_server();
    server.security.access_deny_dir = vec!["/nonexistent-denied/*".into()];
    let mut ctx = make_ctx(Arc::new(server), vhost);

    // No Accept-Encoding: plain identity bytes.
    let resp = serve(&mut ctx, req(Method::GET, "/style.css"))
        .await
        .unwrap();
    assert!(resp.headers().get(CONTENT_ENCODING).is_none());
    let Body::File(f) = resp.into_body() else {
        panic!("plain static body");
    };
    assert!(f.path.ends_with("style.css"), "identity primary served");

    // Accepts gzip+br: br wins (preferred, served first in the ladder).
    let mut req2 = req(Method::GET, "/style.css");
    req2.headers_mut().insert(
        ACCEPT_ENCODING,
        http::HeaderValue::from_static("gzip, deflate, br"),
    );
    let resp2 = serve(&mut ctx, req2).await.unwrap();
    assert_eq!(
        resp2.headers().get(CONTENT_ENCODING).unwrap(),
        "br",
        "br is preferred when the sibling exists"
    );
    assert_eq!(
        resp2.headers().get(VARY).map(|v| v.as_bytes()),
        Some(&b"Accept-Encoding"[..])
    );
    let br_etag = resp2.headers()[ETAG].clone();
    let mut req_br_304 = req(Method::GET, "/style.css");
    req_br_304
        .headers_mut()
        .insert(ACCEPT_ENCODING, http::HeaderValue::from_static("br"));
    req_br_304.headers_mut().insert(IF_NONE_MATCH, br_etag);
    let resp_br_304 = serve(&mut ctx, req_br_304).await.unwrap();
    assert_eq!(resp_br_304.status(), StatusCode::NOT_MODIFIED);
    assert_eq!(resp_br_304.headers().get(VARY).unwrap(), "Accept-Encoding");

    // Accepts gzip only: the .gz sibling is served, marked, with a Vary.
    let mut req_gz = req(Method::GET, "/style.css");
    req_gz
        .headers_mut()
        .insert(ACCEPT_ENCODING, http::HeaderValue::from_static("gzip"));
    let resp_gz = serve(&mut ctx, req_gz).await.unwrap();
    assert_eq!(
        resp_gz.headers().get(CONTENT_ENCODING).unwrap(),
        "gzip",
        "the .gz sibling is served for gzip-capable clients"
    );
    let gzip_etag = resp_gz.headers()[ETAG].clone();
    let mut req_gzip_304 = req(Method::GET, "/style.css");
    req_gzip_304
        .headers_mut()
        .insert(ACCEPT_ENCODING, http::HeaderValue::from_static("gzip"));
    req_gzip_304.headers_mut().insert(IF_NONE_MATCH, gzip_etag);
    let resp_gzip_304 = serve(&mut ctx, req_gzip_304).await.unwrap();
    assert_eq!(resp_gzip_304.status(), StatusCode::NOT_MODIFIED);
    assert_eq!(
        resp_gzip_304.headers().get(VARY).unwrap(),
        "Accept-Encoding"
    );

    // Accepts br (preferred): the .br sibling wins.
    let mut req3 = req(Method::GET, "/style.css");
    req3.headers_mut()
        .insert(ACCEPT_ENCODING, http::HeaderValue::from_static("br"));
    let resp3 = serve(&mut ctx, req3).await.unwrap();
    assert_eq!(resp3.headers().get(CONTENT_ENCODING).unwrap(), "br");
    assert_eq!(resp3.headers()[CONTENT_LENGTH], "8");
    let selected_target = resp3
        .extensions()
        .get::<ResolvedTargetPath>()
        .expect("selected target extension")
        .0
        .clone();
    assert_eq!(
        selected_target,
        fs::canonicalize(root.join("style.css.br")).unwrap()
    );
    let Body::File(f3) = resp3.into_body() else {
        panic!("br static body");
    };
    assert_eq!(f3.path, selected_target, "body and target metadata agree");
    assert_eq!(f3.len, 8, "the selected sibling length is returned");
    let mut pinned = f3.file.expect("the sibling fd is pinned for streaming");
    pinned.rewind().unwrap();
    let mut bytes = Vec::new();
    pinned.read_to_end(&mut bytes).unwrap();
    assert_eq!(bytes, b"BR-BYTES", "the pinned fd is the selected sibling");

    fs::remove_dir_all(&root).ok();
}

#[tokio::test]
async fn precompressed_negotiation_honors_tokens_qvalues_and_wildcards() {
    let root = temp_root("precomp-negotiation");
    fs::write(root.join("style.css"), b"IDENTITY").unwrap();
    fs::write(root.join("style.css.br"), b"BROTLI").unwrap();
    fs::write(root.join("style.css.gz"), b"GZIP").unwrap();
    let vhost = Arc::new(VHostConfig {
        doc_root: root.clone(),
        ..Default::default()
    });
    let mut ctx = make_ctx(Arc::new(make_server()), vhost);

    async fn selected(ctx: &mut ReqCtx, value: &'static str) -> Option<String> {
        let mut request = req(Method::GET, "/style.css");
        request
            .headers_mut()
            .insert(ACCEPT_ENCODING, http::HeaderValue::from_static(value));
        serve(ctx, request)
            .await
            .unwrap()
            .headers()
            .get(CONTENT_ENCODING)
            .map(|v| v.to_str().unwrap().to_owned())
    }

    assert_eq!(selected(&mut ctx, "br;q=0").await, None);
    assert_eq!(
        selected(&mut ctx, "br;q=0, gzip").await.as_deref(),
        Some("gzip")
    );
    assert_eq!(selected(&mut ctx, "BR").await.as_deref(), Some("br"));
    // A wildcard stands for gzip only: it does not promise the client decodes brotli.
    assert_eq!(selected(&mut ctx, "*").await.as_deref(), Some("gzip"));
    assert_eq!(selected(&mut ctx, "xbr").await, None);

    fs::remove_file(root.join("style.css.br")).unwrap();
    assert_eq!(
        selected(&mut ctx, "br").await,
        None,
        "a missing accepted br sibling must not fall back to unadvertised gzip"
    );
    assert_eq!(
        selected(&mut ctx, "gzip;q=0, *").await,
        None,
        "an explicit refusal overrides wildcard acceptance"
    );

    fs::remove_dir_all(&root).ok();
}

// ----------------------------------------------------------------------------
// (Tier 2) multipart/byteranges handler behavior
// ----------------------------------------------------------------------------

/// Regression (#1118): the boundary carried a stack address of the serving
/// thread. It must be random and never embed the stack region.
#[test]
fn multipart_boundary_is_random_and_reveals_no_address() {
    let local = 0u8;
    let region = (&local as *const u8 as usize) >> 16;
    let prefixes: Vec<String> = [region - 1, region, region + 1]
        .iter()
        .map(|r| format!("{r:x}"))
        .collect();
    let mut seen = std::collections::HashSet::new();
    for _ in 0..1000 {
        let boundary = multipart_boundary();
        for prefix in &prefixes {
            assert!(
                !boundary.contains(prefix.as_str()),
                "{boundary} embeds {prefix}"
            );
        }
        assert_eq!(boundary.len(), 32, "{boundary}");
        assert!(
            boundary
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
            "{boundary}"
        );
        assert!(seen.insert(boundary), "boundary repeated");
    }
}

#[tokio::test]
async fn range_multi_serves_framed_multipart_byteranges() {
    let root = temp_root("multipart");
    let data: Vec<u8> = (0u32..1000).map(|i| (i % 251) as u8).collect();
    fs::write(root.join("blob.txt"), &data).unwrap();
    let vhost = Arc::new(VHostConfig {
        doc_root: root.clone(),
        ..Default::default()
    });
    let mut ctx = make_ctx(Arc::new(make_server()), vhost);
    let request = http::Request::builder()
        .method(Method::GET)
        .uri("/blob.txt")
        .header(RANGE, "bytes=100-109,0-9")
        .body(empty_body())
        .unwrap();
    let resp = serve(&mut ctx, request).await.unwrap();
    assert_eq!(resp.status(), StatusCode::PARTIAL_CONTENT);
    let ct = resp.headers()[CONTENT_TYPE].to_str().unwrap().to_owned();
    let boundary = ct
        .strip_prefix("multipart/byteranges; boundary=")
        .expect("multipart content type with boundary")
        .to_owned();
    assert_eq!(resp.headers()[ACCEPT_RANGES], "bytes");
    assert!(resp.headers().contains_key(ETAG));
    assert!(resp.headers().contains_key(LAST_MODIFIED));
    assert!(resp.headers().get(CONTENT_RANGE).is_none());

    let clen = resp.headers()[CONTENT_LENGTH].to_str().unwrap().to_owned();
    let body = match resp.into_body() {
        Body::Full(b) => b,
        _ => panic!("multipart must be a buffered full body"),
    };
    assert_eq!(
        body.len().to_string(),
        clen,
        "Content-Length must be the exact framed length"
    );
    let mut expect = Vec::new();
    for (s, e) in [(0usize, 9usize), (100usize, 109usize)] {
        expect.extend_from_slice(
            format!("\r\n--{boundary}\r\nContent-Type: text/plain\r\nContent-Range: bytes {s}-{e}/1000\r\n\r\n")
                .as_bytes(),
        );
        expect.extend_from_slice(&data[s..=e]);
    }
    expect.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
    assert_eq!(&body[..], &expect[..], "framed entity must be byte-exact");

    fs::remove_dir_all(&root).ok();
}

#[tokio::test]
async fn range_multi_over_materialization_cap_serves_full_200() {
    let root = temp_root("multipartcap");
    let big = vec![b'A'; 9 * 1024 * 1024];
    fs::write(root.join("big.bin"), &big).unwrap();
    let vhost = Arc::new(VHostConfig {
        doc_root: root.clone(),
        ..Default::default()
    });
    let mut ctx = make_ctx(Arc::new(make_server()), vhost);
    // Two ranges whose PART bytes exceed the 8 MiB materialization cap.
    let request = http::Request::builder()
        .method(Method::GET)
        .uri("/big.bin")
        .header(RANGE, "bytes=0-8388607,9000000-9000001")
        .body(empty_body())
        .unwrap();
    let resp = serve(&mut ctx, request).await.unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "cap fallback is a full entity"
    );
    assert_eq!(
        resp.headers()[CONTENT_LENGTH],
        (9 * 1024 * 1024).to_string()
    );

    fs::remove_dir_all(&root).ok();
}

#[tokio::test]
async fn range_multi_all_unsatisfiable_is_416() {
    let root = temp_root("multipart416");
    fs::write(root.join("small.txt"), b"0123456789").unwrap();
    let vhost = Arc::new(VHostConfig {
        doc_root: root.clone(),
        ..Default::default()
    });
    let mut ctx = make_ctx(Arc::new(make_server()), vhost);
    let request = http::Request::builder()
        .method(Method::GET)
        .uri("/small.txt")
        .header(RANGE, "bytes=2000-2100,3000-")
        .body(empty_body())
        .unwrap();
    let resp = serve(&mut ctx, request).await.unwrap();
    assert_eq!(resp.status(), StatusCode::RANGE_NOT_SATISFIABLE);
    assert_eq!(resp.headers()[CONTENT_RANGE], "bytes */10");

    fs::remove_dir_all(&root).ok();
}

#[test]
fn single_range_invalid_forms_are_ignored_not_unsatisfiable() {
    // RFC 9110 §14.1.1 (#630): zero suffix / end<start are invalid -> ignore.
    assert!(matches!(parse_range(b"bytes=-0", 10), RangeOutcome::Ignore));
    assert!(matches!(
        parse_range(b"bytes=5-3", 10),
        RangeOutcome::Ignore
    ));
    assert!(matches!(
        parse_range(b"bytes=99-100", 10),
        RangeOutcome::Unsatisfiable
    ));
    assert!(matches!(
        parse_range(b"bytes=0-9", 10),
        RangeOutcome::Single(0, 9)
    ));
}

#[tokio::test]
async fn multipart_memory_lease_survives_bytes_clones_and_head_needs_no_read() {
    let semaphore = std::sync::Arc::new(tokio::sync::Semaphore::new(16));
    let permit = semaphore.clone().try_acquire_many_owned(8).unwrap();
    let bytes = bytes::Bytes::from_owner(MultipartAllocation {
        data: vec![0; 8],
        _permit: permit,
    });
    let clone = bytes.clone();
    drop(bytes);
    assert_eq!(semaphore.available_permits(), 8);
    drop(clone);
    assert_eq!(semaphore.available_permits(), 16);
    let (body, length) =
        materialize_multipart("test", "text/plain", 8, &[(0, 1), (4, 5)], None, true)
            .await
            .unwrap();
    assert!(matches!(body, Body::Empty));
    assert!(length > 4);
    assert!(
        materialize_multipart("test", "text/plain", 8, &[(0, 1), (4, 5)], None, false)
            .await
            .is_none()
    );
}

/// `/file/` is path info on a static file: 404 (OLS), so a `$`-anchored deny on the
/// file name cannot be bypassed by appending a slash.
#[tokio::test]
async fn file_with_trailing_slash_is_not_found() {
    let root = temp_root("file-slash");
    fs::write(root.join("dump.sql"), b"secret").unwrap();
    let vhost = Arc::new(VHostConfig {
        doc_root: root.clone(),
        ..Default::default()
    });
    let mut ctx = make_ctx(Arc::new(make_server()), vhost);
    for path in ["/dump.sql/", "/dump.sql%2F", "/dump.sql%2f%2f"] {
        let err = expect_err(serve(&mut ctx, req(Method::GET, path)).await);
        assert!(matches!(err, HandlerError::NotFound), "{path}: {err:?}");
    }
    let resp = serve(&mut ctx, req(Method::GET, "/dump.sql"))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn out_of_range_mtime_omits_last_modified_instead_of_panicking() {
    let root = temp_root("mtime-range");
    let cases = [
        (
            "old.txt",
            SystemTime::UNIX_EPOCH - Duration::from_secs(86_400),
        ),
        (
            "far.txt",
            SystemTime::UNIX_EPOCH + Duration::from_secs(253_402_300_800),
        ),
    ];
    let vhost = Arc::new(VHostConfig {
        doc_root: root.clone(),
        ..Default::default()
    });
    let mut exercised = 0;
    for (name, mtime) in cases {
        let path = root.join(name);
        fs::write(&path, b"timestamped").unwrap();
        let file = fs::File::options().write(true).open(&path).unwrap();
        if file.set_modified(mtime).is_err()
            || fs::metadata(&path).unwrap().modified().unwrap() != mtime
        {
            continue;
        }
        exercised += 1;
        for (method, range) in [
            (Method::GET, None),
            (Method::HEAD, None),
            (Method::GET, Some("bytes=0-3")),
        ] {
            let mut ctx = make_ctx(Arc::new(make_server()), vhost.clone());
            let mut request = req(method.clone(), &format!("/{name}"));
            if let Some(r) = range {
                request
                    .headers_mut()
                    .insert(RANGE, HeaderValue::from_static(r));
            }
            let resp = serve(&mut ctx, request).await.unwrap();
            assert!(
                resp.status() == StatusCode::OK || resp.status() == StatusCode::PARTIAL_CONTENT,
                "{name} {method} {range:?}: {}",
                resp.status()
            );
            // A far-future mtime is reported as the request time (#942).
            assert_eq!(
                resp.headers().contains_key(LAST_MODIFIED),
                name == "far.txt",
                "{name}"
            );
        }
        // No Last-Modified, so date validators are ignored rather than compared to 0.
        let mut ctx = make_ctx(Arc::new(make_server()), vhost.clone());
        let mut ims = req(Method::GET, &format!("/{name}"));
        ims.headers_mut().insert(
            IF_MODIFIED_SINCE,
            HeaderValue::from_static("Thu, 01 Jan 1970 00:00:00 GMT"),
        );
        assert_eq!(
            serve(&mut ctx, ims).await.unwrap().status(),
            StatusCode::OK,
            "{name}"
        );
        let mut ranged = req(Method::GET, &format!("/{name}"));
        ranged
            .headers_mut()
            .insert(RANGE, HeaderValue::from_static("bytes=0-3"));
        ranged.headers_mut().insert(
            IF_RANGE,
            HeaderValue::from_static("Thu, 01 Jan 1970 00:00:00 GMT"),
        );
        assert_eq!(
            serve(&mut ctx, ranged).await.unwrap().status(),
            StatusCode::OK,
            "{name}"
        );
    }
    assert!(
        exercised > 0,
        "filesystem accepted neither out-of-range mtime"
    );
    fs::remove_dir_all(&root).ok();
}

#[test]
fn http_date_header_bounds() {
    let max = SystemTime::UNIX_EPOCH + Duration::from_secs(253_402_300_799);
    assert_eq!(
        http_date_header(max).unwrap(),
        "Fri, 31 Dec 9999 23:59:59 GMT"
    );
    assert!(http_date_header(max + Duration::from_secs(1)).is_none());
    assert!(http_date_header(SystemTime::UNIX_EPOCH - Duration::from_secs(1)).is_none());
    assert_eq!(
        http_date_header(SystemTime::UNIX_EPOCH).unwrap(),
        "Thu, 01 Jan 1970 00:00:00 GMT"
    );
}

/// Regression (#887): a sibling response must not advertise byte ranges, since a
/// Range request is answered from the primary's identity bytes.
#[tokio::test]
async fn precompressed_sibling_does_not_advertise_ranges() {
    let root = temp_root("precomp-ranges");
    fs::write(root.join("style.css"), b"IDENTITY").unwrap();
    fs::write(root.join("style.css.gz"), b"GZIP").unwrap();
    let vhost = Arc::new(VHostConfig {
        doc_root: root.clone(),
        ..Default::default()
    });
    let mut ctx = make_ctx(Arc::new(make_server()), vhost);
    for (ae, encoded) in [("gzip", true), ("identity", false)] {
        let mut request = req(Method::GET, "/style.css");
        request
            .headers_mut()
            .insert(ACCEPT_ENCODING, http::HeaderValue::from_static(ae));
        let resp = serve(&mut ctx, request).await.unwrap();
        assert_eq!(
            resp.headers().contains_key(CONTENT_ENCODING),
            encoded,
            "{ae}"
        );
        assert_eq!(resp.headers().contains_key(ACCEPT_RANGES), !encoded, "{ae}");

        // (#992) The revalidation 304 must not re-introduce what its 200 withheld:
        // a cache merges the 304's headers into the stored (encoded) response.
        let mut revalidate = req(Method::GET, "/style.css");
        revalidate
            .headers_mut()
            .insert(ACCEPT_ENCODING, http::HeaderValue::from_static(ae));
        revalidate
            .headers_mut()
            .insert(IF_NONE_MATCH, resp.headers()[ETAG].clone());
        let not_modified = serve(&mut ctx, revalidate).await.unwrap();
        assert_eq!(not_modified.status(), StatusCode::NOT_MODIFIED, "{ae}");
        assert_eq!(
            not_modified.headers().contains_key(ACCEPT_RANGES),
            !encoded,
            "{ae} 304"
        );
    }
    fs::remove_dir_all(&root).ok();
}

/// The standalone handler serves identity bytes and must compare their own tag.
#[tokio::test]
async fn identity_does_not_validate_another_coding() {
    let root = temp_root("variant-ranges");
    fs::write(root.join("page.txt"), b"identity bytes").unwrap();
    let vhost = Arc::new(VHostConfig {
        doc_root: root.clone(),
        ..Default::default()
    });
    let mut ctx = make_ctx(Arc::new(make_server()), vhost);
    let first = serve(&mut ctx, req(Method::GET, "/page.txt"))
        .await
        .unwrap();
    let identity = first.headers()[ETAG].to_str().unwrap();
    let gzip = identity.replace(";;;\"", ";gz\"");
    for (name, tag, expected) in [
        (IF_MATCH, identity, StatusCode::OK),
        (IF_MATCH, gzip.as_str(), StatusCode::PRECONDITION_FAILED),
        (IF_NONE_MATCH, identity, StatusCode::NOT_MODIFIED),
        (IF_NONE_MATCH, gzip.as_str(), StatusCode::OK),
    ] {
        let response = serve(&mut ctx, get_with_header("/page.txt", name, tag))
            .await
            .unwrap();
        assert_eq!(response.status(), expected);
    }
    fs::remove_dir_all(root).ok();
}

fn target_paths(resp: &Response<Body>) -> (std::ffi::OsString, Option<std::ffi::OsString>) {
    let resolved = resp
        .extensions()
        .get::<ResolvedTargetPath>()
        .expect("resolved target")
        .0
        .clone()
        .into_os_string();
    let lexical = resp
        .extensions()
        .get::<LexicalTargetPath>()
        .map(|p| p.0.clone().into_os_string());
    (resolved, lexical)
}

/// (#988) Skipping the `/proc/self/fd` readlink when no symlink was crossed
/// reports byte-for-byte the target it would have read, for an unnormalized
/// docroot spelling and every resolver outcome; without accessDenyDir the
/// lexical join is reported as before.
#[tokio::test]
async fn symlink_free_targets_match_the_descriptor_path() {
    let real = temp_root("symfree-targets");
    fs::write(real.join("a.txt"), b"a").unwrap();
    fs::create_dir(real.join("d")).unwrap();
    fs::write(real.join("d/index.html"), b"<i>").unwrap();
    fs::write(real.join("s.css"), b"body{}").unwrap();
    fs::write(real.join("s.css.br"), b"BR").unwrap();
    let parent = real.parent().unwrap();
    let name = real.file_name().unwrap().to_string_lossy();
    let doc_root = PathBuf::from(format!("{}//{}/", parent.display(), name));
    let canonical = fs::canonicalize(&real).unwrap();
    if symlink_free_candidate(&real).as_ref() != Some(&canonical) {
        return; // the temp dir itself sits behind a symlink
    }
    let cases = [
        ("/a.txt", None, "a.txt", StatusCode::OK),
        ("/d/", None, "d/index.html", StatusCode::OK),
        ("/d", None, "d", StatusCode::MOVED_PERMANENTLY),
        ("/s.css", Some("br"), "s.css.br", StatusCode::OK),
    ];
    for want_resolved in [true, false] {
        let mut server = make_server();
        if want_resolved {
            server.security.access_deny_dir = vec!["/nonexistent-denied/*".into()];
        }
        let server = Arc::new(server);
        for allow_symbol_link in [true, false] {
            let vhost = Arc::new(VHostConfig {
                doc_root: doc_root.clone(),
                allow_symbol_link,
                ..Default::default()
            });
            let handler = StaticFiles::new();
            // Twice: the second pass reuses the open docroot and the sibling probes.
            for _ in 0..2 {
                for (uri, ae, rel, status) in cases {
                    let mut request = req(Method::GET, uri);
                    if let Some(ae) = ae {
                        request
                            .headers_mut()
                            .insert(ACCEPT_ENCODING, http::HeaderValue::from_static(ae));
                    }
                    let mut ctx = make_ctx(server.clone(), vhost.clone());
                    let resp = handler.handle(&mut ctx, request).await.unwrap();
                    assert_eq!(resp.status(), status, "{uri}");
                    let expected = if want_resolved {
                        canonical.join(rel)
                    } else {
                        doc_root.join(rel)
                    };
                    let (resolved, lexical) = target_paths(&resp);
                    assert_eq!(lexical, None, "{uri}");
                    if want_resolved {
                        let opened = fs::File::open(real.join(rel)).unwrap();
                        let fd_path =
                            fs::read_link(format!("/proc/self/fd/{}", opened.as_raw_fd())).unwrap();
                        assert_eq!(resolved, fd_path.into_os_string(), "{uri}");
                    }
                    assert_eq!(resolved, expected.into_os_string(), "{uri}");
                }
            }
        }
    }
    fs::remove_dir_all(&real).ok();
}

/// (#988) A docroot reached through a symlink, and a symlink inside the tree,
/// still report the descriptor's canonical target plus the lexical name; the
/// second pass reuses the open docroot without changing either.
#[tokio::test]
async fn symlinked_docroot_and_tree_symlinks_report_canonical_targets() {
    let real = temp_root("symlinked-root");
    fs::write(real.join("a.txt"), b"a").unwrap();
    fs::create_dir(real.join("d")).unwrap();
    fs::write(real.join("d/index.html"), b"<i>").unwrap();
    fs::write(real.join("s.css"), b"body{}").unwrap();
    fs::write(real.join("s.css.gz"), b"GZ").unwrap();
    std::os::unix::fs::symlink(real.join("a.txt"), real.join("alias.txt")).unwrap();
    std::os::unix::fs::symlink(real.join("d"), real.join("dlink")).unwrap();
    let link = real.with_extension("link");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    let canonical = fs::canonicalize(&real).unwrap();

    let mut server = make_server();
    server.security.access_deny_dir = vec!["/nonexistent-denied/*".into()];
    let server = Arc::new(server);
    // (docroot, uri, accept-encoding, lexical rel, canonical rel, status)
    let cases = [
        (&link, "/a.txt", None, "a.txt", "a.txt", StatusCode::OK),
        (
            &link,
            "/d/",
            None,
            "d/index.html",
            "d/index.html",
            StatusCode::OK,
        ),
        (&link, "/d", None, "d", "d", StatusCode::MOVED_PERMANENTLY),
        (
            &link,
            "/s.css",
            Some("gzip"),
            "s.css.gz",
            "s.css.gz",
            StatusCode::OK,
        ),
        (
            &real,
            "/alias.txt",
            None,
            "alias.txt",
            "a.txt",
            StatusCode::OK,
        ),
        (
            &real,
            "/dlink/",
            None,
            "dlink/index.html",
            "d/index.html",
            StatusCode::OK,
        ),
        (
            &real,
            "/dlink",
            None,
            "dlink",
            "d",
            StatusCode::MOVED_PERMANENTLY,
        ),
    ];
    let handler = StaticFiles::new();
    for _ in 0..2 {
        for (root, uri, ae, lexical, target, status) in cases {
            let vhost = Arc::new(VHostConfig {
                doc_root: root.clone(),
                allow_symbol_link: true,
                ..Default::default()
            });
            let mut request = req(Method::GET, uri);
            if let Some(ae) = ae {
                request
                    .headers_mut()
                    .insert(ACCEPT_ENCODING, http::HeaderValue::from_static(ae));
            }
            let mut ctx = make_ctx(server.clone(), vhost);
            let resp = handler.handle(&mut ctx, request).await.unwrap();
            assert_eq!(resp.status(), status, "{uri}");
            let (resolved, lexical_ext) = target_paths(&resp);
            assert_eq!(resolved, canonical.join(target).into_os_string(), "{uri}");
            // A DirectorySlash redirect reports only its canonical target.
            if status == StatusCode::OK {
                assert_eq!(
                    lexical_ext,
                    Some(root.join(lexical).into_os_string()),
                    "{uri}"
                );
            }
        }
    }
    fs::remove_file(&link).ok();
    fs::remove_dir_all(&real).ok();
}

/// (#991) A full header cache is cleared and keeps admitting new file versions
/// instead of rebuilding their headers on every request for the generation.
#[test]
fn full_metadata_cache_keeps_admitting() {
    let handler = StaticFiles::new();
    let file = ResolvedFile {
        path: PathBuf::from("/x").into(),
        len: 1,
        mtime: UNIX_EPOCH,
        inode: 1,
        dev: 1,
        ctime: (0, 0),
        resolved_path: PathBuf::from("/x").into(),
        file: None,
    };
    let key = |inode| MetaKey {
        inode,
        len: 1,
        mtime: UNIX_EPOCH,
        file_etag: ETAG_ALL,
    };
    for inode in 0..META_CACHE_CAP as u64 {
        handler.meta_for(key(inode), &file);
    }
    assert_eq!(handler.hdr.meta.len(), META_CACHE_CAP);
    let fresh = key(u64::MAX);
    handler.meta_for(fresh, &file);
    assert!(handler.hdr.meta.contains_key(&fresh));
    let expected_meta = META_CACHE_CAP - (META_CACHE_CAP / 4) + 1;
    assert_eq!(handler.hdr.meta.len(), expected_meta);
    assert_eq!(
        handler.hdr.meta_count.load(Ordering::Relaxed),
        expected_meta
    );
}

#[test]
fn compiled_mime_headers_follow_their_generation() {
    let mut server = make_server();
    server.mime.default_type = Some("text/plain".into());
    server
        .mime
        .by_suffix
        .insert("bad".into(), "bad\nvalue".into());
    let server = Arc::new(server);
    let handler = StaticFiles::new().with_mime_types(&server);
    let vhost = Arc::new(VHostConfig::default());
    let old = make_ctx(server.clone(), vhost.clone());
    let unbound = StaticFiles::new();
    for ext in ["css", "CsS", "", "BAD", "missing", "js"] {
        for charset in [None, Some("UTF-8")] {
            assert_eq!(
                handler.content_type_for(&old, ext, charset),
                unbound.content_type_for(&old, ext, charset)
            );
        }
    }
    assert_eq!(handler.content_type_for(&old, "CsS", None), "text/css");
    assert_eq!(
        handler.content_type_for(&old, "BAD", None),
        DEFAULT_CONTENT_TYPE
    );
    for i in 0..2048 {
        assert_eq!(
            handler.content_type_for(&old, &format!("unknown{i}"), None),
            "text/plain"
        );
    }
    assert_eq!(
        handler.mime.as_ref().unwrap().by_suffix.len(),
        server.mime.by_suffix.len()
    );

    let mut next = make_server();
    next.mime.by_suffix.insert("css".into(), "text/new".into());
    let next = make_ctx(Arc::new(next), vhost);
    let reloaded = StaticFiles::new().with_mime_types(&next.server);
    for h in [&handler, &reloaded] {
        assert_eq!(h.content_type_for(&old, "css", None), "text/css");
        assert_eq!(h.content_type_for(&next, "css", None), "text/new");
    }
}

/// Regression (#931): a type that already names a charset gets no second one.
#[test]
fn content_type_with_charset_is_not_given_a_second() {
    let v = super::content_type_value("text/html; charset=utf-8", Some("UTF-8"));
    assert_eq!(v, "text/html; charset=utf-8");
    let v = super::content_type_value("text/html", Some("UTF-8"));
    assert_eq!(v, "text/html; charset=UTF-8");
}

fn get_with_header(
    uri: &str,
    name: http::header::HeaderName,
    value: &str,
) -> http::Request<hj_core::IncomingBody> {
    let mut request = req(Method::GET, uri);
    request
        .headers_mut()
        .insert(name, http::HeaderValue::from_str(value).unwrap());
    request
}

/// Regression (#942): a future mtime is reported as the request time, and the
/// client cannot pin a 304 with it after the file changes.
#[tokio::test]
async fn future_mtime_last_modified_is_clamped_to_request_time() {
    let root = temp_root("future-mtime");
    let path = root.join("f.txt");
    fs::write(&path, b"future").unwrap();
    let future = SystemTime::now() + Duration::from_secs(5 * 365 * 86_400);
    fs::File::options()
        .write(true)
        .open(&path)
        .unwrap()
        .set_modified(future)
        .unwrap();
    let vhost = Arc::new(VHostConfig {
        doc_root: root.clone(),
        ..Default::default()
    });
    let server = Arc::new(make_server());
    let handler = StaticFiles::new();
    let mut ctx = make_ctx(server.clone(), vhost.clone());
    let now = ctx.request_time;
    let resp = handler
        .handle(&mut ctx, req(Method::GET, "/f.txt"))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let lm = resp.headers()[LAST_MODIFIED].to_str().unwrap().to_owned();
    assert_eq!(lm, httpdate::fmt_http_date(now));
    // The ETag encodes the real mtime at filesystem precision.
    let modified = fs::metadata(&path).unwrap().modified().unwrap();
    let since_epoch = modified.duration_since(UNIX_EPOCH).unwrap();
    assert!(resp.headers()[ETAG].to_str().unwrap().contains(&format!(
        "-{:x}.{:x}-",
        since_epoch.as_secs(),
        since_epoch.subsec_nanos()
    )));

    // Revalidating with the clamped Last-Modified is NOT a 304 (mtime is later).
    let mut ctx = make_ctx(server.clone(), vhost.clone());
    let resp = handler
        .handle(&mut ctx, get_with_header("/f.txt", IF_MODIFIED_SINCE, &lm))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    // A future IMS (e.g. the old unclamped Last-Modified) is ignored.
    let ims = httpdate::fmt_http_date(future + Duration::from_secs(1));
    let mut ctx = make_ctx(server.clone(), vhost.clone());
    let resp = handler
        .handle(&mut ctx, get_with_header("/f.txt", IF_MODIFIED_SINCE, &ims))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    // The future mtime is not a usable If-Range date validator.
    let exact = httpdate::fmt_http_date(future);
    let mut ctx = make_ctx(server.clone(), vhost.clone());
    let mut request = get_with_header("/f.txt", IF_RANGE, &exact);
    request
        .headers_mut()
        .insert(RANGE, http::HeaderValue::from_static("bytes=0-1"));
    let resp = handler.handle(&mut ctx, request).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    fs::remove_dir_all(&root).ok();
}

/// Regression (#942): an If-Modified-Since later than the request time is
/// ignored even for a past mtime (a skewed client clock must not pin a 304).
#[test]
fn ims_later_than_now_is_ignored() {
    let mtime = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
    let now = mtime + Duration::from_secs(60);
    let ok = http::HeaderValue::from_str(&httpdate::fmt_http_date(now)).unwrap();
    let ahead = http::HeaderValue::from_str(&httpdate::fmt_http_date(now + Duration::from_secs(1)))
        .unwrap();
    assert!(if_modified_since_not_modified(&ok, mtime, now));
    assert!(!if_modified_since_not_modified(&ahead, mtime, now));
}

/// Regression (#944): the mime map's `default` type is the unknown/no-suffix
/// fallback.
#[tokio::test]
async fn mime_default_type_is_the_fallback() {
    let root = temp_root("mime-default");
    fs::write(root.join("README"), b"r").unwrap();
    fs::write(root.join("a.unknownext"), b"u").unwrap();
    fs::write(root.join("a.css"), b"t").unwrap();
    let vhost = Arc::new(VHostConfig {
        doc_root: root.clone(),
        ..Default::default()
    });
    let mut server = make_server();
    server.mime.default_type = Some("text/plain".into());
    let server = Arc::new(server);
    for (uri, ct) in [
        ("/README", "text/plain"),
        ("/a.unknownext", "text/plain"),
        ("/a.css", "text/css"),
    ] {
        let mut ctx = make_ctx(server.clone(), vhost.clone());
        let resp = serve(&mut ctx, req(Method::GET, uri)).await.unwrap();
        assert_eq!(resp.headers()[CONTENT_TYPE], ct, "{uri}");
    }
    let mut ctx = make_ctx(Arc::new(make_server()), vhost);
    let resp = serve(&mut ctx, req(Method::GET, "/README")).await.unwrap();
    assert_eq!(resp.headers()[CONTENT_TYPE], "application/octet-stream");
    fs::remove_dir_all(&root).ok();
}

/// (#941) A substituted sibling is marked so policy layers can fall back to the
/// identity file; the identity response carries no marker.
#[tokio::test]
async fn precompressed_sibling_is_marked() {
    let root = temp_root("sibling-marker");
    fs::write(root.join("s.css"), b"body{}").unwrap();
    fs::write(root.join("s.css.gz"), b"GZ").unwrap();
    let vhost = Arc::new(VHostConfig {
        doc_root: root.clone(),
        ..Default::default()
    });
    let server = Arc::new(make_server());
    let mut ctx = make_ctx(server.clone(), vhost.clone());
    let resp = serve(&mut ctx, get_with_header("/s.css", ACCEPT_ENCODING, "gzip"))
        .await
        .unwrap();
    assert!(
        resp.extensions()
            .get::<PrecompressedSiblingSelected>()
            .is_some()
    );
    let mut request = get_with_header("/s.css", ACCEPT_ENCODING, "gzip");
    request.extensions_mut().insert(NoPrecompressedSibling);
    let mut ctx = make_ctx(server, vhost);
    let resp = serve(&mut ctx, request).await.unwrap();
    assert!(
        resp.extensions()
            .get::<PrecompressedSiblingSelected>()
            .is_none()
    );
    assert!(!resp.headers().contains_key(CONTENT_ENCODING));
    fs::remove_dir_all(&root).ok();
}

fn openat2_beneath(root_fd: &OwnedFd, rel: &str) -> rustix::io::Result<()> {
    rustix::fs::openat2(
        root_fd,
        rel,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
        ResolveFlags::BENEATH | ResolveFlags::NO_SYMLINKS,
    )
    .map(|_| ())
}

/// The kernel gives up on a `..` (EAGAIN) while anything on the machine is renamed.
#[test]
fn a_rename_elsewhere_does_not_fail_an_open_beneath_the_root() {
    let root = temp_root("eagain");
    fs::create_dir(root.join("a")).unwrap();
    fs::write(root.join("top.txt"), b"top").unwrap();
    let root_fd = open_dir(&root).unwrap();
    let rel = "a/../".repeat(100) + "top.txt";
    let (stop, mut disturbed) = (std::sync::atomic::AtomicBool::new(false), 0);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            let names = [root.join("x"), root.join("y")];
            fs::write(&names[0], b"").unwrap();
            while !stop.load(Ordering::Relaxed) {
                fs::rename(&names[0], &names[1]).unwrap();
                fs::rename(&names[1], &names[0]).unwrap();
            }
        });
        let started = Instant::now();
        let mut failed = None;
        while disturbed < 20 && failed.is_none() && started.elapsed() < Duration::from_secs(5) {
            disturbed +=
                u32::from(openat2_beneath(&root_fd, &rel) == Err(rustix::io::Errno::AGAIN));
            for allow_symlink in [false, true] {
                let opened = open_beneath(&root_fd, &rel, allow_symlink);
                failed = failed.or(opened.err());
            }
        }
        stop.store(true, Ordering::Relaxed);
        assert!(
            failed.is_none(),
            "{failed:?} after {disturbed} disturbed opens"
        );
    });
    fs::remove_dir_all(&root).unwrap();
}

/// Run the named test alone in a child process, where it may take every descriptor.
/// `true` in the parent, once the child passed.
fn ran_in_child(name: &str) -> bool {
    const CHILD: &str = "HJ_STATIC_ISOLATED_TEST";
    if std::env::var(CHILD).as_deref() == Ok(name) {
        return false;
    }
    let child = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", name, "--nocapture"])
        .env(CHILD, name)
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&child.stdout);
    assert!(
        child.status.success() && stdout.contains("test result: ok. 1 passed; 0 failed;"),
        "{name} exited with {}\n{stdout}\n{}",
        child.status,
        String::from_utf8_lossy(&child.stderr)
    );
    true
}

/// Hold every descriptor the process may still open, except `free`.
fn leave_descriptors(free: usize) -> Vec<File> {
    let mut held: Vec<File> = std::iter::from_fn(|| File::open("/dev/null").ok()).collect();
    held.truncate(held.len() - free);
    held
}

/// Without a free descriptor nothing is known about a file: not a 404 or 403, which a
/// CDN may keep, and nothing for the memos of missing siblings.
#[tokio::test]
async fn a_file_that_cannot_be_opened_for_lack_of_descriptors_is_not_missing() {
    if ran_in_child("tests::a_file_that_cannot_be_opened_for_lack_of_descriptors_is_not_missing") {
        return;
    }
    let root = temp_root("no-descriptors");
    fs::create_dir(root.join("dir")).unwrap();
    for file in [
        "warm.txt",
        "page.txt",
        "style.css",
        "style.css.gz",
        "dir/index.html",
    ] {
        fs::write(root.join(file), file).unwrap();
    }
    let limit = rustix::process::Rlimit {
        current: Some(64),
        maximum: rustix::process::getrlimit(rustix::process::Resource::Nofile).maximum,
    };
    rustix::process::setrlimit(rustix::process::Resource::Nofile, limit).unwrap();
    let vhost = VHostConfig {
        doc_root: root.clone(),
        index_files: vec!["index.html".into()],
        ..Default::default()
    };
    let mut ctx = make_ctx(Arc::new(make_server()), Arc::new(vhost));
    let status = |result: Result<Response<Body>, HandlerError>| match result {
        Ok(resp) => resp.status().as_u16(),
        Err(error) => error.status().as_u16(),
    };

    let held = leave_descriptors(0);
    let cold = StaticFiles::new()
        .handle(&mut ctx, req(Method::GET, "/page.txt"))
        .await;
    drop(held);
    assert_eq!(status(cold), 503, "document root");

    let handler = StaticFiles::new();
    let warm = handler
        .handle(&mut ctx, req(Method::GET, "/warm.txt"))
        .await;
    assert_eq!(status(warm), 200);
    let held = leave_descriptors(0);
    let file = handler
        .handle(&mut ctx, req(Method::GET, "/page.txt"))
        .await;
    let verdict = handler.verify_regular_file_no_symlinks(&root, &root.join("page.txt"));
    drop(held);
    assert_eq!(status(file), 503, "file");
    assert!(verdict.is_err(), "no verdict on a script");
    assert!(
        handler
            .verify_regular_file_no_symlinks(&root, &root.join("page.txt"))
            .unwrap()
    );

    // One descriptor opens the directory; none is left for its index.
    let held = leave_descriptors(1);
    let index = handler.handle(&mut ctx, req(Method::GET, "/dir/")).await;
    drop(held);
    assert_eq!(status(index), 503, "directory index");

    // One opens the file; its sibling must not count as missing once there are more.
    let gzip = || get_with_header("/style.css", ACCEPT_ENCODING, "gzip");
    let held = leave_descriptors(1);
    let identity = handler.handle(&mut ctx, gzip()).await.unwrap();
    drop(held);
    assert!(!identity.headers().contains_key(CONTENT_ENCODING));
    let sibling = handler.handle(&mut ctx, gzip()).await.unwrap();
    assert_eq!(sibling.headers()[CONTENT_ENCODING], "gzip");
    for path in ["/page.txt", "/dir/"] {
        let resp = handler.handle(&mut ctx, req(Method::GET, path)).await;
        assert_eq!(status(resp), 200, "{path}");
    }
    fs::remove_dir_all(&root).unwrap();
}

/// Where `openat2` is unavailable (seccomp sandboxes return ENOSYS), a vhost that
/// does not follow symlinks still serves its files: the component-by-component walk
/// refuses a symlink anywhere (ELOOP, mapped to 403) and `..` (EXDEV), like
/// RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS.
#[test]
fn no_follow_walk_matches_resolve_beneath_without_openat2() {
    let root = std::env::temp_dir().join(format!("hj-static-walk-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(root.join("a/b")).unwrap();
    fs::write(root.join("a/b/file.txt"), b"hi").unwrap();
    fs::write(root.join("top.txt"), b"top").unwrap();
    std::os::unix::fs::symlink(root.join("a"), root.join("link_dir")).unwrap();
    std::os::unix::fs::symlink(root.join("top.txt"), root.join("a/link_file")).unwrap();
    let root_fd = rustix::fs::open(
        &root,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .unwrap();
    let flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK;
    let walk = |rel: &str| open_beneath_no_symlinks(&root_fd, rel, flags).map(|_| ());

    assert_eq!(walk("a/b/file.txt"), Ok(()));
    assert_eq!(walk("./a//b/./file.txt"), Ok(()));
    assert_eq!(walk("top.txt"), Ok(()));
    assert_eq!(walk("a/b/"), Ok(()));
    assert_eq!(walk("."), Ok(()));
    assert_eq!(walk(""), Err(rustix::io::Errno::NOENT));
    assert_eq!(walk("/top.txt"), Err(rustix::io::Errno::XDEV));
    assert_eq!(walk("link_dir/b/file.txt"), Err(rustix::io::Errno::LOOP));
    assert_eq!(walk("a/link_file"), Err(rustix::io::Errno::LOOP));
    assert_eq!(walk("a/../top.txt"), Ok(()));
    assert_eq!(walk("a/b/../../top.txt"), Ok(()));
    assert_eq!(walk("../top.txt"), Err(rustix::io::Errno::XDEV));
    assert_eq!(walk("a/../../x"), Err(rustix::io::Errno::XDEV));
    assert_eq!(walk("a/missing.txt"), Err(rustix::io::Errno::NOENT));
    assert_eq!(walk("top.txt/x"), Err(rustix::io::Errno::NOTDIR));
    // The same verdicts the kernel's own resolution gives where openat2 exists.
    for rel in [
        "a/b/file.txt",
        "./a//b/./file.txt",
        "a/b/",
        ".",
        "",
        "/top.txt",
        "a/b/../../top.txt",
        "a/../../x",
        "link_dir/b/file.txt",
        "a/link_file",
        "a/../top.txt",
        "../top.txt",
        "a/missing.txt",
        "top.txt/x",
    ] {
        let kernel = loop {
            let kernel = openat2_beneath(&root_fd, rel);
            // A rename or mount anywhere ran at the same time.
            if kernel != Err(rustix::io::Errno::AGAIN) {
                break kernel;
            }
        };
        if kernel != Err(rustix::io::Errno::NOSYS) {
            assert_eq!(walk(rel), kernel, "{rel}");
        }
    }
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn verify_regular_file_no_symlinks_rejects_symlinks_and_dirs() {
    let root = temp_root("verify_nosym");
    fs::create_dir_all(root.join("sub")).unwrap();
    fs::write(root.join("sub/index.php"), b"<?php").unwrap();
    std::os::unix::fs::symlink(root.join("sub/index.php"), root.join("sub/link.php")).unwrap();
    std::os::unix::fs::symlink(root.join("sub"), root.join("link_dir")).unwrap();

    let handler = StaticFiles::new();
    assert!(
        handler
            .verify_regular_file_no_symlinks(&root, &root.join("sub/index.php"))
            .unwrap()
    );
    assert!(
        !handler
            .verify_regular_file_no_symlinks(&root, &root.join("sub/link.php"))
            .unwrap()
    );
    assert!(
        !handler
            .verify_regular_file_no_symlinks(&root, &root.join("link_dir/index.php"))
            .unwrap()
    );
    assert!(
        !handler
            .verify_regular_file_no_symlinks(&root, &root.join("sub"))
            .unwrap()
    );
    assert!(
        !handler
            .verify_regular_file_no_symlinks(&root, &root.join("missing.php"))
            .unwrap()
    );
    let _ = fs::remove_dir_all(&root);
}

#[tokio::test]
async fn zst_precompressed_sibling_honors_accept_encoding_and_cf_send_zstd() {
    let root = temp_root("zst_sibling");
    fs::write(root.join("app.js"), b"console.log('plain');").unwrap();
    fs::write(root.join("app.js.zst"), b"ZST-BYTES").unwrap();
    fs::write(root.join("app.js.gz"), b"GZ-BYTES").unwrap();

    let server = Arc::new(make_server());
    let vhost = Arc::new(VHostConfig {
        doc_root: root.clone(),
        ..Default::default()
    });
    let handler = StaticFiles::new().with_cf_send_zstd(true);

    // Standard client advertising zstd gets `.zst` ahead of `.gz`.
    let mut ctx = make_ctx(Arc::clone(&server), Arc::clone(&vhost));
    let mut r1 = req(Method::GET, "/app.js");
    r1.headers_mut().insert(
        ACCEPT_ENCODING,
        http::HeaderValue::from_static("gzip, zstd"),
    );
    let resp = handler.handle(&mut ctx, r1).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.headers().get(CONTENT_ENCODING).unwrap(), "zstd");
    let Body::File(f) = resp.into_body() else {
        panic!("expected FileBody");
    };
    assert!(f.path.ends_with("app.js.zst"));

    // Trusted proxy (Cloudflare) with `cf_send_zstd = true` gets `.zst` even when
    // Accept-Encoding only lists gzip; untrusted peer with gzip gets `.gz`.
    let mut trusted_ctx = make_ctx(Arc::clone(&server), Arc::clone(&vhost));
    trusted_ctx.trusted_proxy = true;
    let mut r_cf = req(Method::GET, "/app.js");
    r_cf.headers_mut()
        .insert(ACCEPT_ENCODING, http::HeaderValue::from_static("gzip"));
    let resp_cf = handler.handle(&mut trusted_ctx, r_cf).await.unwrap();
    assert_eq!(resp_cf.headers().get(CONTENT_ENCODING).unwrap(), "zstd");
    let Body::File(f_cf) = resp_cf.into_body() else {
        panic!("expected FileBody");
    };
    assert!(f_cf.path.ends_with("app.js.zst"));

    let mut direct_ctx = make_ctx(server, vhost);
    let mut r_gz = req(Method::GET, "/app.js");
    r_gz.headers_mut()
        .insert(ACCEPT_ENCODING, http::HeaderValue::from_static("gzip"));
    let resp_gz = handler.handle(&mut direct_ctx, r_gz).await.unwrap();
    assert_eq!(resp_gz.headers().get(CONTENT_ENCODING).unwrap(), "gzip");
    let Body::File(f_gz) = resp_gz.into_body() else {
        panic!("expected FileBody");
    };
    assert!(f_gz.path.ends_with("app.js.gz"));

    let _ = fs::remove_dir_all(&root);
}

#[tokio::test]
async fn a_new_earlier_index_wins_at_once() {
    let root = temp_root("directory-preference");
    fs::create_dir(root.join("dir")).unwrap();
    fs::write(root.join("dir/fallback.txt"), b"old").unwrap();
    let vhost = Arc::new(VHostConfig {
        doc_root: root.clone(),
        index_files: vec!["preferred.txt".into(), "fallback.txt".into()],
        ..Default::default()
    });
    let mut ctx = make_ctx(Arc::new(make_server()), vhost);
    let handler = StaticFiles::new();
    let first = handler
        .handle(&mut ctx, req(Method::GET, "/dir/"))
        .await
        .unwrap();
    assert_eq!(read_file_body(first.body()), b"old");
    fs::write(root.join("dir/preferred.txt"), b"preferred").unwrap();
    let head = handler
        .handle(&mut ctx, req(Method::HEAD, "/dir/"))
        .await
        .unwrap();
    assert_eq!(head.headers()[CONTENT_LENGTH], "9");
    assert_ne!(head.headers()[ETAG], first.headers()[ETAG]);
    for _ in 0..2 {
        let get = handler
            .handle(&mut ctx, req(Method::GET, "/dir/"))
            .await
            .unwrap();
        assert_eq!(get.headers()[ETAG], head.headers()[ETAG]);
        assert_eq!(read_file_body(get.body()), b"preferred");
    }
    let direct = handler
        .handle(&mut ctx, req(Method::GET, "/dir/fallback.txt"))
        .await
        .unwrap();
    assert_eq!(direct.headers()[ETAG], first.headers()[ETAG]);
    fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn sidecar_selection_uses_all_fields_and_effective_coding_policy() {
    let root = temp_root("sidecar-policy");
    for ext in ["", ".gz", ".br"] {
        fs::write(root.join(format!("app.js{ext}")), b"fixture").unwrap();
    }
    let vhost = Arc::new(VHostConfig {
        doc_root: root.clone(),
        ..Default::default()
    });
    let handler = StaticFiles::new().with_cf_send_zstd(true);
    let mut ctx = make_ctx(Arc::new(make_server()), vhost);
    async fn coding(h: &StaticFiles, ctx: &mut ReqCtx, lines: &[&str]) -> Option<String> {
        let mut result = None;
        for method in [Method::GET, Method::HEAD] {
            let mut r = req(method.clone(), "/app.js");
            for value in lines {
                r.headers_mut()
                    .append(ACCEPT_ENCODING, HeaderValue::from_str(value).unwrap());
            }
            let resp = h.handle(ctx, r).await.unwrap();
            let enc = resp
                .headers()
                .get(CONTENT_ENCODING)
                .map(|v| v.to_str().unwrap().to_string());
            if method == Method::GET {
                result = enc;
            } else {
                assert_eq!(result, enc);
            }
        }
        result
    }
    for values in [&["*", "gzip;q=0"][..], &["gzip;q=0", "*"], &["*, gzip;q=0"]] {
        assert_eq!(coding(&handler, &mut ctx, values).await, None);
    }
    assert_eq!(
        coding(&handler, &mut ctx, &["*"]).await.as_deref(),
        Some("gzip")
    );
    assert_eq!(
        coding(&handler, &mut ctx, &["gzip", "br"]).await.as_deref(),
        Some("br")
    );
    ctx.trusted_proxy = true;
    assert_eq!(coding(&handler, &mut ctx, &["gzip, br"]).await, None);
    fs::write(root.join("app.js.zst"), b"compressed").unwrap();
    // Simulate expiry of the negative probe for the newly added sibling.
    for sibling in handler.hdr.siblings.iter() {
        sibling.expires_ns.store(0, Ordering::Release);
    }
    assert_eq!(
        coding(&handler, &mut ctx, &["gzip"]).await.as_deref(),
        Some("zstd")
    );
    Arc::make_mut(&mut ctx.server).tuning.enable_zstd = false;
    assert_eq!(coding(&handler, &mut ctx, &["gzip,zstd"]).await, None);
    ctx.trusted_proxy = false;
    assert_eq!(
        coding(&handler, &mut ctx, &["gzip,zstd"]).await.as_deref(),
        Some("gzip")
    );
    Arc::make_mut(&mut ctx.server).tuning.enable_brotli = false;
    assert_eq!(
        coding(&handler, &mut ctx, &["br,gzip,zstd"])
            .await
            .as_deref(),
        Some("gzip")
    );
    Arc::make_mut(&mut ctx.server).tuning.enable_gzip = false;
    assert_eq!(coding(&handler, &mut ctx, &["br,gzip,zstd"]).await, None);
    let direct = handler
        .handle(&mut ctx, req(Method::GET, "/app.js.zst"))
        .await
        .unwrap();
    assert_eq!(read_file_body(direct.body()), b"compressed");
    fs::remove_dir_all(root).unwrap();
}
