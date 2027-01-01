//! The operations [`for_each_response_header_with_request`] emits, and their order.

use super::*;

const FORUM: &str = include_str!("../../tests/fixtures/header_compat/forum-headers.htaccess");
const SUPPORTED: &str = include_str!("../../tests/fixtures/header_compat/supported.htaccess");
const SEMANTIC_GAPS: &str =
    include_str!("../../tests/fixtures/header_compat/semantic-gaps.htaccess");
const INVALID: &str = "Header set X-Colon: value\n\
                       Header set X-Bad \"a\u{7f}b\"\n\
                       Header add X-Dyn \"%{V}e\"\n\
                       Header append Vary Origin\n\
                       Header merge Cache-Control \"\"\n";
/// Files whose directives span all three merge phases, out of order.
const MIXED: [&str; 3] = [
    "<If \"%{REQUEST_URI} =~ m#php#\">\nHeader append X-A if0\n</If>\n\
     <Files index.php>\nHeader add X-A files0\n</Files>\n\
     Header set X-A dir0\n",
    "Header add X-B dir1 env=V\n\
     <If \"%{REQUEST_URI} =~ m#^/#\">\nHeader set X-B if1\n</If>\n\
     Header set X-Realm seen \"expr=-n %{req:X-Realm}\"\n",
    "<FilesMatch \"\\.php$\">\nHeader merge X-A files2\nHeader edit X-A dir files\n</FilesMatch>\n\
     Header echo ^x-realm\n\
     Header note X-A noted\n\
     Header always set X-E thread \"expr=%{REQUEST_URI} =~ m#^/threads/#\"\n\
     Header unset X-B\n",
];

/// A header mutation as the visitor emits it; the name is lower case.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SeenOp {
    pub(crate) kind: HeaderOpKind,
    pub(crate) name: String,
    pub(crate) value: String,
}

pub(crate) fn header_op(kind: HeaderOpKind, name: &str, value: &str) -> SeenOp {
    SeenOp {
        kind,
        name: name.to_owned(),
        value: value.to_owned(),
    }
}

/// The mutations a chain applies to a response, without `echo` and `note`.
pub(crate) fn chain_header_ops<'a>(
    chain: impl IntoIterator<Item = &'a Htaccess, IntoIter: Clone>,
    rel_path: &str,
    target_basename: Option<&str>,
    request_path: &str,
    status: u16,
    env: &[(String, String)],
) -> Vec<SeenOp> {
    let mut ops = Vec::new();
    for_each_response_header_with_request(
        chain,
        rel_path,
        target_basename,
        request_path,
        status,
        env,
        None,
        |op| {
            if let PreparedResponseOp::Mutation(op) = op {
                ops.push(header_op(op.kind, op.name.as_str(), &op.value));
            }
        },
    );
    ops
}

pub(crate) fn header_ops(
    ht: &Htaccess,
    path: &str,
    status: u16,
    env: &[(String, String)],
) -> Vec<SeenOp> {
    chain_header_ops([ht], path, None, path, status, env)
}

/// Any visited operation: the kind (`None` for `echo` and `note`), name, value, pattern.
type Visited = (
    Option<HeaderOpKind>,
    String,
    String,
    Option<crate::HeaderEdit>,
);

/// One response to compute the header operations of.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Case<'a> {
    pub(crate) rel_path: &'a str,
    pub(crate) target_basename: Option<&'a str>,
    pub(crate) request_path: &'a str,
    pub(crate) status: u16,
    pub(crate) env: &'a [(String, String)],
    pub(crate) request_headers: Option<&'a http::HeaderMap>,
}

/// Apache's merge order computed from every directive of the chain: no index, no memo and
/// no early phase bounds, then a stable sort by phase. The flag tells whether it moved one.
fn merge_order_reference(chain: &[&Htaccess], case: Case<'_>) -> (Vec<Visited>, bool) {
    let basename = case
        .target_basename
        .unwrap_or_else(|| basename(case.rel_path));
    let mut matching: Vec<_> = chain
        .iter()
        .flat_map(|ht| &ht.headers)
        .filter(|h| {
            (h.always || (200..400).contains(&case.status))
                && uri_tests_match(&h.expr, case.request_path, false)
                && scopes_match(&h.scopes, case.rel_path, case.rel_path, basename)
                && h.env.as_ref().is_none_or(|guard| {
                    header_env_value(case.env, &guard.var).is_some() != guard.negate
                })
                && h.header_guards
                    .iter()
                    .all(|guard| guard.matches(Some(case.status), case.request_headers))
        })
        .collect();
    let sorted = matching.is_sorted_by_key(|h| h.merge_phase);
    matching.sort_by_key(|h| h.merge_phase);
    let ops = matching
        .into_iter()
        .filter_map(|h| {
            let kind = h.action.op_kind();
            if h.action == HeaderAction::Echo {
                return Some((None, String::new(), String::new(), h.edit.clone()));
            }
            let name = http::HeaderName::from_bytes(h.name.as_bytes()).ok()?;
            let value = match kind {
                None => h.value.clone(),
                Some(HeaderOpKind::Unset) => String::new(),
                Some(_) => interpolate_env(&h.value, case.env),
            };
            Some((kind, name.as_str().to_owned(), value, h.edit.clone()))
        })
        .collect();
    (ops, !sorted)
}

/// The visitor emits exactly the reference's operations, in its order. Returns whether the
/// merge order differs from chain order, and the number of values built at parse time.
pub(crate) fn assert_merge_order(chain: &[&Htaccess], case: Case<'_>) -> (bool, usize) {
    let mut visited: Vec<Visited> = Vec::new();
    let mut prebuilt = 0;
    for_each_response_header_with_request(
        chain.iter().copied(),
        case.rel_path,
        case.target_basename,
        case.request_path,
        case.status,
        case.env,
        case.request_headers,
        |op| {
            visited.push(match op {
                PreparedResponseOp::Mutation(op) => {
                    if let Some(value) = op.field_value {
                        prebuilt += 1;
                        assert_ne!(op.kind, HeaderOpKind::Unset);
                        assert_eq!(*value, http::HeaderValue::from_str(&op.value).unwrap());
                    }
                    (
                        Some(op.kind),
                        op.name.as_str().to_owned(),
                        op.value.into_owned(),
                        op.edit.cloned(),
                    )
                }
                PreparedResponseOp::Echo(pattern) => {
                    (None, String::new(), String::new(), Some(pattern.clone()))
                }
                PreparedResponseOp::Note { field, name } => {
                    (None, field.as_str().to_owned(), name.to_owned(), None)
                }
            });
        },
    );
    let (expected, reordered) = merge_order_reference(chain, case);
    assert_eq!(visited, expected, "{} files, {case:?}", chain.len());
    (reordered, prebuilt)
}

#[test]
fn the_visitor_follows_apache_merge_order() {
    let parse = |text: &str| Htaccess::parse(text).unwrap();
    let fixtures = [FORUM, SUPPORTED, SEMANTIC_GAPS, INVALID].map(parse);
    let mixed = MIXED.map(parse);
    let mut chains: Vec<Vec<&Htaccess>> = fixtures.iter().chain(&mixed).map(|h| vec![h]).collect();
    chains.push(mixed.iter().collect());
    chains.push(mixed.iter().cycle().take(9).collect());
    chains.push(fixtures.iter().chain(&mixed).chain(&fixtures).collect());

    let env = |pairs: &[(&str, &str)]| -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    };
    let envs = [
        env(&[]),
        env(&[
            ("HTTPS", "on"),
            ("ORIGIN_ALLOWED", "https://windowsforum.com"),
            ("WF_BETA_CONTROL", "1"),
            ("V", "x"),
        ]),
        env(&[
            ("v", "bad\u{1}"),
            ("FEATURE", "on"),
            ("CANONICAL", "https://h/a.css"),
        ]),
    ];
    let mut realm = http::HeaderMap::new();
    realm.insert("x-realm", http::HeaderValue::from_static("r"));
    let (mut reordered, mut prebuilt) = (0, 0);
    for chain in &chains {
        for env in &envs {
            for (rel_path, target_basename, request_path) in [
                ("/", None, "/"),
                ("/", Some("index.php"), "/"),
                ("/index.php", None, "/threads/a.1/"),
                ("/index.php/x", Some("index.php"), "/index.php/x"),
                ("/a.css", None, "/a.css"),
                ("/service_worker.js", None, "/service_worker.js"),
                ("/x.md", None, "/x.md"),
            ] {
                for status in [200, 404] {
                    for request_headers in [None, Some(&realm)] {
                        let case = Case {
                            rel_path,
                            target_basename,
                            request_path,
                            status,
                            env,
                            request_headers,
                        };
                        // The second pass reads the per-file memo the first one filled.
                        for _ in 0..2 {
                            let (moved, values) = assert_merge_order(chain, case);
                            reordered += usize::from(moved);
                            prebuilt += values;
                        }
                    }
                }
            }
        }
    }
    assert!(reordered > 0, "some chain must need reordering");
    assert!(prebuilt > 0);
}

#[test]
fn only_valid_static_values_are_prebuilt() {
    let ht = Htaccess::parse(INVALID).unwrap();
    let env = [("V".to_string(), "x".to_string())];
    let mut by_name = Vec::new();
    for_each_response_header_with_request([&ht], "/", None, "/", 200, &env, None, |op| {
        if let PreparedResponseOp::Mutation(op) = op {
            by_name.push((op.name.as_str(), op.field_value.is_some()));
        }
    });
    assert_eq!(
        by_name,
        [
            ("x-colon", true),
            ("x-bad", false),
            ("x-dyn", false),
            ("vary", true),
            ("cache-control", true)
        ]
    );
}
