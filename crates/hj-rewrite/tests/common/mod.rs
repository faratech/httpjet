use std::fs;
use std::path::PathBuf;
use std::time::SystemTime;

use hj_rewrite::{
    HeaderOpKind, Htaccess, PreparedResponseOp, RewriteOutcome,
    for_each_response_header_with_request,
};

#[allow(dead_code)]
pub fn rewritten(out: RewriteOutcome) -> (String, Option<String>) {
    match out {
        RewriteOutcome::Rewritten {
            new_uri, new_query, ..
        } => (new_uri, new_query),
        other => panic!("expected Rewritten, got {other:?}"),
    }
}

#[allow(dead_code)]
pub fn temp_dir(prefix: &str, tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "{prefix}-{}-{}-{}",
        tag,
        std::process::id(),
        SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// A response-header mutation as the server's visitor emits it; the name is lower case.
#[allow(dead_code)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeenOp {
    pub kind: HeaderOpKind,
    pub name: String,
    pub value: String,
}

#[allow(dead_code)]
pub fn header_op(kind: HeaderOpKind, name: &str, value: &str) -> SeenOp {
    SeenOp {
        kind,
        name: name.to_owned(),
        value: value.to_owned(),
    }
}

/// The mutations a chain applies to a response, without `echo` and `note`.
#[allow(dead_code)]
pub fn chain_header_ops<'a>(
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

#[allow(dead_code)]
pub fn header_ops(ht: &Htaccess, path: &str, status: u16, env: &[(String, String)]) -> Vec<SeenOp> {
    chain_header_ops([ht], path, None, path, status, env)
}
