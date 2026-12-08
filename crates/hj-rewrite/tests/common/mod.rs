use std::fs;
use std::path::PathBuf;
use std::time::SystemTime;

use hj_rewrite::RewriteOutcome;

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
