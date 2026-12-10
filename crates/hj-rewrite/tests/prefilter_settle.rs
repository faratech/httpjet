//! A server settles the prefilter builder before it accepts: the builds queued until
//! then are finished when `settle_prefilter_builds` returns, and its hook (the server
//! lowers the thread's priority there) runs on the builder thread before the next
//! build, never during the ones the server waited for.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use hj_rewrite::{HtaccessCache, settle_prefilter_builds};

static HOOK_RUNS: AtomicUsize = AtomicUsize::new(0);
static HOOK_RUNS_ON_BUILDER: AtomicUsize = AtomicUsize::new(0);

fn hook() {
    HOOK_RUNS.fetch_add(1, Ordering::SeqCst);
    if std::thread::current().name() == Some("hj-prefilter") {
        HOOK_RUNS_ON_BUILDER.fetch_add(1, Ordering::SeqCst);
    }
}

fn dir_with_rules(tag: &str) -> PathBuf {
    let dir =
        std::env::temp_dir().join(format!("hj-prefilter-settle-{}-{tag}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let rules: String = (0..40)
        .map(|n| format!("RewriteRule ^old{n}/(.*)$ /new{n}/$1 [R=301,L]\n"))
        .collect();
    fs::write(dir.join(".htaccess"), format!("RewriteEngine On\n{rules}")).unwrap();
    dir
}

fn wait_built(parsed: &hj_rewrite::Htaccess) {
    let deadline = Instant::now() + Duration::from_secs(30);
    while parsed.prefilter_pending() {
        assert!(Instant::now() < deadline, "the prefilter was never built");
        std::thread::sleep(Duration::from_millis(2));
    }
}

#[test]
fn settle_waits_for_queued_builds_then_runs_its_hook_before_the_next_one() {
    let cache = HtaccessCache::new();
    let before: Vec<_> = (0..4)
        .map(|n| dir_with_rules(&format!("before{n}")))
        .collect();
    let parsed_before: Vec<_> = before
        .iter()
        .map(|dir| cache.get_or_load_named(dir, ".htaccess").unwrap())
        .collect();

    settle_prefilter_builds(hook);
    assert!(
        parsed_before
            .iter()
            .all(|parsed| !parsed.prefilter_pending()),
        "a build queued before the settle was still waiting when it returned"
    );
    assert_eq!(
        HOOK_RUNS.load(Ordering::SeqCst),
        0,
        "the hook ran before any build was queued after the settle"
    );

    let after = dir_with_rules("after");
    let parsed_after = cache.get_or_load_named(&after, ".htaccess").unwrap();
    wait_built(&parsed_after);
    assert_eq!(HOOK_RUNS.load(Ordering::SeqCst), 1);
    assert_eq!(
        HOOK_RUNS_ON_BUILDER.load(Ordering::SeqCst),
        1,
        "the hook must run on the hj-prefilter thread"
    );

    let later = dir_with_rules("later");
    let parsed_later = cache.get_or_load_named(&later, ".htaccess").unwrap();
    wait_built(&parsed_later);
    assert_eq!(HOOK_RUNS.load(Ordering::SeqCst), 1, "the hook runs once");

    for dir in before.iter().chain([&after, &later]) {
        fs::remove_dir_all(dir).unwrap();
    }
}
