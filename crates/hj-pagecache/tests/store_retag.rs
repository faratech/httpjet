//! Regression (#7 follow-up): re-storing a key with a DIFFERENT tag set must drop it from
//! its old tags. The eviction listener skips `RemovalCause::Replaced` (so a same-tag
//! re-store keeps its live tags), but a tag-set change would otherwise leave the key
//! registered under its old tag — so a purge of the OLD tag would wrongly invalidate it
//! (over-purge) and the old tag's index entry leaks. `store()` cleans the old-only tags
//! under its write lock.

use std::time::Instant;

use hj_pagecache::key::PageCacheKey;
use hj_pagecache::store::PageStore;

mod common;
use common::{cfg, entry};

#[test]
fn restore_with_new_tag_set_drops_old_tag() {
    let s = PageStore::new(cfg());
    let k = PageCacheKey::public(1, true, "forum.example", "/threads/7", "");

    // Store under [thread_7], then re-store the SAME key under [thread_8] (e.g. a tag change).
    s.store(k.clone(), entry(b"v1", &["thread_7"]));
    s.run_pending();
    s.store(k.clone(), entry(b"v2", &["thread_8"]));
    s.run_pending();

    // Purging the OLD tag must NOT invalidate the entry — it no longer carries thread_7.
    s.purge_tags(&["thread_7"]);
    s.run_pending();
    assert!(
        s.lookup(&k, "id", Instant::now()).is_some(),
        "purging the old tag must not over-purge a re-tagged entry"
    );

    // Purging the NEW tag must invalidate it.
    s.purge_tags(&["thread_8"]);
    s.run_pending();
    assert!(
        s.lookup(&k, "id", Instant::now()).is_none(),
        "purging the current tag must invalidate the entry"
    );
}
