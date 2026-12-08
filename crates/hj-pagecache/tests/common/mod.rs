use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use hj_pagecache::store::{CachedResponse, PageBody, PageScope, StoreConfig};

#[allow(dead_code)]
pub fn cfg() -> StoreConfig {
    StoreConfig {
        max_mem_bytes: 1 << 20,
        max_obj_bytes: 1 << 16,
        default_public_ttl: Duration::from_secs(600),
        default_private_ttl: Duration::ZERO,
        cacheable_status: vec![200, 301],
        cache_post: false,
        vary_cookies: Vec::new(),
        private_cookies: Vec::new(),
        standard_cc_vhosts: Vec::new(),
        default_stale_secs: 0,
        max_stale_secs: 86_400,
        max_stale_if_error_secs: 86_400,
        ..StoreConfig::default()
    }
}

#[allow(dead_code)]
pub fn entry(body: &[u8], tags: &[&str]) -> CachedResponse {
    CachedResponse {
        status: 200,
        identity: "id".to_string(),
        headers: Vec::new(),
        prebuilt_headers: None,
        body: PageBody::InMem(Bytes::copy_from_slice(body)),
        variants: Vec::new(),
        variants_filled: false,
        dict_gen: 0,
        tags: tags.iter().map(|t| Arc::from(*t)).collect(),
        vary_cookie_name: String::new(),
        vary_value: String::new(),
        scope: PageScope::Public,
        stored_at: Instant::now(),
        ttl: Duration::from_secs(600),
        swr: Duration::ZERO,
        sie: Duration::ZERO,
    }
}

#[allow(dead_code)]
pub fn all_pc_files(root: &Path) -> Vec<PathBuf> {
    fn walk(d: &Path, out: &mut Vec<PathBuf>) {
        if let Ok(rd) = std::fs::read_dir(d) {
            for e in rd.flatten() {
                let p = e.path();
                if p.is_dir() {
                    walk(&p, out);
                } else if p.extension().is_some_and(|x| x == "pc") {
                    out.push(p);
                }
            }
        }
    }
    let mut out = Vec::new();
    walk(root, &mut out);
    out
}

#[allow(dead_code)]
pub fn pc_files(root: &Path) -> usize {
    all_pc_files(root).len()
}
