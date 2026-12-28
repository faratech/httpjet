//! Per-file memo of which `access_rules` entries match a request.
//!
//! Matching (`AccessRule::matches`) is a pure function of the rel/request paths and
//! the method: the request subject (client IP, env) only enters `AccessRule::denies`,
//! which the caller still evaluates on every call. A pipeline request asks the same
//! question of the same file several times (pre/post rewrite, script target, scoped
//! auth) and every request to a front controller asks it about the same script, so
//! the regex scan is memoized here. The memo lives inside the parsed `Htaccess`: an
//! edited file reparses into a fresh, empty memo, so an entry can never outlive the
//! rules it indexes. Attacker-chosen paths are bounded by a per-shard cap (a full
//! shard is cleared) and a key-length limit.

use std::hash::{BuildHasher, Hasher};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use rustc_hash::{FxBuildHasher, FxHashMap};

const SHARDS: usize = 16;
const SHARD_CAP: usize = 512;
const MAX_KEY_BYTES: usize = 1024;
const TLS_SLOTS: usize = 256;

static NEXT_MEMO_ID: AtomicU64 = AtomicU64::new(1);

struct MemoShard {
    active: FxHashMap<Box<[u8]>, Arc<[u16]>>,
    previous: FxHashMap<Box<[u8]>, Arc<[u16]>>,
}

impl Default for MemoShard {
    fn default() -> Self {
        Self {
            active: FxHashMap::default(),
            previous: FxHashMap::default(),
        }
    }
}

impl MemoShard {
    #[inline]
    fn get(&self, key: &[u8]) -> Option<&Arc<[u16]>> {
        self.active.get(key).or_else(|| self.previous.get(key))
    }

    fn insert(&mut self, key: Box<[u8]>, val: Arc<[u16]>) {
        if self.active.len() >= SHARD_CAP / 2 {
            self.previous = std::mem::take(&mut self.active);
        }
        self.active.insert(key, val);
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.active.len() + self.previous.len()
    }
}

struct TlsAccessEntry {
    memo_id: u64,
    hash: u64,
    key: Box<[u8]>,
    indices: Arc<[u16]>,
}

pub struct AccessMatchMemo {
    id: u64,
    shards: [RwLock<MemoShard>; SHARDS],
}

impl Default for AccessMatchMemo {
    fn default() -> Self {
        Self {
            id: NEXT_MEMO_ID.fetch_add(1, Ordering::Relaxed),
            shards: std::array::from_fn(|_| RwLock::new(MemoShard::default())),
        }
    }
}

impl std::fmt::Debug for AccessMatchMemo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let entries: usize = self
            .shards
            .iter()
            .map(|s| s.read().map_or(0, |m| m.active.len() + m.previous.len()))
            .sum();
        f.debug_struct("AccessMatchMemo")
            .field("entries", &entries)
            .finish()
    }
}

thread_local! {
    static KEY: std::cell::RefCell<Vec<u8>> = const { std::cell::RefCell::new(Vec::new()) };
    static TLS_ACCESS_MEMO: std::cell::RefCell<[Option<TlsAccessEntry>; TLS_SLOTS]> =
        const { std::cell::RefCell::new([const { None }; TLS_SLOTS]) };
    static TLS_HEADER_MEMO: std::cell::RefCell<[Option<TlsAccessEntry>; TLS_SLOTS]> =
        const { std::cell::RefCell::new([const { None }; TLS_SLOTS]) };
}

impl AccessMatchMemo {
    /// Visit the ascending indices of the matching rules for this request without
    /// cloning the `Arc<[u16]>` on memo hits (eliminates cross-core `Arc` refcount
    /// ping-pong on hot paths like `/index.php`). Returns `false` when the key is
    /// not memoizable and the caller should scan directly.
    pub(crate) fn visit_matched(
        &self,
        rel_path: &str,
        request_path: &str,
        method: &str,
        rule_count: usize,
        scan: impl FnOnce() -> Vec<usize>,
        visit: impl FnMut(usize),
    ) -> bool {
        self.visit_matched_in(
            &TLS_ACCESS_MEMO,
            rel_path,
            request_path,
            method,
            rule_count,
            scan,
            visit,
        )
    }

    /// Like [`Self::visit_matched`], using a dedicated thread-local slot table so
    /// response-header probes never evict `access_memo` entries (or vice versa).
    pub(crate) fn visit_matched_headers(
        &self,
        rel_path: &str,
        request_path: &str,
        method: &str,
        rule_count: usize,
        scan: impl FnOnce() -> Vec<usize>,
        visit: impl FnMut(usize),
    ) -> bool {
        self.visit_matched_in(
            &TLS_HEADER_MEMO,
            rel_path,
            request_path,
            method,
            rule_count,
            scan,
            visit,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn visit_matched_in(
        &self,
        tls: &'static std::thread::LocalKey<
            std::cell::RefCell<[Option<TlsAccessEntry>; TLS_SLOTS]>,
        >,
        rel_path: &str,
        request_path: &str,
        method: &str,
        rule_count: usize,
        scan: impl FnOnce() -> Vec<usize>,
        mut visit: impl FnMut(usize),
    ) -> bool {
        if rule_count > usize::from(u16::MAX)
            || rel_path.len() + request_path.len() + method.len() > MAX_KEY_BYTES
        {
            return false;
        }
        KEY.with(|k| {
            let mut key = k.borrow_mut();
            key.clear();
            // Each field fits the 1024-byte limit checked above. Fixed-size
            // length prefixes distinguish arbitrary paths without formatting.
            key.extend_from_slice(&(method.len() as u16).to_le_bytes());
            key.extend_from_slice(&(rel_path.len() as u16).to_le_bytes());
            key.extend_from_slice(method.as_bytes());
            key.extend_from_slice(rel_path.as_bytes());
            key.extend_from_slice(request_path.as_bytes());
            let mut h = FxBuildHasher.build_hasher();
            h.write(key.as_slice());
            let hash = h.finish();
            let tls_idx = (hash as usize ^ (self.id as usize)) & (TLS_SLOTS - 1);
            let tls_hit = tls.with(|cell| {
                let table = cell.borrow();
                let entry = table.get(tls_idx)?.as_ref()?;
                if entry.memo_id == self.id
                    && entry.hash == hash
                    && entry.key.as_ref() == key.as_slice()
                {
                    for &i in entry.indices.iter() {
                        visit(usize::from(i));
                    }
                    Some(())
                } else {
                    None
                }
            });
            if tls_hit.is_some() {
                return true;
            }
            let Some(shard) = self.shards.get((hash as usize) % SHARDS) else {
                return false;
            };
            if let Ok(guard) = shard.read()
                && let Some(hit) = guard.get(key.as_slice())
            {
                for &i in hit.iter() {
                    visit(usize::from(i));
                }
                let indices = Arc::clone(hit);
                drop(guard);
                tls.with(|cell| {
                    if let Ok(mut table) = cell.try_borrow_mut()
                        && let Some(dst) = table.get_mut(tls_idx)
                    {
                        *dst = Some(TlsAccessEntry {
                            memo_id: self.id,
                            hash,
                            key: key.as_slice().into(),
                            indices,
                        });
                    }
                });
                return true;
            }
            let indices: Arc<[u16]> = scan()
                .into_iter()
                .map(|i| u16::try_from(i).unwrap_or(u16::MAX))
                .collect();
            for &i in indices.iter() {
                visit(usize::from(i));
            }
            if let Ok(mut map) = shard.write() {
                map.insert(key.as_slice().into(), Arc::clone(&indices));
            }
            tls.with(|cell| {
                if let Ok(mut table) = cell.try_borrow_mut()
                    && let Some(dst) = table.get_mut(tls_idx)
                {
                    *dst = Some(TlsAccessEntry {
                        memo_id: self.id,
                        hash,
                        key: key.as_slice().into(),
                        indices,
                    });
                }
            });
            true
        })
    }

    /// The ascending indices of the matching rules for this request, computing them
    /// with `scan` on a miss. `None` (key too long, rule count beyond `u16`) means
    /// "not memoizable": the caller scans directly.
    #[cfg(test)]
    pub(crate) fn matched(
        &self,
        rel_path: &str,
        request_path: &str,
        method: &str,
        rule_count: usize,
        scan: impl FnOnce() -> Vec<usize>,
    ) -> Option<Arc<[u16]>> {
        if rule_count > usize::from(u16::MAX)
            || rel_path.len() + request_path.len() + method.len() > MAX_KEY_BYTES
        {
            return None;
        }
        KEY.with(|k| {
            let mut key = k.borrow_mut();
            key.clear();
            // Each field fits the 1024-byte limit checked above. Fixed-size
            // length prefixes distinguish arbitrary paths without formatting.
            key.extend_from_slice(&(method.len() as u16).to_le_bytes());
            key.extend_from_slice(&(rel_path.len() as u16).to_le_bytes());
            key.extend_from_slice(method.as_bytes());
            key.extend_from_slice(rel_path.as_bytes());
            key.extend_from_slice(request_path.as_bytes());
            let mut h = FxBuildHasher.build_hasher();
            h.write(key.as_slice());
            let shard = self.shards.get((h.finish() as usize) % SHARDS)?;
            if let Some(hit) = shard.read().ok()?.get(key.as_slice()) {
                return Some(hit.clone());
            }
            let indices: Arc<[u16]> = scan()
                .into_iter()
                .map(|i| u16::try_from(i).unwrap_or(u16::MAX))
                .collect();
            let mut map = shard.write().ok()?;
            map.insert(key.as_slice().into(), indices.clone());
            Some(indices)
        })
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.shards
            .iter()
            .map(|s| s.read().map_or(0, |m| m.len()))
            .sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_boundaries_preserve_arbitrary_request_fields() {
        let memo = AccessMatchMemo::default();
        let inputs = [
            ("/ab", "/c", "GET"),
            ("/a", "/bc", "GET"),
            ("/a:1", "/b", "1"),
            ("/a", "/1:b", "1"),
            ("/é", "/x\0y", "GET"),
            ("/x\0y", "/é", "GET"),
        ];
        for round in 0..2 {
            for (i, (rel, path, method)) in inputs.iter().enumerate() {
                let got = memo
                    .matched(rel, path, method, inputs.len(), || {
                        assert_eq!(round, 0);
                        vec![i]
                    })
                    .unwrap();
                assert_eq!(&*got, &[i as u16]);
            }
        }
        assert_eq!(memo.len(), inputs.len());
        let exact_limit = "x".repeat(MAX_KEY_BYTES - 3);
        assert!(
            memo.matched(&exact_limit, "", "GET", 1, || vec![0])
                .is_some()
        );
        assert!(
            memo.matched(&exact_limit, "x", "GET", 1, || panic!("too long"))
                .is_none()
        );
    }

    #[test]
    fn memoizes_per_key_and_scans_once() {
        let memo = AccessMatchMemo::default();
        let mut scans = 0;
        for _ in 0..3 {
            let got = memo
                .matched("/a", "/a/", "GET", 4, || {
                    scans += 1;
                    vec![0, 2]
                })
                .unwrap();
            assert_eq!(&*got, &[0, 2]);
        }
        assert_eq!(scans, 1);
        // Every key component discriminates.
        for (rel, req, m) in [
            ("/a", "/a", "GET"),
            ("/a", "/a/", "POST"),
            ("/b", "/a/", "GET"),
        ] {
            let got = memo.matched(rel, req, m, 4, || vec![3]).unwrap();
            assert_eq!(&*got, &[3], "{rel} {req} {m}");
        }
        assert_eq!(memo.len(), 4);
    }

    #[test]
    fn length_prefixes_keep_split_points_apart() {
        let memo = AccessMatchMemo::default();
        assert_eq!(
            &*memo.matched("/ab", "c", "GET", 1, || vec![0]).unwrap(),
            &[0]
        );
        let other = memo.matched("/a", "bc", "GET", 1, Vec::new).unwrap();
        assert!(other.is_empty(), "same concatenation, different split");
    }

    fn decisions(h: &crate::Htaccess) -> Vec<crate::AccessDecision> {
        let mut out = Vec::new();
        for path in ["/", "/index.php", "/logs/a.log", "/admin/", "/x.md"] {
            let rel = path
                .strip_suffix('/')
                .filter(|p| !p.is_empty())
                .unwrap_or(path);
            for method in ["GET", "HEAD", "POST", "PUT", "DELETE"] {
                for ip in ["127.0.0.1", "198.51.100.7"] {
                    let subject = crate::AccessSubject {
                        client_ip: Some(ip.parse().unwrap()),
                        env_set: None,
                    };
                    out.push(h.access_decision_for_request(rel, path, method, &subject));
                }
            }
        }
        out
    }

    #[test]
    fn files_without_access_rules_never_touch_the_memo() {
        for text in [
            "",
            "RewriteEngine On\nRewriteRule ^a$ /b [L]\n",
            "Header set X-A b\nSetEnvIf Request_URI ^/x X=1\n",
        ] {
            let h = crate::Htaccess::parse(text).unwrap();
            assert!(h.access_rules.is_empty(), "{text:?}");
            assert!(
                decisions(&h)
                    .iter()
                    .all(|d| *d == crate::AccessDecision::NoOpinion),
                "{text:?}"
            );
            assert_eq!(h.access_memo.len(), 0, "{text:?}");
        }
    }

    #[test]
    fn matcher_free_rules_scan_directly_with_memoized_decisions() {
        for text in [
            "Require all denied\n",
            "Order deny,allow\nDeny from all\nAllow from 127.0.0.1\n",
            "<Limit POST PUT>\nRequire all denied\n</Limit>\n",
            "<LimitExcept GET>\nRequire all denied\n</LimitExcept>\nRequire all granted\n",
        ] {
            let h = crate::Htaccess::parse(text).unwrap();
            assert!(!h.access_rules.is_empty(), "{text:?}");
            assert!(!h.access_memo_useful, "{text:?}");
            let direct = decisions(&h);
            assert_eq!(h.access_memo.len(), 0, "{text:?}");
            let mut memoized = crate::Htaccess::parse(text).unwrap();
            memoized.access_memo_useful = true;
            assert_eq!(direct, decisions(&memoized), "{text:?}");
            assert_eq!(direct, decisions(&memoized), "warm: {text:?}");
            assert!(memoized.access_memo.len() > 0, "{text:?}");
        }
    }

    /// A front controller serves every URL from one script: non-`expr=` directives
    /// always share a single memo entry while `expr=` directives are merge-joined
    /// per request in exact source order without poisoning the memo with URLs.
    #[test]
    fn header_memo_is_shared_across_urls_unless_an_expr_reads_them() {
        for (text, entries, on_b) in [
            (
                "<FilesMatch \"\\.php$\">\nHeader set X-A b\n</FilesMatch>\n",
                1,
                1,
            ),
            (
                "<If \"%{REQUEST_URI} =~ m#php$#\">\nHeader set X-A b\n</If>\n",
                1,
                1,
            ),
            ("Header set X-A b \"expr=%{REQUEST_URI} =~ m#^/a#\"\n", 1, 0),
        ] {
            let h = crate::Htaccess::parse(text).unwrap();
            assert!(h.header_memo_useful, "{text:?}");
            for _ in 0..2 {
                for (url, ops) in [("/a", 1), ("/b", on_b), ("/c", on_b)] {
                    let got =
                        crate::chain_response_headers([&h], "/index.php", None, url, 200, &[]);
                    assert_eq!(got.len(), ops, "{text:?} {url}");
                }
            }
            assert_eq!(h.header_memo[1].len(), entries, "{text:?}");
        }
        // Mixed file: non-expr and expr directives interleaved in source order preserve
        // exact relative order while keeping a single shared memo entry across URLs.
        let mixed = concat!(
            "Header set X-First 1\n",
            "Header set X-Mid 2 \"expr=%{REQUEST_URI} =~ m#^/a#\"\n",
            "<FilesMatch \"\\.php$\">\nHeader set X-Last 3\n</FilesMatch>\n",
        );
        let h = crate::Htaccess::parse(mixed).unwrap();
        let on_a = crate::chain_response_headers([&h], "/index.php", None, "/a", 200, &[]);
        let names_a: Vec<&str> = on_a
            .iter()
            .map(|op| match op {
                crate::HeaderOp::Set { name, .. } => name.as_str(),
                _ => "",
            })
            .collect();
        assert_eq!(names_a, vec!["X-First", "X-Mid", "X-Last"]);
        let on_b = crate::chain_response_headers([&h], "/index.php", None, "/b", 200, &[]);
        let names_b: Vec<&str> = on_b
            .iter()
            .map(|op| match op {
                crate::HeaderOp::Set { name, .. } => name.as_str(),
                _ => "",
            })
            .collect();
        assert_eq!(names_b, vec!["X-First", "X-Last"]);
        assert_eq!(h.header_memo[1].len(), 1);
    }

    #[test]
    fn path_matchers_keep_the_memo() {
        let text = "<FilesMatch \"\\.log$\">\nRequire all denied\n</FilesMatch>\n\
                    <If \"%{REQUEST_URI} =~ m#^/admin#\">\nRequire all denied\n</If>\n";
        let h = crate::Htaccess::parse(text).unwrap();
        assert!(h.access_memo_useful);
        let warm = decisions(&h);
        assert!(h.access_memo.len() > 0);
        assert_eq!(warm, decisions(&crate::Htaccess::parse(text).unwrap()));
        assert!(warm.contains(&crate::AccessDecision::Denied));
    }

    #[test]
    fn bounded_by_shard_cap_and_key_length() {
        let memo = AccessMatchMemo::default();
        for i in 0..(SHARDS * SHARD_CAP * 3) {
            let p = format!("/p{i}");
            memo.matched(&p, &p, "GET", 1, Vec::new).unwrap();
        }
        assert!(memo.len() <= SHARDS * SHARD_CAP);
        let long = "x".repeat(MAX_KEY_BYTES);
        assert!(memo.matched(&long, "/", "GET", 1, Vec::new).is_none());
        assert!(memo.matched("/", "/", "GET", 70_000, Vec::new).is_none());
    }
}
