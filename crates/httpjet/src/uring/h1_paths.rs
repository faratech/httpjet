//! Keep one common request header map for short, recurring anonymous GETs
//! which miss the four ordinary keep-alive slots. No body is kept here.
//! The caller has parsed the whole request, accepted its framing and served
//! a memo hit. Every lookup still runs the normal memo validation.
use crate::pipeline::{H1MemoHint, flush_h1_memo_hint};
use http::{HeaderMap, Method, Uri};
use rustc_hash::{FxHashMap, FxHasher};
use std::hash::Hasher;
use std::sync::OnceLock;

const HEAD_BYTES: usize = 384;
const TEXT_BYTES: usize = 8192;
const WINDOW: u8 = 128;
static GET: Method = Method::GET;

fn limit() -> usize {
    static LIMIT: OnceLock<usize> = OnceLock::new();
    *LIMIT.get_or_init(|| match std::env::var("HJ_H1_SHARED_GETS").as_deref() {
        Ok("0") => 0,
        Ok("16") => 16,
        _ => 32,
    })
}

struct Path {
    uri: Uri,
    hint: Option<H1MemoHint>,
}

impl Drop for Path {
    fn drop(&mut self) {
        flush_h1_memo_hint(&self.hint);
    }
}

struct Group {
    common: HeaderMap,
    index: FxHashMap<Box<[u8]>, u8>,
    entries: Vec<Path>,
    left: usize,
}

#[derive(Default)]
pub(super) struct Related {
    group: Option<Box<Group>>,
    watch: u64,
    misses: u8,
}

impl Related {
    #[inline]
    pub(super) fn lookup(&mut self, input: &[u8], max: usize) -> Option<super::WarmHead<'_>> {
        let group = self.group.as_mut()?;
        // A partial, oversized, changed or pipelined head always falls back.
        if input.len() > max.min(HEAD_BYTES) {
            return None;
        }
        let i = *group.index.get(input)?;
        let path = group.entries.get_mut(usize::from(i))?;
        self.misses = 0;
        Some((input.len(), &GET, &path.uri, &group.common, &mut path.hint))
    }

    pub(super) fn remember(&mut self, wire: &[u8], uri: &Uri, headers: &HeaderMap) {
        let count = limit();
        if count != 0 {
            self.observe(wire, uri, headers, count);
        }
    }

    fn observe(&mut self, wire: &[u8], uri: &Uri, headers: &HeaderMap, count: usize) {
        if wire.len() > HEAD_BYTES
            || !wire.starts_with(b"GET /")
            || uri.authority().is_some()
            || uri.scheme().is_some()
            || uri.query().is_some()
            || uri.path().len() > 128
            || !headers.contains_key(http::header::HOST)
            || headers.len() > 6
            || headers.len() != headers.keys().count()
            || !headers.iter().all(|(k, v)| {
                !v.is_sensitive()
                    && v.len() <= 256
                    && match k.as_str() {
                        "host" | "accept" | "accept-encoding" | "accept-language"
                        | "user-agent" => true,
                        "connection" => v.as_bytes().eq_ignore_ascii_case(b"keep-alive"),
                        _ => false,
                    }
            })
        {
            return;
        }
        if self.group.is_none() {
            // A digest can start a group but never select an entry.
            let mut h = FxHasher::default();
            h.write(wire);
            let hash = h.finish().max(1);
            if self.watch == 0 || self.misses >= WINDOW {
                self.watch = hash;
                self.misses = 0;
            }
            self.misses += 1;
            if hash != self.watch || usize::from(self.misses) <= super::H1_HEAD_CACHE_SLOTS {
                return;
            }
            self.group = Some(Box::new(Group {
                common: headers.clone(),
                index: FxHashMap::default(),
                entries: Vec::new(),
                left: TEXT_BYTES,
            }));
            self.misses = 0;
        }
        let Some(g) = self.group.as_mut() else { return };
        if self.misses >= WINDOW
            || g.common.get(http::header::HOST) != headers.get(http::header::HOST)
        {
            *self = Self::default();
            return;
        }
        self.misses += 1;
        // Alternating negotiated fields must use their own validated head.
        // A one-off variation need not discard the common set and rebuild
        // its allocations on the next rotation.
        if !g.common.iter().eq(headers.iter()) {
            return;
        }
        let charge = wire.len() + uri.path().len() + 8 * std::mem::size_of::<usize>();
        if g.entries.len() >= count || charge > g.left || g.index.contains_key(wire) {
            return;
        }
        g.index.insert(wire.into(), g.entries.len() as u8);
        g.entries.push(Path {
            uri: uri.clone(),
            hint: None,
        });
        g.left -= charge;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::header::{AUTHORIZATION, COOKIE, HOST, USER_AGENT};

    fn add(set: &mut Related, path: &str, host: &str, extra: Option<http::HeaderName>) -> Vec<u8> {
        let mut headers = HeaderMap::new();
        headers.insert(HOST, host.parse().unwrap());
        let mut wire = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\n");
        if let Some(name) = extra {
            wire.push_str(&format!("{name}: value\r\n"));
            headers.append(name, http::HeaderValue::from_static("value"));
        }
        wire.push_str("\r\n");
        set.observe(wire.as_bytes(), &path.parse::<Uri>().unwrap(), &headers, 32);
        wire.into_bytes()
    }

    #[test]
    fn shared_gets_require_a_repeat_exact_wire_and_the_current_limit() {
        let mut set = Related::default();
        let keys: Vec<_> = (0..40)
            .map(|n| add(&mut set, &format!("/asset{n}"), "a.test", None))
            .collect();
        assert!(set.group.is_none());
        for n in 0..40 {
            add(&mut set, &format!("/asset{n}"), "a.test", None);
        }
        assert_eq!(set.group.as_ref().unwrap().entries.len(), 32);
        for (i, wire) in keys.iter().take(32).enumerate() {
            let (n, m, uri, h, hint) = set.lookup(wire, wire.len()).unwrap();
            assert_eq!(n, wire.len());
            assert_eq!(m, Method::GET);
            assert_eq!(uri.path(), format!("/asset{i}"));
            assert_eq!(h[HOST], "a.test");
            assert!(hint.is_none());
            assert!(set.lookup(wire, wire.len() - 1).is_none());
            assert!(set.lookup(&wire[..wire.len() - 1], 8192).is_none());
            let mut both = wire.clone();
            both.extend_from_slice(&keys[0]);
            assert!(set.lookup(&both, 8192).is_none());
            let mut changed = wire.clone();
            let at = changed.windows(6).position(|p| p == b"a.test").unwrap();
            changed[at] = b'b';
            assert!(set.lookup(&changed, 8192).is_none());
        }
        assert!(set.lookup(&keys[32], 8192).is_none());
        add(&mut set, "/asset0", "b.test", None);
        assert!(set.lookup(&keys[0], 8192).is_none());
    }

    #[test]
    fn shared_gets_leave_unrelated_negotiation_on_the_normal_path() {
        let mut set = Related::default();
        for i in 0..16 {
            add(&mut set, &format!("/m{}", i % 8), "a.test", None);
        }
        let known = add(&mut set, "/m0", "a.test", None);
        for _ in 0..256 {
            let alt = add(&mut set, "/m0", "a.test", Some(USER_AGENT));
            assert!(set.lookup(&alt, 8192).is_none());
            let (_, _, uri, headers, _) = set.lookup(&known, 8192).unwrap();
            assert_eq!(uri.path(), "/m0");
            assert!(!headers.contains_key(USER_AGENT));
        }
        assert_eq!(set.group.as_ref().unwrap().entries.len(), 8);
    }

    #[test]
    fn shared_gets_exclude_private_headers_queries_duplicates_and_scans() {
        for extra in [Some(COOKIE), Some(AUTHORIZATION), Some(HOST), None] {
            let mut set = Related::default();
            for i in 0..24 {
                let path = if extra.is_none() {
                    format!("/a?id={}", i % 8)
                } else {
                    format!("/m{}", i % 8)
                };
                let wire = add(&mut set, &path, "a.test", extra.clone());
                assert!(set.lookup(&wire, 8192).is_none());
            }
            assert!(set.group.is_none());
        }
        let mut set = Related::default();
        for n in 0..16 {
            add(
                &mut set,
                &format!("/m{}", n % 8),
                "a.test",
                Some(USER_AGENT),
            );
        }
        assert!(set.group.is_some());
        for n in 0..160 {
            add(&mut set, &format!("/c{n}"), "a.test", Some(USER_AGENT));
        }
        assert!(set.group.is_none());
    }
}
