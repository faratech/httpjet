//! Per-thread routed-prefix memo for cookied page-cache requests (Wave 2).
//!
//! When `--page-cache-private` is active, logged-in / `xf_session` requests cannot
//! hit `fast_memo`, so every request would otherwise re-run `.htaccess` chain load,
//! non-cookie `SetEnvIf`, 128-rule `run_rewrite_traced`, `target_policy`,
//! `fast_post_rewrite_bridges`, and `page_cache_header_vary` (`BTreeSet` + `Vec`).
//!
//! When `memo_chain_ok && rewrite_env_empty && chain_cookie_env_is_pure_suffix(chain)`,
//! every step up to the cookie-dependent `SetEnvIf` overlay and `lscache::lookup`
//! is a pure function of `(key, non_cookie_vary)`. This module caches that prefix
//! per worker thread for up to 1 second (clamped to `policy_deadline` and invalidated
//! by `state.generation`). On a hit, only ACL/Geo/throttle, `ht.cookie_env(cookie)`,
//! and `lscache::lookup` run.

use std::cell::RefCell;
use std::hash::{Hash, Hasher};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use hj_core::ReqCtx;
use hj_rewrite::Htaccess;
use http::HeaderMap;
use rustc_hash::FxHasher;

use super::fast_memo::{HostSource, VaryItem};
use super::htaccess_apply::apply_env_assignment;
use crate::state::ServerState;

const PREFIX_MEMO_SLOTS: usize = 256;
const MAX_TTL: Duration = Duration::from_secs(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub(crate) enum Mode {
    Off = 0,
    Shadow = 1,
    On = 2,
}

fn parse_env_mode() -> Mode {
    match std::env::var("HJ_PREFIX_MEMO").as_deref() {
        Ok("off") | Ok("0") => Mode::Off,
        Ok("shadow") => Mode::Shadow,
        Ok("on") | Ok("1") | Err(_) => Mode::On,
        _ => Mode::On,
    }
}

#[inline]
pub(crate) fn mode() -> Mode {
    static MODE: std::sync::OnceLock<Mode> = std::sync::OnceLock::new();
    *MODE.get_or_init(parse_env_mode)
}

#[derive(Clone, Copy)]
pub(super) struct PrefixKey<'a> {
    pub state_ptr: usize,
    pub generation: u64,
    pub https: bool,
    pub trusted_proxy: bool,
    pub host_src: HostSource,
    pub listener: &'a str,
    pub vhost_name: &'a str,
    pub host: &'a [u8],
    pub method: &'a http::Method,
    pub raw_path: &'a str,
    pub raw_query: &'a str,
}

impl PrefixKey<'_> {
    #[inline]
    fn hash_u64(&self) -> u64 {
        let mut h = FxHasher::default();
        self.state_ptr.hash(&mut h);
        self.generation.hash(&mut h);
        self.https.hash(&mut h);
        self.trusted_proxy.hash(&mut h);
        self.host_src.hash(&mut h);
        self.listener.hash(&mut h);
        self.vhost_name.hash(&mut h);
        self.host.hash(&mut h);
        self.method.as_str().hash(&mut h);
        self.raw_path.hash(&mut h);
        self.raw_query.hash(&mut h);
        h.finish()
    }
}

#[derive(Clone)]
pub(crate) struct PrefixMemoHit {
    pub chain: Arc<[Arc<Htaccess>]>,
    pub orig_path: Box<str>,
    pub route_path: Box<str>,
    pub route_rel: Box<str>,
    pub identity: Box<str>,
    pub ua_class: Option<Box<str>>,
    pub non_cookie_env: Arc<[(String, String)]>,
    pub non_cookie_header_vary: Option<Box<str>>,
    pub has_cookie_setenv: bool,
    pub cache_vary_env: bool,
}

struct PrefixMemoEntry {
    key_hash: u64,
    /// Holding a `Weak<ServerState>` keeps the old `ArcInner` address reserved
    /// so a newly allocated `Arc<ServerState>` can never ABA-collide with a
    /// dropped state in the same thread-local slot.
    _state_weak: Weak<ServerState>,
    state_ptr: usize,
    generation: u64,
    https: bool,
    trusted_proxy: bool,
    host_src: HostSource,
    listener: Box<str>,
    vhost_name: Box<str>,
    host: Box<[u8]>,
    method: http::Method,
    raw_path: Box<str>,
    raw_query: Box<str>,
    expires: Instant,
    non_cookie_vary: Vec<VaryItem>,
    hit: PrefixMemoHit,
}

thread_local! {
    static PREFIX_MEMO: RefCell<Vec<Option<PrefixMemoEntry>>> = const { RefCell::new(Vec::new()) };
}

pub(super) fn probe(
    state: &ServerState,
    key: &PrefixKey<'_>,
    headers: &HeaderMap,
    now: Instant,
) -> Option<PrefixMemoHit> {
    let key_hash = key.hash_u64();
    let slot_idx = (key_hash as usize) & (PREFIX_MEMO_SLOTS - 1);
    PREFIX_MEMO.with(|cell| {
        let table = cell.borrow();
        let entry = table.get(slot_idx)?.as_ref()?;
        if entry.key_hash != key_hash
            || entry.state_ptr != key.state_ptr
            || entry.generation != key.generation
            || now >= entry.expires
            || entry.https != key.https
            || entry.trusted_proxy != key.trusted_proxy
            || entry.host_src != key.host_src
            || entry.method != *key.method
            || entry.listener.as_ref() != key.listener
            || entry.vhost_name.as_ref() != key.vhost_name
            || entry.host.as_ref() != key.host
            || entry.raw_path.as_ref() != key.raw_path
            || entry.raw_query.as_ref() != key.raw_query
        {
            return None;
        }
        if !entry
            .non_cookie_vary
            .iter()
            .all(|v| v.matches_headers_cookieless(headers, &state.ua_classify))
        {
            return None;
        }
        Some(entry.hit.clone())
    })
}

pub(super) fn store(
    state: &Arc<ServerState>,
    key: &PrefixKey<'_>,
    non_cookie_vary: Vec<VaryItem>,
    hit: PrefixMemoHit,
    now: Instant,
    policy_deadline: Instant,
) -> bool {
    let expires = policy_deadline.min(now + MAX_TTL);
    if expires <= now {
        return false;
    }
    let key_hash = key.hash_u64();
    let slot_idx = (key_hash as usize) & (PREFIX_MEMO_SLOTS - 1);
    let entry = PrefixMemoEntry {
        key_hash,
        _state_weak: Arc::downgrade(state),
        state_ptr: key.state_ptr,
        generation: key.generation,
        https: key.https,
        trusted_proxy: key.trusted_proxy,
        host_src: key.host_src,
        listener: key.listener.into(),
        vhost_name: key.vhost_name.into(),
        host: key.host.into(),
        method: key.method.clone(),
        raw_path: key.raw_path.into(),
        raw_query: key.raw_query.into(),
        expires,
        non_cookie_vary,
        hit,
    };
    PREFIX_MEMO.with(|cell| {
        let mut table = cell.borrow_mut();
        if table.is_empty() {
            table.resize_with(PREFIX_MEMO_SLOTS, || None);
        }
        if let Some(slot) = table.get_mut(slot_idx) {
            *slot = Some(entry);
            true
        } else {
            false
        }
    })
}

/// Overlay `Cookie`-dependent `SetEnvIf` directives onto `ctx.env` and build the
/// final `header_vary` string in a single pass over `chain`, byte-identical to
/// `apply_set_env_scoped` + `page_cache_header_vary` when the chain satisfies
/// `hj_rewrite::chain_cookie_env_is_pure_suffix`.
pub(crate) fn apply_cookie_env_and_vary(
    ctx: &mut ReqCtx,
    chain: &[Arc<Htaccess>],
    cookie: Option<&str>,
    has_cookie_setenv: bool,
    non_cookie_header_vary: Option<&str>,
) -> Result<Option<String>, &'static str> {
    if !has_cookie_setenv {
        return Ok(non_cookie_header_vary.map(str::to_owned));
    }
    let mut assignments = String::new();
    for ht in chain {
        let pairs = ht.cookie_env(cookie)?;
        for (name, value) in pairs.iter() {
            use std::fmt::Write;
            let _ = write!(assignments, "{}:{name}{}:{value}", name.len(), value.len());
            apply_env_assignment(ctx, name.clone(), value.clone(), "SetEnvIf");
        }
    }
    if assignments.is_empty() {
        return Ok(non_cookie_header_vary.map(str::to_owned));
    }
    let mut out = String::with_capacity(
        "@cookie-env:".len() + 33 + non_cookie_header_vary.map_or(0, str::len),
    );
    out.push_str("@cookie-env:");
    crate::lscache::push_vary_digest(&mut out, assignments.as_bytes());
    out.push(';');
    if let Some(rest) = non_cookie_header_vary {
        out.push_str(rest);
    }
    Ok(Some(out))
}

/// Strip any leading `@cookie-env:...;` segment from a full `page_cache_header_vary`
/// string so `prefix_memo` stores only the cookie-independent suffix.
pub(crate) fn strip_cookie_env_vary(full_header_vary: Option<&str>) -> Option<Box<str>> {
    let s = full_header_vary?;
    let rest = if let Some(after) = s.strip_prefix("@cookie-env:") {
        match after.find(';') {
            Some(pos) => &after[pos + 1..],
            None => "",
        }
    } else {
        s
    };
    (!rest.is_empty()).then(|| rest.into())
}

/// Shadow-mode parity check: returns `true` iff the memoized prefix matches the
/// freshly computed prefix on every cache-key and routing output.
pub(crate) fn shadow_matches(
    hit: &PrefixMemoHit,
    route_path: &str,
    route_rel: &str,
    identity: &str,
    ua_class: Option<&str>,
    full_header_vary: Option<&str>,
    cookie: Option<&str>,
    cache_vary_env: bool,
) -> bool {
    if hit.route_path.as_ref() != route_path
        || hit.route_rel.as_ref() != route_rel
        || hit.identity.as_ref() != identity
        || hit.ua_class.as_deref() != ua_class
        || hit.cache_vary_env != cache_vary_env
    {
        return false;
    }
    // Check header_vary parity by evaluating cookie_env without mutating ctx.
    let reconstructed = if !hit.has_cookie_setenv {
        hit.non_cookie_header_vary.as_deref().map(str::to_owned)
    } else {
        let mut assignments = String::new();
        for ht in hit.chain.iter() {
            let Ok(pairs) = ht.cookie_env(cookie) else {
                return false;
            };
            for (name, value) in pairs.iter() {
                use std::fmt::Write;
                let _ = write!(assignments, "{}:{name}{}:{value}", name.len(), value.len());
            }
        }
        if assignments.is_empty() {
            hit.non_cookie_header_vary.as_deref().map(str::to_owned)
        } else {
            let mut out = String::new();
            out.push_str("@cookie-env:");
            crate::lscache::push_vary_digest(&mut out, assignments.as_bytes());
            out.push(';');
            if let Some(rest) = hit.non_cookie_header_vary.as_deref() {
                out.push_str(rest);
            }
            Some(out)
        }
    };
    reconstructed.as_deref() == full_header_vary
}

#[cfg(test)]
mod tests {
    use super::*;
    use hj_rewrite::Htaccess;

    #[test]
    fn cookie_env_pure_suffix_allows_trailing_unscoped_cookie_rules_and_rejects_dependent() {
        let pure = Htaccess::parse(
            "SetEnvIf Request_URI ^/beta/?$ WF_BETA=1\n\
             SetEnvIfNoCase Cookie xf_session_admin Cache-Control=no-cache\n\
             SetEnvIfNoCase Cookie xf_session_admin cache-vary=admin\n",
        )
        .unwrap();
        assert!(pure.cookie_env_is_pure_suffix());

        let dependent = Htaccess::parse(
            "SetEnvIfNoCase Cookie xf_session_admin ADMIN_HIT=1\n\
             SetEnvIf ADMIN_HIT ^1$ Cache-Control=no-cache\n",
        )
        .unwrap();
        assert!(!dependent.cookie_env_is_pure_suffix());

        let overwritten = Htaccess::parse(
            "SetEnvIfNoCase Cookie xf_session_admin Cache-Control=no-cache\n\
             SetEnvIf Request_URI ^/ Cache-Control=public\n",
        )
        .unwrap();
        assert!(!overwritten.cookie_env_is_pure_suffix());

        let scoped = Htaccess::parse(
            "<Files \"index.php\">\n\
             SetEnvIfNoCase Cookie xf_session_admin Cache-Control=no-cache\n\
             </Files>\n",
        )
        .unwrap();
        assert!(!scoped.cookie_env_is_pure_suffix());

        // Each file is fine alone, but the child's rule runs after the parent's Cookie
        // rule and decides the variable; an overlay applied last would reverse that.
        let chain = |parent: &str, child: &str| {
            let files = [parent, child].map(|text| Arc::new(Htaccess::parse(text).unwrap()));
            assert!(files.iter().all(|h| h.cookie_env_is_pure_suffix()));
            hj_rewrite::chain_cookie_env_is_pure_suffix(&files)
        };
        let cookie_rule = "SetEnvIfNoCase Cookie xf_session_admin Cache-Control=no-cache\n";
        assert!(!chain(
            cookie_rule,
            "SetEnvIf Request_URI ^/ Cache-Control=public\n"
        ));
        assert!(chain(
            "SetEnvIf Request_URI ^/ Cache-Control=public\n",
            cookie_rule
        ));
        assert!(chain(cookie_rule, "SetEnvIf Request_URI ^/ OTHER=1\n"));
    }

    #[test]
    fn strip_cookie_env_vary_and_shadow_match_preserve_exact_suffix() {
        let ht = Arc::new(
            Htaccess::parse(
                "SetEnvIfNoCase Cookie xf_session_admin Cache-Control=no-cache\n\
                 SetEnvIfNoCase Cookie xf_session_admin cache-vary=admin\n",
            )
            .unwrap(),
        );
        assert_eq!(
            strip_cookie_env_vary(Some(
                "@cookie-env:0123456789abcdef;origin:fedcba9876543210;"
            ))
            .as_deref(),
            Some("origin:fedcba9876543210;")
        );
        assert_eq!(
            strip_cookie_env_vary(Some("@cookie-env:0123456789abcdef;")),
            None
        );
        assert_eq!(
            strip_cookie_env_vary(Some("origin:fedcba9876543210;")).as_deref(),
            Some("origin:fedcba9876543210;")
        );

        let hit = PrefixMemoHit {
            chain: Arc::from([ht]),
            orig_path: "/threads/test.1/".into(),
            route_path: "/index.php".into(),
            route_rel: "index.php".into(),
            identity: "https\nwindowsforum.com\n/threads/test.1/".into(),
            ua_class: Some("ua:0".into()),
            non_cookie_env: Arc::from([]),
            non_cookie_header_vary: Some("origin:abcd;".into()),
            has_cookie_setenv: true,
            cache_vary_env: false,
        };
        // Normal member cookie does not match xf_session_admin -> only non-cookie suffix.
        assert!(shadow_matches(
            &hit,
            "/index.php",
            "index.php",
            "https\nwindowsforum.com\n/threads/test.1/",
            Some("ua:0"),
            Some("origin:abcd;"),
            Some("xf_session=abc; xf_user=1"),
            false,
        ));
        // Admin cookie triggers @cookie-env prefix -> must not match plain suffix.
        assert!(!shadow_matches(
            &hit,
            "/index.php",
            "index.php",
            "https\nwindowsforum.com\n/threads/test.1/",
            Some("ua:0"),
            Some("origin:abcd;"),
            Some("xf_session_admin=secret"),
            false,
        ));
    }
}
