//! Parsers for the LiteSpeed cache control header protocol.
//!
//! The application (e.g. the XenForo LSCache add-on) drives caching with these
//! response headers, which httpjet consumes and then **strips** before the
//! response reaches the client / Cloudflare:
//! - `X-LiteSpeed-Cache-Control: public,max-age=N | private,max-age=N | no-cache`
//! - `X-LiteSpeed-Tag: tag1,tag2` — purge tags for the entry.
//! - `X-LiteSpeed-Vary: <value>` — vary discriminant.
//! - `X-LiteSpeed-Purge: tag1,tag2 | *` — invalidate tagged entries / everything.

/// Parsed `X-LiteSpeed-Cache-Control`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LsCacheControl {
    /// Cacheable as a shared/public entry. `ttl_secs == 0` ⇒ use the configured
    /// default public TTL. `stale_secs`/`stale_if_error_secs` are the RFC 5861
    /// `stale-while-revalidate`/`stale-if-error` windows (0 ⇒ absent); the app
    /// usually carries them on the *standard* `Cache-Control` (see
    /// [`parse_std_cache_control`]) rather than here, but honor either source.
    Public {
        ttl_secs: u32,
        stale_secs: u32,
        stale_if_error_secs: u32,
    },
    /// Cacheable per-session (private). `ttl_secs == 0` ⇒ default private TTL.
    Private { ttl_secs: u32 },
    /// Explicitly not cacheable for this response.
    NoCache,
    /// Explicitly must-not-store.
    NoStore,
    /// Header absent or unrecognized ⇒ not opted in (do not cache).
    Absent,
}

/// Parse an RFC 9111 §1.2.2 `delta-seconds` (`1*DIGIT`), tolerating at most one
/// matching pair of surrounding double quotes (`"600"`). Rejects signed forms
/// (`+60`) and multiple/unmatched quotes (`""60""`).
fn parse_delta_seconds(raw: &str) -> Option<u32> {
    let s = raw.trim();
    let s = s
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
        .unwrap_or(s);
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<u32>().ok()
}

/// Parse a `name=seconds` cache directive token, tolerant of optional whitespace
/// around `=` and optional quotes (RFC 7234 allows `max-age="600"`).
fn dir_secs(tok: &str, name: &str) -> Option<u32> {
    let (k, v) = tok.split_once('=')?;
    if k.trim() != name {
        return None;
    }
    Some(parse_delta_seconds(v).unwrap_or(0))
}

/// Split a Cache-Control field at commas outside quoted strings. Backslash
/// escapes are significant inside a quoted string. An unterminated quote is
/// rejected so callers can fail closed instead of interpreting its contents as
/// independent directives.
fn cache_directives(v: &str) -> Result<Vec<&str>, ()> {
    let bytes = v.as_bytes();
    let mut directives = Vec::new();
    let mut start = 0;
    let mut quoted = false;
    let mut escaped = false;
    for (i, &byte) in bytes.iter().enumerate() {
        if quoted {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                quoted = false;
            }
        } else if byte == b'"' {
            quoted = true;
        } else if byte == b',' {
            directives.push(&v[start..i]);
            start = i + 1;
        }
    }
    if quoted || escaped {
        return Err(());
    }
    directives.push(&v[start..]);
    Ok(directives)
}

pub fn esi_requested(value: &str) -> bool {
    cache_directives(value).is_ok_and(|directives| {
        let mut enabled = false;
        for directive in directives {
            if let Some((key, value)) = directive.split_once('=')
                && key.trim().eq_ignore_ascii_case("esi")
            {
                if !value.trim().eq_ignore_ascii_case("on") {
                    return false;
                }
                enabled = true;
            }
        }
        enabled
    })
}

/// Parse an `X-LiteSpeed-Cache-Control` header value.
pub fn parse_lscache_control(v: &str) -> LsCacheControl {
    let lower = v.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return LsCacheControl::Absent;
    }
    let directives = match cache_directives(&lower) {
        Ok(directives) => directives,
        Err(()) => return LsCacheControl::NoCache,
    };
    // Explicit non-cache wins regardless of any accompanying scope token.
    if directives.iter().any(|t| t.trim() == "no-cache") {
        return LsCacheControl::NoCache;
    }
    if directives.iter().any(|t| t.trim() == "no-store") {
        return LsCacheControl::NoStore;
    }

    let mut ttl_secs: u32 = 0;
    // OLS CacheCtrl::parse: s-maxage takes priority over max-age in either order,
    // so neither is judged until both are seen (#873).
    let mut s_maxage: Option<u32> = None;
    let mut max_age: Option<Option<u32>> = None;
    let mut stale_secs: u32 = 0;
    let mut stale_if_error_secs: u32 = 0;
    let mut is_private = false;
    let mut is_public = false;
    for tok in directives {
        let tok = tok.trim();
        if tok == "private" {
            is_private = true;
        } else if tok == "public" {
            is_public = true;
        } else if let Some(age) = dir_secs(tok, "stale-while-revalidate") {
            stale_secs = stale_secs.max(age);
        } else if let Some(age) = dir_secs(tok, "stale-if-error") {
            stale_if_error_secs = age;
        } else if let Some(age) = dir_secs(tok, "max-stale") {
            // OpenLiteSpeed's stale-serve window (`CacheCtrl::m_iMaxStale`): an LSCache
            // app may declare it on `X-LiteSpeed-Cache-Control` instead of RFC 5861
            // `stale-while-revalidate`. Honor either (largest wins) for OLS parity.
            stale_secs = stale_secs.max(age);
        } else if let Some((k, val)) = tok.split_once('=') {
            if k.trim() == "s-maxage" {
                match parse_delta_seconds(val) {
                    Some(0) | None => return LsCacheControl::NoCache,
                    Some(n) => s_maxage = Some(s_maxage.map_or(n, |cur| cur.min(n))),
                }
            } else if k.trim() == "max-age" {
                // An EXPLICIT max-age must be distinguished from an absent one: `0`
                // means "immediately stale", and a malformed/overflowing value fails
                // CLOSED (do not cache) rather than silently default-cache. Absent
                // max-age (a bare `public`/`private`) still means the configured default.
                // Duplicate max-age directives preserve any prior failure/zero and take
                // the minimum (most restrictive) valid value (#1309).
                let parsed = parse_delta_seconds(val);
                max_age = Some(match (max_age, parsed) {
                    (Some(None), _) | (_, None) => None,
                    (Some(Some(cur)), Some(n)) => Some(cur.min(n)),
                    (None, Some(n)) => Some(n),
                });
            }
        }
    }
    match (s_maxage, max_age) {
        (Some(n), _) => ttl_secs = n,
        (None, Some(Some(n))) if n > 0 => ttl_secs = n,
        (None, Some(_)) => return LsCacheControl::NoCache,
        (None, None) => {}
    }
    if is_private {
        LsCacheControl::Private { ttl_secs }
    } else if is_public {
        LsCacheControl::Public {
            ttl_secs,
            stale_secs,
            stale_if_error_secs,
        }
    } else {
        LsCacheControl::Absent
    }
}

/// Parsed *standard* HTTP `Cache-Control` (RFC 7234 + RFC 5861). The app drives
/// httpjet primarily via `X-LiteSpeed-Cache-Control`, but a non-LiteSpeed app
/// (e.g. moontimenow) opts in with the standard header only, and even the
/// LiteSpeed-aware app carries the `stale-*` windows here. Parsed by exact
/// directive token (NOT substring) so `no-stale-cache` never trips `no-cache`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StdCacheControl {
    pub public: bool,
    pub private: bool,
    pub no_store: bool,
    pub no_cache: bool,
    /// `must-revalidate`, `proxy-revalidate`, or `s-maxage` (RFC 9111
    /// §5.2.2.2/§5.2.2.8/§5.2.2.10): once stale, the entry MUST be revalidated,
    /// not served stale. We never inject our configured DEFAULT stale windows over
    /// this (an explicit app-declared SWR/SIE still wins — that combination is the
    /// app's own choice).
    pub must_revalidate: bool,
    /// `max-age` (browser TTL).
    pub max_age: Option<u32>,
    /// `s-maxage` (shared-cache TTL — what an origin cache should honor).
    pub s_maxage: Option<u32>,
    pub stale_while_revalidate: Option<u32>,
    pub stale_if_error: Option<u32>,
}

impl StdCacheControl {
    /// The TTL an origin cache should use: `s-maxage` (shared) preferred, else
    /// `max-age`. `None` ⇒ no positive freshness directive.
    pub fn shared_ttl(&self) -> Option<u32> {
        self.s_maxage.or(self.max_age)
    }
    /// True if any directive forbids shared caching.
    pub fn forbids_cache(&self) -> bool {
        self.no_store || self.no_cache || self.private
    }
}

/// Parse a standard `Cache-Control` value by exact directive token.
pub fn parse_std_cache_control(v: &str) -> StdCacheControl {
    let mut cc = StdCacheControl::default();
    let directives = match cache_directives(v) {
        Ok(directives) => directives,
        Err(()) => {
            cc.no_store = true;
            return cc;
        }
    };
    for tok in directives {
        let tok = tok.trim();
        let low = tok.to_ascii_lowercase();
        match low.as_str() {
            "public" => cc.public = true,
            "private" => cc.private = true,
            "no-store" => cc.no_store = true,
            "no-cache" => cc.no_cache = true,
            "must-revalidate" | "proxy-revalidate" => cc.must_revalidate = true,
            _ => {
                let name = low.split_once('=').map(|(name, _)| name.trim());
                if name == Some("private") {
                    cc.private = true;
                } else if name == Some("no-cache") {
                    cc.no_cache = true;
                } else if let Some(n) = dir_secs(&low, "s-maxage") {
                    cc.s_maxage = Some(cc.s_maxage.map_or(n, |cur| cur.min(n)));
                    cc.must_revalidate = true;
                } else if let Some(n) = dir_secs(&low, "max-age") {
                    cc.max_age = Some(cc.max_age.map_or(n, |cur| cur.min(n)));
                } else if let Some(n) = dir_secs(&low, "stale-while-revalidate") {
                    cc.stale_while_revalidate.get_or_insert(n);
                } else if let Some(n) = dir_secs(&low, "stale-if-error") {
                    cc.stale_if_error.get_or_insert(n);
                }
            }
        }
    }
    cc
}

/// Parse a comma-separated tag list (`X-LiteSpeed-Tag`).
pub fn parse_tags(v: &str) -> Vec<String> {
    v.split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

/// Parse an `X-LiteSpeed-Vary` value into its `cookie=NAME` vary names plus a
/// flag indicating whether *every* token was a cookie vary.
///
/// `X-LiteSpeed-Vary: cookie=xf_style_variation, cookie=xf_style_id` →
/// `(["xf_style_variation", "xf_style_id"], true)`. A non-cookie dimension
/// (e.g. `ismobile`) sets the flag to `false` so the caller can bypass caching
/// rather than under-vary a response it can't key correctly.
pub fn parse_vary(v: &str) -> (Vec<String>, bool) {
    let mut names = Vec::new();
    let mut all_cookie = true;
    for tok in v.split(',') {
        let tok = tok.trim();
        if tok.is_empty() {
            continue;
        }
        if let Some(name) = tok.strip_prefix("cookie=") {
            let name = name.trim();
            if !name.is_empty() {
                names.push(name.to_string());
            }
        } else {
            all_cookie = false;
        }
    }
    (names, all_cookie)
}

/// A purge instruction from `X-LiteSpeed-Purge`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Purge {
    /// Purge everything (`*`).
    All,
    /// Purge entries carrying any of these tags.
    Tags(Vec<String>),
}

/// Parse an `X-LiteSpeed-Purge` header value into a purge instruction.
///
/// LiteSpeed syntax: `*` purges everything; `tag=NAME` selects a tag; bare
/// scope qualifiers (`public`/`private`/`stale`) are skipped — NOT treated as
/// tags (otherwise `public, tag=T1`, which the app emits, would purge every
/// public entry instead of just thread T1). A bare non-scope token is accepted
/// as a tag for robustness.
pub fn parse_purge(v: &str) -> Purge {
    parse_purge_scoped(v).purge
}

/// [`parse_purge`] with the `private` group scope kept apart.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopedPurge {
    /// What to purge for everyone.
    pub purge: Purge,
    /// A `private`-scoped group asked for everything (`*`, a wildcard tag, a URL):
    /// the requesting session's private pages, never the whole cache.
    pub private_all: bool,
}

pub fn parse_purge_scoped(v: &str) -> ScopedPurge {
    let mut tags = Vec::new();
    let mut private_all = false;
    // `;` separates command groups, each with its own optional scope (OLS
    // processPurge2); `,` separates the items of one group.
    for group in v.split(';') {
        let private = group
            .split(',')
            .any(|tok| tok.trim().eq_ignore_ascii_case("private"));
        for tok in group.split(',') {
            let tok = tok.trim();
            if tok.is_empty() {
                continue;
            }
            // Only a bare `public`/`private`/`stale` is a scope word; `tag=private` is
            // the tag CacheOptimizer puts on every private entry for ops sweeps (#875).
            let explicit_tag = tok.starts_with("tag=");
            let name = tok.strip_prefix("tag=").unwrap_or(tok).trim();
            // A stale purge (`~s`/`~stale`) is purged hard, which never serves more.
            let name = name
                .strip_suffix("~stale")
                .or_else(|| name.strip_suffix("~s"))
                .unwrap_or(name)
                .trim();
            // A bare `*` or `tag=*` is purge-everything (LiteSpeed compat). A
            // wildcard tag (`T*`, `*T`) or a URL purge (`/path`) selects entries this
            // store does not index by pattern or URI; purging everything is the only
            // way to never keep one of them (#860).
            if name == "*" || name.contains('*') || name.starts_with('/') {
                if private {
                    private_all = true;
                    continue;
                }
                return ScopedPurge {
                    purge: Purge::All,
                    private_all,
                };
            }
            if name.is_empty()
                || (!explicit_tag
                    && (name.eq_ignore_ascii_case("public")
                        || name.eq_ignore_ascii_case("private")
                        || name.eq_ignore_ascii_case("stale")))
            {
                continue;
            }
            tags.push(name.to_string());
        }
    }
    ScopedPurge {
        purge: Purge::Tags(tags),
        private_all,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_public_with_age() {
        assert_eq!(
            parse_lscache_control("public,max-age=120"),
            LsCacheControl::Public {
                ttl_secs: 120,
                stale_secs: 0,
                stale_if_error_secs: 0
            }
        );
    }

    #[test]
    fn parse_public_default_ttl() {
        assert_eq!(
            parse_lscache_control("public"),
            LsCacheControl::Public {
                ttl_secs: 0,
                stale_secs: 0,
                stale_if_error_secs: 0
            }
        );
    }

    #[test]
    fn explicit_max_age_zero_is_not_cacheable() {
        // (C-exp) An EXPLICIT max-age=0 means "immediately stale" — it must NOT be cached
        // for the 900s default. A bare `public` (absent max-age) still defaults (above).
        assert_eq!(
            parse_lscache_control("public, max-age=0"),
            LsCacheControl::NoCache
        );
        assert_eq!(
            parse_lscache_control("private, max-age=0"),
            LsCacheControl::NoCache
        );
        assert_eq!(
            parse_lscache_control("public, max-age = 0"),
            LsCacheControl::NoCache
        );
        // (#1309) Duplicate max-age / s-maxage must fail closed and take minimum.
        assert_eq!(
            parse_lscache_control("public, max-age=0, max-age=3600"),
            LsCacheControl::NoCache
        );
        assert_eq!(
            parse_lscache_control("public, max-age=invalid, max-age=3600"),
            LsCacheControl::NoCache
        );
        assert_eq!(
            parse_lscache_control("public, max-age=3600, max-age=60"),
            LsCacheControl::Public {
                ttl_secs: 60,
                stale_secs: 0,
                stale_if_error_secs: 0
            }
        );
        assert_eq!(
            parse_lscache_control("public, s-maxage=30, s-maxage=3600"),
            LsCacheControl::Public {
                ttl_secs: 30,
                stale_secs: 0,
                stale_if_error_secs: 0
            }
        );
    }

    #[test]
    fn standard_cache_control_duplicate_max_age_takes_minimum() {
        // (#1297) RFC 9111: duplicate max-age / s-maxage must take the most
        // restrictive (minimum) value, not first-wins.
        let cc = parse_std_cache_control("public, max-age=3600, max-age=0");
        assert_eq!(cc.max_age, Some(0));
        let cc2 = parse_std_cache_control("public, s-maxage=600, s-maxage=30");
        assert_eq!(cc2.s_maxage, Some(30));
        let cc3 = parse_std_cache_control("public, max-age=10, max-age=3600");
        assert_eq!(cc3.max_age, Some(10));
    }

    #[test]
    fn malformed_or_overflowing_max_age_fails_closed() {
        // A value we cannot trust must fail CLOSED (no-cache), not silently default to 900s.
        assert_eq!(
            parse_lscache_control("public, max-age=banana"),
            LsCacheControl::NoCache
        );
        assert_eq!(
            parse_lscache_control("public, max-age=99999999999999"),
            LsCacheControl::NoCache
        );
        // A valid value still works.
        assert_eq!(
            parse_lscache_control("public, max-age=600"),
            LsCacheControl::Public {
                ttl_secs: 600,
                stale_secs: 0,
                stale_if_error_secs: 0
            }
        );
    }

    #[test]
    fn parse_lscache_stale_windows() {
        // If the app ever puts the stale windows on X-LiteSpeed-Cache-Control, honor them.
        assert_eq!(
            parse_lscache_control(
                "public, max-age=300, stale-while-revalidate=600, stale-if-error=3600"
            ),
            LsCacheControl::Public {
                ttl_secs: 300,
                stale_secs: 600,
                stale_if_error_secs: 3600
            }
        );
    }

    #[test]
    fn cache_control_seconds_tolerates_ows_around_equals() {
        assert_eq!(
            parse_lscache_control(
                "public, max-age = 300, stale-while-revalidate = \"600\", stale-if-error = 3600"
            ),
            LsCacheControl::Public {
                ttl_secs: 300,
                stale_secs: 600,
                stale_if_error_secs: 3600
            }
        );
        let cc = parse_std_cache_control(
            "public, s-maxage = \"600\", max-age = 300, stale-if-error = 3600",
        );
        assert_eq!(cc.s_maxage, Some(600));
        assert_eq!(cc.max_age, Some(300));
        assert_eq!(cc.stale_if_error, Some(3600));
        assert_eq!(cc.shared_ttl(), Some(600));
    }

    #[test]
    fn std_cc_full_directive_parse() {
        let cc = parse_std_cache_control(
            "public, max-age=300, s-maxage=600, stale-while-revalidate=900, stale-if-error=3600",
        );
        assert!(cc.public && !cc.forbids_cache());
        assert_eq!(cc.max_age, Some(300));
        assert_eq!(cc.s_maxage, Some(600));
        assert_eq!(cc.stale_while_revalidate, Some(900));
        assert_eq!(cc.stale_if_error, Some(3600));
        // shared_ttl prefers s-maxage.
        assert_eq!(cc.shared_ttl(), Some(600));
    }

    #[test]
    fn std_cc_max_age_only_opt_in() {
        // moontimenow style: standard public + max-age, no s-maxage.
        let cc = parse_std_cache_control("public, max-age=3600, stale-while-revalidate=3600");
        assert!(cc.public && !cc.forbids_cache());
        assert_eq!(cc.shared_ttl(), Some(3600));
        assert_eq!(cc.stale_while_revalidate, Some(3600));
    }

    #[test]
    fn std_cc_exact_token_not_substring() {
        // A garbage token containing "no-cache"/"private" as a substring must NOT trip.
        let cc = parse_std_cache_control("public, max-age=60, x-no-cache-foo, no-stale-cache");
        assert!(cc.public);
        assert!(
            !cc.no_cache,
            "substring 'no-cache' inside another token must not forbid"
        );
        assert!(!cc.private);
        assert!(!cc.forbids_cache());
        // The real forbidding tokens still work as exact tokens.
        assert!(parse_std_cache_control("private, no-store").forbids_cache());
        assert!(parse_std_cache_control("no-cache").forbids_cache());
    }

    #[test]
    fn std_cc_quoted_seconds() {
        let cc = parse_std_cache_control("max-age=\"600\"");
        assert_eq!(cc.max_age, Some(600));
    }

    #[test]
    fn std_cc_duplicate_numeric_directives_take_the_minimum() {
        let cc = parse_std_cache_control(
            "public, max-age=0, max-age=300, s-maxage=0, s-maxage=600, \
             stale-if-error=0, stale-if-error=90",
        );
        assert_eq!(cc.max_age, Some(0));
        assert_eq!(cc.s_maxage, Some(0));
        assert_eq!(cc.stale_if_error, Some(0));

        let reversed = parse_std_cache_control("max-age=300, max-age=0");
        assert_eq!(reversed.max_age, Some(0));
    }

    #[test]
    fn std_cc_qualified_restrictions_forbid_shared_storage() {
        let private = parse_std_cache_control("public, max-age=60, private=\"x-user\"");
        assert!(private.private);
        assert!(private.forbids_cache());

        let no_cache = parse_std_cache_control("public, max-age=60, no-cache=\"set-cookie\"");
        assert!(no_cache.no_cache);
        assert!(no_cache.forbids_cache());
    }

    #[test]
    fn std_cc_s_maxage_implies_shared_revalidation() {
        let cc = parse_std_cache_control("public, s-maxage=60");
        assert!(cc.must_revalidate);
        assert_eq!(cc.shared_ttl(), Some(60));
    }

    #[test]
    fn cache_control_quoted_commas_are_opaque_and_malformed_quotes_fail_closed() {
        let hidden = parse_std_cache_control(
            "extension=\"ignore, public, max-age=300, no-cache\", another=1",
        );
        assert!(!hidden.public);
        assert_eq!(hidden.max_age, None);
        assert!(!hidden.no_cache);

        assert_eq!(
            parse_lscache_control("extension=\"ignore, public, max-age=300, no-cache\""),
            LsCacheControl::Absent
        );
        assert_eq!(
            parse_lscache_control(
                "extension=\"ignore\\\", public, max-age=300\", public, max-age=60"
            ),
            LsCacheControl::Public {
                ttl_secs: 60,
                stale_secs: 0,
                stale_if_error_secs: 0,
            }
        );

        assert!(
            parse_std_cache_control("public, extension=\"unterminated").forbids_cache(),
            "a malformed standard field must fail closed"
        );
        assert_eq!(
            parse_lscache_control("public, extension=\"unterminated"),
            LsCacheControl::NoCache
        );

        let ordinary = parse_std_cache_control("public, max-age=60, stale-if-error=30");
        assert!(ordinary.public);
        assert_eq!(ordinary.max_age, Some(60));
        assert_eq!(ordinary.stale_if_error, Some(30));
    }

    #[test]
    fn parse_private() {
        assert_eq!(
            parse_lscache_control("private,max-age=300"),
            LsCacheControl::Private { ttl_secs: 300 }
        );
    }

    #[test]
    fn no_cache_wins_over_scope() {
        assert_eq!(
            parse_lscache_control("public,no-cache"),
            LsCacheControl::NoCache
        );
        assert_eq!(parse_lscache_control("no-cache"), LsCacheControl::NoCache);
    }

    #[test]
    fn absent_and_unknown() {
        assert_eq!(parse_lscache_control(""), LsCacheControl::Absent);
        assert_eq!(parse_lscache_control("max-age=60"), LsCacheControl::Absent);
    }

    #[test]
    fn tags_split_and_trim() {
        assert_eq!(
            parse_tags("thread_1, post_2 ,,forum_3"),
            vec!["thread_1", "post_2", "forum_3"]
        );
    }

    #[test]
    fn purge_wildcard_and_tags() {
        assert_eq!(parse_purge(" * "), Purge::All);
        assert_eq!(
            parse_purge("a,b"),
            Purge::Tags(vec!["a".into(), "b".into()])
        );
    }

    #[test]
    fn purge_litespeed_tag_syntax() {
        // The real app emits "public, tag=T401039, tag=T401040": the scope word
        // must NOT become a tag (else every public entry would be purged).
        assert_eq!(
            parse_purge("public, tag=T401039, tag=T401040"),
            Purge::Tags(vec!["T401039".into(), "T401040".into()])
        );
        // bare "public" alone purges nothing (scope-only).
        assert_eq!(parse_purge("public"), Purge::Tags(vec![]));
        // tag= with wildcard anywhere => all.
        assert_eq!(parse_purge("public, *"), Purge::All);
        // `tag=*` is purge-everything too (not a literal tag named "*").
        assert_eq!(parse_purge("tag=*"), Purge::All);
        assert_eq!(parse_purge("public, tag=*"), Purge::All);
    }

    #[test]
    fn vary_all_cookies() {
        let (names, all) =
            parse_vary("cookie=xf_style_variation, cookie=xf_style_id, cookie=xf_language_id");
        assert_eq!(
            names,
            vec!["xf_style_variation", "xf_style_id", "xf_language_id"]
        );
        assert!(all);
    }

    #[test]
    fn vary_with_non_cookie_token() {
        let (names, all) = parse_vary("cookie=xf_style_id, ismobile");
        assert_eq!(names, vec!["xf_style_id"]);
        assert!(
            !all,
            "a non-cookie vary dimension must clear the all-cookie flag"
        );
    }

    #[test]
    fn purge_accepts_every_litespeed_form() {
        let tags = |v: &str| match parse_purge(v) {
            Purge::Tags(t) => t,
            Purge::All => vec!["*".to_string()],
        };
        assert_eq!(tags("public, tag=A; private, tag=B"), ["A", "B"]);
        assert_eq!(tags("tag=A;tag=B"), ["A", "B"]);
        assert_eq!(tags("tag=A~s"), ["A"]);
        assert_eq!(tags("stale,tag=A~stale"), ["A"]);
        assert_eq!(tags("tag=A*"), ["*"], "wildcards fail closed");
        assert_eq!(tags("*A"), ["*"]);
        assert_eq!(tags("/forum/thread-1/"), ["*"], "URL purges fail closed");
        // What the forum sends today is unchanged.
        assert_eq!(tags("public, tag=T1, tag=T2"), ["T1", "T2"]);
        assert_eq!(tags("tag=T123"), ["T123"]);
        // A tag literally named after a scope word (#875).
        assert_eq!(tags("tag=private"), ["private"]);
        assert_eq!(tags("public, tag=public"), ["public"]);
        assert_eq!(tags("private, tag=T1"), ["T1"]);
    }

    #[test]
    fn a_private_scope_wildcard_never_purges_everything() {
        for v in [
            "private, *",
            "private, /forum/",
            "private, tag=T*",
            "PRIVATE,*",
        ] {
            let scoped = parse_purge_scoped(v);
            assert_eq!(scoped.purge, Purge::Tags(vec![]), "{v}");
            assert!(scoped.private_all, "{v}");
        }
        let scoped = parse_purge_scoped("private, *; public, tag=T1");
        assert_eq!(scoped.purge, Purge::Tags(vec!["T1".into()]));
        assert!(scoped.private_all);
        // An unscoped or public wildcard still purges everything.
        assert_eq!(parse_purge_scoped("*").purge, Purge::All);
        assert_eq!(parse_purge_scoped("public, *").purge, Purge::All);
        assert_eq!(parse_purge_scoped("private, tag=A; *").purge, Purge::All);
    }

    #[test]
    fn s_maxage_overrides_max_age_in_either_order() {
        let ttl = |v: &str| match parse_lscache_control(v) {
            LsCacheControl::Public { ttl_secs, .. } => ttl_secs,
            other => panic!("{v}: {other:?}"),
        };
        assert_eq!(ttl("public, s-maxage=30"), 30);
        assert_eq!(ttl("public, max-age=600, s-maxage=30"), 30);
        assert_eq!(ttl("public, s-maxage=30, max-age=600"), 30);
        assert_eq!(
            parse_lscache_control("public, s-maxage=0"),
            LsCacheControl::NoCache
        );
        // A browser-only max-age=0 never vetoes the shared-cache s-maxage (#873).
        assert_eq!(ttl("public, max-age=0, s-maxage=600"), 600);
        assert_eq!(ttl("public, s-maxage=600, max-age=0"), 600);
        assert_eq!(
            parse_lscache_control("public, max-age=0"),
            LsCacheControl::NoCache
        );
    }

    #[test]
    fn cache_control_rejects_signed_and_multi_quoted_delta_seconds() {
        assert_eq!(
            parse_lscache_control("public, max-age=+60"),
            LsCacheControl::NoCache
        );
        assert_eq!(
            parse_lscache_control("public, s-maxage=+60"),
            LsCacheControl::NoCache
        );
        assert_eq!(
            parse_lscache_control("public, max-age=\"\"60\"\""),
            LsCacheControl::NoCache
        );
        assert_eq!(
            parse_lscache_control("public, max-age=\"60\""),
            LsCacheControl::Public {
                ttl_secs: 60,
                stale_secs: 0,
                stale_if_error_secs: 0,
            }
        );
        let std_signed = parse_std_cache_control("public, max-age=+60");
        assert_eq!(std_signed.max_age, Some(0));
        let std_quoted = parse_std_cache_control("public, max-age=\"120\"");
        assert_eq!(std_quoted.max_age, Some(120));
    }
}
