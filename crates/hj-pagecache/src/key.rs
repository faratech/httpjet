//! The page-cache key and its query-normalization / vary helpers.
//!
//! The full key is compared for equality on every served hit (the store keys by a
//! 64-bit hash of this struct but then verifies the decoded full key + the request
//! identity, so a hash collision degrades to a miss, never the wrong page). The key
//! must therefore contain **every input that can change the response**: vhost, the request
//! scheme (HTTP vs HTTPS), host, path, the normalized query, the vary
//! discriminant, and (for private entries) the owner.
//!
//! Scheme is in the key because the backend can produce a *scheme-conditional*
//! response: a plain-HTTP request makes XenForo see `REQUEST_SCHEME=http` and
//! emit a canonical `301 → https://…`, which the app marks publicly cacheable.
//! Without `secure` in the key that HTTP-origin 301 would be replayed to HTTPS
//! clients — telling them to redirect to the URL they are already on, an
//! infinite loop ("Too Many Redirects"). The `:80` and `:443` listeners share
//! one store, so the scheme MUST distinguish their entries.

use std::borrow::Cow;
/// One query-string modifier derived from a `CacheKeyModify` directive.
///
/// LiteSpeed's `CacheKeyModify -qs:NAME` drops a named query parameter from the
/// cache key (so `?x=1&utm_source=ad` and `?x=1` share one entry); the `NAME*`
/// form drops every parameter whose name starts with the prefix.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum QsStrip {
    /// `-qs:NAME` — drop a query param by exact name.
    Exact(String),
    /// `-qs:NAME*` — drop every query param whose name starts with this prefix.
    Prefix(String),
}

/// The full cache key for a stored response.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PageCacheKey {
    /// Owning vhost (two vhosts may serve different content at the same path).
    pub vhost_id: u32,
    /// Request scheme: `true` = HTTPS (`:443`), `false` = plain HTTP (`:80`).
    /// Part of the key so a scheme-conditional response (e.g. an HTTP→HTTPS
    /// canonical `301`) is never served across schemes — see the module docs.
    pub secure: bool,
    /// Lowercased request host (port stripped).
    pub host: String,
    /// Percent-decoded, normalized request path (what the pipeline resolved).
    pub path: String,
    /// Query with `CacheKeyModify`-stripped params removed in their original order.
    pub normalized_query: String,
    /// Vary discriminant (e.g. guest vs member). Empty = no vary. Part of the
    /// key so a member variant can never be served for a guest request.
    pub vary_value: String,
    /// Private-cache owner (keyed hash of the session cookie value). `0` =
    /// public. Part of the key so one user's private page can't match another's.
    pub private_owner: u64,
}

/// Borrowed view of a [`PageCacheKey`] for zero-allocation lookups and hashing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PageCacheKeyRef<'a> {
    pub vhost_id: u32,
    pub secure: bool,
    pub host: &'a str,
    pub path: &'a str,
    pub normalized_query: &'a str,
    pub vary_value: &'a str,
    pub private_owner: u64,
}

impl PageCacheKeyRef<'_> {
    /// Materialize an owned [`PageCacheKey`].
    pub fn to_owned(&self) -> PageCacheKey {
        PageCacheKey {
            vhost_id: self.vhost_id,
            secure: self.secure,
            host: self.host.to_string(),
            path: self.path.to_string(),
            normalized_query: self.normalized_query.to_string(),
            vary_value: self.vary_value.to_string(),
            private_owner: self.private_owner,
        }
    }
}

impl PageCacheKey {
    /// Borrow all fields as a [`PageCacheKeyRef`].
    #[inline]
    pub fn as_ref(&self) -> PageCacheKeyRef<'_> {
        PageCacheKeyRef {
            vhost_id: self.vhost_id,
            secure: self.secure,
            host: &self.host,
            path: &self.path,
            normalized_query: &self.normalized_query,
            vary_value: &self.vary_value,
            private_owner: self.private_owner,
        }
    }

    /// Compare against a borrowed [`PageCacheKeyRef`] without allocating.
    #[inline]
    pub fn eq_ref(&self, other: &PageCacheKeyRef<'_>) -> bool {
        self.vhost_id == other.vhost_id
            && self.secure == other.secure
            && self.private_owner == other.private_owner
            && self.host == other.host
            && self.path == other.path
            && self.normalized_query == other.normalized_query
            && self.vary_value == other.vary_value
    }

    /// Build a public key (no vary, no private owner).
    pub fn public(
        vhost_id: u32,
        secure: bool,
        host: impl Into<String>,
        path: impl Into<String>,
        normalized_query: impl Into<String>,
    ) -> Self {
        PageCacheKey {
            vhost_id,
            secure,
            host: host.into(),
            path: path.into(),
            normalized_query: normalized_query.into(),
            vary_value: String::new(),
            private_owner: 0,
        }
    }
}

/// Normalize a raw query string against the effective `CacheKeyModify` rules.
///
/// 1. Split into `name[=value]` pairs.
/// 2. Drop any pair matched by a [`QsStrip`] rule (case-sensitive, matching
///    LiteSpeed).
/// 3. Re-join the survivors in their original order with `&`.
///
/// Presence of `=` is preserved: a bare param `a` and an empty-value param `a=`
/// are distinct in the output (`a` vs `a=`), so they never collide on one cache
/// key. The value is carried as `Option<&str>` — `None` = no `=` in the raw
/// token, `Some(v)` = had `=` (even `Some("")` for `a=`) — and `=` is emitted
/// whenever the value is `Some`. The path-only identity guard cannot catch such
/// a collision, so the distinction must live in the key itself.
pub fn normalize_query<'q>(raw_query: &'q str, modifiers: &[QsStrip]) -> Cow<'q, str> {
    // (#319) Nothing to strip => the raw query IS the normal form: borrow instead of
    // collecting pairs and re-rendering an identical string.
    if raw_query.is_empty() {
        return Cow::Borrowed("");
    }
    if modifiers.is_empty() {
        return Cow::Borrowed(raw_query);
    }
    // Fast path: when no query parameter matches any strip rule (99% of requests),
    // borrow `raw_query` directly with zero allocations.
    let any_stripped = raw_query.split('&').any(|kv| {
        let name = kv.split_once('=').map_or(kv, |(n, _)| n);
        should_strip(name, modifiers)
    });
    if !any_stripped {
        return Cow::Borrowed(raw_query);
    }
    let mut out = String::with_capacity(raw_query.len());
    let mut first = true;
    for kv in raw_query.split('&') {
        let name = kv.split_once('=').map_or(kv, |(n, _)| n);
        if should_strip(name, modifiers) {
            continue;
        }
        if !first {
            out.push('&');
        }
        first = false;
        out.push_str(kv);
    }
    Cow::Owned(out)
}

fn should_strip(name: &str, modifiers: &[QsStrip]) -> bool {
    modifiers.iter().any(|m| match m {
        QsStrip::Exact(n) => name == n,
        QsStrip::Prefix(p) => name.starts_with(p.as_str()),
    })
}

/// Compute the public **vary discriminant** for a request from a set of vary
/// cookie names (e.g. `xf_style_variation`, `xf_style_id`, `xf_language_id`).
///
/// Only cookies that are *present* in the request contribute, sorted by name
/// and joined `name=value`. So a guest with none of them yields `""` (one
/// shared cache entry — the common case), while a dark-mode visitor yields
/// `xf_style_variation=v:dark` (its own entry). Identical on the lookup and store
/// paths, so the keys agree. Each value is bounded to 64 bytes for key sanity.
/// Bound a vary-cookie value's contribution to the cache key. Literal and hashed
/// encodings have distinct prefixes, so a short cookie that looks like an emitted
/// hash token cannot alias the long cookie that produced that token. Values over 62
/// bytes are replaced by a deterministic hash of the FULL value rather than a prefix.
/// `DefaultHasher::new()` is fixed-seed, so the digest is stable across calls/processes
/// (lookup and store keys still agree).
fn bounded_vary_value(v: &str) -> String {
    if v.len() <= 62 {
        return format!("v:{v}");
    }
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    v.hash(&mut h);
    format!("h:{:016x}", h.finish())
}

/// The `$_COOKIE` key PHP derives from a raw cookie name (php_register_variable_ex):
/// leading spaces are dropped, ` `/`.` become `_`, and a `[` opens an array index when a
/// `]` follows it — otherwise that `[` and every later ` `/`.`/`[` become `_`
/// (`xf[style_id` arrives as `xf_style_id`, #656). Trailing whitespace is NOT trimmed
/// (`xf_style_id ` arrives as `xf_style_id_`). `None` for a name PHP drops (empty base).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PhpCookieName<'a> {
    Scalar(std::borrow::Cow<'a, str>),
    /// `base[...]`: PHP stores an ARRAY under `base`.
    Array(std::borrow::Cow<'a, str>),
}

impl PhpCookieName<'_> {
    pub fn name(&self) -> &str {
        match self {
            PhpCookieName::Scalar(n) | PhpCookieName::Array(n) => n,
        }
    }
}

pub fn php_cookie_name(raw_name: &str) -> Option<PhpCookieName<'_>> {
    use std::borrow::Cow;
    fn map(s: &str, bracket: bool) -> Cow<'_, str> {
        let hit = |c: char| c == ' ' || c == '.' || (bracket && c == '[');
        if s.contains(hit) {
            Cow::Owned(s.replace(hit, "_"))
        } else {
            Cow::Borrowed(s)
        }
    }
    let s = raw_name.trim_start_matches(' ');
    let result = match s.find('[') {
        Some(i) if s[i + 1..].contains(']') => PhpCookieName::Array(map(&s[..i], false)),
        Some(i) => {
            let mut n = map(&s[..i], false).into_owned();
            n.push('_');
            n.push_str(&map(&s[i + 1..], true));
            PhpCookieName::Scalar(Cow::Owned(n))
        }
        None => PhpCookieName::Scalar(map(s, false)),
    };
    (!result.name().is_empty()).then_some(result)
}

/// True when `raw_name` is a cookie PHP will expose under the `$_COOKIE` key `canonical`
/// (scalar or array form; see [`php_cookie_name`]). Callers pass the name UNtrimmed at
/// its end: PHP keeps trailing whitespace as `_`.
pub fn php_cookie_name_eq(raw_name: &str, canonical: &str) -> bool {
    php_cookie_name(raw_name).is_some_and(|n| n.name() == canonical)
}

/// PHP's cookie parser skips only ASCII whitespace (` \t\n\v\f\r`); `str::trim` would also
/// strip U+00A0 and friends, which PHP keeps as part of the name (#656).
pub fn php_trim(s: &str) -> &str {
    s.trim_matches(|c: char| c.is_ascii_whitespace() || c == '\x0b')
}

/// The pair PHP exposes as `$_COOKIE[canonical]`: scalars are first-wins, but an array-form
/// name (`canonical[k]=v`) replaces a scalar in either order (#656).
pub fn php_cookie_lookup<'a>(
    cookies: &'a str,
    canonical: &str,
) -> Option<(PhpCookieName<'a>, &'a str, &'a str)> {
    let mut scalar = None;
    for pair in cookies.split(';') {
        // A bare `name` (no `=`) is registered by PHP with an empty value, and only
        // leading whitespace is skipped: `xf_style_id ;` arrives as `xf_style_id_`.
        let pair = pair.trim_start_matches(|c: char| c.is_ascii_whitespace() || c == '\x0b');
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        let Some(parsed) = php_cookie_name(name) else {
            continue;
        };
        if parsed.name() != canonical {
            continue;
        }
        if matches!(parsed, PhpCookieName::Array(_)) {
            return Some((parsed, name, value));
        }
        if scalar.is_none() {
            scalar = Some((parsed, name, value));
        }
    }
    scalar
}

/// The vary token for one matched cookie: an array-form cookie (`name[k]=v`) renders
/// differently from any scalar value, so it keys its own slot instead of `v:<value>`.
fn cookie_vary_token(parsed: &PhpCookieName<'_>, raw_name: &str, value: &str) -> String {
    match parsed {
        PhpCookieName::Scalar(_) => bounded_vary_value(value),
        PhpCookieName::Array(_) => {
            use std::hash::{Hash, Hasher};
            let mut h = std::collections::hash_map::DefaultHasher::new();
            raw_name.hash(&mut h);
            value.hash(&mut h);
            format!("a:{:016x}", h.finish())
        }
    }
}

pub fn compute_vary_value<S: AsRef<str>>(
    cookie_header: Option<&str>,
    vary_cookies: &[S],
) -> String {
    compute_vary_value_with_defaults(cookie_header, vary_cookies, &[])
}

/// [`compute_vary_value`] with per-cookie DEFAULT values: a configured vary cookie whose value
/// equals its default is treated as absent, so `xf_style_id=50` (the default style, which the
/// app's own cache key also normalizes to "no cookie") keys the same entry as no cookie at all.
/// `--page-cache-vary-default name=value,...` (2026-10-04).
pub fn compute_vary_value_with_defaults<S: AsRef<str>>(
    cookie_header: Option<&str>,
    vary_cookies: &[S],
    defaults: &[(String, String)],
) -> String {
    let Some(cookies) = cookie_header else {
        return String::new();
    };
    if vary_cookies.is_empty() {
        return String::new();
    }
    // Single-pass scan over `cookies.split(';')` using a fixed stack array when
    // `vary_cookies.len() <= 8` (all real configs), avoiding any heap `Vec`
    // allocation even when vary cookies match their default value.
    const STACK_MAX: usize = 8;
    let use_stack = vary_cookies.len() <= STACK_MAX;
    let mut stack_matched: [Option<(PhpCookieName<'_>, &str, &str)>; STACK_MAX] =
        [const { None }; STACK_MAX];
    let mut heap_matched: Vec<Option<(PhpCookieName<'_>, &str, &str)>> = Vec::new();
    let mut any_matched = false;
    for pair in cookies.split(';') {
        let pair = pair.trim_start_matches(|c: char| c.is_ascii_whitespace() || c == '\x0b');
        let (raw_name, value) = pair.split_once('=').unwrap_or((pair, ""));
        let Some(parsed) = php_cookie_name(raw_name) else {
            continue;
        };
        let parsed_name = parsed.name();
        let is_array = matches!(parsed, PhpCookieName::Array(_));
        for (idx, configured) in vary_cookies.iter().enumerate() {
            if configured.as_ref() != parsed_name {
                continue;
            }
            any_matched = true;
            let slot = if use_stack {
                stack_matched.get_mut(idx)
            } else {
                if heap_matched.is_empty() {
                    heap_matched.resize_with(vary_cookies.len(), || None);
                }
                heap_matched.get_mut(idx)
            };
            if let Some(slot) = slot {
                match slot {
                    // Array-form overrides a scalar (first array wins, matching php_cookie_lookup).
                    Some((PhpCookieName::Array(_), _, _)) => {}
                    Some((PhpCookieName::Scalar(_), _, _)) if is_array => {
                        *slot = Some((parsed.clone(), raw_name, value));
                    }
                    Some((PhpCookieName::Scalar(_), _, _)) => {}
                    None => {
                        *slot = Some((parsed.clone(), raw_name, value));
                    }
                }
            }
        }
    }
    if !any_matched {
        return String::new();
    }
    let slice: &[Option<(PhpCookieName<'_>, &str, &str)>] = if use_stack {
        &stack_matched[..vary_cookies.len()]
    } else {
        &heap_matched
    };
    format_vary_matches_slice(vary_cookies, slice, defaults)
}

/// Single-pass guest cookie validator + vary extractor: scans `cookies` once,
/// returning `None` if any pair matches `private_session`, `private_user`, or
/// `private_cookies` (using PHP's `$_COOKIE` name mangling, fail-closed on
/// trimmed names too), and otherwise returning `Some(vary_value)`.
pub fn compute_guest_vary_value_with_defaults<S1: AsRef<str>, S2: AsRef<str>>(
    cookies: &str,
    private_session: &str,
    private_user: &str,
    private_cookies: &[S1],
    vary_cookies: &[S2],
    defaults: &[(String, String)],
) -> Option<String> {
    compute_guest_vary_value_with_defaults_tiered(
        cookies,
        private_session,
        private_user,
        private_cookies,
        vary_cookies,
        defaults,
        true,
    )
}

/// Tier-aware counterpart to [`compute_guest_vary_value_with_defaults`].
/// When `private_tier_active` is `false` (neither `--page-cache-private` nor
/// `--xf-capsule` is enabled), `private_session` (even if also listed in
/// `private_cookies`, which defaults to `xf_session,xf_user` as a store-side
/// `Set-Cookie` guard) does not disqualify the public memo, matching
/// `private_route` returning `PrivateRoute::Public`. `private_user` and any
/// other `private_cookies` entries remain disqualifying.
pub fn compute_guest_vary_value_with_defaults_tiered<S1: AsRef<str>, S2: AsRef<str>>(
    cookies: &str,
    private_session: &str,
    private_user: &str,
    private_cookies: &[S1],
    vary_cookies: &[S2],
    defaults: &[(String, String)],
    private_tier_active: bool,
) -> Option<String> {
    let sess = private_session.trim();
    let user = private_user.trim();
    let is_private_name = |name: &str| -> bool {
        (private_tier_active && !sess.is_empty() && name.eq_ignore_ascii_case(sess))
            || (!user.is_empty() && name.eq_ignore_ascii_case(user))
            || private_cookies.iter().any(|p| {
                let p = p.as_ref().trim();
                !p.is_empty()
                    && (private_tier_active || sess.is_empty() || !p.eq_ignore_ascii_case(sess))
                    && name.eq_ignore_ascii_case(p)
            })
    };
    const STACK_CAP: usize = 8;
    let use_stack = vary_cookies.len() <= STACK_CAP;
    let mut stack_matched: [Option<(PhpCookieName<'_>, &str, &str)>; STACK_CAP] =
        [const { None }; STACK_CAP];
    let mut any_stack = false;
    let mut heap_matched: Vec<Option<(PhpCookieName<'_>, &str, &str)>> = Vec::new();
    for pair in cookies.split(';') {
        let pair_php = pair.trim_start_matches(|c: char| c.is_ascii_whitespace() || c == '\x0b');
        let (raw_name, value) = pair_php.split_once('=').unwrap_or((pair_php, ""));
        // Fail-closed private/member check on trimmed name if trailing whitespace
        // precedes `=` (matches `has_any_private_or_member_cookie`).
        let trimmed_name = raw_name.trim();
        if trimmed_name.len() != raw_name.len()
            && php_cookie_name(trimmed_name).is_some_and(|p| is_private_name(p.name()))
        {
            return None;
        }
        let Some(parsed) = php_cookie_name(raw_name) else {
            continue;
        };
        let parsed_name = parsed.name();
        if is_private_name(parsed_name) {
            return None;
        }
        if vary_cookies.is_empty() {
            continue;
        }
        let is_array = matches!(parsed, PhpCookieName::Array(_));
        for (idx, configured) in vary_cookies.iter().enumerate() {
            if configured.as_ref() != parsed_name {
                continue;
            }
            let slot = if use_stack {
                any_stack = true;
                stack_matched.get_mut(idx)
            } else {
                if heap_matched.is_empty() {
                    heap_matched.resize_with(vary_cookies.len(), || None);
                }
                heap_matched.get_mut(idx)
            };
            if let Some(slot) = slot {
                match slot {
                    Some((PhpCookieName::Array(_), _, _)) => {}
                    Some((PhpCookieName::Scalar(_), _, _)) if is_array => {
                        *slot = Some((parsed.clone(), raw_name, value));
                    }
                    Some((PhpCookieName::Scalar(_), _, _)) => {}
                    None => {
                        *slot = Some((parsed.clone(), raw_name, value));
                    }
                }
            }
        }
    }
    if use_stack {
        if !any_stack {
            return Some(String::new());
        }
        Some(format_vary_matches_slice(
            vary_cookies,
            stack_matched.get(..vary_cookies.len()).unwrap_or(&[]),
            defaults,
        ))
    } else {
        if heap_matched.is_empty() {
            return Some(String::new());
        }
        Some(format_vary_matches_slice(
            vary_cookies,
            &heap_matched,
            defaults,
        ))
    }
}

fn format_vary_matches_slice<S: AsRef<str>>(
    vary_cookies: &[S],
    matched: &[Option<(PhpCookieName<'_>, &str, &str)>],
    defaults: &[(String, String)],
) -> String {
    let mut indices: [usize; 8] = [0; 8];
    let mut heap_indices: Vec<usize> = Vec::new();
    let mut count = 0usize;
    let use_stack = vary_cookies.len() <= 8;
    for (idx, (configured, slot)) in vary_cookies.iter().zip(matched.iter()).enumerate() {
        let Some((parsed, _, value)) = slot else {
            continue;
        };
        let configured_name = configured.as_ref();
        let is_default = matches!(parsed, PhpCookieName::Scalar(_))
            && defaults
                .iter()
                .any(|(n, v)| n == configured_name && v == *value);
        if !is_default {
            if use_stack {
                if let Some(dst) = indices.get_mut(count) {
                    *dst = idx;
                }
                count += 1;
            } else {
                heap_indices.push(idx);
            }
        }
    }
    let active: &mut [usize] = if use_stack {
        if count == 0 {
            return String::new();
        }
        indices.get_mut(..count).unwrap_or(&mut [])
    } else {
        if heap_indices.is_empty() {
            return String::new();
        }
        &mut heap_indices
    };
    active.sort_by(|&a, &b| {
        let na = vary_cookies.get(a).map_or("", AsRef::as_ref);
        let nb = vary_cookies.get(b).map_or("", AsRef::as_ref);
        na.cmp(nb)
    });
    let mut out = String::with_capacity(active.len().saturating_mul(24));
    for (i, &idx) in active.iter().enumerate() {
        let Some(configured) = vary_cookies.get(idx) else {
            continue;
        };
        let Some(Some((parsed, raw_name, value))) = matched.get(idx) else {
            continue;
        };
        if i > 0 {
            out.push(';');
        }
        out.push_str(configured.as_ref());
        out.push('=');
        write_cookie_vary_token_into(&mut out, parsed, raw_name, value);
    }
    out
}

fn write_cookie_vary_token_into(
    out: &mut String,
    parsed: &PhpCookieName<'_>,
    raw_name: &str,
    value: &str,
) {
    use std::fmt::Write as _;
    use std::hash::{Hash, Hasher};
    match parsed {
        PhpCookieName::Scalar(_) => {
            if value.len() <= 62 {
                out.push_str("v:");
                out.push_str(value);
            } else {
                let mut h = std::collections::hash_map::DefaultHasher::new();
                value.hash(&mut h);
                let _ = write!(out, "h:{:016x}", h.finish());
            }
        }
        PhpCookieName::Array(_) => {
            let mut h = std::collections::hash_map::DefaultHasher::new();
            raw_name.hash(&mut h);
            value.hash(&mut h);
            let _ = write!(out, "a:{:016x}", h.finish());
        }
    }
}

/// Build a public key carrying a vary discriminant.
pub fn public_with_vary(
    vhost_id: u32,
    secure: bool,
    host: impl Into<String>,
    path: impl Into<String>,
    normalized_query: impl Into<String>,
    vary_value: impl Into<String>,
) -> PageCacheKey {
    PageCacheKey {
        vhost_id,
        secure,
        host: host.into(),
        path: path.into(),
        normalized_query: normalized_query.into(),
        vary_value: vary_value.into(),
        private_owner: 0,
    }
}

/// Extract the value of `vary_cookie_name` from a request `Cookie` header.
/// Returns `""` if absent. Single-cookie convenience (see
/// [`compute_vary_value`] for the multi-cookie public-vary path).
pub fn vary_value_from_request(cookie_header: Option<&str>, vary_cookie_name: &str) -> String {
    let Some(cookies) = cookie_header else {
        return String::new();
    };
    if vary_cookie_name.is_empty() {
        return String::new();
    }
    php_cookie_lookup(cookies, vary_cookie_name)
        .map(|(parsed, name, val)| cookie_vary_token(&parsed, name, val))
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn strip_list() -> Vec<QsStrip> {
        // Mirrors a production-style CacheKeyModify config.
        vec![
            QsStrip::Prefix("utm".to_string()),
            QsStrip::Exact("gclid".to_string()),
            QsStrip::Exact("fbclid".to_string()),
            QsStrip::Exact("ref".to_string()),
            QsStrip::Exact("source".to_string()),
        ]
    }

    #[test]
    fn empty_query_normalizes_to_empty() {
        assert_eq!(normalize_query("", &strip_list()), "");
    }

    #[test]
    fn utm_params_stripped_by_wildcard() {
        // utm_source / utm_medium / utm_campaign all start with "utm".
        let q = "a=1&utm_source=news&utm_medium=email&b=2";
        assert_eq!(normalize_query(q, &strip_list()), "a=1&b=2");
    }

    #[test]
    fn exact_strips_and_preserves_survivor_order() {
        let q = "z=9&gclid=xyz&fbclid=abc&a=1&ref=home&source=cf";
        assert_eq!(normalize_query(q, &strip_list()), "z=9&a=1");
    }

    #[test]
    fn distinct_param_order_stays_distinct() {
        let s = strip_list();
        assert_ne!(
            normalize_query("b=2&a=1", &s),
            normalize_query("a=1&b=2", &s)
        );
    }

    #[test]
    fn bare_param_kept() {
        assert_eq!(normalize_query("a&b=2", &[]), "a&b=2");
    }

    #[test]
    fn duplicate_same_name_params_preserve_relative_order() {
        // Order-distinct duplicates must NOT collide on one key: a backend treats
        // `a=1&a=2` (last-wins → 2) differently from `a=2&a=1` (→ 1), so the cache
        // must key them apart. A name-only STABLE sort keeps each input's own order.
        assert_eq!(normalize_query("a=1&a=2", &[]), "a=1&a=2");
        assert_eq!(normalize_query("a=2&a=1", &[]), "a=2&a=1");
        assert_ne!(
            normalize_query("a=1&a=2", &[]),
            normalize_query("a=2&a=1", &[])
        );
        // Interleaved duplicates keep their exact position relative to other names.
        assert_eq!(normalize_query("b=1&a=2&a=1", &[]), "b=1&a=2&a=1");
    }

    #[test]
    fn no_modifiers_preserves_order() {
        assert_eq!(normalize_query("utm_source=x&a=1", &[]), "utm_source=x&a=1");
    }

    #[test]
    fn key_with_and_without_utm_match() {
        let s = strip_list();
        let k1 = PageCacheKey::public(1, true, "h", "/p", normalize_query("a=1&utm_source=ad", &s));
        let k2 = PageCacheKey::public(1, true, "h", "/p", normalize_query("a=1", &s));
        assert_eq!(k1, k2);
    }

    #[test]
    fn different_vhosts_differ() {
        let k1 = PageCacheKey::public(1, true, "h", "/p", "");
        let k2 = PageCacheKey::public(2, true, "h", "/p", "");
        assert_ne!(k1, k2);
    }

    #[test]
    fn vary_cookie_extracted() {
        let c = Some("xf_csrf=abc; xf_user=42,deadbeef; foo=bar");
        assert_eq!(vary_value_from_request(c, "xf_user"), "v:42,deadbeef");
        assert_eq!(vary_value_from_request(c, "missing"), "");
        assert_eq!(vary_value_from_request(None, "xf_user"), "");
    }

    fn style_cookies() -> Vec<String> {
        vec![
            "xf_style_variation".to_string(),
            "xf_style_id".to_string(),
            "xf_language_id".to_string(),
        ]
    }

    #[test]
    fn vary_value_guest_no_style_is_empty() {
        // The common case: a guest with only csrf/analytics cookies shares one
        // public entry (empty vary).
        let c = Some("xf_csrf=abc; _ga=GA1.2.3");
        assert_eq!(compute_vary_value(c, &style_cookies()), "");
        assert_eq!(compute_vary_value(None, &style_cookies()), "");
    }

    #[test]
    fn vary_value_dark_mode_distinct() {
        let guest = compute_vary_value(Some("xf_csrf=abc"), &style_cookies());
        let dark = compute_vary_value(
            Some("xf_csrf=abc; xf_style_variation=dark"),
            &style_cookies(),
        );
        assert_eq!(guest, "");
        assert_eq!(dark, "xf_style_variation=v:dark");
        assert_ne!(
            guest, dark,
            "dark-mode visitor must key to a distinct entry"
        );
    }

    #[test]
    fn long_vary_values_sharing_a_64b_prefix_do_not_collide() {
        // (C-vary) Two values that agree on the first 64 bytes must NOT alias onto one
        // variant — a prefix truncation would, the full-value hash must not.
        let pfx = "a".repeat(64);
        let a = compute_vary_value(
            Some(&format!("xf_style_variation={pfx}X")),
            &style_cookies(),
        );
        let b = compute_vary_value(
            Some(&format!("xf_style_variation={pfx}Y")),
            &style_cookies(),
        );
        assert_ne!(
            a, b,
            "long values sharing a 64-byte prefix must key distinctly"
        );
        // A short value remains readable inside the literal domain.
        assert_eq!(
            compute_vary_value(Some("xf_style_variation=dark"), &style_cookies()),
            "xf_style_variation=v:dark"
        );
    }

    #[test]
    fn vary_hash_encoding_cannot_alias_a_literal_cookie_value() {
        let long = "x".repeat(65);
        let encoded_long = bounded_vary_value(&long);
        assert!(
            encoded_long.len() <= 64,
            "hash marker is itself a short value"
        );
        assert_ne!(
            bounded_vary_value(&encoded_long),
            encoded_long,
            "literal and hashed value domains must be distinct"
        );

        let long_header = format!("xf_style_variation={long}");
        let literal_header = format!("xf_style_variation={encoded_long}");
        assert_ne!(
            compute_vary_value(Some(&long_header), &style_cookies()),
            compute_vary_value(Some(&literal_header), &style_cookies()),
            "multi-cookie vary keys must distinguish a literal hash-looking value"
        );
        assert_ne!(
            vary_value_from_request(Some(&long_header), "xf_style_variation"),
            vary_value_from_request(Some(&literal_header), "xf_style_variation"),
            "single-cookie helper must distinguish a literal hash-looking value"
        );
    }

    #[test]
    fn vary_value_cookie_name_is_case_sensitive_like_php() {
        let canon = compute_vary_value(
            Some("xf_csrf=abc; xf_style_variation=dark"),
            &style_cookies(),
        );
        let upper = compute_vary_value(
            Some("xf_csrf=abc; XF_Style_Variation=dark"),
            &style_cookies(),
        );
        assert_eq!(canon, "xf_style_variation=v:dark");
        assert_eq!(upper, "");
        assert_ne!(canon, upper);
    }

    #[test]
    fn vary_value_matches_php_mangled_cookie_names() {
        // #616: PHP maps `.`/` ` in cookie names to `_`.
        assert_eq!(
            compute_vary_value(Some("xf.style.id=7"), &style_cookies()),
            "xf_style_id=v:7"
        );
        assert_eq!(
            compute_vary_value(Some("xf style id=7"), &style_cookies()),
            "xf_style_id=v:7"
        );
        assert_eq!(
            vary_value_from_request(Some("xf.session=abc"), "xf_session"),
            "v:abc"
        );
        assert!(!php_cookie_name_eq("xf_style_id", "xf.style.id"));
        assert!(!php_cookie_name_eq("xfXstyle_id", "xf_style_id"));
    }

    #[test]
    fn vary_value_follows_php_bracket_and_trailing_space_mangling() {
        // #656: expectations from php-cgi 8.5 `var_export($_COOKIE)`.
        for raw in [
            "xf[style_id=7",
            "xf.style[id=7",
            "xf[style.id=7",
            " xf_style_id=7",
        ] {
            assert_eq!(
                compute_vary_value(Some(raw), &style_cookies()),
                "xf_style_id=v:7",
                "{raw}"
            );
        }
        // PHP sees `xf_style_id_` / `xf_style_id]`: not the vary cookie.
        for raw in ["xf_style_id =7", "xf_style_id[=7", "xf_style_id]=7"] {
            assert_eq!(compute_vary_value(Some(raw), &style_cookies()), "", "{raw}");
        }
        let array = compute_vary_value(Some("xf_style_id[a]=7"), &style_cookies());
        assert!(array.starts_with("xf_style_id=a:"), "{array}");
        assert_ne!(
            array,
            compute_vary_value(Some("xf_style_id[b]=7"), &style_cookies())
        );
        assert_eq!(
            php_cookie_name("xf[[style_id"),
            Some(PhpCookieName::Scalar("xf__style_id".into()))
        );
        assert_eq!(
            php_cookie_name("xf[style_id]x"),
            Some(PhpCookieName::Array("xf".into()))
        );
        assert_eq!(php_cookie_name("[a]"), None);
        assert!(php_cookie_name_eq("xf[user", "xf_user"));
        assert!(!php_cookie_name_eq("xf_user ", "xf_user"));
    }

    #[test]
    fn vary_lookup_lets_arrays_override_scalars_and_trims_ascii_only() {
        // #656 residuals, expectations from php-cgi 8.5.
        for raw in [
            "xf_style_id=8; xf_style_id[a]=7",
            "xf_style_id[a]=7; xf_style_id=8",
        ] {
            let v = compute_vary_value(Some(raw), &style_cookies());
            assert!(v.starts_with("xf_style_id=a:"), "{raw}: {v}");
        }
        assert_eq!(
            compute_vary_value(Some("xf_style_id=8; xf.style_id=7"), &style_cookies()),
            "xf_style_id=v:8"
        );
        assert_eq!(
            compute_vary_value(Some("a=1;\u{a0}xf_style_id=7"), &style_cookies()),
            ""
        );
        assert_eq!(
            compute_vary_value(Some("a=1;\x0bxf_style_id=7"), &style_cookies()),
            "xf_style_id=v:7"
        );
        assert_eq!(
            vary_value_from_request(Some("xf_session=s; xf_session[x]=1"), "xf_session")
                .split(':')
                .next(),
            Some("a")
        );
    }

    #[test]
    fn cookie_values_keep_their_whitespace_like_php() {
        // PHP keeps `dark ` distinct from `dark`; trimming would merge two renders.
        let v = |h: &str| compute_vary_value(Some(h), &["xf_style_variation"]);
        assert_ne!(v("xf_style_variation=dark "), v("xf_style_variation=dark"));
        assert_ne!(v("xf_style_variation= dark"), v("xf_style_variation=dark"));
        assert_eq!(
            v("a=1; xf_style_variation=dark"),
            v("xf_style_variation=dark")
        );
    }

    #[test]
    fn valueless_cookie_registers_empty_value_like_php() {
        // php-cgi: `xf_style_id; xf_style_id=7` → $_COOKIE['xf_style_id'] === ''.
        assert_eq!(
            compute_vary_value(Some("xf_style_id; xf_style_id=7"), &style_cookies()),
            compute_vary_value(Some("xf_style_id="), &style_cookies())
        );
        assert_eq!(
            compute_vary_value(Some("xf_style_id=7; xf_style_id"), &style_cookies()),
            "xf_style_id=v:7"
        );
        assert_eq!(
            php_cookie_lookup("xf_user", "xf_user").map(|(_, _, v)| v),
            Some("")
        );
        assert_eq!(php_cookie_lookup(" xf_user ;a=1", "xf_user"), None);
    }

    #[test]
    fn vary_value_uses_first_exact_duplicate_like_php() {
        assert_eq!(
            compute_vary_value(
                Some("xf_style_id=4; xf_style_id=7; XF_STYLE_ID=9"),
                &style_cookies(),
            ),
            "xf_style_id=v:4"
        );
    }

    #[test]
    fn empty_query_components_are_preserved() {
        assert_eq!(normalize_query("a=1&&b=2", &[]), "a=1&&b=2");
        assert_eq!(normalize_query("&", &[]), "&");
        assert_eq!(normalize_query("&a=1&", &[]), "&a=1&");
        assert_eq!(normalize_query("&&", &[]), "&&");
    }

    #[test]
    fn stripping_named_params_does_not_drop_unrelated_empty_components() {
        assert_eq!(
            normalize_query("a=1&&utm_source=x&&b=2", &strip_list()),
            "a=1&&&b=2"
        );
    }

    #[test]
    fn vary_value_is_order_stable() {
        // Same cookies, different header order => same vary value.
        let a = compute_vary_value(
            Some("xf_style_id=5; xf_language_id=2; foo=x"),
            &style_cookies(),
        );
        let b = compute_vary_value(
            Some("xf_language_id=2; foo=x; xf_style_id=5"),
            &style_cookies(),
        );
        assert_eq!(a, b);
        assert_eq!(a, "xf_language_id=v:2;xf_style_id=v:5");
    }

    #[test]
    fn public_with_vary_distinguishes() {
        let g = public_with_vary(0, true, "h", "/t", "", "");
        let d = public_with_vary(0, true, "h", "/t", "", "xf_style_variation=dark");
        assert_ne!(g, d);
    }

    #[test]
    fn public_with_vary_distinguishes_scheme() {
        // Same vhost/host/path/query/vary, differing ONLY in scheme, must key to
        // distinct entries — otherwise an HTTP-origin canonical 301 would be
        // served to HTTPS clients (the "Too Many Redirects" loop).
        let https = public_with_vary(0, true, "forum.example", "/threads/1234", "", "");
        let http = public_with_vary(0, false, "forum.example", "/threads/1234", "", "");
        assert_ne!(https, http, "HTTP and HTTPS must not share a cache entry");
    }

    #[test]
    fn default_valued_vary_cookie_keys_like_no_cookie() {
        let names = vec!["xf_style_id".to_string()];
        let defaults = vec![("xf_style_id".to_string(), "50".to_string())];
        assert_eq!(
            compute_vary_value_with_defaults(Some("xf_style_id=50; xf_csrf=a"), &names, &defaults),
            "",
            "the default style cookie must not split the entry"
        );
        assert_eq!(
            compute_vary_value_with_defaults(Some("xf_style_id=17"), &names, &defaults),
            compute_vary_value(Some("xf_style_id=17"), &names),
            "a non-default value still varies"
        );
        assert_eq!(
            compute_vary_value_with_defaults(Some("xf_style_id=50"), &names, &[]),
            compute_vary_value(Some("xf_style_id=50"), &names),
            "no defaults configured: unchanged"
        );
    }

    #[test]
    fn page_cache_key_ref_matches_owned_hash_and_eq() {
        let owned = PageCacheKey {
            vhost_id: 42,
            secure: true,
            host: "example.com".into(),
            path: "/threads/hello.123/".into(),
            normalized_query: "page=2".into(),
            vary_value: "xf_style_id=v:17".into(),
            private_owner: 99,
        };
        let borrowed = owned.as_ref();
        assert!(owned.eq_ref(&borrowed));
        assert_eq!(borrowed.to_owned(), owned);
        assert_eq!(
            crate::diskstore::key_hash(&owned),
            crate::diskstore::key_hash_ref(&borrowed)
        );
        // These locators address files written by released versions.
        for (owner, expected) in [
            (0, 0x20e7_ad03_93b7_5261),
            (99, 0x9346_a404_976b_e348),
            (u64::MAX, 0xe113_2e3d_f68d_da79),
        ] {
            let mut key = owned.as_ref();
            key.private_owner = owner;
            assert_eq!(crate::diskstore::key_hash_ref(&key), expected);
        }
        let mut diff = borrowed;
        diff.secure = false;
        assert!(!owned.eq_ref(&diff));
    }
}
