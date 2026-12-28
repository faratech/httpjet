//! Rule-set parsing: the [`RuleSet::parse`] driver plus the tokenizers,
//! `RewriteCond`/`RewriteRule`/flag parsers, and OR-condition folding that turn
//! a raw `mod_rewrite` snippet into the evaluable model defined in the parent.

use crate::error::RewriteError;

use super::eval::pattern_expects_leading_slash;
use super::*;

// ===========================================================================
// Parsing
// ===========================================================================

/// True if `src` contains an unescaped `(` (a regex group). We only fold
/// group-free condition patterns into an alternation so the combined regex
/// introduces no capture groups and `%N` cond-backreference numbering is
/// preserved exactly.
fn regex_has_paren_group(src: &str) -> bool {
    let b = src.as_bytes();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'\\' => i += 2,
            b'(' => return true,
            _ => i += 1,
        }
    }
    false
}

/// Whether a condition can be folded into a same-variable OR alternation: a
/// plain (non-negated) regex test whose pattern has no group. File/lexical/
/// numeric tests, negations, and grouped patterns are left untouched.
fn cond_or_foldable(c: &Cond) -> bool {
    !c.negate && matches!(&c.pattern, CondPattern::Regex(_, src) if !regex_has_paren_group(src))
}

/// Fold runs of consecutive `[OR]`-linked `RewriteCond`s that test the SAME
/// variable with group-free regexes into a single alternation cond, so e.g. a
/// 28-line `RewriteCond %{HTTP_USER_AGENT} Bot [OR]` crawler block becomes one
/// `(?:Bot1)|(?:Bot2)|…` match instead of 28 sequential regex evaluations.
///
/// Semantics-preserving: an OR group matches iff ANY member matches, which is
/// exactly what the alternation tests. Only whole, uniform groups are folded
/// (same `test_string`, same `nocase`, all foldable); anything else is kept
/// verbatim. The merged cond inherits the group's trailing `or_next` (`false`).
fn cond_refs_zero(c: &Cond) -> bool {
    c.test_string.contains("%0")
        || matches!(&c.pattern, CondPattern::Lexical(_, rhs) | CondPattern::Numeric(_, rhs) if rhs.contains("%0"))
}

fn combine_or_conds(conds: Vec<Cond>) -> Vec<Cond> {
    let n = conds.len();
    let mut slots: Vec<Option<Cond>> = conds.into_iter().map(Some).collect();
    let mut out: Vec<Cond> = Vec::with_capacity(n);
    let mut i = 0;
    while i < n {
        // The OR group starting at i runs while `or_next` holds; it ends at the
        // first cond with `or_next == false` (inclusive).
        let mut end = i;
        while end < n
            && slots
                .get(end)
                .and_then(Option::as_ref)
                .is_some_and(|c| c.or_next)
        {
            end += 1;
        }
        if end >= n {
            end = n - 1; // trailing `[OR]` with no following cond (malformed); treat as group end
        }

        let Some(first) = slots.get(i).and_then(Option::as_ref) else {
            i = end + 1;
            continue;
        };
        let foldable = end > i
            && (i..=end).all(|k| {
                slots.get(k).and_then(Option::as_ref).is_some_and(|c| {
                    cond_or_foldable(c)
                        && c.test_string == first.test_string
                        && c.nocase == first.nocase
                })
            });

        if foldable {
            let nocase = first.nocase;
            let line = first.line;
            let test_string = first.test_string.clone();
            let last_or = slots
                .get(end)
                .and_then(Option::as_ref)
                .is_some_and(|c| c.or_next); // always false here
            let mut alt_parts = Vec::with_capacity(end - i + 1);
            for k in i..=end {
                if let Some(Cond {
                    pattern: CondPattern::Regex(_, src),
                    ..
                }) = slots.get(k).and_then(Option::as_ref)
                {
                    alt_parts.push(format!("(?:{src})"));
                }
            }
            let alt = alt_parts.join("|");
            // Only fold if the alternation actually compiles; otherwise keep the
            // originals (never drop conditions on a compile error).
            if alt_parts.len() == end - i + 1
                && let Ok(re) = CompiledRegex::compile(&alt, nocase, line)
            {
                if let Some(group) = slots.get_mut(i..=end) {
                    for slot in group {
                        *slot = None;
                    }
                }
                out.push(Cond {
                    test_string,
                    pattern: CondPattern::Regex(re, alt),
                    nocase,
                    or_next: last_or,
                    negate: false,
                    line,
                });
                i = end + 1;
                continue;
            }
        }

        if let Some(group) = slots.get_mut(i..=end) {
            for slot in group {
                if let Some(cond) = slot.take() {
                    out.push(cond);
                }
            }
        }
        i = end + 1;
    }
    out
}

/// A `%{VAR}` whose value is part of the outcome-cache key (path/host/query/
/// method/scheme) or constant per vhost. A rule referencing only these (plus
/// literals, `$N`/`%N` backrefs, and `-f`/`-d` tests) produces an outcome that
/// is a pure function of the cache key (within the cache's TTL). Everything else
/// — `HTTP_USER_AGENT`/`HTTP_COOKIE`/`HTTP:*` headers, `REMOTE_*`, `SERVER_ADDR`,
/// `SERVER_PORT`, `TIME*`, `THE_REQUEST`, `ENV:*`, and any unrecognized name —
/// is treated as varying (fail-closed).
fn var_is_cache_safe(var: &str) -> bool {
    matches!(
        var,
        "REQUEST_URI"
            | "REQUEST_FILENAME"
            | "SCRIPT_FILENAME"
            | "HTTP_HOST"
            | "QUERY_STRING"
            | "REQUEST_METHOD"
            | "HTTPS"
            | "REQUEST_SCHEME"
            | "SERVER_NAME"
            | "DOCUMENT_ROOT"
    )
}

/// An `%{ENV:NAME}` read that is CONSTANT-EMPTY at rewrite-eval time and may be
/// classified cache-safe, provided the pipeline verifies the live env seed does
/// not actually carry the name (recorded via [`RuleSet::assumed_empty_env`]).
///
/// `ENV:REDIRECT_STATUS`: httpjet sets `REDIRECT_STATUS` in exactly two places,
/// NEITHER of which the rewrite engine's `%{ENV:}` lookup (the `[E=]` overlay →
/// owned env → borrowed `ctx.env` seed chain, `eval.rs::resolve_var_into`) can
/// observe:
///   * `hj-lsapi`'s CGI env builder (`cgi.rs`) adds `REDIRECT_STATUS=200` to the
///     env HANDED TO lsphp — downstream of rewrite, never written to `ctx.env`.
///   * `pipeline::response_util::run_php_error_document` sets it on `ctx.env`
///     for an ErrorDocument PHP subrequest — a TERMINAL response path that runs
///     strictly after the request's one rewrite evaluation (both `dispatch()`
///     and the on-core fast path run the rewrite exactly once, on a fresh
///     per-request `ReqCtx`).
///
/// So under Apache/LSWS the live `RewriteCond %{ENV:REDIRECT_STATUS} ^(403|5)`
/// gates error subrequests, but in this engine it can only ever see `""`, or
/// `"200"` on a per-directory restart pass (#880) — both determined by the rules
/// and the key — unless something seeds the name (e.g. a hypothetical `SetEnvIf
/// … REDIRECT_STATUS=…`), which the pipeline's seed check catches at runtime.
fn env_var_assumed_empty(var: &str) -> Option<&'static str> {
    let name = var.strip_prefix("ENV:")?;
    (name == "REDIRECT_STATUS").then_some("REDIRECT_STATUS")
}

/// A per-request-varying `%{VAR}` the outcome cache can KEY on (so a rule reading
/// it stays cacheable, with the value folded into the key). Conservative allowlist:
/// `%{HTTP_USER_AGENT}` / `%{HTTP:User-Agent}`, and `%{HTTP:Origin}`.
fn keyable_var(var: &str) -> Option<CacheKeyVar> {
    if var.eq_ignore_ascii_case("HTTP_USER_AGENT") {
        return Some(CacheKeyVar::UserAgent);
    }
    if let Some(hdr) = var.strip_prefix("HTTP:") {
        if hdr.eq_ignore_ascii_case("User-Agent") {
            return Some(CacheKeyVar::UserAgent);
        }
        if hdr.eq_ignore_ascii_case("Origin") {
            return Some(CacheKeyVar::Origin);
        }
        if hdr.eq_ignore_ascii_case("Accept") {
            return Some(CacheKeyVar::Accept);
        }
    }
    None
}

/// Classify every `%{...}` reference in `s`: each must be cache-safe (already in
/// the base key), an assumed-empty env read (pushed into `assumed_env`), OR a
/// keyable dynamic var (pushed into `keys`). Returns `false` (uncacheable) on the
/// first var that is none of those, or a malformed `%{` with no closing `}`
/// (fail-closed). `$N`/`%N` backrefs are not `%{...}` and are inherently safe
/// (derived from the path/cond match).
fn string_cache_class(s: &str, keys: &mut Vec<CacheKeyVar>, assumed_env: &mut Vec<String>) -> bool {
    let mut rest = s;
    while let Some(p) = rest.find("%{") {
        let after = &rest[p + 2..];
        let Some(end) = after.find('}') else {
            return false;
        };
        let var = &after[..end];
        if !var_is_cache_safe(var) {
            if let Some(name) = env_var_assumed_empty(var) {
                if !assumed_env.iter().any(|n| n == name) {
                    assumed_env.push(name.to_string());
                }
            } else {
                match keyable_var(var) {
                    Some(kv) => {
                        if !keys.contains(&kv) {
                            keys.push(kv);
                        }
                    }
                    None => return false,
                }
            }
        }
        rest = &after[end + 1..];
    }
    true
}

/// True iff evaluating `rule` depends only on the base cache key plus keyable
/// dynamic vars (accumulated into `keys`) — its conditions, substitution, and
/// `[E=...]` values reference only cache-safe or keyable `%{VAR}`s. Filesystem
/// cond tests are allowed (staleness bounded by the outcome cache's TTL).
fn rule_cache_class(
    rule: &Rule,
    keys: &mut Vec<CacheKeyVar>,
    assumed_env: &mut Vec<String>,
) -> bool {
    let mut ok = string_cache_class(&rule.subst, keys, assumed_env);
    for (k, v) in &rule.flags.env_sets {
        ok &= string_cache_class(k, keys, assumed_env) && string_cache_class(v, keys, assumed_env);
        // `[E=]` output is visible to every later `%{ENV:}` read, in this ruleset and
        // in later rulesets of the chain (#822). Writing a name the classifier treats
        // as constant-empty (or a name only known at eval time) would break that
        // assumption for every reader, so the writer itself is uncacheable.
        let name = k.strip_prefix('!').unwrap_or(k);
        // A cookie is set per request, outside what an outcome cache or a response
        // memo replays.
        if name.contains(['%', '$'])
            || name == super::REWRITE_COOKIE_KEY_PREFIX
            || env_var_assumed_empty(&format!("ENV:{name}")).is_some()
        {
            ok = false;
        }
    }
    for c in &rule.conds {
        ok &= string_cache_class(&c.test_string, keys, assumed_env);
        // The comparison RHS is also `%{VAR}`-expanded at eval time (see eval.rs), so
        // a per-request-varying var there (e.g. `=%{ENV:X}`, `>%{REMOTE_ADDR}`) must
        // make the ruleset uncacheable too — classifying only the LHS test_string
        // would wrongly memoize an outcome computed from an omitted varying input.
        if let CondPattern::Lexical(_, rhs) | CondPattern::Numeric(_, rhs) = &c.pattern {
            ok &= string_cache_class(rhs, keys, assumed_env);
        }
    }
    ok
}

/// `%{HTTP_<WORD>}` with no further underscore names the request header `<WORD>`
/// (OLS `parseServerVar2`); `HTTP_X_FORWARDED_FOR`-style names stay env reads.
pub(super) fn single_word_header_var(var: &str) -> Option<&str> {
    var.strip_prefix("HTTP_")
        .filter(|w| !w.is_empty() && w.bytes().all(|b| b.is_ascii_alphanumeric()))
}

fn collect_header_reads_from_string(s: &str, reads: &mut Vec<String>) {
    let mut rest = s;
    while let Some(p) = rest.find("%{") {
        let after = &rest[p + 2..];
        let Some(end) = after.find('}') else {
            return;
        };
        let var = &after[..end];
        let name = if let Some(header) = var.strip_prefix("HTTP:") {
            (!header.is_empty()).then(|| header.to_ascii_lowercase())
        } else if var.eq_ignore_ascii_case("HTTP_USER_AGENT") {
            Some("user-agent".to_string())
        } else if var.eq_ignore_ascii_case("HTTP_COOKIE") {
            Some("cookie".to_string())
        } else if var.eq_ignore_ascii_case("HTTP_REFERER") {
            Some("referer".to_string())
        } else if var.eq_ignore_ascii_case("HTTP_ACCEPT") {
            Some("accept".to_string())
        } else if var.eq_ignore_ascii_case("HTTP_HOST") {
            Some("host".to_string())
        } else if let Some(word) = single_word_header_var(var) {
            Some(word.to_ascii_lowercase())
        } else {
            None
        };
        if let Some(name) = name
            && !reads.contains(&name)
        {
            reads.push(name);
        }
        rest = &after[end + 1..];
    }
}

/// (#857) The first `%{VAR}` in `s` that the origin page cache neither keys nor
/// varies on. Keyed: the base key ([`var_is_cache_safe`]), the assumed-empty env
/// reads, and every request header the engine resolves (exact spelling, as
/// `resolve_var_into` matches it), which the page cache folds from
/// [`RuleSet::header_reads`]. Everything else — address, port, protocol,
/// `THE_REQUEST`, `TIME*`, `%{ENV:…}` and bare env reads — is unkeyed. An
/// unterminated `%{` is reported too, as [`string_cache_class`] fails closed on it.
fn first_page_cache_unkeyed(s: &str) -> Option<&str> {
    let mut rest = s;
    while let Some(p) = rest.find("%{") {
        let after = &rest[p + 2..];
        let Some(end) = after.find('}') else {
            return Some("%{");
        };
        let var = &after[..end];
        let keyed = var_is_cache_safe(var)
            || env_var_assumed_empty(var).is_some()
            || var.strip_prefix("HTTP:").is_some_and(|h| !h.is_empty())
            || single_word_header_var(var).is_some()
            || matches!(
                var,
                "HTTP_USER_AGENT" | "HTTP_COOKIE" | "HTTP_REFERER" | "HTTP_ACCEPT"
            );
        if !keyed {
            return Some(var);
        }
        rest = &after[end + 1..];
    }
    None
}

/// The first page-cache-unkeyed read over every string of `rules` the engine
/// `%{VAR}`-expands — the same strings [`rule_cache_class`] classifies.
fn rules_page_cache_unkeyed(rules: &[Rule]) -> Option<Box<str>> {
    let mut chained = false;
    for rule in rules {
        // A rule that, when it fires, always ends the request outside the cache
        // ([F]/[G]/[R]: rendered before the lookup, never stored) and, when it does
        // not, changes nothing, cannot make a cached response depend on what it
        // reads (#865). [C]/[N]/[S] and chain members steer later rules on a miss.
        // An `[R]` without `[L]`/`[END]` only records the redirect: a later `[P]` can
        // still answer through the cache, so its reads count like any other rule's.
        let ends_redirect =
            rule.flags.redirect.is_some() && (rule.flags.last || rule.flags.end || rule.flags.next);
        let terminal_uncached = (rule.flags.forbidden || rule.flags.gone || ends_redirect)
                // [P,R] proxies (proxy wins in apply_rule), through the page cache (#874).
                && !rule.flags.proxy
                && !rule.flags.chain
                && !rule.flags.next
                && rule.flags.skip == 0
                && !chained;
        chained = rule.flags.chain;
        if terminal_uncached {
            continue;
        }
        let mut strings: Vec<&str> = vec![&rule.subst];
        for (k, v) in &rule.flags.env_sets {
            strings.push(k);
            strings.push(v);
        }
        for cond in &rule.conds {
            strings.push(&cond.test_string);
            if let CondPattern::Lexical(_, rhs) | CondPattern::Numeric(_, rhs) = &cond.pattern {
                strings.push(rhs);
            }
        }
        if let Some(var) = strings.into_iter().find_map(first_page_cache_unkeyed) {
            return Some(var.into());
        }
    }
    None
}

fn rules_header_reads(rules: &[Rule]) -> Vec<String> {
    let mut reads = Vec::new();
    for rule in rules {
        collect_header_reads_from_string(&rule.subst, &mut reads);
        for (k, v) in &rule.flags.env_sets {
            collect_header_reads_from_string(k, &mut reads);
            collect_header_reads_from_string(v, &mut reads);
        }
        for cond in &rule.conds {
            collect_header_reads_from_string(&cond.test_string, &mut reads);
            if let CondPattern::Lexical(_, rhs) | CondPattern::Numeric(_, rhs) = &cond.pattern {
                collect_header_reads_from_string(rhs, &mut reads);
            }
        }
    }
    reads
}

/// True if `s` contains a `%N` cond-backreference (a `%` immediately followed by
/// a digit, NOT a `%{` var open). Mirror of [`uses_dollar_backref`].
fn uses_percent_backref(s: &str) -> bool {
    let b = s.as_bytes();
    b.windows(2).any(|w| w[0] == b'%' && w[1].is_ascii_digit())
}

/// True if `s` references the User-Agent through any `%{...}` form.
fn string_refs_ua(s: &str) -> bool {
    let mut rest = s;
    while let Some(p) = rest.find("%{") {
        let after = &rest[p + 2..];
        let Some(end) = after.find('}') else {
            return false;
        };
        if keyable_var(&after[..end]) == Some(CacheKeyVar::UserAgent) {
            return true;
        }
        rest = &after[end + 1..];
    }
    false
}

/// True iff `s` is EXACTLY one UA var reference (`%{HTTP_USER_AGENT}` /
/// `%{HTTP:User-Agent}`, any case) — no surrounding literals or other vars.
fn is_exact_ua_var(s: &str) -> bool {
    s.len() > 3
        && s.starts_with("%{")
        && s.ends_with('}')
        && !s[2..s.len() - 1].contains('}')
        && keyable_var(&s[2..s.len() - 1]) == Some(CacheKeyVar::UserAgent)
}

/// Whether any substitution, `[E=]` set, cond test string or comparison RHS reads
/// the User-Agent.
fn rules_read_ua(rules: &[Rule]) -> bool {
    rules.iter().any(|rule| {
        string_refs_ua(&rule.subst)
            || rule
                .flags
                .env_sets
                .iter()
                .any(|(k, v)| string_refs_ua(k) || string_refs_ua(v))
            || rule.conds.iter().any(|c| {
                string_refs_ua(&c.test_string)
                    || matches!(&c.pattern,
                        CondPattern::Lexical(_, rhs) | CondPattern::Numeric(_, rhs)
                            if string_refs_ua(rhs))
            })
    })
}

/// FNV-1a over each UA cond's regex source and `[NC]` flag, in order: an identity
/// for the classification bitmap that survives restarts, unlike the parse-order id.
fn ua_fingerprint(rules: &[Rule], ua_conds: &[(usize, usize)]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    let mut feed = |bytes: &[u8]| {
        for &b in bytes {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
    };
    for &(ri, ci) in ua_conds {
        let cond = &rules[ri].conds[ci];
        if let CondPattern::Regex(_, source) = &cond.pattern {
            feed(source.as_bytes());
        }
        feed(&[0, u8::from(cond.nocase), 0xff]);
    }
    h
}

/// Decide UA-classification eligibility for a parsed set that reads the
/// User-Agent, and collect its UA-cond positions. Sound iff the
/// outcome's ONLY dependence on the UA value is the boolean match result of each
/// UA cond — then keying on the match bitmap is exact. Conservative requirements:
///   * every UA read sits in a cond TEST STRING that is exactly the UA var
///     (`%{HTTP_USER_AGENT}` alone — a mixed string like `x%{HTTP_USER_AGENT}`
///     couples the match result to other inputs of the concatenation);
///   * that cond's pattern is a plain regex (file tests would stat a UA-derived
///     path; lexical/numeric comparisons are excluded for simplicity);
///   * no UA reference in any substitution, `[E=...]` set, or comparison RHS
///     (those embed the raw UA value in the outcome);
///   * no `%N` cond-backreference anywhere in the set: `%0`..`%9` resolve from
///     the LAST MATCHED cond, so any of them may expose a UA cond's matched
///     substring (which varies within one bitmap value, e.g. `Bot\w+`);
///   * at most 64 UA conds (the bitmap width).
///
/// Negated conds and `[NC]` are fine: negation/casefolding are applied
/// deterministically to/inside the memoized match result.
fn compute_ua_classify(rules: &[Rule]) -> (bool, Vec<(usize, usize)>) {
    let mut ua_conds: Vec<(usize, usize)> = Vec::new();
    for (ri, rule) in rules.iter().enumerate() {
        if string_refs_ua(&rule.subst) || uses_percent_backref(&rule.subst) {
            return (false, Vec::new());
        }
        for (k, v) in &rule.flags.env_sets {
            if string_refs_ua(k)
                || string_refs_ua(v)
                || uses_percent_backref(k)
                || uses_percent_backref(v)
            {
                return (false, Vec::new());
            }
        }
        for (ci, c) in rule.conds.iter().enumerate() {
            if uses_percent_backref(&c.test_string) {
                return (false, Vec::new());
            }
            if let CondPattern::Lexical(_, rhs) | CondPattern::Numeric(_, rhs) = &c.pattern
                && (string_refs_ua(rhs) || uses_percent_backref(rhs))
            {
                return (false, Vec::new());
            }
            if string_refs_ua(&c.test_string) {
                let safe_regex = matches!(
                    &c.pattern,
                    CondPattern::Regex(re, _) if !re.can_fail_at_match_time()
                );
                if !is_exact_ua_var(&c.test_string) || !safe_regex {
                    return (false, Vec::new());
                }
                ua_conds.push((ri, ci));
            }
        }
    }
    if ua_conds.is_empty() || ua_conds.len() > 64 {
        return (false, Vec::new());
    }
    (true, ua_conds)
}

impl RuleSet {
    /// Parse a raw Apache `mod_rewrite` snippet into an evaluable [`RuleSet`].
    ///
    /// Recognizes `RewriteEngine`, `RewriteBase`, `RewriteCond`, and
    /// `RewriteRule`; `RewriteMap` and `${map:key}` lookups are refused.
    /// Non-rewrite directives are ignored here (see [`crate::Htaccess`] for the
    /// directive-aware parser). Line continuations (`\` at EOL) are joined.
    pub fn parse(rules: &str) -> Result<RuleSet, RewriteError> {
        Self::parse_with(rules, false)
    }

    /// [`parse`](Self::parse) without building the prefilter: the caller runs
    /// [`build_prefilter`](Self::build_prefilter) off the request path (or never, for
    /// a rule set that is only inspected). Everything else, including the rule set's
    /// identity and cache classification, is identical to an eager parse.
    pub fn parse_deferred(rules: &str) -> Result<RuleSet, RewriteError> {
        Self::parse_with(rules, true)
    }

    fn parse_with(rules: &str, defer_prefilter: bool) -> Result<RuleSet, RewriteError> {
        let rules = rules.strip_prefix('\u{FEFF}').unwrap_or(rules);
        let mut set = RuleSet::default();
        let mut pending_conds: Vec<Cond> = Vec::new();

        for (line, raw) in logical_lines(rules) {
            let trimmed = raw.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let (directive, rest) = split_first_token(trimmed);
            match directive.to_ascii_lowercase().as_str() {
                "rewriteengine" => {
                    set.engine_on = matches!(
                        rest.trim().to_ascii_lowercase().as_str(),
                        "on" | "1" | "true" | "yes"
                    );
                    set.engine_set = true;
                }
                "rewritebase" => {
                    let b = rest.trim();
                    if !b.is_empty() {
                        set.base = Some(b.to_string());
                    }
                }
                "rewritecond" => {
                    pending_conds.push(parse_cond(rest, line)?);
                }
                // Map lookups would compare the literal `${map:key}` text, so a
                // map-driven deny would serve everyone (#1030).
                "rewritemap" => {
                    return Err(RewriteError::Malformed {
                        line,
                        msg: "RewriteMap is not supported".into(),
                    });
                }
                "rewriterule" => {
                    let mut rule = parse_rule(rest, std::mem::take(&mut pending_conds), line)?;
                    // Fold same-variable OR-condition runs into one alternation
                    // regex (e.g. a 28-line User-Agent crawler block -> 1 match).
                    // `%0` is the FIRST passing cond's match, which an alternation
                    // (leftmost match) cannot reproduce.
                    if !rest.contains("%0") && !rule.conds.iter().any(cond_refs_zero) {
                        rule.conds = combine_or_conds(std::mem::take(&mut rule.conds));
                    }
                    set.rules.push(rule);
                }
                _ => {
                    // Not a rewrite directive — a stray cond block without a
                    // following rule is simply dropped (matches Apache, which
                    // discards orphaned conds).
                }
            }
        }

        // Build the multi-pattern prefilter over the "simple" rules: non-negated,
        // non-fancy (compiles as a plain `regex`), matched against the stripped
        // target. A prefilter miss is a guaranteed non-match (identical semantics
        // to the per-rule `fancy_regex`), so the per-rule regex can be skipped.
        let mut prefilter_pats: Vec<String> = Vec::new();
        for rule in &mut set.rules {
            if rule.negate || pattern_expects_leading_slash(&rule.pattern_src) {
                continue;
            }
            let prepared = if rule.flags.nocase {
                format!("(?i){}", rule.pattern_src)
            } else {
                rule.pattern_src.clone()
            };
            if regex::Regex::new(&prepared).is_ok() {
                rule.prefilter_idx = Some(prefilter_pats.len());
                prefilter_pats.push(prepared);
            }
        }
        if !prefilter_pats.is_empty() {
            if set.rules.len() >= 32 {
                set.prefilter_jumps = Some(super::PrefilterJumps::new(&set.rules));
            }
            // A build over the DFA size limit leaves the slot empty for good: the
            // rules are then evaluated one by one, unfiltered.
            set.prefilter = if defer_prefilter {
                PrefilterSlot::deferred(prefilter_pats)
            } else {
                PrefilterSlot::built(PrefilterSet::new(&prefilter_pats))
            };
        }

        // Outcome-cacheability: safe to memoize by (vhost, scheme, method, host,
        // path, query) iff no rule reads a per-request-varying input. Filesystem
        // (`-f`/`-d`) tests and the safe request fields are fine — the pipeline's
        // outcome cache uses a short TTL that bounds fs staleness exactly like the
        // `-f`/`-d` `StatCache`. Empty rule set => trivially cacheable.
        let mut keys: Vec<CacheKeyVar> = Vec::new();
        let mut assumed_env: Vec<String> = Vec::new();
        set.path_cacheable = set
            .rules
            .iter()
            .all(|r| rule_cache_class(r, &mut keys, &mut assumed_env));
        // Only trust the accumulated keyable/assumed vars if the whole set is
        // cacheable; otherwise an uncacheable rule may have pushed a stray entry.
        if set.path_cacheable {
            set.cache_key_vars = keys;
            set.assumed_empty_env = assumed_env;
        } else {
            set.cache_key_vars = Vec::new();
            set.assumed_empty_env = Vec::new();
        }
        // UA classification depends only on how the UA flows through the rules, not
        // on whether OTHER inputs make the set path-cacheable; the page cache keys on
        // it either way (#603). Outcome-cache/memo consumers still gate on
        // `cache_key_vars`, so their behavior is unchanged.
        set.header_reads = rules_header_reads(&set.rules);
        set.page_cache_unkeyed = rules_page_cache_unkeyed(&set.rules);
        set.reads_user_agent = rules_read_ua(&set.rules);
        if set.reads_user_agent {
            let (eligible, ua_conds) = compute_ua_classify(&set.rules);
            set.ua_classify_eligible = eligible;
            set.ua_conds = ua_conds;
            if eligible {
                set.ua_fingerprint = ua_fingerprint(&set.rules, &set.ua_conds);
            }
        }
        // (audit) Does anything read %{THE_REQUEST}? The pipeline only then pays to
        // attach the verbatim pre-decode target to the rewrite input.
        set.uses_the_request = rules_reference_the_request(&set.rules);
        set.reads_conn_addrs = rules_reference_conn_addrs(&set.rules);
        set.uses_query_string = set.uses_the_request || rules_reference_query_string(&set.rules);
        set.sets_per_request_env = set
            .rules
            .iter()
            .flat_map(|r| &r.flags.env_sets)
            .any(|(name, _)| super::may_write_per_request_env(name));
        // A backreference can expand to a query delimiter even if the rule
        // text has no '?'. Restrict reuse to literal, root-relative targets.
        set.literal_routes = set.path_cacheable
            && !set.uses_query_string
            && set.rules.iter().all(|r| {
                !r.flags.qsa
                    && !r.flags.proxy
                    && !r.flags.gone
                    && !r.flags.forbidden
                    && r.flags.redirect.is_none()
                    && r.flags.env_sets.is_empty()
                    && (r.subst == "-"
                        || (r.subst.starts_with('/')
                            && !r.subst.starts_with("//")
                            && r.subst
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b"/_.-".contains(&b))))
            });
        set.assign_id();
        Ok(set)
    }
}

/// True when any rule's substitution, `[E=]` sets, pattern or cond text references
/// `%{THE_REQUEST}` (audit): lets the pipeline attach the verbatim raw target only
/// when a ruleset actually reads it.
fn rules_reference_the_request(rules: &[Rule]) -> bool {
    fn mentions(s: &str) -> bool {
        // Case-insensitive: %{THE_REQUEST} / %{the_request}.
        s.to_ascii_uppercase().contains("%{THE_REQUEST}")
    }
    rules.iter().any(|r| {
        mentions(&r.subst)
            || mentions(&r.pattern_src)
            || r.flags
                .env_sets
                .iter()
                .any(|(k, v)| mentions(k) || mentions(v))
            || r.conds.iter().any(|c| {
                mentions(&c.test_string)
                    || match &c.pattern {
                        CondPattern::Regex(_, s)
                        | CondPattern::Lexical(_, s)
                        | CondPattern::Numeric(_, s) => mentions(s),
                        CondPattern::FileTest(_) | CondPattern::UrlAccess => false,
                    }
            })
    })
}

/// True when any rule references `%{REMOTE_ADDR}`, `%{REMOTE_HOST}`, or
/// `%{SERVER_ADDR}`: lets the pipeline skip formatting IP strings otherwise.
fn rules_reference_conn_addrs(rules: &[Rule]) -> bool {
    fn mentions(s: &str) -> bool {
        let mut rest = s;
        while let Some(p) = rest.find("%{") {
            let after = &rest[p + 2..];
            let Some(end) = after.find('}') else {
                return false;
            };
            let var = &after[..end];
            if var.eq_ignore_ascii_case("REMOTE_ADDR")
                || var.eq_ignore_ascii_case("REMOTE_HOST")
                || var.eq_ignore_ascii_case("SERVER_ADDR")
            {
                return true;
            }
            rest = &after[end + 1..];
        }
        false
    }
    rules.iter().any(|r| {
        mentions(&r.subst)
            || mentions(&r.pattern_src)
            || r.flags
                .env_sets
                .iter()
                .any(|(k, v)| mentions(k) || mentions(v))
            || r.conds.iter().any(|c| {
                mentions(&c.test_string)
                    || match &c.pattern {
                        CondPattern::Regex(_, s)
                        | CondPattern::Lexical(_, s)
                        | CondPattern::Numeric(_, s) => mentions(s),
                        CondPattern::FileTest(_) | CondPattern::UrlAccess => false,
                    }
            })
    })
}

/// True when any rule reads `QUERY_STRING`, rewrites/appends a query via `?`,
/// or discards the query via `[QSD]`.
fn rules_reference_query_string(rules: &[Rule]) -> bool {
    fn mentions_qs(s: &str) -> bool {
        s.to_ascii_uppercase().contains("QUERY_STRING")
    }
    rules.iter().any(|r| {
        r.flags.qsd
            || r.subst.contains('?')
            || mentions_qs(&r.subst)
            || mentions_qs(&r.pattern_src)
            || r.flags
                .env_sets
                .iter()
                .any(|(k, v)| mentions_qs(k) || mentions_qs(v))
            || r.conds.iter().any(|c| {
                mentions_qs(&c.test_string)
                    || match &c.pattern {
                        CondPattern::Regex(_, s)
                        | CondPattern::Lexical(_, s)
                        | CondPattern::Numeric(_, s) => mentions_qs(s),
                        CondPattern::FileTest(_) | CondPattern::UrlAccess => false,
                    }
            })
    })
}

/// Iterate over logical lines, joining backslash continuations. Yields
/// `(starting_line_number, joined_text)`.
fn logical_lines(text: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let mut buf = String::new();
    let mut start = 0usize;
    for (idx, line) in text.lines().enumerate() {
        let lineno = idx + 1;
        if buf.is_empty() {
            start = lineno;
        }
        if let Some(stripped) = line.strip_suffix('\\') {
            buf.push_str(stripped);
            buf.push(' ');
        } else {
            buf.push_str(line);
            out.push((start, std::mem::take(&mut buf)));
        }
    }
    if !buf.is_empty() {
        out.push((start, buf));
    }
    out
}

/// Split off the first whitespace-delimited token, returning `(token, rest)`.
fn split_first_token(s: &str) -> (&str, &str) {
    let s = s.trim_start();
    match s.find(char::is_whitespace) {
        Some(idx) => (&s[..idx], s[idx..].trim_start()),
        None => (s, ""),
    }
}

/// Tokenize a directive argument list, honoring double quotes (so a flag list
/// like `[E=var:"a b"]` or a quoted substitution stays intact) and, like OLS
/// `ls_parsenextarg`, a single-quoted argument and an unquoted `\x` escape
/// (`^a\ b$` is one token). Returns the fields with surrounding quotes stripped.
fn tokenize_args(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut have_token = false;
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' if quote != Some('\'') => {
                quote = if quote.is_some() { None } else { Some('"') };
                have_token = true;
            }
            '\'' if quote == Some('\'') => quote = None,
            '\'' if quote.is_none() && !have_token => {
                quote = Some('\'');
                have_token = true;
            }
            '\\' if quote.is_some() => {
                // Only an escaped closing quote is unescaped. Every other
                // backslash is preserved verbatim because patterns are regexes
                // (`\.`, `\d`, ...) and must keep their escapes.
                match chars.peek() {
                    Some(&next) if Some(next) == quote => {
                        cur.push(next);
                        chars.next();
                    }
                    _ => cur.push('\\'),
                }
            }
            '\\' => {
                cur.push('\\');
                if let Some(next) = chars.next() {
                    cur.push(next);
                }
                have_token = true;
            }
            c if c.is_whitespace() && quote.is_none() => {
                if have_token {
                    out.push(std::mem::take(&mut cur));
                    have_token = false;
                }
            }
            c => {
                cur.push(c);
                have_token = true;
            }
        }
    }
    if have_token {
        out.push(cur);
    }
    out
}

/// The `[flags]` argument starting at `args[idx]`. OLS skips whitespace inside the
/// bracket list, so `[NC, F]` spans several tokens that are rejoined here.
fn flag_field(args: &[String], idx: usize) -> Option<String> {
    let first = args.get(idx)?;
    if !first.starts_with('[') || first.ends_with(']') {
        return Some(first.clone());
    }
    let mut field = first.clone();
    for tok in args.iter().skip(idx + 1) {
        field.push_str(tok);
        if tok.ends_with(']') {
            break;
        }
    }
    Some(field)
}

/// OLS `parseServerVar` drops a `LA-U:`/`LA-F:` look-ahead prefix (any case) and
/// evaluates the inner variable, so `%{LA-U:REQUEST_FILENAME}` is the request
/// filename. Normalizing once at parse time keeps evaluation and every `%{VAR}`
/// classifier (outcome cache, memo, header reads) on the inner name.
fn strip_lookahead_vars(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(p) = rest.find("%{") {
        out.push_str(&rest[..p + 2]);
        rest = &rest[p + 2..];
        let b = rest.as_bytes();
        if b.len() >= 5
            && (b[..5].eq_ignore_ascii_case(b"LA-U:") || b[..5].eq_ignore_ascii_case(b"LA-F:"))
        {
            rest = &rest[5..];
        }
    }
    out.push_str(rest);
    out
}

/// An unescaped `${` opens a `${map:key|default}` lookup (expansion copies `\$`
/// literally). OLS rejects the reference when no map is defined, and httpjet
/// defines none (#1030).
fn has_map_reference(s: &str) -> bool {
    let mut bytes = s.bytes().peekable();
    while let Some(b) = bytes.next() {
        match b {
            b'\\' => {
                bytes.next();
            }
            b'$' if bytes.peek() == Some(&b'{') => return true,
            _ => {}
        }
    }
    false
}

fn map_lookup_unsupported(line: usize) -> RewriteError {
    RewriteError::Malformed {
        line,
        msg: "${map:key} lookups are not supported (no RewriteMap)".into(),
    }
}

fn parse_cond(rest: &str, line: usize) -> Result<Cond, RewriteError> {
    let args = tokenize_args(rest);
    if args.len() < 2 {
        return Err(RewriteError::Malformed {
            line,
            msg: "RewriteCond requires a test string and a pattern".into(),
        });
    }
    let test_string = strip_lookahead_vars(&args[0]);
    if test_string.eq_ignore_ascii_case("expr") {
        // Apache/OLS `ap_expr` conditions are not modelled; evaluated as a regex
        // against the literal text they fail open or deny everything.
        return Err(RewriteError::Malformed {
            line,
            msg: "RewriteCond expr is not supported".into(),
        });
    }
    let mut pattern_raw = args[1].clone();

    // (#240 + residual) Spaced numeric form, optionally NEGATED: both
    // `RewriteCond X -eq 200` AND `RewriteCond X !-eq 200` consume the operator
    // token then the operand as SEPARATE tokens (OLS parseCondPattern strips the
    // '!' first, THEN matches '-eq'). Without this branch the negated variant left
    // the operand in the flags position (`parse_cond_flags` silently swallowed it)
    // and the comparison ran against "" → 0 under negation.
    let mut flag_idx = 2;
    let negated = pattern_raw.starts_with('!');
    let bare_op = if negated {
        &pattern_raw[1..]
    } else {
        pattern_raw.as_str()
    };
    if matches!(bare_op, "-eq" | "-ne" | "-gt" | "-lt" | "-ge" | "-le") {
        let operand = args.get(2).ok_or_else(|| RewriteError::Malformed {
            line,
            msg: format!(
                "RewriteCond numeric operator '{}' requires an operand",
                bare_op
            ),
        })?;
        // Rejoin as the compact `[!]-eq <operand>` shape classify_cond_pattern
        // already parses (the later strip_prefix('!') removes the negation and
        // classify strips the 3-char operator, trimming the rest).
        pattern_raw = format!(
            "{}{} {}",
            if negated { "!" } else { "" },
            bare_op,
            operand.trim()
        );
        flag_idx = 3;
    }

    // Optional trailing flag list `[NC,OR]`.
    let (nocase, or_next) = match flag_field(&args, flag_idx) {
        Some(field) => parse_cond_flags(&field),
        None => (false, false),
    };

    let negate = if let Some(stripped) = pattern_raw.strip_prefix('!') {
        pattern_raw = stripped.to_string();
        true
    } else {
        false
    };

    let pattern = classify_cond_pattern(&pattern_raw, nocase, line)?;
    let rhs_maps = matches!(
        &pattern,
        CondPattern::Lexical(_, rhs) | CondPattern::Numeric(_, rhs) if has_map_reference(rhs)
    );
    if rhs_maps || has_map_reference(&test_string) {
        return Err(map_lookup_unsupported(line));
    }
    Ok(Cond {
        test_string,
        pattern,
        nocase,
        or_next,
        negate,
        line,
    })
}

fn parse_cond_flags(field: &str) -> (bool, bool) {
    let inner = field.trim_start_matches('[').trim_end_matches(']');
    let mut nocase = false;
    let mut or_next = false;
    for f in inner.split(',') {
        match f.trim().to_ascii_uppercase().as_str() {
            "NC" | "NOCASE" => nocase = true,
            "OR" | "ORNEXT" => or_next = true,
            _ => {}
        }
    }
    (nocase, or_next)
}

fn classify_cond_pattern(
    raw: &str,
    nocase: bool,
    line: usize,
) -> Result<CondPattern, RewriteError> {
    // File tests (single token). `-F` is `-f` via a subrequest and `-L`/`-h` are
    // `-l` aliases (OLS rewriterule.cpp maps them the same way); unrecognized,
    // they were silently compiled as regexes that never match.
    match raw {
        "-f" | "-F" => return Ok(CondPattern::FileTest(FileTestKind::File)),
        "-d" => return Ok(CondPattern::FileTest(FileTestKind::Dir)),
        "-l" | "-L" | "-h" => return Ok(CondPattern::FileTest(FileTestKind::Link)),
        "-s" => return Ok(CondPattern::FileTest(FileTestKind::Size)),
        "-x" => return Ok(CondPattern::FileTest(FileTestKind::Exec)),
        "-e" => return Ok(CondPattern::FileTest(FileTestKind::Exists)),
        // OLS COND_OP_URL_ACC performs no subrequest and always matches.
        "-U" => return Ok(CondPattern::UrlAccess),
        _ => {}
    }
    // Numeric comparisons: `-eq`/`-ne`/`-gt`/`-lt`/`-ge`/`-le` followed by the
    // operand (OLS consumes exactly the 3-char operator then the rest is the
    // pattern). These must be checked before the file tests / lexical forms.
    if let Some(rest) = raw.strip_prefix('-') {
        let op = match &rest.get(..2) {
            Some("eq") => Some(NumOp::Eq),
            Some("ne") => Some(NumOp::Ne),
            Some("gt") => Some(NumOp::Gt),
            Some("lt") => Some(NumOp::Lt),
            Some("ge") => Some(NumOp::Ge),
            Some("le") => Some(NumOp::Le),
            _ => None,
        };
        if let Some(op) = op {
            return Ok(CondPattern::Numeric(
                op,
                strip_lookahead_vars(rest[2..].trim_start()),
            ));
        }
    }
    // Lexical comparisons. `>=`/`<=` must be tested before bare `>`/`<`.
    let lexical = [
        (">=", Ordering::GreaterEqual),
        ("<=", Ordering::LessEqual),
        ("<", Ordering::Less),
        (">", Ordering::Greater),
        ("=", Ordering::Equal),
    ];
    for (op, ord) in lexical {
        if let Some(rhs) = raw.strip_prefix(op) {
            return Ok(CondPattern::Lexical(ord, strip_lookahead_vars(rhs)));
        }
    }
    // Regex.
    let raw = super::pcre_literal_escapes(raw);
    let re = CompiledRegex::compile(&raw, nocase, line)?;
    Ok(CondPattern::Regex(re, raw.into_owned()))
}

fn parse_rule(rest: &str, conds: Vec<Cond>, line: usize) -> Result<Rule, RewriteError> {
    let args = tokenize_args(rest);
    if args.len() < 2 {
        return Err(RewriteError::Malformed {
            line,
            msg: "RewriteRule requires a pattern and a substitution".into(),
        });
    }
    let mut pattern_src = args[0].clone();
    let subst = strip_lookahead_vars(&args[1]);
    let flags = match flag_field(&args, 2) {
        Some(field) => parse_rule_flags(&strip_lookahead_vars(&field), line)?,
        None => RuleFlags::default(),
    };
    if has_map_reference(&subst)
        || flags
            .env_sets
            .iter()
            .any(|(k, v)| has_map_reference(k) || has_map_reference(v))
    {
        return Err(map_lookup_unsupported(line));
    }

    let negate = if let Some(stripped) = pattern_src.strip_prefix('!') {
        pattern_src = stripped.to_string();
        true
    } else {
        false
    };

    // Every consumer (prefilter DFA, literal prefix, total-match) sees the PCRE form.
    let pattern_src = super::pcre_literal_escapes(&pattern_src).into_owned();
    let pattern = CompiledRegex::compile(&pattern_src, flags.nocase, line)?;
    // Does any COND reference a `$N` rule backref (test string or lexical|numeric
    // RHS)? Computed separately because it gates the cond pre-screen in `apply_rule`.
    let conds_need_rule_caps = conds.iter().any(|c| {
        uses_dollar_backref(&c.test_string)
            || matches!(&c.pattern,
                CondPattern::Lexical(_, rhs) | CondPattern::Numeric(_, rhs)
                    if uses_dollar_backref(rhs))
    });
    // Does anything reference a `$N` rule backref? (subst, [E=...] sets, or any
    // cond). If not, skip capture extraction. Superset of `conds_need_rule_caps`.
    let needs_rule_caps = uses_dollar_backref(&subst)
        || flags
            .env_sets
            .iter()
            .any(|(k, v)| uses_dollar_backref(k) || uses_dollar_backref(v))
        || conds_need_rule_caps;
    let needs_cond_caps = uses_percent_backref(&subst)
        || flags
            .env_sets
            .iter()
            .any(|(k, v)| uses_percent_backref(k) || uses_percent_backref(v))
        || conds.iter().any(|c| {
            uses_percent_backref(&c.test_string)
                || matches!(
                    &c.pattern,
                    CondPattern::Lexical(_, rhs) | CondPattern::Numeric(_, rhs)
                        if uses_percent_backref(rhs)
                )
        });
    let literal_prefix = extract_literal_prefix(&pattern_src, negate, flags.nocase);
    let match_total = recognize_total_match(&pattern_src, negate, flags.nocase);
    Ok(Rule {
        match_total,
        conds,
        pattern,
        pattern_src,
        negate,
        subst,
        flags,
        prefilter_idx: None, // assigned by RuleSet::parse after all rules are parsed
        needs_rule_caps,
        needs_cond_caps,
        conds_need_rule_caps,
        literal_prefix,
    })
}

fn parse_rule_flags(field: &str, line: usize) -> Result<RuleFlags, RewriteError> {
    let inner = field.trim();
    let inner = inner.strip_prefix('[').unwrap_or(inner);
    let inner = inner.strip_suffix(']').unwrap_or(inner);

    let mut flags = RuleFlags::default();
    for tok in split_flag_list(inner) {
        let tok = tok.trim();
        let upper = tok.to_ascii_uppercase();
        if upper == "L" || upper == "LAST" {
            flags.last = true;
        } else if upper == "END" {
            // Apache 2.3.9+: [END] = [L] + stop ALL further rewriting. It ends
            // the current pass (like [L]), the outer restart-on-URI-change loop,
            // AND subsequent .htaccess / ruleset processing (the latter signalled
            // out via RewriteOutcome's `end` flag).
            flags.last = true;
            flags.end = true;
        } else if upper == "QSA" || upper == "QSAPPEND" {
            flags.qsa = true;
        } else if upper == "QSD" || upper == "QSDISCARD" {
            flags.qsd = true;
        } else if upper == "F" || upper == "FORBIDDEN" {
            flags.forbidden = true;
            flags.last = true; // [F] implies last (OLS sets RULE_FLAG_LAST)
        } else if upper == "G" || upper == "GONE" {
            flags.gone = true;
            flags.last = true; // [G] implies last (OLS sets RULE_FLAG_LAST)
        } else if upper == "NC" || upper == "NOCASE" {
            flags.nocase = true;
        } else if upper == "P" || upper == "PROXY" || upper == "PT" || upper == "PASSTHROUGH" {
            // OLS: [PT]/[passthrough] also sets RULE_FLAG_LAST; it hands the
            // rewritten URI to the next handler rather than proxying out.
            // Without a separate handler stage we treat it like proxy's
            // last-stopping behavior but keep `proxy` only for true [P].
            if upper == "P" || upper == "PROXY" {
                flags.proxy = true;
            }
            flags.last = true; // [P]/[PT] imply last
        } else if upper == "NE" || upper == "NOESCAPE" {
            flags.noescape = true;
        } else if upper == "C" || upper == "CHAIN" {
            flags.chain = true;
        } else if upper == "N" || upper == "NEXT" {
            flags.next = true;
        } else if upper == "R" || upper == "REDIRECT" {
            flags.redirect = Some(302);
        } else if let Some(code) = upper.strip_prefix("R=") {
            flags.redirect = Some(parse_redirect_code(code));
        } else if let Some(code) = upper.strip_prefix("REDIRECT=") {
            flags.redirect = Some(parse_redirect_code(code));
        } else if let Some(n) = upper
            .strip_prefix("S=")
            .or_else(|| upper.strip_prefix("SKIP="))
        {
            // OLS uses strtol; a non-numeric value is a parse error there, but
            // we degrade to 0 (no skip) rather than failing the whole set.
            flags.skip = n.trim().parse().unwrap_or(0);
        } else if let Some(spec) = upper
            .starts_with("ENV=")
            // #621: strip from the ORIGINAL token, not upper, so the var
            // name and value keep their case.
            .then(|| tok.get(4..))
            .or_else(|| upper.starts_with("E=").then(|| tok.get(2..)))
            .flatten()
        {
            // (audit) Apache accepts any case for the env-set spelling ([E=], [e=],
            // [ENV=]); matching only the exact mixed-case forms silently DROPPED a
            // valid lowercase flag — the rule matched and stopped but never set the
            // env var its guards depended on.
            if let Some((k, v)) = parse_env_set(spec) {
                flags.env_sets.push((k, v));
            }
        } else if ["T=", "TYPE=", "H=", "HANDLER="]
            .iter()
            .any(|p| upper.starts_with(p))
        {
            // A forced type/handler decides between executing a file and serving
            // its source; ignoring it would do the opposite of what was asked.
            return Err(RewriteError::Malformed {
                line,
                msg: format!("RewriteRule flag [{tok}] (forced type/handler) is not supported"),
            });
        } else if let Some(chars) = tok.get(4..).filter(|_| upper.starts_with("BNE=")) {
            flags
                .backref_escape
                .get_or_insert_with(Default::default)
                .no_escape
                .push_str(chars);
        } else if let Some(chars) = tok.get(2..).filter(|_| upper.starts_with("B=")) {
            flags
                .backref_escape
                .get_or_insert_with(Default::default)
                .only = Some(chars.into());
        } else if upper == "BNP" || upper == "BACKREFNOPLUS" {
            flags
                .backref_escape
                .get_or_insert_with(Default::default)
                .no_plus = true;
        } else if upper == "BCTLS" {
            flags
                .backref_escape
                .get_or_insert_with(Default::default)
                .ctls_only = true;
        } else if upper == "B" {
            flags.backref_escape.get_or_insert_with(Default::default);
        } else if upper == "UNSAFEALLOW3F" {
            flags.allow_3f = true;
        } else if let Some(spec) = ["CO=", "COOKIE="]
            .iter()
            .find(|p| upper.starts_with(**p))
            .and_then(|p| tok.get(p.len()..))
        {
            // A spec with no value separator names no cookie; skipped, as before.
            if spec.contains(':') || spec.starts_with(';') {
                flags.env_sets.push((
                    super::REWRITE_COOKIE_KEY_PREFIX.to_string(),
                    spec.to_string(),
                ));
            }
        }
        // Other unknown flags ([DPI], etc.) are silently ignored.
    }
    Ok(flags)
}

fn parse_redirect_code(code: &str) -> u16 {
    match code.to_ascii_lowercase().as_str() {
        "" | "temp" | "302" | "found" => 302,
        "permanent" | "301" => 301,
        "seeother" | "303" => 303,
        // A 1xx (or out-of-range) code can never be a final response (#696).
        other => other
            .parse()
            .ok()
            .filter(|c| (200..600).contains(c))
            .unwrap_or(302),
    }
}

/// Parse one `E=var:val` set. The value may be quoted (already de-quoted by the
/// tokenizer) and may itself contain colons; only the first colon splits. A
/// colonless `E=var` sets `var` to the EMPTY string (present) — Apache semantics:
/// `[E=VAR]` marks VAR set, and the `env=` Header guard is presence-based
/// (`env_guard_passes`), so the empty value still fires it. Dropping the colonless
/// form (the old `split_once(':')?`) silently defeated guards like the live
/// `[E=cache-bypass-misc]` no-store rule. (Apache's `[E=!VAR]` unset form is not
/// modeled — httpjet's env is set-only.)
fn parse_env_set(spec: &str) -> Option<(String, String)> {
    if spec.is_empty() {
        return None;
    }
    match spec.split_once(':') {
        Some((k, v)) => Some((k.to_string(), v.to_string())),
        None => Some((spec.to_string(), String::new())),
    }
}

/// Split a flag list on commas, but NOT inside `[...]` or quotes, so
/// `E=Cache-Control:no-cache,E=no-cache:1` and `E="cache-vary:admin"` parse
/// correctly.
fn split_flag_list(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    for c in s.chars() {
        match c {
            '"' => {
                in_quotes = !in_quotes;
                // keep the quote out of the token; tokenize_args already removed
                // outer quotes for whole-args but flag values were not split yet.
            }
            ',' if !in_quotes => out.push(std::mem::take(&mut cur)),
            c => cur.push(c),
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}
