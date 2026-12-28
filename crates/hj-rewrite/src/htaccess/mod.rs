//! Per-directory `.htaccess` model. [`Htaccess`] is a parsed [`RuleSet`] plus
//! the *recognized* non-rewrite directives (header ops, access rules, SetEnvIf,
//! and the LSCache page-cache directives).
//!
//! Application of most non-rewrite directives is wired up later by the
//! pipeline; here we *parse and record* them faithfully so that information is
//! never lost. `RewriteRule` side-effects inside vendor blocks (e.g.
//! `<IfModule LiteSpeed>` LSCache directives) are preserved because their
//! `[E=...]` env sets still flow through the embedded [`RuleSet`].

mod auth_scope;
mod cache;
pub use auth_scope::{
    AuthPolicy, InvalidAuth, resolve_auth, resolve_auth_for_request, resolve_auth_for_request_paths,
};
mod mod_access;
mod parse;
pub use parse::HeaderCompatibilityDiagnostic;
pub use parse::allowed_echo_header;
pub use parse::chain_cookie_env_is_pure_suffix;
mod php;
mod scope_index;

use std::collections::BTreeMap;

use crate::rules::{CompiledRegex, RuleSet};

pub use cache::{CacheDirectives, CacheKeyModifier, cache_directives, chain_cacheable_for_default};
pub use mod_access::{AccessOrder, AccessSubject, HostAccess, HostEntry, LimitedAccess};
// Public downstream API; this crate does not call the iterator itself.
pub use php::{
    ResolvedPhp, content_type_override, default_charset, php_directives, php_handler_forced,
    php_handler_forced_iter, set_env_assignments,
};
pub use scope_index::ScopeIndex;

pub(crate) mod access_memo;
pub(crate) use scope_index::{build_access_index, build_header_index};

/// A header op recorded from `Header set/add/append/unset/merge ...`, together
/// with the scope (enclosing `<Files*>`/`<DirectoryMatch>`/`<If>`) it was
/// written under, so the consumer can apply it only to matching paths.
///
/// Note: this is the *parsed record*. The per-request, value-interpolated view
/// the pipeline consumes is [`crate::HeaderOp`] (produced by
/// [`Htaccess::response_headers`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HeaderDirective {
    pub(crate) action: HeaderAction,
    pub(crate) edit: Option<crate::HeaderEdit>,
    pub(crate) name: String,
    /// The value (already de-quoted). Empty for `unset`.
    pub(crate) value: String,
    /// `name` as a field name, built once; `None` when it is not a valid one.
    pub(crate) field_name: Option<http::HeaderName>,
    /// `value` as a field value, built once when it has no `%{VAR}` reference;
    /// `None` when interpolated or not a valid one.
    pub(crate) static_value: Option<http::HeaderValue>,
    /// `value` references `%{VAR}`, so it is interpolated per response.
    pub(crate) interpolated: bool,
    pub(crate) template: Option<Box<crate::HeaderValueTemplate>>,
    /// Optional `env=NAME` guard (or `env=!NAME` for negation).
    pub(crate) env: Option<EnvGuard>,
    /// URI tests are independent of response status and request headers.
    pub(crate) expr: Vec<UriCond>,
    pub(crate) header_guards: Vec<HeaderGuard>,
    /// `always` condition keyword (vs `onsuccess`).
    pub(crate) always: bool,
    /// The conjunction of every enclosing block's scope (`<Files*>`,
    /// `<DirectoryMatch>`/`<Directory>`, `<If>`), outermost first. The op applies
    /// only when ALL of them match. Empty = directory-wide. Mirrors how
    /// `record_access_rule` ANDs the open-section stack, so a nested
    /// `<If ...><Files ...>Header ...</Files></If>` honors the outer `<If>` too.
    pub(crate) scopes: Vec<Scope>,
    /// Precomputed Apache merge phase (`scope_merge_phase(&self.scopes)`):
    /// 0 = directory-wide, 1 = `<Files*>`, 2 = `<If>`.
    pub(crate) merge_phase: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum HeaderGuard {
    Status {
        code: u16,
        equal: bool,
    },
    RequestHeader {
        name: http::HeaderName,
        nonempty: bool,
    },
}

impl HeaderGuard {
    pub(crate) fn matches(&self, status: Option<u16>, headers: Option<&http::HeaderMap>) -> bool {
        match self {
            Self::Status { code, equal } => {
                status.is_some_and(|status| (status == *code) == *equal)
            }
            Self::RequestHeader { name, nonempty } => headers.is_some_and(|headers| {
                headers.get(name).is_some_and(|value| !value.is_empty()) == *nonempty
            }),
        }
    }
}

/// The path-matching scope a directive inherits from its enclosing block.
#[derive(Debug, Clone)]
pub struct Scope {
    pub kind: ScopeKind,
    /// Compiled matcher for the scope (basename for `Files*`, path for
    /// `DirectoryMatch`/`If`). `None` if the block's argument could not be
    /// understood (then the consumer treats the scope leniently).
    pub regex: Option<CompiledRegex>,
    /// For `<If>`: whether the URI test was negated (`!~`). Ignored otherwise.
    pub negate: bool,
    /// For `<If>`: the modelled `%{REQUEST_URI} =~|!~ ...` boolean expression.
    /// `None` means the expression could not be modelled.
    pub uri_expr: Option<UriExpr>,
}

#[derive(Debug, Clone)]
pub struct UriCond {
    pub regex: Option<CompiledRegex>,
    pub negate: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UriExpr {
    Cond(UriCond),
    And(Vec<UriExpr>),
    Or(Vec<UriExpr>),
    /// An `<Else>`/`<ElseIf>` branch: none of the preceding chain matched.
    Not(Box<UriExpr>),
}

impl UriExpr {
    pub(crate) fn matches(&self, path: &str, on_err: bool) -> bool {
        match self {
            UriExpr::Cond(test) => match &test.regex {
                Some(re) => match re.is_match_checked(path) {
                    Ok(m) => m != test.negate,
                    Err(()) => on_err,
                },
                None => on_err,
            },
            UriExpr::And(parts) => parts.iter().all(|part| part.matches(path, on_err)),
            UriExpr::Or(parts) => parts.iter().any(|part| part.matches(path, on_err)),
            UriExpr::Not(inner) => !inner.matches(path, !on_err),
        }
    }

    pub(crate) fn first_cond(&self) -> &UriCond {
        match self {
            UriExpr::Cond(cond) => cond,
            UriExpr::And(parts) | UriExpr::Or(parts) => parts[0].first_cond(),
            UriExpr::Not(inner) => inner.first_cond(),
        }
    }

    fn matches_result(&self, path: &str) -> Result<bool, ()> {
        match self {
            UriExpr::Cond(test) => test
                .regex
                .as_ref()
                .ok_or(())?
                .is_match_checked(path)
                .map(|matched| matched != test.negate),
            UriExpr::And(parts) => {
                for part in parts {
                    if !part.matches_result(path)? {
                        return Ok(false);
                    }
                }
                Ok(true)
            }
            UriExpr::Or(parts) => {
                for part in parts {
                    if part.matches_result(path)? {
                        return Ok(true);
                    }
                }
                Ok(false)
            }
            UriExpr::Not(inner) => inner.matches_result(path).map(|matched| !matched),
        }
    }
}

impl PartialEq for UriCond {
    fn eq(&self, other: &Self) -> bool {
        self.negate == other.negate
            && self.regex.as_ref().map(|r| r.as_str()) == other.regex.as_ref().map(|r| r.as_str())
    }
}
impl Eq for UriCond {}

impl PartialEq for Scope {
    fn eq(&self, other: &Self) -> bool {
        self.kind == other.kind
            && self.negate == other.negate
            && self.regex.as_ref().map(|r| r.as_str()) == other.regex.as_ref().map(|r| r.as_str())
            && self.uri_expr == other.uri_expr
    }
}
impl Eq for Scope {}

/// The kind of block a [`Scope`] came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScopeKind {
    Files,
    FilesMatch,
    DirectoryMatch,
    Directory,
    /// `<If "...">` — we only model the common `%{REQUEST_URI} (!)~ m#re#` form.
    If,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HeaderAction {
    Set,
    SetIfEmpty,
    Edit,
    EditAll,
    Add,
    Append,
    Merge,
    Unset,
    Echo,
    Note,
}

/// `env=NAME` / `env=!NAME` guard on a `Header` directive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct EnvGuard {
    pub(crate) var: String,
    pub(crate) negate: bool,
}

/// A `SetEnvIf attr regex VAR[=val]` (or `SetEnvIfNoCase`).
#[derive(Debug, Clone)]
pub struct SetEnvIf {
    /// Attribute name (e.g. `Origin`, `Request_URI`, `Query_String`, or a
    /// header / `Remote_Addr`).
    pub(crate) attribute: String,
    /// The attribute's resolution class, fixed at parse time.
    pub(crate) attr: crate::directives::SetEnvAttr,
    /// Compiled through the rewrite engine's PCRE path (#978): `\<`/`\>` are
    /// literal brackets, and the linear-time engine runs whenever it can.
    pub(crate) regex: crate::rules::CompiledRegex,
    /// The pattern as written, with SetEnvIfNoCase's `(?i)`: the identity
    /// [`SetEnvIf::reuse_prev`] compares.
    pub(crate) regex_src: Box<str>,
    /// (#312) Literal prefix fast path: when the pattern is `^`-anchored and
    /// case-sensitive, the leading literal run (same extractor as RewriteRule's
    /// prefilter) lets evaluation skip the fancy_regex backtracker for subjects
    /// that cannot match. Empty = no fast path (fail open, always execute).
    pub(crate) literal_prefix: Box<[u8]>,
    /// Variables to set with their value templates (`$0`, `$1` allowed), in order.
    /// A `!VAR` assignment is kept as `("!VAR", "")`: it UNSETS `VAR` (see
    /// [`EnvAssignment`](crate::EnvAssignment)).
    pub(crate) assigns: Vec<(String, String)>,
    /// The conjunction of every enclosing `<Files*>`/`<Directory*>`/`<If>` scope;
    /// the directive runs only when ALL match (#781). Empty = directory-wide.
    pub(crate) scopes: Vec<Scope>,
    /// Some set (not `!VAR`) value expands `$N`, so a match must produce its
    /// capture groups; otherwise a plain match test decides.
    pub(crate) needs_caps: bool,
    /// The previous directive tests the same subject (identical attribute,
    /// pattern, prefix and scopes, and it assigns no variable the attribute's
    /// env fallback could read) and this one needs no captures, so its match
    /// result decides this one too (#977).
    pub(crate) reuse_prev: bool,
}

/// Parse-time verdict on whether a finished STATIC response built under this
/// file may be replayed for a later request (the pipeline's `fast_memo`).
/// `eligible` holds iff every request-state input the file reads is either part
/// of the memo's base key (scheme, Host, path, query, GET-only method) or a
/// request header named in `vary_headers`, whose raw value the pipeline then
/// captures per memo entry (an HTTP `Vary`, in effect). Fail-closed: any
/// directive kind not proven key-determined marks the file ineligible and
/// records the offending line in `blockers`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MemoClass {
    pub eligible: bool,
    /// Lowercased, `_`→`-` folded request-header names whose raw first value
    /// must match between the memoized request and a replay (absent ≠ present).
    /// `User-Agent` reads by the REWRITE ruleset are deliberately not listed:
    /// the pipeline keys those on [`RuleSet::ua_cond_signature`] when
    /// [`RuleSet::ua_classify_eligible`] and on the raw header otherwise.
    pub vary_headers: Vec<String>,
    /// `(line, reason)` of the first few blocking directives; line 0 = the
    /// rewrite ruleset (which keeps no line numbers).
    pub blockers: Vec<(usize, &'static str)>,
    /// (#857) `(line, reason)` of the first directive outside the rewrite ruleset
    /// that reads a request input the origin page cache cannot key (a `SetEnvIf`
    /// on client/server address or protocol). Its env output may steer the
    /// rewrite, `Header … env=` and the backend, so a response built under this
    /// file must not be shared. The ruleset's own reads are
    /// [`RuleSet::page_cache_unkeyed`].
    pub page_cache_unkeyed: Option<(usize, &'static str)>,
}

impl MemoClass {
    const MAX_BLOCKERS: usize = 8;

    pub(crate) fn unkeyed(&mut self, line: usize, reason: &'static str) {
        self.page_cache_unkeyed.get_or_insert((line, reason));
    }

    pub(crate) fn block(&mut self, line: usize, reason: &'static str) {
        self.eligible = false;
        if self.blockers.len() < Self::MAX_BLOCKERS {
            self.blockers.push((line, reason));
        }
    }

    pub(crate) fn vary(&mut self, folded_name: String) {
        if !self.vary_headers.contains(&folded_name) {
            self.vary_headers.push(folded_name);
        }
    }
}

/// `SetEnvIf`'s header-attribute spelling folded to the canonical header name
/// (`User_Agent` → `user-agent`), or `None` when it is not a valid token.
pub(crate) fn fold_header_name(attr: &str) -> Option<String> {
    let folded: String = attr
        .chars()
        .map(|c| {
            if c == '_' {
                '-'
            } else {
                c.to_ascii_lowercase()
            }
        })
        .collect();
    let tchar = |b: u8| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b);
    (!folded.is_empty() && folded.bytes().all(tchar)).then_some(folded)
}

/// A `php_value` / `php_admin_value` / `php_flag` / `php_admin_flag` directive
/// from `.htaccess`. Flags are normalized to their value form at parse time
/// (`on`→`1`, `off`→`0`), so `value` is always the literal php.ini value.
/// Passed to lsphp via the LSAPI *special-env* section (see `hj_lsapi`), exactly
/// as LiteSpeed does — the regular CGI env is ignored by the lsphp SAPI.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PhpDirective {
    pub(crate) kind: PhpDirectiveKind,
    /// The php.ini setting name, e.g. `auto_prepend_file`.
    pub(crate) name: String,
    pub(crate) value: String,
    /// The conjunction of every enclosing block's scope, outermost first; the
    /// directive applies only when ALL of them match. Empty = directory-wide.
    /// Mirrors [`HeaderDirective::scopes`] and `record_access_rule`'s AND over
    /// the open-section stack: a `php_value` scoped to e.g.
    /// `<Files "crontab.html">` must apply ONLY to that file (else an
    /// `auto_prepend_file "none"` meant for one file leaks onto every PHP
    /// request in the directory and lsphp fatals on `require 'none'`), AND a
    /// `php_value` under `<If ...><Files ...>` must also honor the outer `<If>`.
    pub(crate) scopes: Vec<Scope>,
}

/// Which directive produced a [`PhpDirective`]:
/// `php_admin_*` locks its setting name against a deeper plain form; every form
/// reaches lsphp as `PHP_INI_PERDIR` (see `php_directives`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PhpDirectiveKind {
    Value,
    AdminValue,
    Flag,
    AdminFlag,
}

impl PhpDirectiveKind {
    /// True for the `php_admin_*` forms.
    pub fn is_admin(self) -> bool {
        matches!(
            self,
            PhpDirectiveKind::AdminValue | PhpDirectiveKind::AdminFlag
        )
    }
}

/// One handler/type-mapping directive (`SetHandler`, `ForceType`, `AddHandler`,
/// `AddType`, `RemoveHandler`, `RemoveType`). Only whether the mapping selects PHP
/// is modelled. Folded across the chain by
/// [`php_handler_forced`](super::php::php_handler_forced), which can only ADD
/// PHP routing to a file whose extension is not a configured script suffix.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum HandlerOpKind {
    /// `SetHandler <h>`: `Some(is_php)`; `SetHandler None` clears an inherited
    /// `SetHandler` so extension mappings apply again (Apache core semantics).
    SetHandler(Option<bool>),
    /// `ForceType <type>`; `ForceType None` (`None`) clears it.
    ForceType(Option<TypeSpec>),
    /// `AddHandler <h> <ext…>` (lowercased, leading dot stripped).
    AddHandler { exts: Vec<String>, php: bool },
    /// `AddType <type> <ext…>`.
    AddType { exts: Vec<String>, ty: TypeSpec },
    /// `RemoveHandler <ext…>`: drops an inherited `AddHandler` mapping.
    RemoveHandler(Vec<String>),
    /// `RemoveType <ext…>`: drops an inherited `AddType` mapping.
    RemoveType(Vec<String>),
}

/// The MIME type named by `AddType`/`ForceType`, and whether it selects PHP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TypeSpec {
    pub(crate) mime: String,
    pub(crate) php: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HandlerOp {
    pub(crate) kind: HandlerOpKind,
    /// The conjunction of every enclosing block's scope, outermost first; applies
    /// only when ALL match. Empty = directory-wide. Mirrors [`PhpDirective::scopes`].
    pub(crate) scopes: Vec<Scope>,
}

impl HandlerOp {
    /// Whether this op can, on its own, select PHP for some file.
    pub(crate) fn can_force_php(&self) -> bool {
        match &self.kind {
            HandlerOpKind::SetHandler(Some(php)) | HandlerOpKind::AddHandler { php, .. } => *php,
            HandlerOpKind::ForceType(Some(ty)) | HandlerOpKind::AddType { ty, .. } => ty.php,
            _ => false,
        }
    }

    /// Whether this op can, on its own, give a static file a configured MIME type.
    pub(crate) fn can_set_mime(&self) -> bool {
        match &self.kind {
            HandlerOpKind::ForceType(Some(ty)) | HandlerOpKind::AddType { ty, .. } => !ty.php,
            _ => false,
        }
    }
}

/// `SetEnv VAR [value]` / `UnsetEnv VAR…` (mod_env), with its enclosing scope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct EnvDirective {
    /// `Some(value)` sets `name`; `None` unsets it.
    pub(crate) name: String,
    pub(crate) value: Option<String>,
    pub(crate) scopes: Vec<Scope>,
}

/// `AddDefaultCharset On|Off|charset`, with its enclosing scope. `None` = Off.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CharsetDirective {
    pub(crate) charset: Option<String>,
    pub(crate) scopes: Vec<Scope>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExpiresDecision {
    Inherit,
    On,
    Off,
    Rule {
        rule: hj_compress::ExpiresRule,
        kind: ExpiresRuleKind,
        inherit_active: bool,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExpiresRuleKind {
    Default,
    ByType,
}

#[derive(Debug, Clone)]
pub(crate) enum ExpiresDirectiveKind {
    Active(bool),
    Default(hj_compress::ExpiresRule),
    ByType {
        glob: ExpiresTypeGlob,
        rule: hj_compress::ExpiresRule,
    },
    Unsafe,
}

#[derive(Debug, Clone)]
pub(crate) enum ExpiresScope {
    Standard(Scope),
    LocationMatch(Option<CompiledRegex>),
}

#[derive(Debug, Clone)]
pub(crate) struct ExpiresDirective {
    pub(crate) kind: ExpiresDirectiveKind,
    pub(crate) scopes: Vec<ExpiresScope>,
}

#[derive(Debug, Clone)]
pub(crate) enum ExpiresTypeGlob {
    Any,
    Prefix(Box<str>),
    Exact(Box<str>),
}

impl ExpiresTypeGlob {
    pub(crate) fn parse(value: &str) -> Option<Self> {
        let value = value.trim();
        if value == "*" || value == "*/*" {
            return Some(Self::Any);
        }
        if let Some(prefix) = value.strip_suffix("/*")
            && !prefix.is_empty()
            && !prefix.contains('*')
        {
            return Some(Self::Prefix(prefix.to_ascii_lowercase().into_boxed_str()));
        }
        if value.contains('/') && !value.contains('*') {
            return Some(Self::Exact(value.to_ascii_lowercase().into_boxed_str()));
        }
        None
    }

    fn matches(&self, content_type: &str) -> bool {
        let content_type = content_type.split(';').next().unwrap_or("").trim();
        match self {
            Self::Any => !content_type.is_empty(),
            Self::Prefix(prefix) => {
                content_type
                    .get(..prefix.len())
                    .is_some_and(|head| head.eq_ignore_ascii_case(prefix))
                    && content_type.as_bytes().get(prefix.len()) == Some(&b'/')
            }
            Self::Exact(exact) => content_type.eq_ignore_ascii_case(exact),
        }
    }
}

impl ExpiresScope {
    fn matches(&self, rel_path: &str, request_path: &str, basename: &str) -> Result<bool, ()> {
        match self {
            Self::LocationMatch(regex) => regex.as_ref().ok_or(())?.is_match_checked(request_path),
            Self::Standard(scope) => match scope.kind {
                ScopeKind::Files | ScopeKind::FilesMatch => {
                    scope.regex.as_ref().ok_or(())?.is_match_checked(basename)
                }
                ScopeKind::Directory | ScopeKind::DirectoryMatch => {
                    scope.regex.as_ref().ok_or(())?.is_match_checked(rel_path)
                }
                ScopeKind::If => scope
                    .uri_expr
                    .as_ref()
                    .ok_or(())?
                    .matches_result(request_path),
            },
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SectionKind {
    Files,
    FilesMatch,
    DirectoryMatch,
    Directory,
}

/// One conjunctive matcher contributed by an enclosing access block. A rule's
/// matchers are **ANDed**: the rule applies only when every matcher matches.
#[derive(Debug, Clone)]
pub enum AccessMatcher {
    /// `<Files "glob">` / `<Files ~ re>` / `<FilesMatch re>` — match the basename.
    Basename(CompiledRegex),
    /// `<Directory>` / `<DirectoryMatch re>` — match the full request path.
    Path(CompiledRegex),
    /// `<If "%{REQUEST_URI} (=~|!~) m#re#">` — match (or, when `negate`, NOT
    /// match) the request path. `regex == None` means the `<If>` expression
    /// could not be modelled; such a matcher is treated as "always satisfied"
    /// so the rule still applies (fail-safe for a deny).
    IfUri {
        regex: Option<CompiledRegex>,
        negate: bool,
    },
    /// Compound `<If>` expression preserving boolean grouping and precedence.
    IfUriExpr(UriExpr),
    /// `<Limit METHODS>` (or, with `except`, `<LimitExcept METHODS>`). Apache
    /// method names are case-sensitive and `GET` also covers `HEAD`.
    Method { methods: Vec<String>, except: bool },
}

impl AccessMatcher {
    /// `on_err` is the result substituted when a `fancy_regex` match-time error occurs (e.g. a
    /// backtrack-limit hit). Callers pass the rule's `denied` flag so the outcome is fail-CLOSED
    /// in BOTH directions (issue A6): a DENY rule treats an un-evaluable matcher as MATCHED (the
    /// deny still applies), an ALLOW rule treats it as NOT matched (the grant is withheld).
    /// Previously every match error mapped unconditionally to `false`, which silently let a
    /// denied path through whenever its pattern errored.
    pub(crate) fn matches(&self, rel_path: &str, basename: &str, on_err: bool) -> bool {
        match self {
            AccessMatcher::Basename(re) => re.is_match_checked(basename).unwrap_or(on_err),
            AccessMatcher::Path(re) => {
                // `<Directory>`/`<DirectoryMatch>` apply to the matched directory
                // AND everything beneath it (Apache). Match the request path and
                // every ancestor directory prefix, so a file *inside* a denied
                // directory (e.g. `/internal_data/x`, `/.git/config`) is denied
                // even though the file path itself does not match the dir regex.
                let hit = |s: &str| re.is_match_checked(s).unwrap_or(on_err);
                if hit(rel_path) {
                    true
                } else {
                    let mut p = rel_path;
                    let mut found = false;
                    while let Some((parent, _)) = p.rsplit_once('/') {
                        let dir = if parent.is_empty() { "/" } else { parent };
                        if hit(dir) {
                            found = true;
                            break;
                        }
                        if parent.is_empty() {
                            break;
                        }
                        p = parent;
                    }
                    found
                }
            }
            AccessMatcher::IfUri { regex, negate } => match regex {
                Some(re) => match re.is_match_checked(rel_path) {
                    Ok(m) => m != *negate,
                    Err(()) => on_err,
                },
                None => true,
            },
            AccessMatcher::IfUriExpr(expr) => expr.matches(rel_path, on_err),
            // No method in this context: fail closed toward the rule's polarity.
            AccessMatcher::Method { .. } => on_err,
        }
    }

    fn matches_method(&self, method: &str) -> Option<bool> {
        let AccessMatcher::Method { methods, except } = self else {
            return None;
        };
        Some(mod_access::method_listed(methods, method) != *except)
    }
}

/// A complete access decision recorded from an `allow`/`deny`/`Require` line,
/// scoped by the **conjunction** of its enclosing blocks (`<Files*>`,
/// `<Directory*>`, and `<If>`). An empty `matchers` list is a directory-wide
/// rule (matches every path) — e.g. a top-level `Deny from all` or a standalone
/// `<If> Require all denied`.
#[derive(Debug, Clone)]
pub struct AccessRule {
    /// ANDed matchers from the enclosing blocks (empty = directory-wide).
    pub matchers: Vec<AccessMatcher>,
    /// True = denied (403); false = explicitly granted. For a `host_access` rule
    /// this is always `true`: it is the fail-closed polarity of the scope
    /// matchers, and the verdict itself comes from [`HostAccess::permits`].
    pub denied: bool,
    /// The legacy `Order` + `Allow from` / `Deny from` block of this scope, whose
    /// verdict depends on the request subject (client IP / env) — see
    /// [`AccessRule::denies`].
    pub host_access: Option<HostAccess>,
    /// A mod_alias `Redirect`/`RedirectMatch` that answers an error status. It is a
    /// third check beside `Require` and the legacy block: no grant overrides it.
    pub alias: bool,
}

/// One mod_alias redirect to a URL.
#[derive(Debug)]
pub(crate) struct AliasRedirect {
    /// `Redirect`: the URL-path prefix. `RedirectMatch`: `None`, and `regex` decides.
    pub(crate) prefix: Option<String>,
    pub(crate) regex: Option<CompiledRegex>,
    pub(crate) status: u16,
    pub(crate) target: String,
    /// The enclosing `<Files*>` / `<If>` / `<Limit>` sections, as an access rule's
    /// matchers; empty at the top level of the file.
    pub(crate) scope: AccessRule,
}

impl Htaccess {
    /// Whether this file redirects any URL through mod_alias.
    pub fn has_alias_redirects(&self) -> bool {
        !self.alias_redirects.is_empty()
    }

    /// The first `Redirect` / `RedirectMatch` matching `url_path`, as the status and
    /// `Location` to answer. The part of the request the directive carries into the
    /// target (the rest of the path, or a capture) goes through `encode`, so nothing
    /// decoded from the request reaches the header raw.
    pub fn alias_redirect(
        &self,
        url_path: &str,
        method: &str,
        encode: impl Fn(&str) -> String,
    ) -> Option<(u16, String)> {
        let rel_path = match url_path.strip_suffix('/') {
            Some(p) if !p.is_empty() => p,
            _ => url_path,
        };
        let basename = rel_path.rsplit('/').next().unwrap_or(rel_path);
        self.alias_redirects.iter().find_map(|redirect| {
            if !redirect.scope.matches(rel_path, url_path, basename, method) {
                return None;
            }
            if let Some(prefix) = &redirect.prefix {
                let rest = url_path.strip_prefix(prefix.as_str())?;
                if !(rest.is_empty() || rest.starts_with('/') || prefix.ends_with('/')) {
                    return None;
                }
                let slash = if needs_path_slash(&redirect.target, rest) {
                    "/"
                } else {
                    ""
                };
                return Some((
                    redirect.status,
                    same_host_path(format!("{}{slash}{}", redirect.target, encode(rest))),
                ));
            }
            let captures = redirect.regex.as_ref()?.captures_checked(url_path).ok()??;
            let target = redirect.target.as_str();
            // The authority of an absolute target, as the operator wrote it: from
            // after `://` (only when that opens the target) to the first `/`, `?` or
            // `#`. Captures the request fills in are judged by where the TEMPLATE puts
            // them, never by what they contain.
            let authority = target
                .split_once("://")
                .filter(|(scheme, _)| {
                    !scheme.is_empty() && scheme.bytes().all(|b| b.is_ascii_alphanumeric())
                })
                .map(|(scheme, rest)| {
                    let start = scheme.len() + 3;
                    start..start + rest.find(['/', '?', '#']).unwrap_or(rest.len())
                });
            let mut location = String::with_capacity(target.len());
            // Set once a capture has begun the path inside what the template wrote as
            // one unbroken authority (`https://site.example$1.html` with `/page`).
            let mut path_begun = false;
            let mut at = 0;
            while let Some(c) = target.get(at..).and_then(|rest| rest.chars().next()) {
                let group = target
                    .get(at + 1..)
                    .and_then(|rest| rest.chars().next())
                    .and_then(|d| d.to_digit(10))
                    .filter(|_| c == '$');
                let Some(group) = group else {
                    location.push(c);
                    at += c.len_utf8();
                    continue;
                };
                at += 2;
                let capture = captures.get(group as usize).unwrap_or("");
                let Some(span) = authority
                    .as_ref()
                    .filter(|span| !path_begun && span.contains(&(at - 2)))
                else {
                    location.push_str(&encode(capture));
                    continue;
                };
                // Before an `@` the template is still writing userinfo: text that ends
                // there is not a host, and a capture has no business in it.
                if target
                    .get(at..span.end)
                    .is_some_and(|rest| rest.contains('@'))
                {
                    return None;
                }
                let host_done = location
                    .chars()
                    .next_back()
                    .is_some_and(|c| c.is_ascii_alphanumeric() || c == ']')
                    && location.len() > span.start;
                // The template goes on with `.label` straight after the capture, still
                // inside the authority (`https://www.$1.example.com/`): the capture is a
                // host label. It fills exactly one, only where the template begins one
                // (after `://`, `.` or `@`), and never a path. After text that already
                // reads as a host it would extend that host, and a port or other
                // punctuation after it would leave the host itself to the request.
                let mut after = target.get(at..span.end).unwrap_or("").chars();
                let anchored = after.next() == Some('.')
                    && after.next().is_some_and(|c| c.is_ascii_alphanumeric());
                if anchored {
                    let label = !host_done
                        && !capture.is_empty()
                        && capture
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'));
                    if !label {
                        return None;
                    }
                    location.push_str(capture);
                    continue;
                }
                // A capture that begins with `/` ends the host the operator wrote,
                // exactly there, and is a path from then on.
                if capture.starts_with('/') {
                    if !host_done {
                        return None;
                    }
                    path_begun = true;
                    location.push_str(&encode(capture));
                    continue;
                }
                // Nothing anchors it, so the request would choose where the authority
                // ends. After a finished host it is a path; anywhere else (an empty or
                // half-written host, a port) the redirect does not apply.
                if !host_done {
                    return None;
                }
                if !capture.is_empty() {
                    location.push('/');
                    path_begun = true;
                }
                location.push_str(&encode(capture));
            }
            Some((redirect.status, same_host_path(location)))
        })
    }
}

/// Whether `carried` (the rest of the request path, or a capture) would be appended
/// straight onto an authority: `https://site` + `.evil.example` or `@evil.example`
/// names another host. What the request carries always starts a path.
fn needs_path_slash(so_far: &str, carried: &str) -> bool {
    !carried.is_empty()
        && !carried.starts_with('/')
        && so_far
            .split_once("://")
            .is_some_and(|(_, rest)| !rest.is_empty() && !rest.contains(['/', '?', '#']))
}

/// A redirect to a path stays on this host: `//name` is a reference to another one,
/// which a carried path or capture beginning with `/` would otherwise produce.
fn same_host_path(location: String) -> String {
    if !location.starts_with("//") {
        return location;
    }
    format!("/{}", location.trim_start_matches('/'))
}

impl AccessRule {
    /// The verdict for a request this rule's scope matches.
    pub fn denies(&self, subject: &AccessSubject<'_>, method: &str) -> bool {
        match &self.host_access {
            Some(ha) => !ha.permits_method(subject, method),
            None => self.denied,
        }
    }

    pub(crate) fn matches(
        &self,
        rel_path: &str,
        request_path: &str,
        basename: &str,
        method: &str,
    ) -> bool {
        if self
            .host_access
            .as_ref()
            .is_some_and(|ha| !ha.applies_to(method))
        {
            return false;
        }
        // Fail CLOSED toward this rule's polarity on a regex match-time error (issue A6): for a
        // deny rule an un-evaluable matcher counts as matched (deny applies); for an allow rule
        // it counts as not matched (grant withheld).
        self.matchers.iter().all(|m| {
            m.matches_method(method).unwrap_or_else(|| {
                let path = match m {
                    AccessMatcher::IfUri { .. } | AccessMatcher::IfUriExpr(_) => request_path,
                    _ => rel_path,
                };
                m.matches(path, basename, self.denied)
            })
        })
    }

    /// Apache's per-directory merge order: directory-level directives (including
    /// `<Limit>`) first, then `<Files*>` sections, then `<If>` sections. A later
    /// phase overrides an earlier one regardless of source position.
    /// Scoped by an httpjet `<Directory*>`/`<DirectoryMatch>` path matcher.
    pub(crate) fn is_directory_scoped(&self) -> bool {
        self.matchers
            .iter()
            .any(|m| matches!(m, AccessMatcher::Path(_)))
    }

    /// Whether matching this rule runs a regex (anything beyond a `<Limit>` method list).
    pub(crate) fn has_path_matcher(&self) -> bool {
        self.matchers
            .iter()
            .any(|m| !matches!(m, AccessMatcher::Method { .. }))
    }

    pub(crate) fn merge_phase(&self) -> u8 {
        merge_phase(&self.matchers)
    }
}

/// [`merge_phase`] for a directive's enclosing-scope conjunction.
pub(crate) fn scope_merge_phase(scopes: &[Scope]) -> u8 {
    scopes
        .iter()
        .map(|s| match s.kind {
            ScopeKind::Files | ScopeKind::FilesMatch => 1,
            ScopeKind::If => 2,
            ScopeKind::Directory | ScopeKind::DirectoryMatch => 0,
        })
        .max()
        .unwrap_or(0)
}

pub(crate) fn merge_phase(matchers: &[AccessMatcher]) -> u8 {
    matchers
        .iter()
        .map(|m| match m {
            AccessMatcher::Basename(_) => 1,
            AccessMatcher::IfUri { .. } | AccessMatcher::IfUriExpr(_) => 2,
            AccessMatcher::Path(_) | AccessMatcher::Method { .. } => 0,
        })
        .max()
        .unwrap_or(0)
}

/// Shell-wildcard match (`*`, `?`) of `IndexIgnore`, byte-wise.
fn index_ignore_match(pattern: &[u8], name: &[u8]) -> bool {
    let (mut p, mut n) = (0, 0);
    let (mut star, mut mark) = (None, 0);
    while n < name.len() {
        if p < pattern.len() && pattern[p] == b'*' {
            star = Some(p);
            mark = n;
            p += 1;
        } else if p < pattern.len() && (pattern[p] == b'?' || pattern[p] == name[n]) {
            p += 1;
            n += 1;
        } else if let Some(s) = star {
            p = s + 1;
            mark += 1;
            n = mark;
        } else {
            return false;
        }
    }
    pattern[p..].iter().all(|&b| b == b'*')
}

impl Htaccess {
    /// Whether a top-level `IndexIgnore` pattern of this file names `name`.
    pub fn index_ignores(&self, name: &str) -> bool {
        self.index_ignore
            .iter()
            .any(|pattern| index_ignore_match(pattern.as_bytes(), name.as_bytes()))
    }
}

/// A parsed `.htaccess`: the rewrite engine plus recognized side directives.
#[derive(Debug, Default)]
pub struct Htaccess {
    /// The rewrite rules (RewriteEngine/Base/Cond/Rule), including those inside
    /// recognized vendor blocks.
    pub rules: RuleSet,
    /// `Header` ops in source order (each carries its enclosing scope).
    pub(crate) headers: Vec<HeaderDirective>,
    /// Late request mutations in source order.
    pub(crate) request_headers: Vec<HeaderDirective>,
    /// `ErrorDocument code target` classified into path / inline / external.
    /// Queried via [`Htaccess::error_document`].
    pub(crate) error_docs: BTreeMap<u16, crate::directives::ErrorDoc>,
    /// Top-level `Options` in this file: `Some(false)` when it withdraws symlink
    /// following (`-FollowSymLinks`, a replacing list without `FollowSymLinks`, or
    /// `SymLinksIfOwnerMatch`, whose owner test is not made and so is treated as the
    /// stricter rule), `Some(true)` when it names it. A withdrawal anywhere in a
    /// chain stands: nothing deeper re-grants it.
    pub follow_symlinks: Option<bool>,
    /// Top-level `Options` directory-indexing setting: `Some(false)` when
    /// `-Indexes` (or a replacing list without `Indexes`) forbids directory
    /// listings, `Some(true)` when `+Indexes`/`Indexes` permits them.
    pub indexes: Option<bool>,
    /// Top-level `IndexIgnore` patterns (shell wildcards): names a directory
    /// listing leaves out.
    pub index_ignore: Vec<String>,
    /// mod_alias `Redirect` / `RedirectMatch` directives that send the client to a
    /// URL, in source order. See [`Htaccess::alias_redirect`].
    pub(crate) alias_redirects: Vec<AliasRedirect>,
    /// All access decisions in source order, each scoped by the conjunction of
    /// its enclosing blocks (Files/Directory/If). This is the authoritative
    /// model consulted by [`Htaccess::access_decision`] / [`Htaccess::is_forbidden`]:
    /// it captures top-level `Deny from all` (#4), `<If>`-nested `Require`
    /// (#5), and fail-closed unrecognized `Require` predicates (#2).
    pub access_rules: Vec<AccessRule>,
    /// Ordered, scoped auth configuration. Resolve across the full inherited
    /// chain with [`resolve_auth`] before credential verification.
    pub auth: Option<AuthPolicy>,
    /// `SetEnvIf`/`SetEnvIfNoCase`/`BrowserMatch`/`BrowserMatchNoCase`.
    pub set_env_if: Vec<SetEnvIf>,
    /// True iff some `set_env_if` entry carries an enclosing scope, so the
    /// caller must supply [`ReqAttrs::scope_path`](crate::ReqAttrs::scope_path).
    pub has_scoped_set_env: bool,
    /// Some `set_env_if` attribute reads the client/server address or the host,
    /// so the caller must format them for [`ReqAttrs`](crate::ReqAttrs).
    pub(crate) set_env_if_reads_conn: bool,
    /// Some `set_env_if` attribute reads `Query_String`, so route memoization
    /// cannot treat this `.htaccess` as query-agnostic.
    pub set_env_if_reads_query: bool,
    /// Some directive or rewrite rule may set or unset `HTTP_ACCEPT_ENCODING` or
    /// `QUERY_STRING`, which a route memo takes from each request it answers.
    pub sets_per_request_env: bool,
    /// Precomputed sorted, deduplicated header-vary metadata for the page cache
    /// (`memo.vary_headers` + `rules.header_reads` + `rules.cache_key_vars`),
    /// avoiding per-miss `BTreeSet` + `Vec` allocations on single-file chains.
    pub header_vary: PrecomputedHeaderVary,
    /// Some `Allow from`/`Deny from` operand is `env=NAME`, so this file's access
    /// verdict depends on the request env.
    pub(crate) access_reads_env: bool,
    /// `eval_cookie_env(None)`: a pure function of the parsed rules, computed
    /// once (`None` = not computed, evaluate live).
    pub(crate) cookie_env_absent: Option<Result<Vec<(String, String)>, &'static str>>,
    /// True iff every `SetEnvIf` reading `Cookie` is unscoped and no subsequent
    /// non-`Cookie` `SetEnvIf` in this file assigns or reads any variable assigned
    /// by an earlier `Cookie` `SetEnvIf` — so evaluating non-`Cookie` `SetEnvIf`s
    /// once and overlaying `cookie_env(cookie)` per request is byte-identical.
    pub(crate) cookie_env_pure_suffix: bool,
    /// `CacheLookup [public|private] on|off` — `Some(true/false)` if present in
    /// this directory's file (last one wins). Drives the origin page cache.
    pub(crate) cache_lookup: Option<bool>,
    /// `CacheEnable [public|private] [path]` path prefixes seen here.
    pub(crate) cache_enable: Vec<String>,
    /// `CacheDisable [public|private] [path]` path prefixes (empty = dir-wide).
    pub(crate) cache_disable: Vec<String>,
    /// `CacheKeyModify -qs:NAME[*]` operations (source order).
    pub cache_key_modifiers: Vec<CacheKeyModifier>,
    /// `php_value`/`php_admin_value`/`php_flag`/`php_admin_flag` directives in
    /// source order. Resolved across the chain by [`php_directives`](super::php::php_directives)
    /// and passed to lsphp via the LSAPI special-env section.
    pub(crate) php_directives: Vec<PhpDirective>,
    /// `DirectoryIndex` names in source order for this directory. Empty means no
    /// override unless [`Self::directory_index_disabled`] is set; consult
    /// [`Htaccess::directory_index_override`].
    pub directory_index: Vec<String>,
    /// `DirectoryIndex disabled`: this directory searches no index at all, and
    /// the parent/vhost list must not be used as a fallback.
    pub directory_index_disabled: bool,
    /// `SetHandler`/`ForceType`/`AddHandler`/`AddType`/`RemoveHandler`/`RemoveType`
    /// in source order (each carries its scope). Folded across the chain by
    /// [`php_handler_forced`](super::php::php_handler_forced).
    pub(crate) handler_ops: Vec<HandlerOp>,
    /// `SetEnv`/`UnsetEnv` in source order; applied before `SetEnvIf`.
    pub(crate) set_env: Vec<EnvDirective>,
    /// `AddDefaultCharset` in source order (each carries its scope).
    pub(crate) default_charset: Vec<CharsetDirective>,
    /// Parsed `ExpiresActive`/`ExpiresDefault`/`ExpiresByType` operations in
    /// source order. Values are compiled once when this file is loaded.
    pub(crate) expires: Vec<ExpiresDirective>,
    /// True iff some `handler_ops` entry names a non-PHP MIME type, so a static
    /// response may need its `Content-Type` overridden.
    pub has_type_override: bool,
    pub(crate) file_etags: Vec<FileEtagDirective>,
    pub(crate) deflate_filters: Vec<DeflateDirective>,
    pub(crate) h2_early_hints: Vec<(Vec<Scope>, bool)>,
    /// True iff any `H2EarlyHints off` directive is present in this file.
    /// An all-`on` chain can skip scope matching because suppression is impossible.
    pub(crate) has_h2_early_hints_off: bool,
    /// True iff `headers` is non-empty. Lets [`apply_response_headers`] skip the
    /// per-request `response_headers` call (and its `Vec` alloc) for chain
    /// entries (subdirectory `.htaccess` files) that carry no `Header` ops.
    pub has_resp_op: bool,
    /// Minimum and maximum `merge_phase` among `headers` (0 = directory-wide only).
    pub(crate) min_resp_header_phase: u8,
    pub(crate) max_resp_header_phase: u8,
    /// True iff `headers` have non-decreasing `merge_phase` in source order.
    pub(crate) resp_headers_monotonic: bool,
    pub(crate) has_echo: bool,
    pub(crate) has_note: bool,
    pub(crate) has_dynamic_header_values: bool,
    pub(crate) has_header_guard_reads: bool,
    pub(crate) has_value_header_reads: bool,
    pub(crate) has_request_header_templates: bool,
    /// True iff some `handler_ops` entry can select PHP. The hot-path gate that
    /// keeps suffix routing byte-identical (and free of any scope-regex cost) for
    /// the overwhelmingly common case of no handler-override directive in the chain.
    pub has_handler_override: bool,
    /// Load-time index over `access_rules` (keyed by `<Files*>` basename/ext) so a
    /// request evaluates only the rules that could match, not all of them. Built
    /// at the tail of [`Htaccess::parse`]; rebuilt on every reparse so it is never
    /// stale vs the rules it indexes. A pure superset filter — see [`ScopeIndex`].
    pub access_index: ScopeIndex,
    /// Load-time index over `headers`, same contract as `access_index`.
    pub header_index: ScopeIndex,
    /// Parse-time `fast_memo` replay eligibility (see [`MemoClass`]).
    pub memo: MemoClass,
    /// Which `access_rules` match a request, memoized for this parse (see [`access_memo`]).
    pub(crate) access_memo: access_memo::AccessMatchMemo,
    /// Some access rule has a path, basename or `<If>` matcher, so matching is worth
    /// [`Self::access_memo`]; otherwise the scan is cheaper than the memo probe.
    pub(crate) access_memo_useful: bool,
    /// Which `headers` directives match a response by path, basename and status class
    /// (index 0: an error status, 1: a success), memoized for this parse like
    /// [`Self::access_memo`]. Env guards and `%{VAR}` interpolation are still evaluated per
    /// response over the memoized subset, so a hit gives exactly what a scan would.
    pub(crate) header_memo: [access_memo::AccessMatchMemo; 2],
    /// Some header directive has a scope or `expr=` matcher, so the memo pays off.
    pub(crate) header_memo_useful: bool,
    /// Ascending source indices of `headers` carrying an `expr=` matcher. Evaluated
    /// against `request_path` and merge-joined with the URL-independent `header_memo`
    /// so high-cardinality request URLs never poison non-`expr` header memo hits.
    pub(crate) expr_header_indices: Box<[u16]>,
    /// Some header directive has an `expr=` matcher, the only one that reads the requested
    /// URL. Without one the pages of a front controller share a single memo entry.
    pub(crate) header_memo_by_url: bool,
}

/// Precomputed sorted header-vary inputs for a single `.htaccess` file.
#[derive(Debug, Clone, Default)]
pub struct PrecomputedHeaderVary {
    /// Sorted, deduplicated lowercase request header names excluding `"user-agent"`.
    pub names: Box<[Box<str>]>,
    /// True iff any `SetEnvIf` directive in this file reads `User-Agent`.
    pub setenv_reads_user_agent: bool,
    /// True iff any `RewriteCond`/`RewriteRule` in this file reads `Cookie`.
    pub rewrite_reads_cookie: bool,
    /// True iff `"cookie"` appears in `names`.
    pub has_cookie: bool,
}

#[derive(Debug, Clone)]
pub(crate) struct FileEtagDirective {
    pub(crate) replace: Option<u32>,
    pub(crate) add: u32,
    pub(crate) remove: u32,
    pub(crate) scopes: Vec<Scope>,
}

#[derive(Debug, Clone)]
pub(crate) struct DeflateDirective {
    pub(crate) scope_line: usize,
    pub(crate) scopes: Vec<Scope>,
    pub(crate) types: Vec<String>,
}

impl Htaccess {
    pub fn has_h2_early_hints(&self) -> bool {
        !self.h2_early_hints.is_empty()
    }

    pub fn has_h2_early_hints_off(&self) -> bool {
        self.has_h2_early_hints_off
    }

    pub fn suppress_h2_early_hints<'a>(
        chain: impl IntoIterator<Item = &'a Self>,
        rel: &str,
        uri: &str,
        basename: &str,
    ) -> bool {
        chain
            .into_iter()
            .flat_map(|file| &file.h2_early_hints)
            .filter(|(scopes, _)| crate::directives::scopes_match(scopes, rel, uri, basename))
            .max_by_key(|(scopes, _)| scope_merge_phase(scopes))
            .is_some_and(|(_, enabled)| !enabled)
    }

    pub fn has_deflate_filters(&self) -> bool {
        !self.deflate_filters.is_empty()
    }

    /// Rules in the same scope add media types. A later, more specific scope
    /// with its own matching directives replaces the inherited rules.
    pub fn deflate_filter_matches<'a>(
        chain: impl IntoIterator<Item = &'a Self>,
        rel: &str,
        uri: &str,
        basename: &str,
        content_type: &str,
    ) -> bool {
        let content_type = content_type.split(';').next().unwrap_or("").trim();
        let Some((kind, subtype)) = content_type.split_once('/') else {
            return false;
        };
        if kind.is_empty() || subtype.is_empty() {
            return false;
        }
        let mut best = None;
        let mut matched = false;
        for (depth, ht) in chain.into_iter().enumerate() {
            for rule in &ht.deflate_filters {
                let precedence = (scope_merge_phase(&rule.scopes), depth, rule.scope_line);
                if best.is_some_and(|best| precedence < best)
                    || !crate::directives::scopes_match(&rule.scopes, rel, uri, basename)
                {
                    continue;
                }
                if best != Some(precedence) {
                    best = Some(precedence);
                    matched = false;
                }
                matched |= rule.types.iter().any(|ty| {
                    ty == "*/*"
                        || ty.eq_ignore_ascii_case(content_type)
                        || ty
                            .strip_suffix("/*")
                            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(kind))
                });
            }
        }
        matched
    }

    pub fn has_file_etag(&self) -> bool {
        !self.file_etags.is_empty()
    }

    /// Apply directory, file, and conditional scopes in Apache merge order.
    pub fn static_etag_mask<'a>(
        chain: impl IntoIterator<Item = &'a Self>,
        rel: &str,
        uri: &str,
        basename: &str,
        inherited: u32,
    ) -> u32 {
        let mut ops: Vec<_> = chain
            .into_iter()
            .flat_map(|file| &file.file_etags)
            .filter(|op| crate::directives::scopes_match(&op.scopes, rel, uri, basename))
            .collect();
        ops.sort_by_key(|op| scope_merge_phase(&op.scopes));
        ops.into_iter().fold(inherited, |mask, op| {
            (op.replace.unwrap_or(mask) | op.add) & !op.remove
        })
    }
}

/// Resolve `.htaccess` expiry policy across a root-to-leaf chain for one
/// response. No declaration leaves the server/vhost XML policy in force, while
/// an explicit `Off` suppresses it. A matching MIME rule always outranks
/// `ExpiresDefault`, regardless of their textual order.
pub fn expires_decision<'a, I>(
    chain: I,
    rel_path: &str,
    request_path: &str,
    basename: &str,
    content_type: &str,
) -> ExpiresDecision
where
    I: IntoIterator<Item = &'a Htaccess>,
{
    let mut active = None;
    let mut default = None;
    let mut by_type = None;

    for htaccess in chain {
        for directive in &htaccess.expires {
            let mut applies = true;
            for scope in &directive.scopes {
                match scope.matches(rel_path, request_path, basename) {
                    Ok(true) => {}
                    Ok(false) => {
                        applies = false;
                        break;
                    }
                    Err(()) => return ExpiresDecision::Off,
                }
            }
            if !applies {
                continue;
            }
            match &directive.kind {
                ExpiresDirectiveKind::Active(enabled) => active = Some(*enabled),
                ExpiresDirectiveKind::Default(rule) => default = Some(*rule),
                ExpiresDirectiveKind::ByType { glob, rule } if glob.matches(content_type) => {
                    by_type = Some(*rule)
                }
                ExpiresDirectiveKind::ByType { .. } => {}
                ExpiresDirectiveKind::Unsafe => return ExpiresDecision::Off,
            }
        }
    }

    match active {
        Some(false) => ExpiresDecision::Off,
        Some(true) => by_type
            .map(|rule| ExpiresDecision::Rule {
                rule,
                kind: ExpiresRuleKind::ByType,
                inherit_active: false,
            })
            .or_else(|| {
                default.map(|rule| ExpiresDecision::Rule {
                    rule,
                    kind: ExpiresRuleKind::Default,
                    inherit_active: false,
                })
            })
            .unwrap_or(ExpiresDecision::On),
        None => by_type
            .map(|rule| ExpiresDecision::Rule {
                rule,
                kind: ExpiresRuleKind::ByType,
                inherit_active: true,
            })
            .or_else(|| {
                default.map(|rule| ExpiresDecision::Rule {
                    rule,
                    kind: ExpiresRuleKind::Default,
                    inherit_active: true,
                })
            })
            .unwrap_or(ExpiresDecision::Inherit),
    }
}

impl Htaccess {
    /// Whether this file carries any `AddDefaultCharset`.
    pub fn has_default_charset(&self) -> bool {
        !self.default_charset.is_empty()
    }

    /// Whether this file carries any `SetEnv`/`UnsetEnv`.
    pub fn has_set_env(&self) -> bool {
        !self.set_env.is_empty()
    }

    /// Whether some `Allow from`/`Deny from env=…` operand reads the request env.
    pub fn access_reads_env(&self) -> bool {
        self.access_reads_env
    }

    /// This directory's `DirectoryIndex` override: `None` when the file sets none
    /// (inherit from the parent directory or vhost), `Some(&[])` for
    /// `DirectoryIndex disabled` (search nothing, inherit nothing).
    pub fn directory_index_override(&self) -> Option<&[String]> {
        (self.directory_index_disabled || !self.directory_index.is_empty())
            .then_some(self.directory_index.as_slice())
    }

    /// (#857) Whether a response built under this file is a function of the
    /// origin page-cache key plus its header vary. Access rules on client
    /// address (`Allow from`/`Require ip`, `Deny from env=`) do not count: they
    /// are judged per request before any cache hit is served.
    pub fn page_cache_keyed(&self) -> bool {
        self.memo.page_cache_unkeyed.is_none() && self.rules.page_cache_keyed()
    }

    /// The first unkeyed read behind a false [`Self::page_cache_keyed`], for
    /// `httpjet check`.
    pub fn page_cache_unkeyed_reason(&self) -> Option<String> {
        if let Some((line, reason)) = self.memo.page_cache_unkeyed {
            return Some(format!("{reason} at line {line}"));
        }
        if self.rules.page_cache_keyed() {
            return None;
        }
        self.rules
            .page_cache_unkeyed
            .as_deref()
            .map(|var| format!("rewrite reads %{{{var}}}"))
    }
}
