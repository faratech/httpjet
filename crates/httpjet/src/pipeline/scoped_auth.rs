//! One auth boundary shared by requested, rewritten, and filesystem resources.

use super::login_check::{self, Refusal};
use super::*;
use hj_core::HandlerError;
use hj_rewrite::AuthRealm;

/// Roots beyond the docroot where an `AuthUserFile` may live (`--auth-user-file-roots`),
/// set once at startup.
static EXTRA_AUTH_USER_FILE_ROOTS: std::sync::OnceLock<Vec<std::path::PathBuf>> =
    std::sync::OnceLock::new();

pub(crate) fn set_auth_user_file_roots(roots: Vec<std::path::PathBuf>) {
    let _ = EXTRA_AUTH_USER_FILE_ROOTS.set(roots);
}

fn auth_user_file_roots() -> Vec<std::path::PathBuf> {
    EXTRA_AUTH_USER_FILE_ROOTS
        .get()
        .cloned()
        .unwrap_or_default()
}

/// The accounts of an `AuthUserFile`.
#[derive(Debug, Clone)]
struct UserFile {
    path: std::path::PathBuf,
    doc_root: std::path::PathBuf,
}

impl UserFile {
    fn open(&self) -> Result<std::fs::File, hj_rewrite::auth::AuthFileError> {
        hj_rewrite::auth::open_user_file(&self.path, &self.doc_root, &auth_user_file_roots())
    }
}

impl login_check::Accounts for UserFile {
    fn check(
        &self,
        user: &str,
        password: &str,
    ) -> Result<Option<String>, hj_rewrite::auth::AuthFileError> {
        hj_rewrite::auth::verify_credentials(&self.path, self.open()?, user, password)
    }

    fn has(&self, user: &str, hash: &str) -> bool {
        self.open()
            .is_ok_and(|file| hj_rewrite::auth::user_has_hash(&self.path, file, user, hash))
    }
}

pub(super) fn auth_busy() -> Response {
    let mut response = error_page(StatusCode::SERVICE_UNAVAILABLE);
    response.headers_mut().insert(
        http::header::RETRY_AFTER,
        http::HeaderValue::from_static("1"),
    );
    response
}

pub(super) async fn enforce_chain(
    state: &ServerState,
    ctx: &mut ReqCtx,
    headers: &http::HeaderMap,
    chain: &[Arc<Htaccess>],
    path: &str,
    request_path: &str,
    authenticated: &mut Vec<AuthRealm>,
) -> Result<(), Response> {
    enforce_chain_iter(
        state,
        ctx,
        headers,
        chain.iter().map(AsRef::as_ref),
        path,
        request_path,
        authenticated,
    )
    .await
}

pub(super) async fn enforce_chain_iter<'a, I>(
    state: &ServerState,
    ctx: &mut ReqCtx,
    headers: &http::HeaderMap,
    chain: I,
    path: &str,
    request_path: &str,
    authenticated: &mut Vec<AuthRealm>,
) -> Result<(), Response>
where
    I: Clone + Iterator<Item = &'a Htaccess>,
{
    if !chain.clone().any(Htaccess::has_auth) {
        return Ok(());
    }
    let root = &ctx.vhost.doc_root;
    let lexical = root.join(path.trim_start_matches('/'));
    let canonical = checked(ctx, root, root.canonicalize())?
        .map(|root| root.join(path.trim_start_matches('/')));
    let names = [
        Some(lexical.to_string_lossy()),
        canonical.as_ref().map(|path| path.to_string_lossy()),
    ];
    let filesystem_paths: Vec<&str> = names.iter().filter_map(|name| name.as_deref()).collect();
    let realm = match hj_rewrite::resolve_auth_for_request_paths(
        chain,
        path,
        request_path,
        &filesystem_paths,
    ) {
        Ok(None) => return Ok(()),
        Ok(Some(realm)) => realm,
        Err(_) => return Err(error_page(StatusCode::FORBIDDEN)),
    };
    if authenticated.contains(&realm) {
        return Ok(());
    }
    // lsphp keeps the LAST Authorization (PHP_AUTH_USER) while this check reads
    // one value: a repeated header could verify one user and hand PHP another (#864).
    let mut authorizations = headers.get_all(http::header::AUTHORIZATION).iter();
    let first = authorizations.next();
    if authorizations.next().is_some() {
        return Err(error_page(StatusCode::BAD_REQUEST));
    }
    let credentials = first
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split_once(' '))
        .filter(|(scheme, _)| scheme.eq_ignore_ascii_case("basic"))
        .and_then(|(_, value)| hj_rewrite::auth::decode_basic_credentials(value));
    if let Some((user, password)) = credentials {
        // Every named user pays the same hash and `Require user` applies after it,
        // so the response time does not reveal whom the realm admits.
        let member = realm.user_satisfies(&user);
        let accounts = UserFile {
            path: realm.user_file.clone(),
            doc_root: ctx.vhost.doc_root.clone(),
        };
        let valid = login_check::check(state, ctx, accounts, &user, &password, member)
            .await
            .map_err(|refusal| match refusal {
                Refusal::TooMany | Refusal::Busy => auth_busy(),
                Refusal::Broken => error_page(StatusCode::INTERNAL_SERVER_ERROR),
            })?;
        if valid {
            ctx.set_env(hj_lsapi::cgi::AUTH_USER_ENV, user);
            authenticated.push(realm);
            return Ok(());
        }
    }
    let mut response = error_page(StatusCode::UNAUTHORIZED);
    if let Ok(value) = http::HeaderValue::from_str(&realm.challenge()) {
        response
            .headers_mut()
            .insert(http::header::WWW_AUTHENTICATE, value);
    }
    Err(response)
}

async fn enforce_resource(
    state: &ServerState,
    ctx: &mut ReqCtx,
    request: ResourceRequest<'_>,
    path: &str,
    request_path: &str,
    authenticated: &mut Vec<AuthRealm>,
) -> Result<(), Response> {
    let root = ctx.vhost.doc_root.clone();
    enforce_resource_under(
        state,
        ctx,
        request,
        &root,
        path,
        request_path,
        authenticated,
    )
    .await
}

/// [`enforce_resource`] for a resource at `path` beneath `root`, whose access files
/// are read from `root` down.
async fn enforce_resource_under(
    state: &ServerState,
    ctx: &mut ReqCtx,
    request: ResourceRequest<'_>,
    root: &Path,
    path: &str,
    request_path: &str,
    authenticated: &mut Vec<AuthRealm>,
) -> Result<(), Response> {
    if !ctx
        .vhost
        .overrides_enabled(ctx.vhost.rewrite.auto_load_htaccess)
    {
        return Ok(());
    }
    let chain: Vec<_> = state
        .rewrite_cache
        .load_chain_with_dirs(root, path, ctx.vhost.access_file_name_or_default())
        .into_iter()
        .map(|(_, ht)| ht)
        .collect();
    // Preserve the loader's deny-all sentinel when malformed auth could not
    // produce an AuthPolicy, as well as the resource's ordinary host ACLs.
    let denied = match chain_access_ctx(state, ctx, &chain, request, path) {
        // Beneath the docroot the file's path is its URL; beneath a context's own
        // root it is not, and URL-based rules there read the request.
        Ok(access_ctx) if root == ctx.vhost.doc_root => {
            access_denied(&chain, path, request.method, &access_ctx)
        }
        Ok(access_ctx) => super::htaccess_apply::access_denied_at(
            chain.iter().map(AsRef::as_ref),
            path,
            request_path,
            request.method,
            &access_ctx,
        ),
        Err(error) => {
            let status = error.status();
            tracing::error!(request_id = %ctx.request_id, status = status.as_u16(), cause = %error, "target SetEnvIf evaluation failed closed");
            return Err(error_page(status));
        }
    };
    if denied {
        return Err(error_page(StatusCode::FORBIDDEN));
    }
    enforce_chain(
        state,
        ctx,
        request.login,
        &chain,
        path,
        request_path,
        authenticated,
    )
    .await
}

/// The last resource [`enforce_mapped_resources`] passed, with the realm count it
/// left. Enforcement mutates `ctx` only when it authenticates a new realm, which
/// also grows `authenticated`, so an equal count means a repeat of that resource
/// would see identical inputs and pass again.
#[derive(Default)]
struct LastEnforced(Option<(String, usize)>);

impl LastEnforced {
    async fn resource(
        &mut self,
        state: &ServerState,
        ctx: &mut ReqCtx,
        request: ResourceRequest<'_>,
        path: &str,
        request_path: &str,
        authenticated: &mut Vec<AuthRealm>,
    ) -> Result<(), Response> {
        if self
            .0
            .as_ref()
            .is_some_and(|(last, realms)| last == path && *realms == authenticated.len())
        {
            return Ok(());
        }
        let realms = authenticated.len();
        enforce_resource(state, ctx, request, path, request_path, authenticated).await?;
        self.0 = (authenticated.len() == realms).then(|| (path.to_owned(), realms));
        Ok(())
    }

    async fn target(
        &mut self,
        state: &ServerState,
        ctx: &mut ReqCtx,
        request: ResourceRequest<'_>,
        target: &Path,
        request_path: &str,
        authenticated: &mut Vec<AuthRealm>,
    ) -> Result<(), Response> {
        if let Some(relative) = relative_to_doc_root(ctx, target)? {
            let path = format!("/{}", relative.to_string_lossy());
            self.resource(state, ctx, request, &path, request_path, authenticated)
                .await?;
        } else if let Some((root, path)) = outside_context_root(ctx, target)? {
            enforce_resource_under(
                state,
                ctx,
                request,
                &root,
                &path,
                request_path,
                authenticated,
            )
            .await?;
        }
        Ok(())
    }
}

/// A static `<context>` can map a URL onto a directory outside the docroot, as an
/// Apache `Alias` does. A file served from there is governed by the access files of
/// that directory tree, which the URL-path chain under the docroot never reads.
/// Returns the context's directory and the target's path beneath it.
fn outside_context_root(
    ctx: &ReqCtx,
    target: &Path,
) -> Result<Option<(PathBuf, String)>, Response> {
    let mut deepest: Option<(PathBuf, String)> = None;
    let locations = ctx
        .vhost
        .contexts
        .iter()
        .filter(|context| context.kind == hj_config::ContextKind::Static)
        .filter_map(|context| context.location.as_deref());
    for location in locations {
        let Some(relative) = relative_to(ctx, location, target)? else {
            continue;
        };
        let (root, name) = if relative.as_os_str().is_empty() {
            // A context that names one file is governed by that file's directory.
            let (Some(root), Some(name)) = (location.parent(), location.file_name()) else {
                continue;
            };
            (root, Path::new(name))
        } else {
            (location, relative.as_path())
        };
        if deepest
            .as_ref()
            .is_none_or(|(deepest, _)| root.as_os_str().len() >= deepest.as_os_str().len())
        {
            deepest = Some((root.to_path_buf(), format!("/{}", name.to_string_lossy())));
        }
    }
    Ok(deepest)
}

fn relative_to_doc_root(ctx: &ReqCtx, target: &Path) -> Result<Option<PathBuf>, Response> {
    relative_to(ctx, &ctx.vhost.doc_root, target)
}

/// The path of `target` beneath `root`, which may be reached through a symlink.
fn relative_to(ctx: &ReqCtx, root: &Path, target: &Path) -> Result<Option<PathBuf>, Response> {
    if let Ok(relative) = target.strip_prefix(root) {
        return Ok(Some(relative.to_path_buf()));
    }
    let real = checked(ctx, root, root.canonicalize())?;
    Ok(real.and_then(|real| target.strip_prefix(real).ok().map(Path::to_path_buf)))
}

pub(super) async fn enforce_target(
    state: &ServerState,
    ctx: &mut ReqCtx,
    request: ResourceRequest<'_>,
    target: &Path,
    request_path: &str,
    authenticated: &mut Vec<AuthRealm>,
) -> Result<(), Response> {
    LastEnforced::default()
        .target(state, ctx, request, target, request_path, authenticated)
        .await
}

pub(super) async fn enforce_listing_target(
    state: &ServerState,
    ctx: &mut ReqCtx,
    request: ResourceRequest<'_>,
    target: &Path,
    request_path: &str,
    authenticated: &mut Vec<AuthRealm>,
    htaccess_enabled: bool,
) -> Result<(), Response> {
    let relative =
        relative_to_doc_root(ctx, target)?.ok_or_else(|| error_page(StatusCode::FORBIDDEN))?;
    if !htaccess_enabled {
        return Ok(());
    }
    let relative = relative.to_string_lossy();
    let resource = if relative.is_empty() {
        "/".to_owned()
    } else {
        format!("/{relative}/")
    };
    enforce_resource(state, ctx, request, &resource, request_path, authenticated).await
}

pub(super) fn static_candidates(
    state: &ServerState,
    ctx: &ReqCtx,
    path: &str,
    chain: &[Arc<Htaccess>],
) -> Vec<(String, PathBuf)> {
    // Same mapping as the static handler's DocRootOverride (#673).
    let rel = std::path::Path::new(path.trim_start_matches('/'));
    let (root, rel) = match static_location_override(ctx, path) {
        Some((loc, uri)) => (loc, hj_static::context_relative_path(rel, uri)),
        None => (&ctx.vhost.doc_root, rel),
    };
    let lexical = root.join(rel);
    let is_dir = || matches!(state.stat_cache.tests(&lexical), Ok(Some(found)) if found.is_dir);
    if path.ends_with('/') && is_dir() {
        for index in effective_index_files(state, ctx, chain) {
            let candidate = lexical.join(index);
            if hj_static::safe_index_name(index) && state.stat_cache.may_be_file(&candidate) {
                return vec![(format!("{path}{index}"), candidate)];
            }
        }
        Vec::new()
    } else {
        vec![(path.to_owned(), lexical)]
    }
}

fn aliases_possible(ctx: &ReqCtx, path: &str) -> bool {
    ctx.vhost.allow_symbol_link || static_location_override(ctx, path).is_some()
}

/// What the on-core path learned about a request's mapped filesystem targets.
#[derive(Default)]
pub(super) struct TargetPolicy {
    /// Auth-protected or access-denied: bridge so dispatch() renders the outcome.
    pub protected: bool,
    /// Every checked target chain is memo-eligible (its access rules are a pure
    /// function of the memo key), so a finished response may be memoized.
    pub memo_ok: bool,
    pub deadline: Option<std::time::Instant>,
    pub targets: Vec<PathBuf>,
    /// The script the path maps to, when judged, with its opened target, so a
    /// later gate on the same script need not open it again.
    pub script: Option<OpenedScript>,
}

pub(super) struct OpenedScript {
    pub lexical: PathBuf,
    pub target: Option<PathBuf>,
}

/// On-core cache/static serving cannot authenticate. Discover a mapped target's
/// auth policy before either cache branch, then bridge to the shared enforcer.
/// Runs after the existing finished-memo probe (its normal one-second TTL).
pub(super) fn target_has_auth(
    state: &ServerState,
    ctx: &ReqCtx,
    request: ResourceRequest<'_>,
    path: &str,
    chain: &[Arc<Htaccess>],
) -> (bool, Option<std::time::Instant>) {
    // Called on rewritten `cur_path`, whose `<Files>`/`<FilesMatch>` scopes were NOT
    // evaluated by `access_policy(orig_path)`, so never skip `opened_target_policy`.
    let policy = target_policy(state, ctx, request, path, chain, false);
    (policy.protected, policy.deadline)
}

/// [`target_has_auth`] with the memo verdict and the resolved targets. The access
/// part reads `ctx.client_ip` and `ctx.env`, so call it after both are final.
/// `env_settled` says that the caller already judged `path` by the access rules of `chain`,
/// and that no variable those rules could read was set after that. A target that is the file
/// at `path` itself is then not judged again.
pub(super) fn target_policy(
    state: &ServerState,
    ctx: &ReqCtx,
    request: ResourceRequest<'_>,
    path: &str,
    chain: &[Arc<Htaccess>],
    env_settled: bool,
) -> TargetPolicy {
    let mut policy = TargetPolicy {
        memo_ok: true,
        ..TargetPolicy::default()
    };
    if !ctx
        .vhost
        .overrides_enabled(ctx.vhost.rewrite.auto_load_htaccess)
        || !aliases_possible(ctx, path)
    {
        return policy;
    }
    let indexes = effective_index_files(state, ctx, chain);
    let script = match split_script_path(state, ctx, path, indexes, chain) {
        Ok(script) => script,
        Err(_) => {
            policy.protected = true;
            return policy;
        }
    };
    let is_script = script.is_some();
    let candidates = if let Some((script, _, _)) = script {
        vec![(path.to_owned(), script)]
    } else {
        static_candidates(state, ctx, path, chain)
    };
    let req_lexical = env_settled.then(|| {
        ctx.vhost
            .doc_root
            .join(resolved_rel_path(path).trim_start_matches('/'))
    });
    for (_, lexical) in candidates {
        let opened = match opened_target(state, &lexical).map_err(HandlerError::from_open) {
            Ok(target) => Some(target),
            // Its rules are unknown: dispatch() looks again, or says that it cannot.
            Err(HandlerError::Io(_)) => {
                policy.protected = true;
                return policy;
            }
            Err(_) => None,
        };
        let same_as_req = req_lexical
            .as_ref()
            .is_some_and(|rl| opened.as_ref() == Some(rl));
        if is_script {
            policy.script = Some(OpenedScript {
                lexical,
                target: opened.clone(),
            });
        }
        let Some(target) = opened else {
            continue;
        };
        if same_as_req {
            // Target inode is the lexical request file itself, whose `.htaccess`
            // chain was already evaluated by `access_policy`.
            policy.targets.push(target);
            continue;
        }
        let Some(checked) = opened_target_policy(state, ctx, request, path, &target) else {
            continue;
        };
        policy.deadline = Some(
            policy
                .deadline
                .map_or(checked.until, |old| old.min(checked.until)),
        );
        policy.memo_ok &= checked.memo_ok;
        policy.targets.push(target);
        if checked.protected {
            policy.protected = true;
            return policy;
        }
    }
    policy
}

/// The opened inode of an on-core static response, when it is not one of the
/// targets [`target_policy`] already judged (a precompressed sibling the static
/// handler substituted, or a target that changed after the prediction).
/// `None` = nothing new to judge.
pub(super) fn served_target_policy(
    state: &ServerState,
    ctx: &ReqCtx,
    request: ResourceRequest<'_>,
    path: &str,
    predicted: &[PathBuf],
    response: &Response,
) -> Option<ServedTargetPolicy> {
    if !ctx
        .vhost
        .overrides_enabled(ctx.vhost.rewrite.auto_load_htaccess)
    {
        return None;
    }
    let target = served_target(response)?;
    if predicted.contains(&target) {
        return None;
    }
    // Without aliases only the lexical request file was judged (by its own
    // chain); a DirectoryIndex or precompressed sibling still needs its check (#795).
    if !aliases_possible(ctx, path)
        && target
            == ctx
                .vhost
                .doc_root
                .join(resolved_rel_path(path).trim_start_matches('/'))
    {
        return None;
    }
    // A target outside the docroot and outside every static context has no
    // .htaccess chain: dispatch()'s enforce_target skips it the same way.
    let checked = opened_target_policy(state, ctx, request, path, &target)?;
    Some(ServedTargetPolicy {
        protected: checked.protected,
        denied: checked.denied,
        memo_ok: checked.memo_ok,
        until: checked.until,
    })
}

/// The verdict of [`served_target_policy`] on an opened target.
pub(super) struct ServedTargetPolicy {
    /// Auth-gated or denied: on-core serving must not return it.
    pub(super) protected: bool,
    /// Denied whatever the client's credentials (dispatch()'s 403 shape).
    pub(super) denied: bool,
    pub(super) memo_ok: bool,
    /// When the target's chain is next revalidated; a memoized response must
    /// not outlive it.
    pub(super) until: std::time::Instant,
}

struct CheckedTarget {
    protected: bool,
    denied: bool,
    memo_ok: bool,
    until: std::time::Instant,
}

fn opened_target_policy(
    state: &ServerState,
    ctx: &ReqCtx,
    request: ResourceRequest<'_>,
    request_path: &str,
    target: &Path,
) -> Option<CheckedTarget> {
    let found = match relative_to_doc_root(ctx, target) {
        Ok(Some(rel)) => {
            let resource = format!("/{}", rel.to_string_lossy());
            let root = ctx.vhost.doc_root.clone();
            Ok(Some((root, resource.clone(), resource)))
        }
        Ok(None) => outside_context_root(ctx, target)
            .map(|found| found.map(|(root, resource)| (root, resource, request_path.to_owned()))),
        Err(refusal) => Err(refusal),
    };
    let (root, resource, url) = match found {
        Ok(found) => found?,
        // Its rules are unknown: dispatch() looks again, or says that it cannot.
        Err(_) => {
            return Some(CheckedTarget {
                protected: true,
                denied: false,
                memo_ok: false,
                until: std::time::Instant::now(),
            });
        }
    };
    let (entries, until) = state.rewrite_cache.load_chain_with_dirs_and_deadline(
        &root,
        &resource,
        ctx.vhost.access_file_name_or_default(),
    );
    let chain: Vec<_> = entries.into_iter().map(|(_, ht)| ht).collect();
    // A failed env phase bridges: dispatch() renders its 500.
    let (denied, env_failed) = match chain_access_ctx(state, ctx, &chain, request, &resource) {
        Ok(access_ctx) => (
            super::htaccess_apply::access_denied_at(
                chain.iter().map(AsRef::as_ref),
                &resource,
                &url,
                request.method,
                &access_ctx,
            ),
            false,
        ),
        Err(_) => (false, true),
    };
    Some(CheckedTarget {
        protected: denied || env_failed || chain.iter().any(|ht| ht.has_auth()),
        denied,
        memo_ok: chain.iter().all(|ht| ht.memo.eligible),
        until,
    })
}

/// [`target_has_auth`] for a script the caller already opened and resolved, so the
/// on-core path does not open it twice.
pub(super) fn resolved_target_has_auth(
    state: &ServerState,
    ctx: &ReqCtx,
    request: ResourceRequest<'_>,
    path: &str,
    target: &Path,
) -> bool {
    ctx.vhost
        .overrides_enabled(ctx.vhost.rewrite.auto_load_htaccess)
        && aliases_possible(ctx, path)
        // An unaliased target's chain is a prefix of the request chain the caller
        // already auth-checked (a rewrite into a non-ancestor directory bridges
        // first), so only an aliased target needs its own chain load. This keeps the
        // load off every front-controller cache hit (`/threads/..` -> `/index.php`).
        && target != ctx.vhost.doc_root.join(path.trim_start_matches('/'))
        && opened_target_policy(state, ctx, request, path, target).is_some_and(|checked| checked.protected)
}

/// Prefer the opened inode over a lexical target hint for the final backstop.
pub(super) fn served_target(response: &Response) -> Option<PathBuf> {
    // hj-static resolves its target after precompressed selection, from the
    // opened descriptor whenever a symlink was followed: no readlink needed.
    if let Some(resolved) = response.extensions().get::<hj_static::ResolvedTargetPath>()
        && (matches!(response.body(), Body::File(_))
            || response
                .extensions()
                .get::<hj_core::AutoindexCandidate>()
                .is_some())
    {
        return Some(resolved.0.clone());
    }
    if let Body::File(file) = response.body() {
        if let Some(opened) = &file.file {
            use std::os::fd::AsRawFd;
            if let Ok(path) = std::fs::read_link(format!("/proc/self/fd/{}", opened.as_raw_fd())) {
                return Some(path);
            }
        }
    }
    response
        .extensions()
        .get::<hj_static::ResolvedTargetPath>()
        .map(|p| p.0.canonicalize().unwrap_or_else(|_| p.0.clone()))
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn enforce_mapped_resources(
    state: &ServerState,
    ctx: &mut ReqCtx,
    request: ResourceRequest<'_>,
    original: &str,
    path: &str,
    chain: &[Arc<Htaccess>],
    script: Option<&Path>,
    pinned_script: Option<&Path>,
    authenticated: &mut Vec<AuthRealm>,
) -> Result<(), Response> {
    if !ctx
        .vhost
        .overrides_enabled(ctx.vhost.rewrite.auto_load_htaccess)
    {
        return Ok(());
    }
    let mut last = LastEnforced::default();
    if path != original {
        // Always rebuild the target's auth chain: a rewrite to an ancestor must
        // not retain a child file's different credentials or narrower Require.
        last.resource(
            state,
            ctx,
            request,
            &resolved_rel_path(path),
            original,
            authenticated,
        )
        .await?;
    }
    if let Some(script) = script {
        last.target(state, ctx, request, script, original, authenticated)
            .await?;
        if let Some(target) = pinned_script.filter(|target| *target != script) {
            last.target(state, ctx, request, target, original, authenticated)
                .await?;
        }
        return Ok(());
    }
    // Resolve directory-index authorization before a cache hit. The actual
    // static response's pinned target is checked again before it is returned.
    // An auth-free lexical chain says nothing about a symlink target's chain.
    if !chain.iter().any(|ht| ht.has_auth()) && !aliases_possible(ctx, path) {
        return Ok(());
    }
    for (resource, target) in static_candidates(state, ctx, path, chain) {
        last.resource(state, ctx, request, &resource, original, authenticated)
            .await?;
        if let Some(resolved) = checked_target(state, ctx, &target)? {
            last.target(state, ctx, request, &resolved, original, authenticated)
                .await?;
        }
    }
    Ok(())
}
