use super::*;

const ADMIN: &str = "Basic QWRtaW46cGFzc3dvcmQ=";
const VISITOR: &str = "Basic VmlzaXRvcjpwYXNzd29yZA==";

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn symlinked_docroot_directory_aliases_preserve_configuration_merge_order() {
    let root = fixture("auth_root_alias_order", "");
    let link = root.with_extension("link");
    std::os::unix::fs::symlink(&root, &link).unwrap();
    std::fs::create_dir(root.join("private")).unwrap();
    std::fs::write(root.join("private/secret.txt"), b"secret").unwrap();
    std::fs::write(root.join(".htaccess"), format!(
        "AuthType Basic\nAuthUserFile users\n<Directory \"{}/private\">\nRequire user Visitor\n</Directory>\n<Directory \"{}/private\">\nRequire user Admin\n</Directory>\n", link.display(), root.display()
    )).unwrap();
    let state = build_state_htaccess(link.clone());
    assert_eq!(
        status(&state, "/private/secret.txt", Some(ADMIN)).await,
        200
    );
    assert_eq!(
        status(&state, "/private/secret.txt", Some(VISITOR)).await,
        401
    );
    assert_eq!(status(&state, "/private/secret.txt", None).await, 401);
    std::fs::remove_file(link).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn symlinked_docroot_protects_canonical_targets_and_absolute_directory_rules() {
    for tag in ["Files", "Directory", "DirectoryMatch"] {
        let root = fixture("auth_symlink_root", "");
        std::fs::create_dir(root.join("private")).unwrap();
        std::fs::write(root.join("private/secret.txt"), b"secret").unwrap();
        std::fs::write(root.join("public.txt"), b"public").unwrap();
        std::os::unix::fs::symlink(root.join("private/secret.txt"), root.join("alias.txt"))
            .unwrap();
        let link = root.with_extension("link");
        std::os::unix::fs::symlink(&root, &link).unwrap();
        let pattern = match tag {
            "Files" => "secret.txt".to_owned(),
            "Directory" => root.join("private").to_string_lossy().into_owned(),
            _ => format!("^{}/private(?:/|$)", root.display()),
        };
        std::fs::write(root.join(".htaccess"), format!(
            "AuthType Basic\nAuthUserFile users\n<{tag} \"{pattern}\">\nRequire user Admin\n</{tag}>\n"
        )).unwrap();
        let state = build_state_htaccess(link.clone());
        for path in ["/private/secret.txt", "/alias.txt"] {
            assert_eq!(status(&state, path, None).await, 401, "{tag}: {path}");
            assert_eq!(
                status(&state, path, Some(VISITOR)).await,
                401,
                "{tag}: {path}"
            );
            assert_eq!(
                status(&state, path, Some(ADMIN)).await,
                200,
                "{tag}: {path}"
            );
            assert!(fast_serve_req(&state, &request(path, None)).await.is_none());
        }
        assert_eq!(status(&state, "/public.txt", None).await, 200);
        std::fs::remove_file(link).unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn filesystem_absolute_directory_patterns_protect_direct_and_aliased_resources() {
    for tag in ["Directory", "DirectoryMatch"] {
        let root = fixture("auth_absolute_directory", "");
        std::fs::create_dir(root.join("private")).unwrap();
        std::fs::create_dir(root.join("privateish")).unwrap();
        std::fs::write(root.join("private/x.txt"), b"protected").unwrap();
        std::fs::write(root.join("privateish/x.txt"), b"public").unwrap();
        std::os::unix::fs::symlink(root.join("private/x.txt"), root.join("alias.txt")).unwrap();
        let directory = root.join("private");
        let pattern = if tag == "Directory" {
            directory.to_string_lossy().into_owned()
        } else {
            format!("^{}(?:/|$)", directory.display())
        };
        std::fs::write(root.join(".htaccess"), format!(
            "AuthType Basic\nAuthUserFile users\n<{tag} \"{pattern}\">\nRequire user Admin\n</{tag}>\n"
        )).unwrap();
        let state = build_state_htaccess(root);
        for path in ["/private/x.txt", "/alias.txt"] {
            assert_eq!(status(&state, path, None).await, 401, "{tag}: {path}");
            assert_eq!(status(&state, path, Some(VISITOR)).await, 401);
            assert_eq!(status(&state, path, Some(ADMIN)).await, 200);
            assert!(fast_serve_req(&state, &request(path, None)).await.is_none());
        }
        assert_eq!(status(&state, "/privateish/x.txt", None).await, 200);
    }
}

fn fixture(tag: &str, config: &str) -> PathBuf {
    let root = temp_root(tag);
    std::fs::write(root.join(".htaccess"), config).unwrap();
    std::fs::write(
        root.join("users"),
        "Admin:{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g=\nVisitor:{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g=\n",
    )
    .unwrap();
    root
}

fn request(path: &str, credentials: Option<&str>) -> Request {
    let mut req = get(CANON_HOST, path, None);
    if let Some(value) = credentials {
        req.headers_mut()
            .insert(header::AUTHORIZATION, value.parse().unwrap());
    }
    req
}

async fn status(state: &Arc<ServerState>, path: &str, credentials: Option<&str>) -> u16 {
    run(state, request(path, credentials))
        .await
        .status()
        .as_u16()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sibling_valid_user_never_authorizes_the_admin_file() {
    let root = fixture(
        "auth_siblings",
        r#"
AuthType Basic
AuthUserFile users
<Files public.txt>
 Require valid-user
</Files>
<Files admin.txt>
 Require user Admin
</Files>
"#,
    );
    for path in ["public.txt", "admin.txt", "open.txt"] {
        std::fs::write(root.join(path), path).unwrap();
    }
    let state = build_state_htaccess(root);
    assert_eq!(status(&state, "/open.txt", None).await, 200);
    assert_eq!(status(&state, "/public.txt", Some(VISITOR)).await, 200);
    assert_eq!(status(&state, "/admin.txt", Some(VISITOR)).await, 401);
    assert_eq!(status(&state, "/%61dmin.txt", Some(VISITOR)).await, 401);
    assert_eq!(status(&state, "/admin.txt", Some(ADMIN)).await, 200);
    assert_eq!(status(&state, "/admin.txt", None).await, 401);
    assert!(
        fast_serve_req(&state, &request("/admin.txt", None))
            .await
            .is_none()
    );
}

// #913: the access log's `%u` carries the VERIFIED Basic-auth user; a rejected
// or absent credential logs `-`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn access_log_records_the_verified_auth_user() {
    let root = fixture(
        "auth_log_user",
        "AuthType Basic\nAuthUserFile users\nRequire user Admin",
    );
    std::fs::write(root.join("secret-913.txt"), "s").unwrap();
    let state = build_state_htaccess(root);
    assert_eq!(status(&state, "/secret-913.txt?ok", Some(ADMIN)).await, 200);
    assert_eq!(
        status(&state, "/secret-913.txt?denied", Some(VISITOR)).await,
        401
    );
    let ok = super::unified_access_line(&state, "/secret-913.txt?ok").await;
    assert!(ok.contains("\"Admin\""), "{ok}");
    let denied = super::unified_access_line(&state, "/secret-913.txt?denied").await;
    assert!(!denied.contains("Visitor"), "{denied}");
    if !denied.starts_with('{') {
        assert!(denied.contains(" - - ["), "{denied}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn child_require_inherits_metadata_but_replaces_parent_valid_user() {
    let root = fixture(
        "auth_inherited",
        "AuthType Basic\nAuthName Parent\nAuthUserFile users\nRequire valid-user",
    );
    std::fs::create_dir(root.join("child")).unwrap();
    std::fs::write(
        root.join("child/.htaccess"),
        "AuthName Child\nRequire user Admin",
    )
    .unwrap();
    std::fs::write(root.join("child/x.txt"), b"private").unwrap();
    std::fs::write(root.join("parent.txt"), b"parent").unwrap();
    let state = build_state_htaccess(root);
    assert_eq!(status(&state, "/parent.txt", Some(VISITOR)).await, 200);
    let rejected = run(&state, request("/child/x.txt", Some(VISITOR))).await;
    assert_eq!(rejected.status(), 401);
    assert_eq!(
        rejected.headers()[header::WWW_AUTHENTICATE],
        "Basic realm=\"Child\""
    );
    assert_eq!(status(&state, "/child/x.txt", Some(ADMIN)).await, 200);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn errordocument_target_requires_its_own_basic_auth() {
    const CUSTOM: &[u8] = b"authenticated custom 404";
    let root = fixture(
        "errordoc_target_auth",
        "ErrorDocument 404 /private/404.html",
    );
    std::fs::create_dir(root.join("private")).unwrap();
    std::fs::write(
        root.join("private/.htaccess"),
        "AuthType Basic\nAuthName PrivateError\nAuthUserFile users\n<If \"%{REQUEST_URI} =~ m#^/private/#\">\nRequire user Admin\n</If>\n",
    )
    .unwrap();
    std::fs::write(root.join("private/404.html"), CUSTOM).unwrap();
    let state = build_state_htaccess(root);

    super::assert_builtin_404_without(run(&state, request("/missing", None)).await, CUSTOM);
    super::assert_builtin_404_without(
        run(&state, request("/missing", Some(VISITOR))).await,
        CUSTOM,
    );

    let allowed = run(&state, request("/missing", Some(ADMIN))).await;
    assert_eq!(allowed.status(), http::StatusCode::NOT_FOUND);
    assert_eq!(body_bytes(allowed.into_body()).as_ref(), CUSTOM);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn metadata_only_matching_sibling_does_not_clear_auth() {
    let root = fixture(
        "auth_metadata_sibling",
        "AuthType Basic\nAuthUserFile users\n<Files secret.txt>\nRequire user Admin\n</Files>\n<Files secret.txt>\nAuthName Second\n</Files>",
    );
    std::fs::write(root.join("secret.txt"), b"secret").unwrap();
    let state = build_state_htaccess(root);
    assert_eq!(status(&state, "/secret.txt", None).await, 401);
    assert_eq!(status(&state, "/secret.txt", Some(VISITOR)).await, 401);
    assert_eq!(status(&state, "/secret.txt", Some(ADMIN)).await, 200);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nested_scopes_and_invalid_auth_are_enforced_through_pipeline() {
    let root = fixture(
        "auth_nested",
        r##"
AuthType Basic
AuthUserFile users
<Directory "/private">
 <If "%{REQUEST_URI} !~ m#^/private/open/#">
  <FilesMatch "\.txt$">
   Require user Admin
  </FilesMatch>
 </If>
</Directory>
"##,
    );
    std::fs::create_dir_all(root.join("private/open")).unwrap();
    std::fs::create_dir(root.join("privateish")).unwrap();
    for path in ["private/x.txt", "private/open/x.txt", "privateish/x.txt"] {
        std::fs::write(root.join(path), b"text").unwrap();
    }
    let state = build_state_htaccess(root);
    assert_eq!(status(&state, "/private/x.txt", Some(VISITOR)).await, 401);
    assert_eq!(status(&state, "/private/open/x.txt", None).await, 200);
    assert_eq!(status(&state, "/privateish/x.txt", None).await, 200);

    for config in [
        "# AuthType Basic\nAuthUserFile users\nRequire valid-user",
        "AuthType Digest\nAuthUserFile users\nRequire valid-user",
        "AuthType Basic\nAuthUserFile users\n<RequireAny>\nRequire valid-user\n</RequireAny>",
        "AuthType Basic\nAuthUserFile users\n<Files x.txt>\nRequire valid-user",
        "AuthType Basic\nAuthUserFile \"users\nRequire valid-user",
    ] {
        let root = fixture("auth_invalid", config);
        std::fs::write(root.join("x.txt"), b"must not serve").unwrap();
        let state = build_state_htaccess(root);
        assert_eq!(status(&state, "/x.txt", Some(ADMIN)).await, 403, "{config}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rewriting_out_of_or_into_a_protected_resource_keeps_both_checks() {
    let root = fixture(
        "auth_rewrites",
        "RewriteEngine On\nRewriteRule ^entry.txt$ private/target.txt [L]\n",
    );
    std::fs::create_dir(root.join("private")).unwrap();
    std::fs::write(root.join("private/.htaccess"), "AuthType Basic\nAuthUserFile users\nRequire user Admin\nRewriteEngine On\nRewriteRule ^source.txt$ /public.txt [L]\n").unwrap();
    std::fs::write(root.join("private/target.txt"), b"private").unwrap();
    std::fs::write(root.join("public.txt"), b"public").unwrap();
    let state = build_state_htaccess(root);
    for path in ["/entry.txt", "/private/source.txt"] {
        assert_eq!(status(&state, path, None).await, 401, "{path}");
        assert_eq!(status(&state, path, Some(VISITOR)).await, 401, "{path}");
        assert_eq!(status(&state, path, Some(ADMIN)).await, 200, "{path}");
    }
    assert_eq!(status(&state, "/public.txt", None).await, 200);
}

/// (#986) A repeated resource check is skipped only while `ctx` is unchanged: once
/// the first check authenticates, its `HJ_AUTH_USER` env is an input of the next
/// identical check, which must still run.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn repeated_resource_check_reruns_after_it_authenticates() {
    let root = fixture(
        "auth_repeat_after_login",
        "AuthType Basic\nAuthUserFile users\n<Files target.php>\nRequire user Admin\n</Files>\nOrder allow,deny\nAllow from all\nDeny from env=HJ_AUTH_USER\nRewriteEngine On\nRewriteRule ^entry.txt$ target.php [L]\n",
    );
    std::fs::write(root.join("target.php"), b"<?php echo 'target';").unwrap();
    let state = build_state_htaccess(root);
    assert_eq!(status(&state, "/entry.txt", None).await, 401);
    assert_eq!(status(&state, "/entry.txt", Some(VISITOR)).await, 401);
    assert_eq!(status(&state, "/entry.txt", Some(ADMIN)).await, 403);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn script_path_info_and_both_directory_indexes_require_the_mapped_files_user() {
    let root = fixture(
        "auth_mapped_files",
        r#"
AuthType Basic
AuthUserFile users
<FilesMatch "^(script\.php|index\.php|index\.html)$">
 Require user Admin
</FilesMatch>
"#,
    );
    std::fs::create_dir(root.join("html")).unwrap();
    std::fs::create_dir(root.join("php")).unwrap();
    std::fs::write(root.join("html/index.html"), b"html index").unwrap();
    std::fs::write(root.join("php/index.php"), b"<?php echo 'private';").unwrap();
    std::fs::write(root.join("php/.htaccess"), "DirectoryIndex index.php").unwrap();
    std::fs::write(root.join("script.php"), b"<?php echo 'private';").unwrap();
    let state = build_state_htaccess(root);
    for path in ["/script.php/tail", "/script.php%2Ftail", "/php/", "/html/"] {
        assert_eq!(status(&state, path, None).await, 401, "{path}");
        assert_eq!(status(&state, path, Some(VISITOR)).await, 401, "{path}");
        assert_eq!(
            status(&state, path, Some(ADMIN)).await,
            if path == "/html/" { 200 } else { 503 },
            "{path}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn path_info_rewrite_cannot_discard_the_original_scripts_file_scope() {
    let root = fixture(
        "auth_original_script",
        "AuthType Basic\nAuthUserFile users\n<Files script.php>\nRequire user Admin\n</Files>\nRewriteEngine On\nRewriteRule ^script.php/.*$ public.txt [L]",
    );
    std::fs::write(root.join("script.php"), b"<?php echo 'private';").unwrap();
    std::fs::write(root.join("public.txt"), b"public").unwrap();
    let state = build_state_htaccess(root);
    assert_eq!(status(&state, "/script.php/tail", None).await, 401);
    assert_eq!(status(&state, "/script.php/tail", Some(VISITOR)).await, 401);
    assert_eq!(status(&state, "/script.php/tail", Some(ADMIN)).await, 200);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn if_uri_and_files_scope_use_original_uri_and_resolved_filename() {
    let root = fixture(
        "auth_if_index",
        r##"
AuthType Basic
AuthUserFile users
<If "%{REQUEST_URI} =~ m#^/html/$#">
 <Files index.html>
  Require user Admin
 </Files>
</If>
<If "%{REQUEST_URI} =~ m#^/script\.php/#">
 <Files script.php>
  Require user Admin
 </Files>
</If>
"##,
    );
    std::fs::create_dir(root.join("html")).unwrap();
    std::fs::write(root.join("html/index.html"), b"index").unwrap();
    std::fs::write(root.join("script.php"), b"<?php echo 'private';").unwrap();
    let state = build_state_htaccess(root);
    for path in ["/html/", "/script.php/tail"] {
        assert_eq!(status(&state, path, None).await, 401);
        assert_eq!(status(&state, path, Some(VISITOR)).await, 401);
        assert_eq!(
            status(&state, path, Some(ADMIN)).await,
            if path == "/html/" { 200 } else { 503 }
        );
    }
    assert_eq!(
        status(&state, "/html/index.html", None).await,
        200,
        "If URI false control"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn public_symlink_into_protected_directory_checks_auth_before_cached_body() {
    let root = fixture("auth_alias", "");
    std::fs::create_dir(root.join("private")).unwrap();
    std::fs::write(
        root.join("private/.htaccess"),
        "AuthType Basic\nAuthUserFile users\nRequire user Admin",
    )
    .unwrap();
    std::fs::write(root.join("private/secret.txt"), b"secret body").unwrap();
    std::os::unix::fs::symlink(root.join("private/secret.txt"), root.join("alias.txt")).unwrap();
    let store = Arc::new(hj_pagecache::PageStore::new(hj_pagecache::StoreConfig {
        max_mem_bytes: 8 * 1024 * 1024,
        standard_cc_vhosts: vec![VHOST.into()],
        ..Default::default()
    }));
    let state = build_state_full(root, vec![], vec![], Some(store.clone()), None);
    seed_public_entry(&state, &store, "/alias.txt", b"stale cached secret").await;
    assert_eq!(
        store.stats().entries,
        1,
        "the bypass test must contain a real cache entry"
    );
    assert!(
        fast_serve_req(&state, &request("/alias.txt", None))
            .await
            .is_none()
    );
    assert_eq!(status(&state, "/alias.txt", None).await, 401);
    assert_eq!(status(&state, "/alias.txt", Some(VISITOR)).await, 401);
    let allowed = run(&state, request("/alias.txt", Some(ADMIN))).await;
    assert_eq!(allowed.status(), 200);
    assert!(is_cache_hit(Some(&allowed)));
    assert_eq!(
        body_bytes(allowed.into_body()),
        b"stale cached secret".as_slice()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn static_context_location_resolves_its_own_auth_chain() {
    let root = fixture("auth_context", "");
    std::fs::create_dir_all(root.join("private")).unwrap();
    std::fs::write(
        root.join("private/.htaccess"),
        "AuthType Basic\nAuthUserFile users\nRequire user Admin",
    )
    .unwrap();
    // `/assets/secret.txt` maps to `<location>/secret.txt` (#673).
    std::fs::write(root.join("private/secret.txt"), b"secret").unwrap();
    let context = Context {
        cache_policy: None,
        bandwidth_limit: 0,
        max_body_override: None,
        timeout_override: None,
        sub_filter: None,
        kind: ContextKind::Static,
        uri: "/assets".into(),
        location: Some(root.join("private")),
        handler: None,
        enabled: true,
        allow_browse: true,
        extra_headers: vec![],
        inherit_extra_headers: true,
        add_default_charset: None,
        charset: None,
    };
    let state = build_state_inner(root, vec![context], vec![], true, None, None, |_| {});
    assert!(
        fast_serve_req(&state, &request("/assets/secret.txt", None))
            .await
            .is_none()
    );
    assert_eq!(status(&state, "/assets/secret.txt", None).await, 401);
    assert_eq!(
        status(&state, "/assets/secret.txt", Some(VISITOR)).await,
        401
    );
    assert_eq!(status(&state, "/assets/secret.txt", Some(ADMIN)).await, 200);
}

/// A rewrite into a protected directory answers that directory's realm before its
/// `Redirect`: an unauthenticated client must not learn the target.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_destination_realm_is_checked_before_its_redirect() {
    let root = fixture("auth_dest_redirect", "");
    std::fs::create_dir(root.join("src")).unwrap();
    std::fs::create_dir(root.join("dst")).unwrap();
    std::fs::write(root.join("dst/x.txt"), b"x").unwrap();
    std::fs::write(
        root.join("src/.htaccess"),
        "RewriteEngine On\nRewriteRule ^(.*)$ /dst/$1 [L]\n",
    )
    .unwrap();
    std::fs::write(
        root.join("dst/.htaccess"),
        "AuthType Basic\nAuthUserFile users\nRequire valid-user\n\
         Redirect 302 /dst/x.txt https://internal.example/secret-location\n",
    )
    .unwrap();
    let state = build_state_htaccess(root);
    for _ in 0..2 {
        let anonymous = run(&state, request("/src/x.txt", None)).await;
        assert_eq!(anonymous.status().as_u16(), 401);
        assert!(anonymous.headers().get("location").is_none());
        let member = run(&state, request("/src/x.txt", Some(ADMIN))).await;
        assert_eq!(member.status().as_u16(), 302);
    }
}

/// A page-cache hit must not answer for a file its `<Files>` realm protects: the
/// realm is enforced before the lookup, whoever primed the entry.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_files_scoped_realm_is_enforced_ahead_of_a_cache_hit() {
    let root = fixture(
        "auth_files_cache",
        "<Files \"secret.txt\">\nAuthType Basic\nAuthUserFile users\nRequire valid-user\n\
         Header set X-LiteSpeed-Cache-Control \"public,max-age=60\"\n</Files>\n",
    );
    std::fs::write(root.join("secret.txt"), b"secret").unwrap();
    let store = Arc::new(hj_pagecache::PageStore::new(Default::default()));
    let state = build_state_inner(root, vec![], vec![], true, Some(store), None, |_| {});
    // An authorised reader primes whatever the cache will take.
    for _ in 0..4 {
        assert_eq!(status(&state, "/secret.txt", Some(ADMIN)).await, 200);
    }
    assert!(
        state.static_cache.entry_count() > 0,
        "the file was cached, so a hit is possible"
    );
    for _ in 0..3 {
        assert_eq!(status(&state, "/secret.txt", None).await, 401);
        if let Some(fast) = fast_serve_req(&state, &request("/secret.txt", None)).await {
            assert_eq!(fast.status().as_u16(), 401);
        }
    }
}

/// A static context onto a directory outside the docroot is governed by the access
/// files of that directory, as an Apache `Alias` target is.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn static_context_outside_the_docroot_applies_its_own_access_files() {
    let root = fixture("context_outside_root", "");
    let outside = temp_root("context_outside_dir");
    std::fs::create_dir_all(outside.join("internal")).unwrap();
    std::fs::write(
        outside.join(".htaccess"),
        "<Files \"secret.txt\">\nRequire all denied\n</Files>\nRedirectMatch 403 ^/assets/byurl\n",
    )
    .unwrap();
    std::fs::write(outside.join("byurl.txt"), b"by url").unwrap();
    std::fs::write(outside.join("internal/.htaccess"), "Require all denied\n").unwrap();
    std::fs::write(outside.join("secret.txt"), b"secret").unwrap();
    std::fs::write(outside.join("open.txt"), b"open").unwrap();
    std::fs::write(outside.join("internal/notes.txt"), b"notes").unwrap();
    let context = Context {
        cache_policy: None,
        bandwidth_limit: 0,
        max_body_override: None,
        timeout_override: None,
        sub_filter: None,
        kind: ContextKind::Static,
        uri: "/assets".into(),
        location: Some(outside.clone()),
        handler: None,
        enabled: true,
        allow_browse: true,
        extra_headers: vec![],
        inherit_extra_headers: true,
        add_default_charset: None,
        charset: None,
    };
    let state = build_state_inner(root, vec![context], vec![], true, None, None, |_| {});
    for _ in 0..2 {
        assert_eq!(status(&state, "/assets/open.txt", None).await, 200);
        assert_eq!(status(&state, "/assets/secret.txt", None).await, 403);
        // A rule written against the URL is judged against the URL.
        assert_eq!(status(&state, "/assets/byurl.txt", None).await, 403);
        assert_eq!(
            status(&state, "/assets/internal/notes.txt", None).await,
            403
        );
        if let Some(fast) = fast_serve_req(&state, &request("/assets/secret.txt", None)).await {
            assert_eq!(fast.status().as_u16(), 403);
        }
    }
    std::fs::remove_dir_all(outside).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auth_user_file_outside_docroot_is_a_500_not_an_oracle() {
    let outside = temp_root("auth_outside_file");
    std::fs::write(
        outside.join("secret"),
        "Admin:{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g=\n",
    )
    .unwrap();
    for user_file in [
        outside.join("secret").display().to_string(),
        "../secret".to_string(),
    ] {
        let root = fixture(
            "auth_outside",
            &format!("AuthType Basic\nAuthUserFile {user_file}\nRequire valid-user\n"),
        );
        std::fs::write(root.join("x.txt"), b"protected").unwrap();
        let state = build_state_htaccess(root);
        assert_eq!(status(&state, "/x.txt", None).await, 401, "{user_file}");
        assert_eq!(
            status(&state, "/x.txt", Some(ADMIN)).await,
            500,
            "{user_file}: a matching line must never authenticate"
        );
    }
}

/// (#864) A repeated Authorization must never verify one user while lsphp hands
/// PHP another (it keeps the last value): refused outright.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn repeated_authorization_is_refused() {
    let root = fixture(
        "auth_repeated",
        "AuthType Basic\nAuthUserFile users\nRequire valid-user\n",
    );
    std::fs::write(root.join("x.txt"), b"x").unwrap();
    let state = build_state_htaccess(root.clone());
    assert_eq!(status(&state, "/x.txt", Some(VISITOR)).await, 200);
    for (first, second) in [(VISITOR, ADMIN), (VISITOR, "Basic QWRtaW46d3Jvbmc=")] {
        let mut req = request("/x.txt", Some(first));
        req.headers_mut()
            .append(header::AUTHORIZATION, second.parse().unwrap());
        assert_eq!(run(&state, req).await.status().as_u16(), 400);
    }
    std::fs::remove_dir_all(root).ok();
}

/// A valid credential for a name outside `Require user` is hashed and charged
/// like a wrong password: no instant, uncharged 401 tells members apart.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unlisted_user_is_hashed_and_charged_like_a_failure() {
    let root = fixture(
        "auth_unlisted_charged",
        "AuthType Basic\nAuthUserFile users\nRequire user Admin\n",
    );
    std::fs::write(root.join("x.txt"), b"x").unwrap();
    let state = build_state_htaccess(root.clone());
    for _ in 0..40 {
        assert_eq!(status(&state, "/x.txt", Some(ADMIN)).await, 200);
    }
    let mut refused = false;
    for _ in 0..200 {
        match status(&state, "/x.txt", Some(VISITOR)).await {
            401 => {}
            503 => {
                refused = true;
                break;
            }
            other => panic!("unexpected {other}"),
        }
    }
    assert!(refused, "unlisted-user attempts were never charged");
    assert_eq!(
        status(&state, "/x.txt", Some(ADMIN)).await,
        503,
        "a client over its failure budget is refused before any hash"
    );
    std::fs::remove_dir_all(root).ok();
}

/// Answers to requests for `/x.txt` that are all sent at the same moment, one for each
/// client address.
async fn statuses_at_once(
    state: &Arc<ServerState>,
    clients: impl Iterator<Item = IpAddr>,
    credentials: &str,
) -> Vec<u16> {
    let answers: Vec<_> = clients
        .map(|client| {
            tokio::spawn(handle(
                state.clone(),
                LISTENER,
                client,
                SocketAddr::from(([127, 0, 0, 1], 80)),
                40000,
                false,
                false,
                false,
                None,
                Proto::Http1,
                None,
                request("/x.txt", Some(credentials)),
            ))
        })
        .collect();
    let mut statuses = Vec::new();
    for answer in answers {
        statuses.push(answer.await.unwrap().status().as_u16());
    }
    statuses
}

fn bcrypt_fixture(tag: &str, cost: u32) -> PathBuf {
    let root = fixture(
        tag,
        "AuthType Basic\nAuthUserFile users\nRequire valid-user\n",
    );
    let hash = bcrypt::hash("password", cost).unwrap();
    std::fs::write(root.join("users"), format!("Admin:{hash}\n")).unwrap();
    std::fs::write(root.join("x.txt"), b"x").unwrap();
    root
}

/// A browser sends the login with every script, style and picture of a page, over one
/// connection at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_page_with_many_parts_gets_all_of_them() {
    let root = bcrypt_fixture("auth_many_parts", 6);
    let state = build_state_htaccess(root.clone());
    let client = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let statuses = statuses_at_once(&state, std::iter::repeat_n(client, 100), ADMIN).await;
    assert_eq!(statuses, [200; 100]);
    std::fs::remove_dir_all(root).ok();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn visitors_who_log_in_at_the_same_moment_all_get_in() {
    let root = bcrypt_fixture("auth_many_visitors", 7);
    let state = build_state_htaccess(root.clone());
    let clients = (1..=40).map(|n| IpAddr::V4(Ipv4Addr::new(192, 0, 2, n)));
    let statuses = statuses_at_once(&state, clients, ADMIN).await;
    assert_eq!(statuses, [200; 40]);
    std::fs::remove_dir_all(root).ok();
}

/// A login that was checked a moment ago ends with the password, with the user and with the
/// user's place in the realm.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_changed_password_or_user_list_counts_at_once() {
    let root = bcrypt_fixture("auth_changed_password", 4);
    let state = build_state_htaccess(root.clone());
    for _ in 0..2 {
        assert_eq!(status(&state, "/x.txt", Some(ADMIN)).await, 200);
    }
    let users = std::fs::read(root.join("users")).unwrap();
    let other = bcrypt::hash("other", 4).unwrap();
    std::fs::write(root.join("users"), format!("Admin:{other}\n")).unwrap();
    assert_eq!(status(&state, "/x.txt", Some(ADMIN)).await, 401);
    std::fs::write(root.join("users"), &users).unwrap();
    assert_eq!(status(&state, "/x.txt", Some(ADMIN)).await, 200);
    std::fs::write(root.join("users"), format!("Visitor:{other}\n")).unwrap();
    assert_eq!(status(&state, "/x.txt", Some(ADMIN)).await, 401);
    std::fs::write(root.join("users"), &users).unwrap();
    assert_eq!(status(&state, "/x.txt", Some(ADMIN)).await, 200);
    let rules = "AuthType Basic\nAuthUserFile users\nRequire user Visitor\n";
    std::fs::write(root.join(".htaccess"), rules).unwrap();
    let mut next = build_state_htaccess(root.clone());
    Arc::get_mut(&mut next).unwrap().login_checks = state.login_checks.clone();
    let state = next;
    assert_eq!(status(&state, "/x.txt", Some(ADMIN)).await, 401);
    std::fs::remove_dir_all(root).ok();
}

/// Without a free descriptor nobody can say whether a password is right. That is a server
/// error for both kinds of protected folder, also for a login that was good a moment ago,
/// and it is over as soon as files can be opened again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_password_file_without_a_free_descriptor_is_a_server_error() {
    if crate::uring::tests::ran_in_child(
        "pipeline::e2e::scoped_auth_tests::a_password_file_without_a_free_descriptor_is_a_server_error",
    ) {
        return;
    }
    let root = temp_root("auth_no_descriptors");
    for dir in ["realm", "rule"] {
        std::fs::create_dir(root.join(dir)).unwrap();
        std::fs::write(root.join(dir).join("x.txt"), b"x").unwrap();
    }
    let hash = bcrypt::hash("password", 4).unwrap();
    let users = root.join("users");
    std::fs::write(&users, format!("Admin:{hash}\n")).unwrap();
    let rules = "AuthType Basic\nAuthUserFile users\nRequire valid-user\n";
    std::fs::write(root.join("realm/.htaccess"), rules).unwrap();
    let state = build_state_inner(root.clone(), vec![], vec![], true, None, None, |server| {
        let vhost = server.vhosts.get_mut(VHOST).unwrap().config.as_mut();
        let vhost = Arc::make_mut(vhost.unwrap());
        vhost.basic_auth = vec![hj_config::BasicAuthConfig {
            path_prefix: "/rule/".into(),
            exclude_prefixes: Vec::new(),
            realm: "rule".into(),
            users: Vec::new(),
            htpasswd_file: Some(users),
        }];
    });
    for known in [false, true] {
        for path in ["/realm/x.txt", "/rule/x.txt"] {
            assert_eq!(status(&state, path, None).await, 401, "{path}");
            let held = crate::uring::tests::leave_descriptors(0);
            let without = status(&state, path, Some(ADMIN)).await;
            drop(held);
            assert_eq!(without, 503, "{path}, known: {known}");
            assert_eq!(status(&state, path, Some(ADMIN)).await, 200, "{path}");
        }
    }
    remove_root(root);
}
