//! `httpjet.toml` route rules (Basic, JWT, forward auth, rate limits) judged through
//! the full pipeline, where a `.htaccess` rewrite can change the path they guard.
use super::*;
use base64::Engine;
use hj_core::config::{BasicAuthConfig, JwtAuthConfig, JwtStaticKey, RouteRateLimit};

fn basic_rule(prefix: &str, exclude: &[&str]) -> BasicAuthConfig {
    BasicAuthConfig {
        path_prefix: prefix.into(),
        exclude_prefixes: exclude.iter().map(|p| (*p).to_owned()).collect(),
        realm: "r".into(),
        users: vec![("alice".into(), bcrypt::hash("pw", 4).unwrap())],
        htpasswd_file: None,
    }
}

fn site(tag: &str, htaccess: &str) -> PathBuf {
    let root = temp_root(tag);
    std::fs::create_dir(root.join("private")).unwrap();
    std::fs::write(root.join("private/a.txt"), b"secret").unwrap();
    std::fs::write(root.join("front.html"), b"front").unwrap();
    std::fs::write(root.join(".htaccess"), htaccess).unwrap();
    root
}

fn state_with(
    root: &std::path::Path,
    page_cache: Option<Arc<hj_pagecache::PageStore>>,
    tweak: impl FnOnce(&mut hj_core::config::VHostConfig),
) -> Arc<ServerState> {
    build_state_inner(
        root.to_path_buf(),
        Vec::new(),
        Vec::new(),
        true,
        page_cache,
        None,
        |config| {
            let vhost = config.vhosts.get_mut(VHOST).unwrap();
            tweak(Arc::make_mut(vhost.config.as_mut().unwrap()));
        },
    )
}

async fn fetch(state: &Arc<ServerState>, path: &str, authorization: Option<&str>) -> Response {
    let mut request = get(CANON_HOST, path, None);
    if let Some(value) = authorization {
        request
            .headers_mut()
            .insert(header::AUTHORIZATION, value.parse().unwrap());
    }
    run(state, request).await
}

fn alice() -> String {
    format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode("alice:pw")
    )
}

const INTO_PRIVATE: &str = "RewriteEngine On\nRewriteRule ^open/(.*)$ /private/$1 [L]\n";

/// #1488: the rules ran on the requested path only, so `/open/a.txt` served
/// `/private/a.txt` without a challenge.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rewrite_into_a_protected_route_needs_its_credentials() {
    let root = site("route-auth-rewrite", INTO_PRIVATE);
    let state = state_with(&root, None, |vh| {
        vh.basic_auth.push(basic_rule("/private/", &[]));
    });
    for path in ["/private/a.txt", "/open/a.txt"] {
        let denied = fetch(&state, path, None).await;
        assert_eq!(denied.status(), 401, "{path}");
        assert!(denied.headers().contains_key(header::WWW_AUTHENTICATE));
        let allowed = fetch(&state, path, Some(&alice())).await;
        assert_eq!(allowed.status(), 200, "{path}");
        assert_eq!(identity_bytes(allowed), b"secret");
    }
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rewrite_into_a_jwt_route_needs_a_token() {
    let root = site("route-jwt-rewrite", INTO_PRIVATE);
    let state = state_with(&root, None, |vh| {
        vh.jwt_auth.push(JwtAuthConfig {
            path_prefix: "/private/".into(),
            exclude_prefixes: Vec::new(),
            jwks_uri: None,
            jwks_refresh_secs: 300,
            jwks_max_stale_secs: 3600,
            require_exp: true,
            static_keys: vec![JwtStaticKey {
                kid: None,
                alg: "HS256".into(),
                key: "k".repeat(32),
            }],
            issuer: None,
            audience: None,
            leeway_secs: 60,
            header_name: None,
            cookie_name: None,
            claim_headers: Vec::new(),
        });
    });
    assert_eq!(fetch(&state, "/open/a.txt", None).await.status(), 401);
    std::fs::remove_dir_all(root).unwrap();
}

/// A front controller serves every URL from one file. An excluded URL must stay
/// open even though the file it is served from lies under the protected prefix.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_excluded_url_stays_open_behind_a_front_controller() {
    let root = site(
        "route-auth-front",
        "RewriteEngine On\nRewriteCond %{REQUEST_FILENAME} !-f\nRewriteRule . /front.html [L]\n",
    );
    let state = state_with(&root, None, |vh| {
        vh.basic_auth.push(basic_rule("/", &["/login"]));
    });
    assert_eq!(fetch(&state, "/login", None).await.status(), 200);
    assert_eq!(fetch(&state, "/other", None).await.status(), 401);
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rewrite_into_a_limited_route_is_counted_once() {
    let root = site("route-limit-rewrite", INTO_PRIVATE);
    let state = state_with(&root, None, |vh| {
        vh.route_rate_limits.push(RouteRateLimit {
            path_prefix: "/private/".into(),
            max_requests: 2,
            window_secs: 60,
        });
    });
    assert_eq!(fetch(&state, "/private/a.txt", None).await.status(), 200);
    assert_eq!(fetch(&state, "/open/a.txt", None).await.status(), 200);
    let limited = fetch(&state, "/open/a.txt", None).await;
    assert_eq!(limited.status(), 429);
    assert!(limited.headers().contains_key(header::RETRY_AFTER));
    std::fs::remove_dir_all(root).unwrap();
}

/// The page behind the login must not reach the shared cache under the open URL.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_protected_page_reached_by_a_rewrite_is_not_cached() {
    let root = site(
        "route-auth-cache",
        "RewriteEngine On\nRewriteRule ^open/(.*)$ /private/$1 [L]\n\
         CacheLookup public on\nHeader set X-LiteSpeed-Cache-Control public,max-age=60\n",
    );
    let stored_after = |rules: Vec<BasicAuthConfig>| {
        let root = root.clone();
        async move {
            let store = Arc::new(hj_pagecache::PageStore::new(hj_pagecache::StoreConfig {
                max_static_obj_bytes: 0,
                ..Default::default()
            }));
            let state = state_with(&root, Some(store.clone()), |vh| vh.basic_auth = rules);
            for _ in 0..3 {
                let response = fetch(&state, "/open/a.txt", Some(&alice())).await;
                assert_eq!(response.status(), 200);
            }
            store.stats().entries
        }
    };
    assert!(
        stored_after(Vec::new()).await > 0,
        "the open page is cacheable here"
    );
    assert_eq!(stored_after(vec![basic_rule("/private/", &[])]).await, 0);
    std::fs::remove_dir_all(root).unwrap();
}

/// #1530: a `DirectoryIndex` can name a file further down, and a rule can guard the
/// index file alone. Only the URL of the directory was judged.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_directory_index_in_a_protected_route_needs_its_credentials() {
    for (index, prefix) in [
        ("private/a.txt", "/private/"),
        ("./private/a.txt", "/private/"),
        ("private/a.txt", "/private/a.txt"),
        ("private/i.php", "/private/"),
    ] {
        let root = site(
            "route-auth-index",
            &format!(
                "DirectoryIndex {index}\nRewriteEngine On\nRewriteRule ^home$ / [L]\n\
                 CacheLookup public on\nHeader set X-LiteSpeed-Cache-Control public,max-age=60\n"
            ),
        );
        std::fs::write(root.join("private/i.php"), b"<?php").unwrap();
        let store = Arc::new(hj_pagecache::PageStore::new(hj_pagecache::StoreConfig {
            max_static_obj_bytes: 0,
            ..Default::default()
        }));
        let state = state_with(&root, Some(store.clone()), |vh| {
            vh.basic_auth.push(basic_rule(prefix, &[]));
        });
        for path in ["/", "/home"] {
            let denied = fetch(&state, path, None).await;
            assert_eq!(denied.status(), 401, "{index} {prefix} {path}");
            if index.ends_with(".txt") {
                for _ in 0..3 {
                    let allowed = fetch(&state, path, Some(&alice())).await;
                    assert_eq!(allowed.status(), 200, "{index} {prefix} {path}");
                    assert_eq!(identity_bytes(allowed), b"secret");
                }
            }
        }
        assert_eq!(store.stats().entries, 0, "{index} {prefix}");
        assert_eq!(fetch(&state, "/front.html", None).await.status(), 200);
        std::fs::remove_dir_all(root).unwrap();
    }
}

/// #1530: an `ErrorDocument` behind a login was shown to everyone who asked for a
/// missing page.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_error_page_in_a_protected_route_is_shown_behind_its_login_only() {
    for page in ["/private/a.txt", "/private/", "/"] {
        let index = if page == "/" {
            "private/a.txt"
        } else {
            "a.txt"
        };
        let root = site(
            "route-auth-errordoc",
            &format!("ErrorDocument 404 {page}\nDirectoryIndex {index}\n"),
        );
        let state = state_with(&root, None, |vh| {
            vh.basic_auth.push(basic_rule("/private/", &[]));
        });
        let open = fetch(&state, "/missing", None).await;
        assert_eq!(open.status(), 404, "{page}");
        assert_ne!(identity_bytes(open), b"secret", "{page}");
        let inside = fetch(&state, "/private/missing", Some(&alice())).await;
        assert_eq!(inside.status(), 404, "{page}");
        assert_eq!(identity_bytes(inside), b"secret", "{page}");
        std::fs::remove_dir_all(root).unwrap();
    }
}

/// A server for the `[[vhosts.routes]]` in `routes`, parsed as `httpjet.toml` is.
fn toml_state(root: &std::path::Path, routes: &str) -> Arc<ServerState> {
    let config = root.join("httpjet.toml");
    std::fs::write(
        &config,
        format!(
            "[[listeners]]\nname = \"http\"\naddress = \"127.0.0.1:0\"\n\
             [[vhosts]]\nname = \"{VHOST}\"\nroot = \"{}\"\nallow_override = 1\n\
             index_files = [\"index.php\", \"index.html\"]\n{routes}",
            root.display()
        ),
    )
    .unwrap();
    let mut parsed = hj_config::load_toml(&config).unwrap();
    build_state_inner(
        root.to_path_buf(),
        Vec::new(),
        Vec::new(),
        true,
        None,
        None,
        |server| {
            server.ext_processors = std::mem::take(&mut parsed.ext_processors);
            server.vhosts.get_mut(VHOST).unwrap().config =
                parsed.vhosts.get_mut(VHOST).unwrap().config.take();
        },
    )
}

async fn body_text(response: Response) -> String {
    String::from_utf8(hop_body(response.into_body()).await).unwrap()
}

/// #1491, #1512, #1513: a proxy or FastCGI route's `headers` go on what the route
/// serves, also after a rewrite, and not on a static route inside it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn route_headers_follow_the_route_that_serves() {
    let upstream = spawn_head_echo_upstream("HTTP/1.1 200 OK").await;
    let root = site(
        "route-headers",
        "RewriteEngine On\nRewriteRule ^v1/(.*)$ /api/$1 [L]\n",
    );
    let state = toml_state(
        &root,
        &format!(
            "[[vhosts.routes]]\npath = \"/\"\nproxy = \"http://{upstream}\"\n\
             headers = {{ Cache-Control = \"no-store\", X-Frame-Options = \"SAMEORIGIN\" }}\n\
             [[vhosts.routes]]\npath = \"/api/\"\nproxy = \"http://{upstream}\"\n\
             headers = {{ X-Frame-Options = \"DENY\" }}\n\
             [[vhosts.routes]]\npath = \"/private/\"\n\
             headers = {{ Cache-Control = \"max-age=60\" }}\n"
        ),
    );
    for (path, frame, cache) in [
        ("/page", Some("SAMEORIGIN"), "no-store"),
        ("/api/x", Some("DENY"), "no-store"),
        ("/v1/x", Some("DENY"), "no-store"),
        ("/private/a.txt", None, "max-age=60"),
    ] {
        let response = fetch(&state, path, None).await;
        assert_eq!(response.status(), 200, "{path}");
        let value = |name: &str| response.headers().get(name).map(|v| v.to_str().unwrap());
        assert_eq!(value("x-frame-options"), frame, "{path}");
        assert_eq!(value("cache-control"), Some(cache), "{path}");
    }
    std::fs::remove_dir_all(root).unwrap();
}

/// A FastCGI application that answers every script with `name`.
async fn spawn_fastcgi_app(name: &'static str) -> SocketAddr {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let id = loop {
                    let mut head = [0_u8; 8];
                    stream.read_exact(&mut head).await.unwrap();
                    let length = usize::from(u16::from_be_bytes([head[4], head[5]]));
                    let mut rest = vec![0; length + usize::from(head[6])];
                    stream.read_exact(&mut rest).await.unwrap();
                    if head[1] == 5 && length == 0 {
                        break [head[2], head[3]];
                    }
                };
                let record = |kind: u8, content: &[u8]| {
                    let mut record = vec![1, kind, id[0], id[1], 0, content.len() as u8, 0, 0];
                    record.extend_from_slice(content);
                    record
                };
                let output = format!("Content-Type: text/plain\r\n\r\n{name}");
                let mut reply = record(6, output.as_bytes());
                reply.extend(record(6, b""));
                reply.extend(record(3, &[0; 8]));
                stream.write_all(&reply).await.unwrap();
            });
        }
    });
    address
}

/// #1514: the last FastCGI route of the site ran the scripts of all of them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fastcgi_routes_run_the_scripts_under_their_path() {
    let (blog, shop) = (
        spawn_fastcgi_app("blog").await,
        spawn_fastcgi_app("shop").await,
    );
    let upstream = spawn_head_echo_upstream("HTTP/1.1 200 OK").await;
    let root = site(
        "fastcgi-paths",
        "RewriteEngine On\nRewriteRule ^news/(.*)$ /blog/index.php [L]\n",
    );
    for dir in ["blog", "shop", "blog/old"] {
        std::fs::create_dir(root.join(dir)).unwrap();
        std::fs::write(root.join(dir).join("index.php"), "<?php SOURCE").unwrap();
    }
    std::fs::write(root.join("other.php"), "<?php SOURCE").unwrap();
    let fastcgi = |path: &str, address: SocketAddr, enabled: bool| {
        format!(
            "[[vhosts.routes]]\npath = \"{path}\"\nfastcgi = \"{address}\"\nenabled = {enabled}\n"
        )
    };
    let routes = [
        fastcgi("/blog/old/", shop, false),
        fastcgi("/blog/", blog, true),
        fastcgi("/shop/", shop, true),
    ]
    .concat();

    let state = toml_state(&root, &routes);
    for (path, want) in [
        ("/blog/index.php", Some("blog")),
        ("/blog/", Some("blog")),
        ("/news/today", Some("blog")),
        ("/shop/index.php", Some("shop")),
        ("/blog/old/index.php", None),
        ("/other.php", None),
    ] {
        let response = fetch(&state, path, None).await;
        let status = response.status();
        let body = body_text(response).await;
        match want {
            Some(name) => assert_eq!((status.as_u16(), body.as_str()), (200, name), "{path}"),
            None => {
                assert_eq!(status, 503, "{path}");
                assert!(!body.contains("SOURCE"), "{path}");
            }
        }
    }

    let proxied = toml_state(
        &root,
        &format!(
            "[[vhosts.routes]]\npath = \"/\"\nproxy = \"http://{upstream}\"\n{}",
            fastcgi("/blog/", blog, true)
        ),
    );
    let inside = fetch(&proxied, "/blog/index.php", None).await;
    assert_eq!(body_text(inside).await, "blog");
    let around = body_text(fetch(&proxied, "/other.php", None).await).await;
    assert_eq!(request_line(&around), "get /other.php http/1.1");
    std::fs::remove_dir_all(root).unwrap();
}

/// #1526: a FastCGI route for the same path replaced the static route's folder.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_fastcgi_route_shares_the_static_routes_folder() {
    let app = spawn_fastcgi_app("app").await;
    let root = site("fastcgi-location", "");
    std::fs::create_dir(root.join("public")).unwrap();
    std::fs::write(root.join("public/page.txt"), "public").unwrap();
    std::fs::write(root.join("secret.txt"), "outside").unwrap();
    let state = toml_state(
        &root,
        &format!(
            "[[vhosts.routes]]\npath = \"/\"\nlocation = \"public\"\n\
             [[vhosts.routes]]\npath = \"/\"\nfastcgi = \"{app}\"\n\
             [[vhosts.routes]]\npath = \"/private/\"\nallow_browse = false\n\
             [[vhosts.routes]]\npath = \"/private/\"\nfastcgi = \"{app}\"\n"
        ),
    );
    for (path, want) in [
        ("/page.txt", 200),
        ("/secret.txt", 404),
        ("/private/a.txt", 403),
    ] {
        assert_eq!(fetch(&state, path, None).await.status(), want, "{path}");
    }
    std::fs::remove_dir_all(root).unwrap();
}

/// #1515: the prefix was also taken off requests of a route nested in the stripped one,
/// and off those of the outer route when the stripped one was disabled.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn strip_prefix_applies_to_its_own_route() {
    let upstream = spawn_head_echo_upstream("HTTP/1.1 200 OK").await;
    let root = site("route-strip-prefix", "");
    let route = |path: &str, extra: &str| {
        format!("[[vhosts.routes]]\npath = \"{path}\"\nproxy = \"http://{upstream}\"\n{extra}")
    };
    let state = toml_state(
        &root,
        &[
            route("/", ""),
            route("/api/", "strip_prefix = true\n"),
            route("/api/admin/", ""),
            route("/off/", "strip_prefix = true\nenabled = false\n"),
        ]
        .concat(),
    );
    for (path, forwarded) in [
        ("/api/users?x=1", "/users?x=1"),
        ("/api/admin/users", "/api/admin/users"),
        ("/off/users", "/off/users"),
    ] {
        let echo = body_text(fetch(&state, path, None).await).await;
        assert_eq!(request_line(&echo), format!("get {forwarded} http/1.1"));
    }
    std::fs::remove_dir_all(root).unwrap();
}

/// An auth service that allows `Authorization: Bearer good` and names the visitor in
/// its own `Authorization`.
async fn spawn_token_exchange() -> SocketAddr {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut head = Vec::new();
            let mut buf = [0_u8; 1024];
            while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                let n = stream.read(&mut buf).await.unwrap();
                assert_ne!(n, 0, "the auth request ended early");
                head.extend_from_slice(&buf[..n]);
            }
            let head = String::from_utf8_lossy(&head).to_ascii_lowercase();
            let reply = if head.contains("authorization: bearer good\r\n") {
                "200 OK\r\nAuthorization: Bearer inner"
            } else {
                "401 Unauthorized"
            };
            let reply =
                format!("HTTP/1.1 {reply}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
            stream.write_all(reply.as_bytes()).await.unwrap();
        }
    });
    address
}

/// #1516: `copy_headers` removed the client's `Authorization` before the auth service
/// or any other check of the site saw it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_copied_authorization_replaces_the_clients_once_it_is_checked() {
    let (auth, upstream) = (
        spawn_token_exchange().await,
        spawn_head_echo_upstream("HTTP/1.1 200 OK").await,
    );
    let root = site("copy-authorization", "");
    let state = toml_state(
        &root,
        &format!(
            "[[vhosts.routes]]\npath = \"/\"\nproxy = \"http://{upstream}\"\n\
             [[vhosts.forward_auth]]\npath_prefix = \"/app/\"\nupstream = \"http://{auth}\"\n\
             uri = \"/verify\"\ncopy_headers = [\"Authorization\", \"Remote-User\"]\n"
        ),
    );
    assert_eq!(fetch(&state, "/app/x", None).await.status(), 401);
    let denied = fetch(&state, "/app/x", Some("Bearer bad")).await;
    assert_eq!(denied.status(), 401);
    let allowed = fetch(&state, "/app/x", Some("Bearer good")).await;
    assert_eq!(allowed.status(), 200);
    let echo = body_text(allowed).await;
    assert!(echo.contains("authorization: bearer inner\r\n"), "{echo}");
    assert!(!echo.contains("bearer good"), "{echo}");

    let mut open = get(CANON_HOST, "/open", None);
    for (name, value) in [("authorization", "Bearer mine"), ("remote-user", "admin")] {
        open.headers_mut().insert(name, value.parse().unwrap());
    }
    let echo = body_text(run(&state, open).await).await;
    assert!(!echo.contains("authorization"), "{echo}");
    assert!(!echo.contains("remote-user"), "{echo}");
    std::fs::remove_dir_all(root).unwrap();
}

/// #1533: where only a rule may set `Authorization`, the client's own is read by the
/// login checks and by nothing else.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_clients_authorization_is_for_the_login_checks_only() {
    let (auth, upstream) = (
        spawn_token_exchange().await,
        spawn_head_echo_upstream("HTTP/1.1 200 OK").await,
    );
    let root = site(
        "held-authorization",
        "RewriteEngine On\nRewriteRule .* - [E=SEEN:%{HTTP:Authorization}]\n\
         RewriteRule ^pretty$ /app/x [L]\nHeader set X-Seen \"[%{SEEN}e]\"\n",
    );
    std::fs::create_dir(root.join("realm")).unwrap();
    let users = root.join("users");
    std::fs::write(
        &users,
        format!("alice:{}\n", bcrypt::hash("pw", 4).unwrap()),
    )
    .unwrap();
    std::fs::write(
        root.join("realm/.htaccess"),
        format!(
            "AuthType Basic\nAuthName \"p\"\nAuthUserFile {}\nRequire valid-user\n",
            users.display()
        ),
    )
    .unwrap();
    let state = toml_state(
        &root,
        &format!(
            "[[vhosts.routes]]\npath = \"/\"\nproxy = \"http://{upstream}\"\n\
             [[vhosts.forward_auth]]\npath_prefix = \"/app/\"\nexclude_prefixes = [\"/app/open/\"]\n\
             upstream = \"http://{auth}\"\nuri = \"/verify\"\n\
             copy_headers = [\"Authorization\"]\n"
        ),
    );
    for path in ["/open", "/app/open/x"] {
        let open = fetch(&state, path, Some("Bearer forged")).await;
        assert_eq!(open.status(), 200, "{path}");
        assert_eq!(open.headers()["x-seen"], "[]", "{path}");
        let echo = body_text(open).await;
        assert!(!echo.contains("forged"), "{path}: {echo}");
    }

    assert_eq!(
        fetch(&state, "/pretty", Some("Bearer bad")).await.status(),
        401
    );
    let led = fetch(&state, "/pretty", Some("Bearer good")).await;
    assert_eq!(led.status(), 200);
    assert_eq!(led.headers()["x-seen"], "[]");
    let echo = body_text(led).await;
    assert!(echo.contains("authorization: bearer inner\r\n"), "{echo}");
    assert!(!echo.contains("bearer good"), "{echo}");

    assert_eq!(fetch(&state, "/realm/x", None).await.status(), 401);
    let member = fetch(&state, "/realm/x", Some(&alice())).await;
    assert_eq!(member.status(), 200);
    let echo = body_text(member).await;
    assert!(!echo.contains("authorization"), "{echo}");
    std::fs::remove_dir_all(root).unwrap();
}

/// #1517: the refresh of a stale page took the visitor's next slot, or was refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_background_refresh_does_not_spend_the_visitors_rate_limit() {
    let root = site("refresh-rate", INTO_PRIVATE);
    let state = state_with(&root, None, |vh| {
        vh.route_rate_limits.push(RouteRateLimit {
            path_prefix: "/private/".into(),
            max_requests: 2,
            window_secs: 3600,
        });
    });
    assert_eq!(fetch(&state, "/open/a.txt", None).await.status(), 200);
    for _ in 0..3 {
        let mut refresh = get(CANON_HOST, "/open/a.txt", None);
        refresh.extensions_mut().insert(super::super::RefreshMode);
        assert_eq!(run(&state, refresh).await.status(), 200);
    }
    assert_eq!(fetch(&state, "/open/a.txt", None).await.status(), 200);
    assert_eq!(fetch(&state, "/open/a.txt", None).await.status(), 429);
    std::fs::remove_dir_all(root).unwrap();
}

/// A site whose `/admin/.htaccess` hands the area to a backend, reached from `/pub/`.
fn proxied_admin_site(tag: &str, upstream: SocketAddr) -> PathBuf {
    let root = site(
        tag,
        "RewriteEngine On\nRewriteRule ^pub/(.*)$ /admin/$1 [L]\nCacheLookup public on\n\
         Header set X-LiteSpeed-Cache-Control public,max-age=60\n",
    );
    std::fs::create_dir(root.join("admin")).unwrap();
    std::fs::write(
        root.join("admin/.htaccess"),
        format!(
            "RewriteEngine On\nRewriteRule ^old$ /new-place [R=302,L]\n\
             RewriteRule ^gone$ - [G]\nRewriteRule ^out$ /front.html [L]\n\
             RewriteRule ^(.*)$ http://{upstream}/$1 [P]\n"
        ),
    )
    .unwrap();
    root
}

fn proxied_admin_state(
    root: &std::path::Path,
    upstream: SocketAddr,
    page_cache: Option<Arc<hj_pagecache::PageStore>>,
    tweak: impl FnOnce(&mut hj_core::config::VHostConfig),
) -> Arc<ServerState> {
    build_state_inner(
        root.to_path_buf(),
        Vec::new(),
        Vec::new(),
        true,
        page_cache,
        None,
        |config| {
            register_upstream(config, upstream);
            let vhost = config.vhosts.get_mut(VHOST).unwrap();
            tweak(Arc::make_mut(vhost.config.as_mut().unwrap()));
        },
    )
}

/// #1535: the rules were judged on the path a rewrite ended at. One that went on from
/// the protected folder to a backend, a redirect or another file had no such path.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rewrite_through_a_protected_route_needs_its_credentials() {
    let upstream = spawn_head_echo_upstream("HTTP/1.1 200 OK").await;
    let root = proxied_admin_site("route-auth-hop", upstream);
    let state = proxied_admin_state(&root, upstream, None, |vh| {
        vh.basic_auth.push(basic_rule("/admin/", &[]));
    });
    for (file, status) in [("x", 200), ("old", 302), ("gone", 410), ("out", 200)] {
        for folder in ["admin", "pub"] {
            let path = format!("/{folder}/{file}");
            for round in 0..2 {
                let denied = fetch(&state, &path, None).await;
                assert_eq!(denied.status(), 401, "{path} round {round}");
                assert!(denied.headers().contains_key(header::WWW_AUTHENTICATE));
                assert!(!denied.headers().contains_key(header::LOCATION));
            }
            let allowed = fetch(&state, &path, Some(&alice())).await;
            assert_eq!(allowed.status(), status, "{path}");
        }
    }
    assert_eq!(fetch(&state, "/front.html", None).await.status(), 200);
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rewrite_through_a_limited_route_is_counted_once() {
    let upstream = spawn_head_echo_upstream("HTTP/1.1 200 OK").await;
    let root = proxied_admin_site("route-rate-hop", upstream);
    for file in ["x", "out", "old"] {
        let state = proxied_admin_state(&root, upstream, None, |vh| {
            vh.route_rate_limits.push(RouteRateLimit {
                path_prefix: "/admin/".into(),
                max_requests: 2,
                window_secs: 3600,
            });
        });
        let path = format!("/pub/{file}");
        for _ in 0..2 {
            assert_ne!(fetch(&state, &path, None).await.status(), 429, "{path}");
        }
        assert_eq!(fetch(&state, &path, None).await.status(), 429, "{path}");
    }
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_backend_page_reached_through_a_protected_route_is_not_cached() {
    let upstream = spawn_head_echo_upstream("HTTP/1.1 200 OK").await;
    let root = proxied_admin_site("route-cache-hop", upstream);
    for (protected, cached) in [(false, true), (true, false)] {
        let store = Arc::new(hj_pagecache::PageStore::new(
            hj_pagecache::StoreConfig::default(),
        ));
        let state = proxied_admin_state(&root, upstream, Some(Arc::clone(&store)), |vh| {
            if protected {
                vh.basic_auth.push(basic_rule("/admin/", &[]));
            }
        });
        for _ in 0..3 {
            let page = fetch(&state, "/pub/x", Some(&alice())).await;
            assert_eq!(page.status(), 200);
            hop_body(page.into_body()).await;
        }
        assert_eq!(store.stats().entries > 0, cached, "protected: {protected}");
    }
    std::fs::remove_dir_all(root).unwrap();
}
