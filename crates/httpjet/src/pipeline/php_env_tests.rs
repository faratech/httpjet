//! CGI environment a script sees through the full pipeline, against a synthetic
//! LSAPI peer that echoes selected `$_SERVER` vars (no PHP process, no production socket).
use super::*;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const ECHOED: &[&str] = &[
    "REQUEST_METHOD",
    "REQUEST_URI",
    "SCRIPT_NAME",
    "SCRIPT_FILENAME",
    "QUERY_STRING",
    "REDIRECT_STATUS",
    "REDIRECT_URL",
    "REDIRECT_QUERY_STRING",
    "CONTENT_LENGTH",
    "CONTENT_TYPE",
    "HTTP_COOKIE",
    "HTTP_USER_AGENT",
    "HTTP_X_CUSTOM",
    "HTTP_CONTENT_TYPE",
    "X",
];

fn echo_body(env: &BTreeMap<String, String>) -> String {
    ECHOED
        .iter()
        .filter_map(|k| env.get(*k).map(|v| format!("{k}={v}\n")))
        .collect()
}

/// `$_SERVER` as lsphp builds it (`sapi_lsapi_register_variables`): the header block
/// first, then the env table, whose entries win.
fn server_vars(body: &[u8]) -> BTreeMap<String, String> {
    let (env, env_end) = parse_env(body);
    let i32_at = |at: usize| i32::from_le_bytes(body[at..at + 4].try_into().unwrap()) as usize;
    let pad = (8 - ((8 + env_end) % 8)) % 8;
    let raw_at = env_end + pad + hj_lsapi::HEADER_INDEX_LEN + i32_at(24) * 16;
    let raw = String::from_utf8_lossy(&body[raw_at..raw_at + i32_at(0)]).into_owned();
    let mut vars = BTreeMap::new();
    for line in raw.split("\r\n") {
        let Some((name, value)) = line.split_once(": ") else {
            continue;
        };
        let key = match name.to_ascii_lowercase().as_str() {
            "transfer-encoding" => continue,
            "content-type" => "CONTENT_TYPE".to_string(),
            "content-length" => "CONTENT_LENGTH".to_string(),
            name => format!("HTTP_{}", name.to_ascii_uppercase().replace('-', "_")),
        };
        vars.insert(key, value.to_string());
    }
    vars.extend(env);
    vars
}

fn parse_env(body: &[u8]) -> (BTreeMap<String, String>, usize) {
    let field = |at: usize| u16::from_be_bytes(body[at..at + 2].try_into().unwrap()) as usize;
    let mut env = BTreeMap::new();
    let mut at = 36;
    for table in 0..2 {
        loop {
            let (k, v) = (field(at), field(at + 2));
            at += 4;
            if k == 0 && v == 0 {
                break;
            }
            if table == 1 {
                let key = String::from_utf8_lossy(&body[at..at + k - 1]).into_owned();
                let value = String::from_utf8_lossy(&body[at + k..at + k + v - 1]).into_owned();
                env.insert(key, value);
            }
            at += k + v;
        }
    }
    (env, at)
}

fn packet(kind: hj_lsapi::PacketType, body: &[u8]) -> Vec<u8> {
    let mut out = vec![b'L', b'S', kind as u8, hj_lsapi::proto::HOST_LSAPI_ENDIAN];
    out.extend_from_slice(&((8 + body.len()) as u32).to_le_bytes());
    out.extend_from_slice(body);
    out
}

fn response(body: &[u8]) -> Vec<u8> {
    response_with_header(200, b"Content-Type: text/plain", body)
}

fn response_with_header(status: i32, line: &[u8], body: &[u8]) -> Vec<u8> {
    let mut head = Vec::new();
    head.extend_from_slice(&1i32.to_le_bytes());
    head.extend_from_slice(&status.to_le_bytes());
    head.extend_from_slice(&((line.len() + 1) as u16).to_le_bytes());
    head.extend_from_slice(line);
    head.push(0);
    let mut out = packet(hj_lsapi::PacketType::RespHeader, &head);
    if !body.is_empty() {
        out.extend(packet(hj_lsapi::PacketType::RespStream, body));
    }
    out.extend(packet(hj_lsapi::PacketType::RespEnd, b""));
    out
}

async fn echo_peer(listener: tokio::net::UnixListener) {
    reply_peer(listener, |env| response(echo_body(env).as_bytes())).await;
}

async fn reply_peer(
    listener: tokio::net::UnixListener,
    reply: impl Fn(&BTreeMap<String, String>) -> Vec<u8> + Clone + Send + 'static,
) {
    loop {
        let Ok((mut stream, _)) = listener.accept().await else {
            return;
        };
        let reply = reply.clone();
        tokio::spawn(async move {
            loop {
                let mut head = [0u8; 8];
                if stream.read_exact(&mut head).await.is_err() {
                    return;
                }
                let size = u32::from_le_bytes(head[4..8].try_into().unwrap()) as usize;
                let mut body = vec![0; size - 8];
                if stream.read_exact(&mut body).await.is_err() {
                    return;
                }
                if head[2] != hj_lsapi::PacketType::BeginRequest as u8 {
                    continue;
                }
                let env = server_vars(&body);
                if stream.write_all(&reply(&env)).await.is_err() {
                    return;
                }
            }
        });
    }
}

struct Peer {
    dir: PathBuf,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Peer {
    fn drop(&mut self) {
        self.task.abort();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn php_state(root: PathBuf) -> (Arc<ServerState>, Peer) {
    php_state_with_peer(root, |listener| tokio::spawn(echo_peer(listener)))
}

fn php_state_with_peer(
    root: PathBuf,
    start: impl FnOnce(tokio::net::UnixListener) -> tokio::task::JoinHandle<()>,
) -> (Arc<ServerState>, Peer) {
    let dir = temp_root("lsapi-echo");
    let socket = dir.join("php.sock");
    let listener = tokio::net::UnixListener::bind(&socket).unwrap();
    let task = start(listener);
    let mut template = hj_lsapi::SupervisorConfig::from_php_config(
        &hj_core::config::PhpConfig::default(),
        &socket,
        "",
        "",
    );
    template.children = 2;
    template.retry_timeout = Duration::from_millis(200);
    let registry =
        hj_lsapi::LsapiRegistry::new_external(template, Duration::from_secs(5), None, 1 << 20);
    let state = build_state_opts(
        root,
        TestStateOpts {
            htaccess: true,
            lsapi: Some(registry),
            ..Default::default()
        },
        |server| {
            let vhost = server.vhosts.get_mut(VHOST).unwrap();
            Arc::make_mut(vhost.config.as_mut().unwrap()).index_files =
                vec!["index.php".into(), "index.html".into()];
        },
    );
    (state, Peer { dir, task })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn php_retries_only_a_raw_get_or_head_self_redirect_once() {
    for (method, path, location, repeat, expected_status, calls) in [
        ("GET", "/a_b.php?x=1", "/a_b.php?x=1", false, 200, 2),
        (
            "HEAD",
            "/a_b.php",
            "http://canon.test/a_b.php",
            false,
            200,
            2,
        ),
        ("GET", "/a_b.php", "/a_b.php", true, 302, 2),
        ("GET", "/a%5Fb.php", "/a_b.php", false, 302, 1),
        ("GET", "/a_b.php?x=1", "/a_b.php?x=2", false, 302, 1),
        (
            "GET",
            "/a_b.php",
            "https://canon.test/a_b.php",
            false,
            302,
            1,
        ),
        ("POST", "/a_b.php", "/a_b.php", false, 302, 1),
    ] {
        let root = temp_root("php-redirect");
        std::fs::write(root.join("a_b.php"), b"<?php\n").unwrap();
        let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
        let captured = seen.clone();
        let (state, _peer) = php_state_with_peer(root, move |listener| {
            tokio::spawn(reply_peer(listener, move |env| {
                let mut attempts = captured.lock().unwrap();
                attempts.push(echo_body(env));
                if repeat || attempts.len() == 1 {
                    response_with_header(302, format!("Location: {location}").as_bytes(), b"")
                } else {
                    response(b"ok")
                }
            }))
        });
        let result = run(&state, with_headers(method, path, b"")).await;
        assert_eq!(
            result.status().as_u16(),
            expected_status,
            "{method} {path} -> {location}"
        );
        let attempts = seen.lock().unwrap();
        assert_eq!(attempts.len(), calls, "{method} {path} -> {location}");
        if calls == 2 {
            assert_eq!(
                attempts[0], attempts[1],
                "retry changed the original CGI head"
            );
            assert!(attempts[1].contains("HTTP_X_CUSTOM=kept\n"));
            assert!(attempts[1].contains(&format!("REQUEST_URI={path}\n")));
        }
    }
}

async fn echoed(resp: Response) -> (http::StatusCode, BTreeMap<String, String>) {
    let status = resp.status();
    let body = match resp.into_body() {
        Body::Full(b) => b,
        Body::Stream(s) => {
            use http_body_util::BodyExt;
            s.collect().await.unwrap().to_bytes()
        }
        Body::Empty => bytes::Bytes::new(),
        Body::File(_) => panic!("a script response is never a file"),
    };
    let text = String::from_utf8(body.to_vec()).unwrap();
    let env = text
        .lines()
        .filter_map(|l| l.split_once('='))
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    (status, env)
}

/// Regression (#947): a DirectoryIndex script reports itself in SCRIPT_NAME (OLS
/// appendIndexToUri), so PHP_SELF / framework base-path detection see the index
/// file; REQUEST_URI stays the request.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn directory_index_script_name_names_the_index() {
    let root = temp_root("php-dir-index");
    std::fs::create_dir(root.join("xf")).unwrap();
    std::fs::write(root.join("xf/index.php"), b"<?php\n").unwrap();
    std::fs::write(root.join("index.php"), b"<?php\n").unwrap();
    let (state, _peer) = php_state(root.clone());

    let (status, env) = echoed(run(&state, get(CANON_HOST, "/xf/?a=1", None)).await).await;
    assert_eq!(status, http::StatusCode::OK, "{env:?}");
    assert_eq!(env["SCRIPT_NAME"], "/xf/index.php");
    assert_eq!(env["REQUEST_URI"], "/xf/?a=1");
    assert_eq!(env["QUERY_STRING"], "a=1");
    assert!(env["SCRIPT_FILENAME"].ends_with("/xf/index.php"));

    let (_, env) = echoed(run(&state, get(CANON_HOST, "/", None)).await).await;
    assert_eq!(env["SCRIPT_NAME"], "/index.php");
    assert_eq!(env["REQUEST_URI"], "/");
}

fn with_headers(method: &str, uri: &str, body: &'static [u8]) -> Request {
    use http_body_util::BodyExt;
    http::Request::builder()
        .method(method)
        .uri(uri)
        .header(header::HOST, CANON_HOST)
        .header(header::COOKIE, "sid=abc")
        .header(header::USER_AGENT, "probe/1.0")
        .header("x-custom", "kept")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(header::CONTENT_LENGTH, body.len())
        .body(
            http_body_util::Full::new(bytes::Bytes::from_static(body))
                .map_err(|e| match e {})
                .boxed(),
        )
        .unwrap()
}

/// Regression (#948): a PHP ErrorDocument runs as an internal redirect of the
/// SAME request (LSWS httpcgitool): it keeps the inbound headers and the original
/// REQUEST_URI, gets REDIRECT_URL/REDIRECT_STATUS/REDIRECT_QUERY_STRING, and is a
/// bodyless GET (no body framing reaches the backend). A POST to a missing path
/// is a 404 that runs the ErrorDocument, not a static-handler 405.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn php_error_document_sees_original_request() {
    let root = temp_root("php-errordoc-env");
    std::fs::create_dir(root.join("ed")).unwrap();
    std::fs::write(root.join("ed/err.php"), b"<?php\n").unwrap();
    std::fs::write(root.join("present.txt"), b"static file").unwrap();
    std::fs::write(root.join(".htaccess"), "ErrorDocument 404 /ed/err.php\n").unwrap();
    let (state, _peer) = php_state(root.clone());

    for method in ["GET", "POST"] {
        let resp = run(
            &state,
            with_headers(method, "/missing/page?x=1&y=2", b"a=b"),
        )
        .await;
        let (status, env) = echoed(resp).await;
        assert_eq!(status, http::StatusCode::NOT_FOUND, "{method}: {env:?}");
        assert_eq!(env["REQUEST_URI"], "/missing/page?x=1&y=2", "{method}");
        assert_eq!(env["SCRIPT_NAME"], "/ed/err.php", "{method}");
        assert_eq!(env["QUERY_STRING"], "", "{method}");
        assert_eq!(env["REDIRECT_STATUS"], "404", "{method}");
        assert_eq!(env["REDIRECT_URL"], "/missing/page", "{method}");
        assert_eq!(env["REDIRECT_QUERY_STRING"], "x=1&y=2", "{method}");
        assert_eq!(env["REQUEST_METHOD"], "GET", "{method}");
        assert_eq!(env["HTTP_COOKIE"], "sid=abc", "{method}");
        assert_eq!(env["HTTP_USER_AGENT"], "probe/1.0", "{method}");
        assert_eq!(env["HTTP_X_CUSTOM"], "kept", "{method}");
        assert!(!env.contains_key("CONTENT_TYPE"), "{method}: {env:?}");
        assert!(!env.contains_key("HTTP_CONTENT_TYPE"), "{method}: {env:?}");
        assert!(
            env.get("CONTENT_LENGTH").is_none_or(|v| v == "0"),
            "{method}: {env:?}"
        );
    }

    // No query on the original: no REDIRECT_QUERY_STRING.
    let (_, env) = echoed(run(&state, get(CANON_HOST, "/gone", None)).await).await;
    assert_eq!(env["REQUEST_URI"], "/gone");
    assert!(!env.contains_key("REDIRECT_QUERY_STRING"), "{env:?}");

    // An existing static file still refuses a non-GET method.
    let resp = run(&state, with_headers("POST", "/present.txt", b"a=b")).await;
    assert_eq!(resp.status(), http::StatusCode::METHOD_NOT_ALLOWED);
}

fn ua_req(method: &str, uri: &str, ua: &str) -> Request {
    use http_body_util::BodyExt;
    http::Request::builder()
        .method(method)
        .uri(uri)
        .header(header::HOST, CANON_HOST)
        .header(header::USER_AGENT, ua)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .header(header::CONTENT_LENGTH, 3)
        .body(
            http_body_util::Full::new(bytes::Bytes::from_static(b"a=b"))
                .map_err(|e| match e {})
                .boxed(),
        )
        .unwrap()
}

const BAD_BOT_DENY: &str =
    "SetEnvIf User-Agent BadBot bad_bot\nOrder Allow,Deny\nAllow from all\nDeny from env=bad_bot\n";

/// A symlinked resource's target-directory chain is judged with
/// the request's real method and with that chain's own SetEnvIf, on the dispatch
/// path and on the on-core static path.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn symlinked_target_chain_sees_real_method_and_its_own_setenvif() {
    let root = temp_root("mapped-target-env");
    std::fs::create_dir(root.join("private")).unwrap();
    std::fs::write(root.join("private/real.php"), b"<?php\n").unwrap();
    std::fs::write(
        root.join("private/.htaccess"),
        "<LimitExcept GET>\nRequire all denied\n</LimitExcept>\n",
    )
    .unwrap();
    std::os::unix::fs::symlink(root.join("private/real.php"), root.join("alias.php")).unwrap();
    std::fs::create_dir(root.join("private2")).unwrap();
    std::fs::write(root.join("private2/real.php"), b"<?php\n").unwrap();
    std::fs::write(root.join("private2/real.txt"), b"static").unwrap();
    std::fs::write(root.join("private2/.htaccess"), BAD_BOT_DENY).unwrap();
    std::os::unix::fs::symlink(root.join("private2/real.php"), root.join("alias2.php")).unwrap();
    std::os::unix::fs::symlink(root.join("private2/real.txt"), root.join("alias2.txt")).unwrap();
    let (state, _peer) = php_state(root.clone());

    for (method, uri, ua, expected) in [
        ("POST", "/private/real.php", "x", 403),
        ("GET", "/private/real.php", "x", 200),
        ("GET", "/alias.php", "x", 200),
        ("POST", "/alias.php", "x", 403),
        ("PUT", "/alias.php", "x", 403),
        ("GET", "/private2/real.php", "BadBot", 403),
        ("GET", "/alias2.php", "BadBot", 403),
        ("POST", "/alias2.php", "BadBot", 403),
        ("GET", "/alias2.php", "good", 200),
        ("GET", "/alias2.txt", "BadBot", 403),
        ("GET", "/alias2.txt", "good", 200),
    ] {
        let (status, env) = echoed_any(run(&state, ua_req(method, uri, ua)).await).await;
        assert_eq!(status.as_u16(), expected, "{method} {uri} UA={ua}: {env:?}");
    }
    // The on-core path must not serve what dispatch() denies.
    let probe = |ua: &str| {
        http::Request::builder()
            .uri("/alias2.txt")
            .header(header::HOST, CANON_HOST)
            .header(header::USER_AGENT, ua)
            .body(hj_core::empty_incoming())
            .unwrap()
    };
    assert!(
        fast_serve_req(&state, &probe("BadBot")).await.is_none(),
        "on-core served a target its own SetEnvIf denies"
    );
    let served = fast_serve_req(&state, &probe("good")).await;
    assert_eq!(served.map(|r| r.status().as_u16()), Some(200));
}

/// A per-directory rewrite into another directory runs that
/// destination chain's SetEnvIf before its env-based deny (Apache's internal
/// redirect reruns mod_setenvif before access).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cross_directory_rewrite_runs_destination_setenvif_before_access() {
    let root = temp_root("rewrite-dest-env");
    std::fs::create_dir(root.join("protected")).unwrap();
    std::fs::write(root.join("protected/x.php"), b"<?php\n").unwrap();
    std::fs::write(root.join("protected/.htaccess"), BAD_BOT_DENY).unwrap();
    // An intermediate hop: /relay's own rules move the request on to /pub, whose
    // chain has no deny, so only the hop's access phase can refuse it.
    std::fs::create_dir(root.join("relay")).unwrap();
    std::fs::create_dir(root.join("pub")).unwrap();
    std::fs::write(root.join("pub/y.php"), b"<?php\n").unwrap();
    std::fs::write(
        root.join("relay/.htaccess"),
        format!("{BAD_BOT_DENY}RewriteEngine On\nRewriteRule ^x\\.php$ /pub/y.php [L]\n"),
    )
    .unwrap();
    std::fs::write(
        root.join(".htaccess"),
        "RewriteEngine On\nRewriteRule ^go$ /protected/x.php [L]\nRewriteRule ^hop$ /relay/x.php [L]\n",
    )
    .unwrap();
    let (state, _peer) = php_state(root.clone());
    for (method, uri, ua, expected, script) in [
        ("GET", "/protected/x.php", "BadBot", 403, ""),
        ("GET", "/protected/x.php", "good", 200, "/protected/x.php"),
        ("GET", "/go", "BadBot", 403, ""),
        ("POST", "/go", "BadBot", 403, ""),
        ("GET", "/go", "good", 200, "/protected/x.php"),
        ("GET", "/hop", "BadBot", 403, ""),
        ("POST", "/hop", "BadBot", 403, ""),
        ("GET", "/hop", "good", 200, "/pub/y.php"),
    ] {
        let (status, env) = echoed_any(run(&state, ua_req(method, uri, ua)).await).await;
        assert_eq!(status.as_u16(), expected, "{method} {uri} UA={ua}: {env:?}");
        if expected == 200 {
            assert!(env["SCRIPT_FILENAME"].ends_with(script), "{uri}: {env:?}");
        }
    }
}

/// [`echoed`] for a response that may be a static file or an error page.
async fn echoed_any(resp: Response) -> (http::StatusCode, BTreeMap<String, String>) {
    if matches!(resp.body(), Body::File(_)) {
        return (resp.status(), BTreeMap::new());
    }
    echoed(resp).await
}

/// On-core rewritten front-controller GETs (e.g. XenForo / Laravel / WP
/// `RewriteRule ^.*$ index.php [NC,L]` and query-rewriting `RewriteRule ^q/(.+)$ index.php?slug=$1 [QSA,L]`)
/// must prepare `PreparedFastLsapi` even under `--fast-early-bridge on`, produce
/// byte-for-byte identical CGI `SCRIPT_NAME`, `QUERY_STRING`, `REDIRECT_URL`,
/// and `REQUEST_URI` vs `dispatch()`, and flip the ORIGINAL pre-rewrite path
/// in `script_memo` when a response opts back into caching.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn oncore_rewritten_front_controller_cgi_parity_and_flip() {
    let root = temp_root("oncore-rewrite-fc");
    std::fs::write(root.join("index.php"), b"<?php\n").unwrap();
    std::fs::write(
        root.join(".htaccess"),
        "RewriteEngine On\n\
         RewriteRule ^q/(.+)$ index.php?slug=$1 [QSA,L]\n\
         RewriteCond %{REQUEST_FILENAME} !-f\n\
         RewriteCond %{REQUEST_FILENAME} !-d\n\
         RewriteRule ^.*$ index.php [NC,L]\n",
    )
    .unwrap();
    let dir = temp_root("lsapi-echo-fc");
    let socket = dir.join("php.sock");
    let listener = tokio::net::UnixListener::bind(&socket).unwrap();
    let task = tokio::spawn(echo_peer(listener));
    let _peer = Peer { dir, task };
    let mut template = hj_lsapi::SupervisorConfig::from_php_config(
        &hj_core::config::PhpConfig::default(),
        &socket,
        "",
        "",
    );
    template.children = 2;
    template.retry_timeout = Duration::from_millis(200);
    let registry =
        hj_lsapi::LsapiRegistry::new_external(template, Duration::from_secs(5), None, 1 << 20);
    let state = build_state_opts(
        root.clone(),
        TestStateOpts {
            htaccess: true,
            lsapi: Some(registry),
            page_cache: Some(Arc::new(hj_pagecache::PageStore::new(
                hj_pagecache::StoreConfig {
                    path_presence: true,
                    ..Default::default()
                },
            ))),
            ..Default::default()
        },
        |server| {
            let vhost = server.vhosts.get_mut(VHOST).unwrap();
            Arc::make_mut(vhost.config.as_mut().unwrap()).index_files =
                vec!["index.php".into(), "index.html".into()];
        },
    );
    state
        .early_bridge
        .set_mode(crate::pipeline::early_bridge::Mode::On);

    for (uri, path_only, query_only, expected_qs) in [
        (
            "/threads/foo.123/?page=2",
            "/threads/foo.123/",
            "page=2",
            "page=2",
        ),
        ("/q/bar?x=1", "/q/bar", "x=1", "slug=bar&x=1"),
    ] {
        // 1. Capture ground-truth CGI env from full Tokio dispatch().
        let (_, dispatch_env) = echoed(run(&state, get(CANON_HOST, uri, None)).await).await;
        assert_eq!(dispatch_env["SCRIPT_NAME"], "/index.php", "{uri}");
        assert_eq!(dispatch_env["QUERY_STRING"], expected_qs, "{uri}");
        assert_eq!(dispatch_env["REDIRECT_URL"], path_only, "{uri}");
        assert_eq!(dispatch_env["REQUEST_URI"], uri, "{uri}");

        // 2. Teach script_memo that this route answered without cache opt-in.
        for _ in 0..4 {
            crate::script_memo::learn(state.generation, VHOST, path_only, query_only);
        }
        assert!(
            crate::script_memo::allows(state.generation, VHOST, path_only, query_only),
            "script_memo did not learn {uri}"
        );

        // 3. Call fast_serve_inner with lsapi_out under early_bridge::Mode::On.
        let req = get(CANON_HOST, uri, None);
        let mut lsapi_out = None;
        let resp = crate::pipeline::fast_serve_inner(
            &state,
            LISTENER,
            "127.0.0.1".parse().unwrap(),
            "127.0.0.1:80".parse().unwrap(),
            12345,
            false,
            false,
            false,
            hj_core::Proto::Http1,
            None,
            &req,
            false,
            false,
            Some(&mut lsapi_out),
            None,
            crate::pipeline::fast_serve::PageFiles::Forward,
        )
        .await;
        assert!(
            resp.is_none(),
            "expected LSAPI handoff, not static/cache response for {uri}"
        );
        let prep = lsapi_out.unwrap_or_else(|| {
            let bridges: Vec<_> = state
                .metrics
                .fast_bridge
                .snapshot()
                .filter(|(_, n)| *n > 0)
                .collect();
            panic!(
                "expected on-core PreparedFastLsapi for learned rewritten GET {uri}; bridges: {bridges:?}"
            );
        });
        assert_eq!(
            prep.orig_path_override.as_deref(),
            Some(path_only),
            "orig_path_override must preserve pre-rewrite path for {uri}"
        );
        assert_eq!(
            prep.script.script_name.as_deref(),
            Some("/index.php"),
            "{uri}"
        );
        let ctx_env: BTreeMap<&str, &str> = prep
            .ctx
            .env
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        assert_eq!(
            ctx_env.get("SCRIPT_NAME").copied(),
            Some("/index.php"),
            "{uri}"
        );
        assert_eq!(
            ctx_env.get("QUERY_STRING").copied(),
            Some(expected_qs),
            "{uri}"
        );
        assert_eq!(
            ctx_env.get("REDIRECT_URL").copied(),
            Some(path_only),
            "{uri}"
        );

        // 4. Verify forget_script_memo flips the ORIGINAL pre-rewrite URL.
        let cacheable_resp = http::Response::builder()
            .status(200)
            .header("x-litespeed-cache-control", "public,max-age=60")
            .body(Body::Empty)
            .unwrap();
        crate::pipeline::forget_script_memo(&state, &prep, &req, &cacheable_resp);
        assert!(
            !crate::script_memo::allows(state.generation, VHOST, path_only, query_only),
            "forget_script_memo must flip original path {uri}"
        );
    }
}

/// Path A Pillar 1: a small rewritten front-controller POST (`/threads/foo.123/add-reply?x=1`
/// -> `/index.php`) qualifies for on-core `PreparedFastLsapi` under `early_bridge::Mode::On`
/// with full CGI env parity (`SCRIPT_NAME`, `QUERY_STRING`, `REDIRECT_URL`), finishes on-core
/// with `X-LiteSpeed-Cache-Control: no-cache` stripped on both 200 and 422, and still hands
/// back to dispatch when `X-LiteSpeed-Purge` or a login-changing `Set-Cookie` is returned.
#[tokio::test]
async fn oncore_rewritten_front_controller_post_cgi_parity_and_nocache_finish() {
    use http_body_util::BodyExt as _;
    let root = temp_root("oncore-rewrite-fc-post");
    std::fs::write(root.join("index.php"), b"<?php\n").unwrap();
    std::fs::write(
        root.join(".htaccess"),
        "RewriteEngine On\n\
         RewriteCond %{REQUEST_FILENAME} !-f\n\
         RewriteCond %{REQUEST_FILENAME} !-d\n\
         RewriteRule ^.*$ index.php [NC,L]\n",
    )
    .unwrap();
    let dir = temp_root("lsapi-echo-fc-post");
    let socket = dir.join("php.sock");
    let listener = tokio::net::UnixListener::bind(&socket).unwrap();
    let task = tokio::spawn(echo_peer(listener));
    let _peer = Peer { dir, task };
    let mut template = hj_lsapi::SupervisorConfig::from_php_config(
        &hj_core::config::PhpConfig::default(),
        &socket,
        "",
        "",
    );
    template.children = 2;
    template.retry_timeout = Duration::from_millis(200);
    let registry =
        hj_lsapi::LsapiRegistry::new_external(template, Duration::from_secs(5), None, 1 << 20);
    let state = build_state_opts(
        root.clone(),
        TestStateOpts {
            htaccess: true,
            lsapi: Some(registry),
            page_cache: Some(Arc::new(hj_pagecache::PageStore::new(
                hj_pagecache::StoreConfig {
                    path_presence: true,
                    private_enabled: true,
                    private_session_cookie: "xf_session".into(),
                    private_user_cookie: "xf_user".into(),
                    ..Default::default()
                },
            ))),
            ..Default::default()
        },
        |server| {
            let vhost = server.vhosts.get_mut(VHOST).unwrap();
            let vc = Arc::make_mut(vhost.config.as_mut().unwrap());
            vc.index_files = vec!["index.php".into(), "index.html".into()];
            vc.cache_policy = Some(hj_core::config::VhostCachePolicy {
                enable_cache: true,
                enable_private: true,
                ..Default::default()
            });
        },
    );
    state
        .early_bridge
        .set_mode(crate::pipeline::early_bridge::Mode::On);

    let uri = "/threads/foo.123/add-reply?x=1";
    let body_bytes = bytes::Bytes::from_static(b"message=hello&_xfToken=tok");
    let make_post = |cookie: Option<&str>| {
        let mut b = http::Request::builder()
            .method(http::Method::POST)
            .uri(uri)
            .header("host", CANON_HOST)
            .header("content-type", "application/x-www-form-urlencoded")
            .header("content-length", body_bytes.len().to_string());
        if let Some(c) = cookie {
            b = b.header("cookie", c);
        }
        b.body(
            http_body_util::Full::new(body_bytes.clone())
                .map_err(|e| -> hj_core::body::BoxError { match e {} })
                .boxed(),
        )
        .unwrap()
    };

    // 0. Capture ground-truth CGI env from full Tokio dispatch() (which also warms
    //    `LsapiRegistry::default_monoio_target()`).
    let (_, dispatch_env) = echoed(run(&state, make_post(None)).await).await;
    assert_eq!(dispatch_env["REQUEST_METHOD"], "POST");
    assert_eq!(dispatch_env["SCRIPT_NAME"], "/index.php");
    assert_eq!(dispatch_env["QUERY_STRING"], "x=1");
    assert_eq!(dispatch_env["REDIRECT_URL"], "/threads/foo.123/add-reply");

    // 1. Both cookieless and member-cookied rewritten POSTs prepare on-core (second hit
    //    also exercises `FAST_SCRIPT_ROUTE_MEMO` for POST).
    for cookie in [
        None,
        None,
        Some("xf_user=42; xf_session=sess_post_test"),
        Some("xf_user=42; xf_session=sess_post_test"),
    ] {
        let req = make_post(cookie);
        let mut lsapi_out = None;
        let resp = crate::pipeline::fast_serve_inner(
            &state,
            LISTENER,
            "127.0.0.1".parse().unwrap(),
            "127.0.0.1:80".parse().unwrap(),
            12345,
            false,
            false,
            false,
            hj_core::Proto::Http1,
            None,
            &req,
            false,
            false,
            Some(&mut lsapi_out),
            None,
            crate::pipeline::fast_serve::PageFiles::Forward,
        )
        .await;
        assert!(resp.is_none());
        let prep = lsapi_out.unwrap_or_else(|| {
            let bridges: Vec<_> = state
                .metrics
                .fast_bridge
                .snapshot()
                .filter(|(_, n)| *n > 0)
                .collect();
            panic!("rewritten front-controller POST must prepare on-core (cookie={cookie:?}, bridges={bridges:?})");
        });
        assert_eq!(prep.script.script_name.as_deref(), Some("/index.php"));
        assert_eq!(
            prep.orig_path_override.as_deref(),
            Some("/threads/foo.123/add-reply")
        );
        let ctx_env: BTreeMap<&str, &str> = prep
            .ctx
            .env
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        assert_eq!(ctx_env.get("SCRIPT_NAME").copied(), Some("/index.php"));
        assert_eq!(ctx_env.get("QUERY_STRING").copied(), Some("x=1"));
        assert_eq!(
            ctx_env.get("REDIRECT_URL").copied(),
            Some("/threads/foo.123/add-reply")
        );
    }

    // 2. Verify `finish_fast_lsapi` finishes 200 and 422 POSTs with `X-LiteSpeed-Cache-Control: no-cache`
    //    on-core (stripping the control header), while handing back purge and login-change responses.
    let run_finish = |resp: http::Response<Body>| async {
        let req = make_post(Some("xf_user=42; xf_session=sess_post_test"));
        let mut lsapi_out = None;
        let _ = crate::pipeline::fast_serve_inner(
            &state,
            LISTENER,
            "127.0.0.1".parse().unwrap(),
            "127.0.0.1:80".parse().unwrap(),
            12345,
            false,
            false,
            false,
            hj_core::Proto::Http1,
            None,
            &req,
            false,
            false,
            Some(&mut lsapi_out),
            None,
            crate::pipeline::fast_serve::PageFiles::Forward,
        )
        .await;
        let prep = lsapi_out.expect("POST prep");
        crate::pipeline::oncore_lsapi::finish_fast_lsapi(
            &state,
            prep.into_inner(),
            &req,
            resp,
            std::time::Instant::now(),
            Duration::ZERO,
            Duration::from_micros(50),
        )
    };

    for status in [200u16, 422u16] {
        let resp = http::Response::builder()
            .status(status)
            .header("x-litespeed-cache-control", "no-cache")
            .body(Body::Full(bytes::Bytes::from_static(b"{\"ok\":true}")))
            .unwrap();
        let finished = run_finish(resp).await.unwrap_or_else(|_| {
            panic!("POST {status} with non-purge control header must finish on-core")
        });
        assert_eq!(finished.status().as_u16(), status);
        assert!(
            !finished.headers().contains_key("x-litespeed-cache-control"),
            "control header must be stripped on-core"
        );
    }

    let purge_resp = http::Response::builder()
        .status(200)
        .header("x-litespeed-purge", "tag=T123")
        .body(Body::Empty)
        .unwrap();
    assert!(
        run_finish(purge_resp).await.is_err(),
        "POST with X-LiteSpeed-Purge must hand back to dispatch"
    );

    let logout_resp = http::Response::builder()
        .status(200)
        .header("set-cookie", "xf_user=deleted; Max-Age=0; path=/")
        .body(Body::Empty)
        .unwrap();
    assert!(
        run_finish(logout_resp).await.is_err(),
        "POST changing login cookie must hand back to dispatch"
    );
}

/// Path A Pillar 2: non-cacheable logged-in member GETs learn in a separate `member=true`
/// `script_memo` cohort, run on-core when `!store.may_hold_path`, stay isolated from guest
/// cacheability, and flip off + hand back on `X-LiteSpeed-Cache-Control: private` or `Set-Cookie`.
#[tokio::test]
async fn oncore_member_script_memo_isolated_from_guest_and_flips_cleanly() {
    let root = temp_root("oncore-member-memo");
    std::fs::write(root.join("index.php"), b"<?php\n").unwrap();
    std::fs::write(
        root.join(".htaccess"),
        "RewriteEngine On\n\
         RewriteCond %{REQUEST_FILENAME} !-f\n\
         RewriteCond %{REQUEST_FILENAME} !-d\n\
         RewriteRule ^.*$ index.php [NC,L]\n",
    )
    .unwrap();
    let dir = temp_root("lsapi-echo-member-memo");
    let socket = dir.join("php.sock");
    let listener = tokio::net::UnixListener::bind(&socket).unwrap();
    let task = tokio::spawn(echo_peer(listener));
    let _peer = Peer { dir, task };
    let mut template = hj_lsapi::SupervisorConfig::from_php_config(
        &hj_core::config::PhpConfig::default(),
        &socket,
        "",
        "",
    );
    template.children = 2;
    template.retry_timeout = Duration::from_millis(200);
    let registry =
        hj_lsapi::LsapiRegistry::new_external(template, Duration::from_secs(5), None, 1 << 20);
    let state = build_state_opts(
        root.clone(),
        TestStateOpts {
            htaccess: true,
            lsapi: Some(registry),
            page_cache: Some(Arc::new(hj_pagecache::PageStore::new(
                hj_pagecache::StoreConfig {
                    path_presence: true,
                    private_enabled: true,
                    private_session_cookie: "xf_session".into(),
                    private_user_cookie: "xf_user".into(),
                    ..Default::default()
                },
            ))),
            ..Default::default()
        },
        |server| {
            server.tuning.enable_dyn_gzip = true;
            let vhost = server.vhosts.get_mut(VHOST).unwrap();
            let vc = Arc::make_mut(vhost.config.as_mut().unwrap());
            vc.index_files = vec!["index.php".into(), "index.html".into()];
            vc.cache_policy = Some(hj_core::config::VhostCachePolicy {
                enable_cache: true,
                enable_private: true,
                ..Default::default()
            });
        },
    );
    state
        .early_bridge
        .set_mode(crate::pipeline::early_bridge::Mode::On);

    // A parallel test promotes the guest wildcard for /conversations/popup
    // in the same process-wide table. Use an independent path for this cohort.
    let path = "/conversations/member-popup";
    let query = "_xfResponseType=json";
    let uri = "/conversations/member-popup?_xfResponseType=json";
    let member_cookie = "xf_user=99; xf_session=mem_sess_abc123";

    let make_member_get = || {
        http::Request::builder()
            .method(http::Method::GET)
            .uri(uri)
            .header("host", CANON_HOST)
            .header("cookie", member_cookie)
            .body(hj_core::body::empty_incoming())
            .unwrap()
    };

    // Drive 4 non-cacheable member GETs through full dispatch() to warm
    // `default_monoio_target()` and exercise `lscache::learn_script_memo`
    // end-to-end; guest cohort must stay unlearned.
    for _ in 0..4 {
        let _ = echoed(run(&state, make_member_get()).await).await;
    }
    assert!(crate::script_memo::allows_for(
        state.generation,
        VHOST,
        path,
        query,
        true
    ));
    assert!(!crate::script_memo::allows_for(
        state.generation,
        VHOST,
        path,
        query,
        false
    ));

    // Guest GET must NOT take the member-learned on-core path.
    let guest_req = get(CANON_HOST, uri, None);
    let mut guest_out = None;
    let _ = crate::pipeline::fast_serve_inner(
        &state,
        LISTENER,
        "127.0.0.1".parse().unwrap(),
        "127.0.0.1:80".parse().unwrap(),
        12345,
        false,
        false,
        false,
        hj_core::Proto::Http1,
        None,
        &guest_req,
        false,
        false,
        Some(&mut guest_out),
        None,
        crate::pipeline::fast_serve::PageFiles::Forward,
    )
    .await;
    assert!(
        guest_out.is_none(),
        "guest GET must not use member-learned script_memo entry"
    );

    // Member GET takes on-core path (twice to exercise FAST_SCRIPT_ROUTE_MEMO hit).
    let mut preps = Vec::new();
    for _ in 0..2 {
        let req = make_member_get();
        let mut lsapi_out = None;
        let resp = crate::pipeline::fast_serve_inner(
            &state,
            LISTENER,
            "127.0.0.1".parse().unwrap(),
            "127.0.0.1:80".parse().unwrap(),
            12345,
            false,
            false,
            false,
            hj_core::Proto::Http1,
            None,
            &req,
            false,
            false,
            Some(&mut lsapi_out),
            None,
            crate::pipeline::fast_serve::PageFiles::Forward,
        )
        .await;
        assert!(resp.is_none());
        preps.push(lsapi_out.unwrap_or_else(|| {
            let bridges: Vec<_> = state
                .metrics
                .fast_bridge
                .snapshot()
                .filter(|(_, n)| *n > 0)
                .collect();
            panic!("learned member GET must prepare on-core (bridges={bridges:?})");
        }));
    }

    // A page too large to compress on a multiplexed connection's core goes back to
    // dispatch as well. That alone leaves the cohort on.
    let mut req = make_member_get();
    req.headers_mut().insert(
        http::header::ACCEPT_ENCODING,
        http::HeaderValue::from_static("gzip"),
    );
    let mut finish = |control: Option<&str>| {
        let mut response = http::Response::builder().status(200);
        if let Some(control) = control {
            response = response.header("x-litespeed-cache-control", control);
        }
        crate::pipeline::oncore_lsapi::finish_fast_lsapi_inner(
            &state,
            preps.pop().unwrap().into_inner(),
            &req,
            response
                .body(Body::Full(bytes::Bytes::from(vec![b'x'; 64 * 1024])))
                .unwrap(),
            std::time::Instant::now(),
            Duration::ZERO,
            Duration::from_micros(50),
            2,
        )
    };
    assert!(finish(None).is_err(), "a large page leaves the core");
    assert!(crate::script_memo::allows_for(
        state.generation,
        VHOST,
        path,
        query,
        true
    ));

    // If the member route starts opting into private cache, the response is handed back
    // and only the member cohort flips off, whatever its size.
    assert!(
        finish(Some("private, max-age=60")).is_err(),
        "member GET with private cache opt-in must hand back to dispatch"
    );
    assert!(
        !crate::script_memo::allows_for(state.generation, VHOST, path, query, true),
        "member cohort must flip off after private cache opt-in"
    );
}

#[tokio::test]
async fn query_agnostic_script_route_memo_promotes_and_injects_live_query() {
    let root = temp_root("query-agnostic-script-memo");
    std::fs::write(root.join("index.php"), b"<?php\n").unwrap();
    std::fs::write(
        root.join(".htaccess"),
        "CacheLookup on\n\
         RewriteEngine On\n\
         RewriteCond %{REQUEST_FILENAME} !-f\n\
         RewriteCond %{REQUEST_FILENAME} !-d\n\
         RewriteRule ^.*$ index.php [NC,L]\n",
    )
    .unwrap();
    let dir = temp_root("lsapi-echo-query-agnostic");
    let socket = dir.join("php.sock");
    let listener = tokio::net::UnixListener::bind(&socket).unwrap();
    let task = tokio::spawn(echo_peer(listener));
    let _peer = Peer { dir, task };
    let mut template = hj_lsapi::SupervisorConfig::from_php_config(
        &hj_core::config::PhpConfig::default(),
        &socket,
        "",
        "",
    );
    template.children = 2;
    template.retry_timeout = Duration::from_millis(200);
    let registry =
        hj_lsapi::LsapiRegistry::new_external(template, Duration::from_secs(5), None, 1 << 20);
    let state = build_state_opts(
        root,
        TestStateOpts {
            htaccess: true,
            lsapi: Some(registry),
            page_cache: Some(Arc::new(hj_pagecache::PageStore::new(
                hj_pagecache::StoreConfig {
                    path_presence: true,
                    ..Default::default()
                },
            ))),
            ..Default::default()
        },
        |server| {
            let vhost = server.vhosts.get_mut(VHOST).unwrap();
            let vc = Arc::make_mut(vhost.config.as_mut().unwrap());
            vc.index_files = vec!["index.php".into(), "index.html".into()];
            vc.cache_policy = Some(hj_core::config::VhostCachePolicy {
                enable_cache: true,
                ..Default::default()
            });
        },
    );
    state
        .early_bridge
        .set_mode(crate::pipeline::early_bridge::Mode::On);

    let make_get = |token: &str| {
        let uri = format!("/conversations/popup?_xfToken={token}");
        get(CANON_HOST, &uri, None)
    };

    // 1. Send 4 distinct queries through full dispatch(): each returns a plain
    //    uncached 200 and teaches `script_memo`; the 4th promotes `/conversations/popup`
    //    to the query-agnostic wildcard tier.
    for token in ["t1", "t2", "t3", "t4"] {
        let (_, env) = echoed(run(&state, make_get(token)).await).await;
        assert_eq!(env["SCRIPT_NAME"], "/index.php");
        assert_eq!(env["QUERY_STRING"], format!("_xfToken={token}"));
        assert_eq!(env["REDIRECT_URL"], "/conversations/popup");
    }

    // 2. Unseen queries `t5` (populates query-agnostic FAST_SCRIPT_ROUTE_MEMO) and
    //    `t6` (hits FAST_SCRIPT_ROUTE_MEMO's wildcard slot) must both prepare on-core
    //    and inject the LIVE `QUERY_STRING` (`_xfToken=t5`, `_xfToken=t6`).
    let served_before = crate::script_memo::SERVED.load(std::sync::atomic::Ordering::Relaxed);
    for token in ["t5", "t6"] {
        let req = make_get(token);
        let mut lsapi_out = None;
        let resp = crate::pipeline::fast_serve_inner(
            &state,
            LISTENER,
            "127.0.0.1".parse().unwrap(),
            "127.0.0.1:80".parse().unwrap(),
            12345,
            false,
            false,
            false,
            hj_core::Proto::Http1,
            None,
            &req,
            false,
            false,
            Some(&mut lsapi_out),
            None,
            crate::pipeline::fast_serve::PageFiles::Forward,
        )
        .await;
        assert!(resp.is_none());
        let prep = lsapi_out.unwrap_or_else(|| {
            panic!("promoted unique-query GET (_xfToken={token}) must prepare on-core");
        });
        let ctx_env: BTreeMap<&str, &str> = prep
            .ctx
            .env
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        assert_eq!(ctx_env.get("SCRIPT_NAME").copied(), Some("/index.php"));
        assert_eq!(
            ctx_env.get("QUERY_STRING").copied(),
            Some(format!("_xfToken={token}").as_str())
        );
        assert_eq!(
            ctx_env.get("REDIRECT_URL").copied(),
            Some("/conversations/popup")
        );

        let plain_resp = http::Response::builder()
            .status(200)
            .body(Body::Empty)
            .unwrap();
        assert!(
            crate::pipeline::oncore_lsapi::finish_fast_lsapi(
                &state,
                prep.into_inner(),
                &req,
                plain_resp,
                std::time::Instant::now(),
                Duration::ZERO,
                Duration::from_micros(50),
            )
            .is_ok(),
            "plain 200 on promoted unique-query GET must finish on-core"
        );
    }
    let served_after = crate::script_memo::SERVED.load(std::sync::atomic::Ordering::Relaxed);
    assert!(
        served_after >= served_before + 2,
        "script_memo::SERVED must increment for both unseen queries ({served_before} -> {served_after})"
    );
}

/// A script reached through a symlink is judged by its target directory's own
/// access rules. The on-core route memo must not let a refused client run it
/// after an allowed one (the URL's chain alone said nothing about the target).
#[tokio::test]
async fn script_route_memo_never_skips_symlink_target_ip_rules() {
    let root = temp_root("route-memo-symlink-target");
    std::fs::create_dir(root.join("restricted")).unwrap();
    std::fs::write(root.join("restricted/tool.php"), b"<?php\n").unwrap();
    std::fs::write(
        root.join("restricted/.htaccess"),
        "Order Deny,Allow\nDeny from all\nAllow from 127.0.0.2\n",
    )
    .unwrap();
    std::os::unix::fs::symlink(root.join("restricted/tool.php"), root.join("tool.php")).unwrap();
    let (state, _peer) = php_state(root.clone());
    state
        .early_bridge
        .set_mode(crate::pipeline::early_bridge::Mode::On);
    // A first dispatched PHP request brings up the on-core pool target.
    std::fs::write(root.join("warm.php"), b"<?php\n").unwrap();
    let (status, _) = echoed(run(&state, get(CANON_HOST, "/warm.php", None)).await).await;
    assert_eq!(status, http::StatusCode::OK);

    let prepare = |peer: &'static str| {
        let state = Arc::clone(&state);
        async move {
            let req = get(CANON_HOST, "/tool.php", None);
            let mut lsapi_out = None;
            let resp = crate::pipeline::fast_serve_inner(
                &state,
                LISTENER,
                peer.parse().unwrap(),
                "127.0.0.1:80".parse().unwrap(),
                12345,
                false,
                false,
                false,
                hj_core::Proto::Http1,
                None,
                &req,
                false,
                false,
                Some(&mut lsapi_out),
                None,
                crate::pipeline::fast_serve::PageFiles::Forward,
            )
            .await;
            (
                resp.is_none() && lsapi_out.is_some(),
                resp.map(|r| r.status()),
            )
        }
    };
    for round in 0..3 {
        let (allowed_on_core, _) = prepare("127.0.0.2").await;
        assert!(
            allowed_on_core,
            "round {round}: allowed client should run on-core"
        );
        let (refused_on_core, _) = prepare("127.0.0.3").await;
        assert!(
            !refused_on_core,
            "round {round}: refused client ran the script on-core"
        );
    }
}

/// `UnsetEnv` of a variable the server itself sets holds for every request, also for one
/// whose route comes from the memo.
#[tokio::test]
async fn script_route_memo_keeps_a_rules_change_to_a_server_variable() {
    let root = temp_root("route-memo-server-env");
    std::fs::write(root.join("tool.php"), b"<?php\n").unwrap();
    std::fs::write(
        root.join(".htaccess"),
        "UnsetEnv HTTPS\nUnsetEnv HTTP_ACCEPT_ENCODING\nSetEnv APP live\n",
    )
    .unwrap();
    let (state, _peer) = php_state(root.clone());
    state
        .early_bridge
        .set_mode(crate::pipeline::early_bridge::Mode::On);
    let (status, _) = echoed(run(&state, get(CANON_HOST, "/tool.php", None)).await).await;
    assert_eq!(status, http::StatusCode::OK);
    for (round, (tls, ae)) in [(false, None), (false, Some("gzip")), (true, Some("gzip"))]
        .into_iter()
        .flat_map(|shape| [shape; 2])
        .enumerate()
    {
        let mut req = get(CANON_HOST, "/tool.php", None);
        if let Some(ae) = ae {
            req.headers_mut()
                .insert(http::header::ACCEPT_ENCODING, ae.parse().unwrap());
        }
        let mut lsapi_out = None;
        let resp = crate::pipeline::fast_serve_inner(
            &state,
            LISTENER,
            "127.0.0.1".parse().unwrap(),
            "127.0.0.1:443".parse().unwrap(),
            12345,
            tls,
            false,
            false,
            hj_core::Proto::Http1,
            None,
            &req,
            false,
            false,
            Some(&mut lsapi_out),
            None,
            crate::pipeline::fast_serve::PageFiles::Forward,
        )
        .await;
        assert!(resp.is_none());
        let ctx = lsapi_out
            .expect("prepared for the serving core")
            .into_inner()
            .ctx;
        assert_eq!(ctx.get_env("APP"), Some("live"), "round {round}");
        assert_eq!(ctx.get_env("HTTPS"), None, "round {round}");
        assert_eq!(ctx.get_env("HTTP_ACCEPT_ENCODING"), None, "round {round}");
    }
}

/// A rule may write what the first request happened to send. A later request that sends
/// something else still gets the rule's value.
#[tokio::test]
async fn script_route_memo_keeps_a_rules_own_value_for_later_requests() {
    let rules = [
        "SetEnv HTTP_ACCEPT_ENCODING identity\nSetEnv QUERY_STRING fixed=1\n",
        "SetEnvIf Host . HTTP_ACCEPT_ENCODING=identity QUERY_STRING=fixed=1\n",
        "RewriteEngine on\nRewriteRule ^ - [E=HTTP_ACCEPT_ENCODING:identity,E=QUERY_STRING:fixed=1]\n",
    ];
    for (i, rule) in rules.into_iter().enumerate() {
        let root = temp_root(&format!("route-memo-own-value-{i}"));
        std::fs::write(root.join("tool.php"), b"<?php\n").unwrap();
        std::fs::write(root.join(".htaccess"), rule).unwrap();
        let (state, _peer) = php_state(root.clone());
        state
            .early_bridge
            .set_mode(crate::pipeline::early_bridge::Mode::On);
        let (status, _) =
            echoed(run(&state, get(CANON_HOST, "/tool.php?fixed=1", None)).await).await;
        assert_eq!(status, http::StatusCode::OK);
        for (query, ae) in [
            ("fixed=1", "identity"),
            ("fixed=1", "gzip"),
            ("q=2", "gzip"),
        ] {
            let mut req = get(CANON_HOST, &format!("/tool.php?{query}"), None);
            req.headers_mut()
                .insert(http::header::ACCEPT_ENCODING, ae.parse().unwrap());
            let mut lsapi_out = None;
            let resp = crate::pipeline::fast_serve_inner(
                &state,
                LISTENER,
                "127.0.0.1".parse().unwrap(),
                "127.0.0.1:80".parse().unwrap(),
                12345,
                false,
                false,
                false,
                hj_core::Proto::Http1,
                None,
                &req,
                false,
                false,
                Some(&mut lsapi_out),
                None,
                crate::pipeline::fast_serve::PageFiles::Forward,
            )
            .await;
            assert!(resp.is_none());
            let ctx = lsapi_out
                .expect("prepared for the serving core")
                .into_inner()
                .ctx;
            let got = ["HTTP_ACCEPT_ENCODING", "QUERY_STRING"].map(|k| ctx.get_env(k));
            assert_eq!(
                got,
                [Some("identity"), Some("fixed=1")],
                "{rule:?} {query} {ae}"
            );
        }
    }
}

/// Whether `req` from `peer` is prepared for the on-core LSAPI path.
async fn prepared_on_core(state: &Arc<ServerState>, peer: &str, req: Request) -> bool {
    let mut lsapi_out = None;
    let resp = crate::pipeline::fast_serve_inner(
        state,
        LISTENER,
        peer.parse().unwrap(),
        "127.0.0.1:80".parse().unwrap(),
        12345,
        false,
        false,
        false,
        hj_core::Proto::Http1,
        None,
        &req,
        false,
        false,
        Some(&mut lsapi_out),
        None,
        crate::pipeline::fast_serve::PageFiles::Forward,
    )
    .await;
    resp.is_none() && lsapi_out.is_some()
}

/// An empty query is dropped before PHP sees the URL, whichever way the request takes: an
/// application that compares `REQUEST_URI` with its own address would answer with a redirect.
#[tokio::test]
async fn php_never_sees_an_empty_query() {
    let root = temp_root("empty-query");
    std::fs::write(root.join("tool.php"), b"<?php\n").unwrap();
    let (state, _peer) = php_state(root.clone());
    let (status, env) = echoed(run(&state, get(CANON_HOST, "/tool.php?", None)).await).await;
    assert_eq!(status, http::StatusCode::OK);
    assert_eq!(env["REQUEST_URI"], "/tool.php");
    for (target, on_core) in [
        ("/tool.php", oncore_lsapi::oncore_lsapi_enabled()),
        ("/tool.php?q", oncore_lsapi::oncore_lsapi_enabled()),
        // The serving core sends the target as it came, so this one is for `dispatch`.
        ("/tool.php?", false),
    ] {
        let request = get(CANON_HOST, target, None);
        assert_eq!(
            prepared_on_core(&state, "127.0.0.1", request).await,
            on_core,
            "{target}"
        );
    }
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rewritten_dynamic_get_keeps_its_query_and_rechecks_the_target_context() {
    let root = temp_root("rewritten-lsapi");
    std::fs::write(root.join("run.dyn"), b"<?php\n").unwrap();
    std::fs::write(
        root.join(".htaccess"),
        "RewriteEngine On\nRewriteRule ^alias$ /run.dyn [L]\n",
    )
    .unwrap();
    let (base, _peer) = php_state(root.clone());
    let mut config = (*base.server).clone();
    let vh = Arc::make_mut(
        config
            .vhosts
            .get_mut(VHOST)
            .unwrap()
            .config
            .as_mut()
            .unwrap(),
    );
    vh.script_handlers.push(ScriptHandler {
        suffix: "dyn".into(),
        kind: ContextKind::Lsapi,
        handler: "php".into(),
        path_prefix: String::new(),
    });
    let mut route = plain_context(ContextKind::Static, "/run.dyn");
    route.bandwidth_limit = 200;
    vh.contexts.push(route);
    let allowed = ServerState::reload(&base, Arc::new(config.clone())).unwrap();
    for query in ["q=one", "q=two"] {
        let path = format!("/alias?{query}");
        let (status, env) = echoed(run(&allowed, get(CANON_HOST, &path, None)).await).await;
        assert_eq!(status, 200, "{env:?}");
        assert_eq!(env["SCRIPT_NAME"], "/run.dyn");
        assert_eq!(env["QUERY_STRING"], query);
        assert_eq!(env["REQUEST_URI"], path);
        assert_eq!(
            prepared_on_core(&allowed, "127.0.0.1", get(CANON_HOST, &path, None)).await,
            oncore_lsapi::oncore_lsapi_enabled()
        );
    }
    let vh = Arc::make_mut(
        config
            .vhosts
            .get_mut(VHOST)
            .unwrap()
            .config
            .as_mut()
            .unwrap(),
    );
    vh.contexts[0].allow_browse = false;
    let denied = ServerState::reload(&allowed, Arc::new(config)).unwrap();
    for path in ["/alias?q=one", "/run.dyn?q=direct"] {
        assert!(!prepared_on_core(&denied, "127.0.0.1", get(CANON_HOST, path, None)).await);
        assert_eq!(
            run(&denied, get(CANON_HOST, path, None)).await.status(),
            403
        );
    }
    let resp = run(&allowed, get(CANON_HOST, "/run.dyn?q=old", None)).await;
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.extensions().get::<PerConnBandwidth>().unwrap().0, 200);
    assert_eq!(echoed(resp).await.1["QUERY_STRING"], "q=old");
    std::fs::remove_dir_all(root).unwrap();
}

/// With a page cache in front, a learned script GET is prepared on the serving core.
/// When the URL it came in on is a symlink into a directory with an address rule,
/// the route memo must not carry an allowed client's verdict to a refused one.
#[tokio::test]
async fn script_route_memo_never_skips_symlinked_source_ip_rules() {
    let root = temp_root("route-memo-symlink-source");
    std::fs::write(root.join("run.php"), b"<?php\n").unwrap();
    std::fs::write(
        root.join(".htaccess"),
        "RewriteEngine On\nRewriteRule ^gate/item$ /run.php [L]\n",
    )
    .unwrap();
    std::fs::create_dir(root.join("gate")).unwrap();
    std::fs::create_dir(root.join("restricted")).unwrap();
    std::fs::write(root.join("restricted/item"), b"data").unwrap();
    std::fs::write(
        root.join("restricted/.htaccess"),
        "Order Allow,Deny\nAllow from all\nDeny from 127.0.0.3\n",
    )
    .unwrap();
    std::os::unix::fs::symlink(root.join("restricted/item"), root.join("gate/item")).unwrap();
    let dir = temp_root("lsapi-echo-symlink-source");
    let socket = dir.join("php.sock");
    let listener = tokio::net::UnixListener::bind(&socket).unwrap();
    let task = tokio::spawn(echo_peer(listener));
    let _peer = Peer { dir, task };
    let mut template = hj_lsapi::SupervisorConfig::from_php_config(
        &hj_core::config::PhpConfig::default(),
        &socket,
        "",
        "",
    );
    template.children = 2;
    template.retry_timeout = Duration::from_millis(200);
    let registry =
        hj_lsapi::LsapiRegistry::new_external(template, Duration::from_secs(5), None, 1 << 20);
    let state = build_state_opts(
        root.clone(),
        TestStateOpts {
            htaccess: true,
            lsapi: Some(registry),
            page_cache: Some(Arc::new(hj_pagecache::PageStore::new(
                hj_pagecache::StoreConfig {
                    path_presence: true,
                    ..Default::default()
                },
            ))),
            ..Default::default()
        },
        |server| {
            let vhost = server.vhosts.get_mut(VHOST).unwrap();
            let vc = Arc::make_mut(vhost.config.as_mut().unwrap());
            vc.index_files = vec!["index.php".into()];
            vc.cache_policy = Some(hj_core::config::VhostCachePolicy {
                enable_cache: true,
                ..Default::default()
            });
        },
    );
    state
        .early_bridge
        .set_mode(crate::pipeline::early_bridge::Mode::On);
    // Dispatch answers the path 200 with no cache opt-in: the script memo learns it.
    for _ in 0..2 {
        let (status, env) = echoed(run(&state, get(CANON_HOST, "/gate/item", None)).await).await;
        assert_eq!(status, http::StatusCode::OK);
        assert_eq!(env["SCRIPT_NAME"], "/run.php");
    }
    for round in 0..3 {
        assert!(
            prepared_on_core(&state, "127.0.0.1", get(CANON_HOST, "/gate/item", None)).await,
            "round {round}: allowed client should run on-core"
        );
        assert!(
            !prepared_on_core(&state, "127.0.0.3", get(CANON_HOST, "/gate/item", None)).await,
            "round {round}: refused client ran the script on-core"
        );
    }
}

/// #1496: the query of an `ErrorDocument` target was looked up as part of the file name.
#[tokio::test]
async fn an_error_document_gets_the_query_of_its_target() {
    let root = temp_root("errordoc-query");
    std::fs::write(root.join("err.php"), b"<?php\n").unwrap();
    std::fs::write(root.join("err.html"), b"static page").unwrap();
    std::fs::write(root.join("secret.txt"), b"data").unwrap();
    std::fs::write(
        root.join(".htaccess"),
        "ErrorDocument 403 /err.php?error=403&from=x\nErrorDocument 404 /err.html?v=2\n\
         <Files secret.txt>\nRequire all denied\n</Files>\n",
    )
    .unwrap();
    let (state, _peer) = php_state(root);
    let resp = run(&state, get(CANON_HOST, "/secret.txt?q=own", None)).await;
    let (status, env) = echoed(resp).await;
    assert_eq!(status, http::StatusCode::FORBIDDEN);
    assert_eq!(env["SCRIPT_NAME"], "/err.php");
    assert_eq!(env["QUERY_STRING"], "error=403&from=x");
    assert_eq!(env["REDIRECT_QUERY_STRING"], "q=own");
    assert_eq!(env["REQUEST_URI"], "/secret.txt?q=own");

    let resp = run(&state, get(CANON_HOST, "/missing", None)).await;
    assert_eq!(resp.status(), http::StatusCode::NOT_FOUND);
    assert_eq!(body_bytes(resp.into_body()).as_ref(), b"static page");
}

fn response_with(status: i32, headers: &[&str], body: &[u8]) -> Vec<u8> {
    let mut head = Vec::new();
    head.extend_from_slice(&(headers.len() as i32).to_le_bytes());
    head.extend_from_slice(&status.to_le_bytes());
    for line in headers {
        head.extend_from_slice(&((line.len() + 1) as u16).to_le_bytes());
    }
    for line in headers {
        head.extend_from_slice(line.as_bytes());
        head.push(0);
    }
    let mut out = packet(hj_lsapi::PacketType::RespHeader, &head);
    if !body.is_empty() {
        out.extend(packet(hj_lsapi::PacketType::RespStream, body));
    }
    out.extend(packet(hj_lsapi::PacketType::RespEnd, b""));
    out
}

/// `/p.php` is a private page that numbers each render; `/logout.php` deletes the
/// session cookie, as a POST logout does.
async fn session_peer(listener: tokio::net::UnixListener) {
    static RENDERS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    loop {
        let Ok((mut stream, _)) = listener.accept().await else {
            return;
        };
        tokio::spawn(async move {
            loop {
                let mut head = [0u8; 8];
                if stream.read_exact(&mut head).await.is_err() {
                    return;
                }
                let size = u32::from_le_bytes(head[4..8].try_into().unwrap()) as usize;
                let mut body = vec![0; size - 8];
                if stream.read_exact(&mut body).await.is_err() {
                    return;
                }
                if head[2] != hj_lsapi::PacketType::BeginRequest as u8 {
                    continue;
                }
                let env = server_vars(&body);
                let out = if env.get("SCRIPT_NAME").map(String::as_str) == Some("/logout.php") {
                    response_with(
                        303,
                        &[
                            "Location: /",
                            "Set-Cookie: xf_session=deleted; Max-Age=0; Path=/",
                        ],
                        b"",
                    )
                } else {
                    let n = RENDERS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    response_with(
                        200,
                        &[
                            "Content-Type: text/html",
                            "X-LiteSpeed-Cache-Control: private,max-age=120",
                        ],
                        format!("render {n}").as_bytes(),
                    )
                };
                if stream.write_all(&out).await.is_err() {
                    return;
                }
            }
        });
    }
}

/// A POST that deletes the session cookie ends that session's cached private
/// pages, as a GET logout does: the old cookie must not read them afterwards.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn post_logout_ends_the_sessions_private_pages() {
    let root = temp_root("post-logout-private");
    std::fs::write(root.join("p.php"), b"<?php\n").unwrap();
    std::fs::write(root.join("logout.php"), b"<?php\n").unwrap();
    std::fs::write(root.join(".htaccess"), "CacheLookup public on\n").unwrap();
    let dir = temp_root("lsapi-session-peer");
    let socket = dir.join("php.sock");
    let listener = tokio::net::UnixListener::bind(&socket).unwrap();
    let task = tokio::spawn(session_peer(listener));
    let _peer = Peer { dir, task };
    let mut template = hj_lsapi::SupervisorConfig::from_php_config(
        &hj_core::config::PhpConfig::default(),
        &socket,
        "",
        "",
    );
    template.children = 2;
    template.retry_timeout = Duration::from_millis(200);
    let registry =
        hj_lsapi::LsapiRegistry::new_external(template, Duration::from_secs(5), None, 1 << 20);
    let state = build_state_opts(
        root,
        TestStateOpts {
            htaccess: true,
            lsapi: Some(registry),
            page_cache: Some(Arc::new(hj_pagecache::PageStore::new(
                hj_pagecache::StoreConfig {
                    private_enabled: true,
                    private_session_cookie: "xf_session".into(),
                    private_user_cookie: "xf_user".into(),
                    ..Default::default()
                },
            ))),
            ..Default::default()
        },
        |server| {
            let vhost = server.vhosts.get_mut(VHOST).unwrap();
            Arc::make_mut(vhost.config.as_mut().unwrap()).cache_policy =
                Some(hj_core::config::VhostCachePolicy {
                    enable_cache: true,
                    enable_public: true,
                    enable_private: true,
                });
        },
    );
    let cookie = "xf_user=1; xf_session=sess-before-logout";
    let request = |method: &str, uri: &str| {
        http::Request::builder()
            .method(method)
            .uri(uri)
            .header(header::HOST, CANON_HOST)
            .header(header::COOKIE, cookie)
            .header(header::CONTENT_LENGTH, 0)
            .body(hj_core::empty_incoming())
            .unwrap()
    };
    let cache_status = |resp: &Response| {
        resp.headers()
            .get("x-litespeed-cache")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_owned()
    };
    let mut hit = false;
    for _ in 0..6 {
        let resp = run(&state, request("GET", "/p.php")).await;
        assert_eq!(resp.status(), http::StatusCode::OK);
        if cache_status(&resp).starts_with("hit") {
            hit = true;
            break;
        }
    }
    assert!(hit, "the private page was never served from the cache");

    let resp = run(&state, request("POST", "/logout.php")).await;
    assert_eq!(resp.status().as_u16(), 303);

    let resp = run(&state, request("GET", "/p.php")).await;
    assert!(
        !cache_status(&resp).starts_with("hit"),
        "the logged-out session still read its cached private page"
    );
}

/// A complete PHP GET may change threads to leave a multiplexed connection free.
/// Its first routing pass, including the directory policy, is still authoritative.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rendered_page_resumes_once_with_the_same_headers_and_encoded_bytes() {
    use crate::pipeline::oncore_lsapi::{finish_fast_lsapi, settle_inline_dispatch};
    use crate::uring::bridge::PreparedPrefix;
    use crate::uring::monoio_lsapi::InlineDispatch;
    use hj_core::Recycled;
    let root = temp_root("rendered-page");
    std::fs::write(root.join("run.php"), b"<?php\n").unwrap();
    std::fs::write(root.join(".htaccess"), "Header set X-Approved directory\n").unwrap();
    let (mut state, _peer) = php_state(root);
    // A full zstd response can still hold up a worker even when all
    // streaming encoders are disabled.
    let mutable = Arc::get_mut(&mut state).unwrap();
    let tuning = &mut Arc::make_mut(&mut mutable.server).tuning;
    tuning.enable_dyn_gzip = false;
    tuning.enable_dyn_brotli = false;
    tuning.enable_dyn_zstd = false;
    mutable.compress = Arc::new(hj_compress::Compress::from_tuning(tuning).with_cf_send_zstd(true));
    // The first dispatch creates the registry's on-core target.
    let (status, _) = echoed(run(&state, get(CANON_HOST, "/run.php", None)).await).await;
    assert_eq!(status, http::StatusCode::OK);
    let peer = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let local = SocketAddr::from(([127, 0, 0, 1], 80));
    let full = bytes::Bytes::from("<p>compress a page</p>".repeat(4000));
    for proto in [Proto::Http2, Proto::Http3] {
        let mut req = get(CANON_HOST, "/run.php?a=1", None);
        if proto == Proto::Http2 {
            req.headers_mut()
                .insert(header::ACCEPT_ENCODING, "zstd".parse().unwrap());
        }
        let mut prepared = None;
        assert!(
            crate::pipeline::fast_serve_inner(
                &state,
                LISTENER,
                peer,
                local,
                4040,
                false,
                false,
                false,
                proto,
                None,
                &req,
                false,
                false,
                Some(&mut prepared),
                None,
                crate::pipeline::fast_serve::PageFiles::Forward,
            )
            .await
            .is_none()
        );
        let mut prep = prepared.expect("valid script prepared");
        // Simulate the trusted-proxy decision made at the transport boundary.
        prep.ctx.trusted_proxy = proto == Proto::Http3;
        let sent = std::time::Instant::now();
        let page = || {
            http::Response::builder()
                .status(200)
                .header(header::CONTENT_TYPE, "text/html")
                .header(header::CONTENT_LENGTH, full.len())
                .body(Body::Full(full.clone()))
                .unwrap()
        };
        let on_core = finish_fast_lsapi(
            &state,
            prep.clone().into_inner(),
            &req,
            page(),
            sent,
            Duration::ZERO,
            Duration::ZERO,
        )
        .unwrap_or_else(|_| panic!("expected on-core finish"));
        let defer = |response| {
            let (mut resume, mut prefix) = (None, None);
            assert!(
                settle_inline_dispatch(
                    &state,
                    prep.clone(),
                    &req,
                    InlineDispatch::Response(response, sent, Duration::ZERO, Duration::ZERO),
                    2,
                    &mut resume,
                    None,
                    &mut prefix
                )
                .is_none()
            );
            (resume.unwrap(), prefix)
        };
        for (name, value) in [
            ("x-litespeed-purge", "tag=page"),
            ("x-litespeed-cache-control", "public, max-age=60"),
            ("set-cookie", "session=private"),
        ] {
            let mut response = page();
            response.headers_mut().insert(name, value.parse().unwrap());
            let (replay, prefix) = defer(response);
            assert!(prefix.is_none(), "{name} must go through full dispatch");
            assert!(replay.is_whole());
        }
        state.buffered_work.set_threshold(1024);
        assert!(
            defer(page()).1.is_none(),
            "sliced compression uses full dispatch"
        );
        state.buffered_work.set_threshold(0);
        let (resume, prefix) = defer(page());
        let Some(PreparedPrefix::Rendered(prepared)) = prefix.as_deref() else {
            panic!("a multiplexed {proto:?} response must leave the serving core");
        };
        assert!(!prepared.matches(&state, Proto::Http1));
        assert!(prepared.matches(&state, proto));
        let duplicate = prepared.clone();
        req.extensions_mut().insert(resume.clone());
        let request = || get(CANON_HOST, "/run.php?a=1", None);
        // A lost handoff must fail before the ordinary script handler can try
        // another execution.
        for other in [proto, Proto::Http1] {
            let missing = crate::pipeline::handle_with_prefix(
                state.clone(),
                LISTENER,
                peer,
                local,
                4040,
                false,
                false,
                false,
                None,
                other,
                None,
                request(),
                prefix.clone(),
            )
            .await;
            assert_eq!(missing.status(), http::StatusCode::BAD_GATEWAY);
        }
        assert!(resume.is_whole());
        let response = crate::pipeline::handle_with_prefix(
            state.clone(),
            LISTENER,
            peer,
            local,
            4040,
            false,
            false,
            false,
            None,
            proto,
            None,
            req,
            prefix,
        )
        .await;
        assert!(!resume.is_whole());
        assert_eq!(response.status(), http::StatusCode::OK);
        assert_eq!(response.headers()["x-approved"], "directory");
        assert_eq!(response.headers()[header::CONTENT_ENCODING], "zstd");
        assert_eq!(response.headers(), on_core.headers());
        let encoded = body_bytes(response.into_body());
        assert_eq!(encoded, body_bytes(on_core.into_body()));
        assert_eq!(
            hj_compress::decode_bytes(hj_compress::Encoding::Zstd, &encoded).unwrap(),
            full
        );
        let mut consumed = request();
        consumed.extensions_mut().insert(resume);
        let second = crate::pipeline::handle_with_prefix(
            state.clone(),
            LISTENER,
            peer,
            local,
            4040,
            false,
            false,
            false,
            None,
            proto,
            None,
            consumed,
            Some(Recycled::new(PreparedPrefix::Rendered(duplicate))),
        )
        .await;
        assert_eq!(second.status(), http::StatusCode::BAD_GATEWAY);
    }
}

/// A script request the QUIC core could not send is answered by the pipeline: PHP runs
/// once, and the reply is the one a request without an on-core attempt gets.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unsent_http3_script_runs_once_in_the_pipeline() {
    use crate::pipeline::oncore_lsapi::settle_inline_dispatch;
    use crate::uring::monoio_lsapi::InlineDispatch;
    let root = temp_root("h3-unsent");
    std::fs::write(root.join("run.php"), b"<?php\n").unwrap();
    let runs = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counted = runs.clone();
    let (state, _peer) = php_state_with_peer(root, move |listener| {
        tokio::spawn(reply_peer(listener, move |env| {
            counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            response(echo_body(env).as_bytes())
        }))
    });
    // The first dispatch creates the registry's on-core target.
    let (status, _) = echoed(run(&state, get(CANON_HOST, "/run.php", None)).await).await;
    assert_eq!(status, http::StatusCode::OK);
    let peer = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let local = SocketAddr::from(([127, 0, 0, 1], 443));
    for method in ["GET", "HEAD"] {
        let request = || {
            let mut req = get(CANON_HOST, "/run.php?a=1", None);
            *req.method_mut() = method.parse().unwrap();
            req
        };
        let mut replies = Vec::new();
        for attempted in [true, false] {
            let req = request();
            let mut prefix = None;
            if attempted {
                let mut prep = None;
                assert!(
                    crate::pipeline::fast_serve_inner(
                        &state,
                        LISTENER,
                        peer,
                        local,
                        4040,
                        true,
                        false,
                        false,
                        Proto::Http3,
                        None,
                        &req,
                        false,
                        false,
                        Some(&mut prep),
                        Some(&mut prefix),
                        crate::pipeline::fast_serve::PageFiles::Forward,
                    )
                    .await
                    .is_none()
                );
                let (mut resume, mut checked) = (None, None);
                assert!(
                    settle_inline_dispatch(
                        &state,
                        prep.expect("script prepared"),
                        &req,
                        InlineDispatch::NotSent,
                        1,
                        &mut resume,
                        prefix.take(),
                        &mut checked,
                    )
                    .is_none()
                );
                assert!(resume.is_none());
                prefix = checked;
            }
            let before = runs.load(std::sync::atomic::Ordering::SeqCst);
            let reply = crate::pipeline::handle_with_prefix(
                state.clone(),
                LISTENER,
                peer,
                local,
                4040,
                true,
                false,
                false,
                None,
                Proto::Http3,
                None,
                req,
                prefix,
            )
            .await;
            let headers = reply.headers().clone();
            let (status, env) = echoed(reply).await;
            assert_eq!(status, http::StatusCode::OK);
            assert_eq!(
                runs.load(std::sync::atomic::Ordering::SeqCst) - before,
                1,
                "{method}"
            );
            if method == "GET" {
                assert_eq!(env["QUERY_STRING"], "a=1");
            }
            replies.push((headers, env));
        }
        assert_eq!(replies[0], replies[1], "{method}");
    }
}

#[tokio::test]
async fn a_script_route_hit_builds_the_checked_prefix_only_on_fallback() {
    use crate::pipeline::oncore_lsapi::settle_inline_dispatch;
    use crate::uring::bridge::PreparedPrefix;
    use crate::uring::monoio_lsapi::InlineDispatch;
    let root = temp_root("lazy-script-prefix");
    std::fs::write(root.join("run.php"), b"<?php\n").unwrap();
    let (state, _peer) = php_state(root);
    let (status, _) = echoed(run(&state, get(CANON_HOST, "/run.php", None)).await).await;
    assert_eq!(status, http::StatusCode::OK);

    let count = |label: &str| {
        state
            .metrics
            .fast_bridge
            .snapshot()
            .find(|(name, _)| *name == label)
            .unwrap()
            .1
    };
    let acquire = Duration::from_millis(2);
    let ttfb = Duration::from_millis(5);
    for n in 0..4 {
        let peer = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 20 + n));
        let req = get("Canon.Test:443", "/run.php", None);
        let (mut prep, mut prefix) = (None, None);
        let result = crate::pipeline::fast_serve_inner(
            &state,
            LISTENER,
            peer,
            "127.0.0.1:443".parse().unwrap(),
            40000,
            true,
            false,
            false,
            Proto::Http2,
            None,
            &req,
            false,
            false,
            Some(&mut prep),
            Some(&mut prefix),
            crate::pipeline::fast_serve::PageFiles::Forward,
        )
        .await;
        assert!(result.is_none());
        let prep = prep.expect("script prepared");
        if n == 0 {
            continue;
        }
        assert!(
            prefix.is_none(),
            "the successful probe needs no second context"
        );
        assert_eq!(prep.checked_route, Some(hj_core::RouteMatch::Exact));
        let dispatched = if n == 1 {
            InlineDispatch::NotSent
        } else if n == 3 {
            InlineDispatch::PoolTimeout {
                elapsed: Duration::from_secs(1),
            }
        } else {
            let response = http::Response::builder()
                .status(302)
                .header(header::LOCATION, "/next")
                .body(Body::Empty)
                .unwrap();
            InlineDispatch::Response(
                response,
                std::time::Instant::now() - Duration::from_millis(20),
                acquire,
                ttfb,
            )
        };
        let executed = count("script_executed");
        let timed_out = count("script_pool_timeout");
        let (mut resume, mut out) = (None, None);
        assert!(
            settle_inline_dispatch(
                &state,
                prep,
                &req,
                dispatched,
                1,
                &mut resume,
                prefix,
                &mut out
            )
            .is_none()
        );
        assert_eq!(count("script_pool_timeout") - timed_out, u64::from(n == 3));
        assert_eq!(count("script_executed") - executed, u64::from(n == 2));
        match resume.as_ref().and_then(hj_lsapi::LsapiResume::take) {
            None if n == 1 => {}
            Some(hj_lsapi::LsapiOutcome::Done {
                response, elapsed, ..
            }) if n == 2 => {
                let times = response
                    .extensions()
                    .get::<hj_lsapi::LsapiTiming>()
                    .unwrap();
                assert_eq!((times.acquire, times.ttfb), (acquire, ttfb));
                assert!(elapsed > ttfb);
            }
            Some(hj_lsapi::LsapiOutcome::Failed {
                err: hj_core::HandlerError::ServiceUnavailable,
                elapsed,
            }) if n == 3 => {
                assert_eq!(elapsed, Duration::from_secs(1));
            }
            _ => panic!("unexpected resume for {n}"),
        }
        assert!(
            resume
                .as_ref()
                .and_then(hj_lsapi::LsapiResume::take)
                .is_none()
        );
        let Some(PreparedPrefix::Checked(checked)) = out.as_deref() else {
            panic!("missing fallback context")
        };
        assert_eq!(checked.generation, state.generation);
        assert_eq!(checked.vhost_name, VHOST);
        assert_eq!(checked.client_ip, peer);
        assert_eq!(checked.req_host, CANON_HOST);
        assert_eq!(checked.route_kind, hj_core::RouteMatch::Exact);
        assert!(checked.effective_https);
        assert!(!checked.host_foreign);
    }
}

/// The LSAPI run `fast_serve` prepares for `req` from loopback, if it does.
async fn prepared_script(state: &Arc<ServerState>, req: Request) -> Option<PreparedFastLsapi> {
    let mut lsapi_out = None;
    let resp = crate::pipeline::fast_serve_inner(
        state,
        LISTENER,
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        "127.0.0.1:80".parse().unwrap(),
        12345,
        false,
        false,
        false,
        hj_core::Proto::Http1,
        None,
        &req,
        false,
        false,
        Some(&mut lsapi_out),
        None,
        crate::pipeline::fast_serve::PageFiles::Forward,
    )
    .await;
    assert!(resp.is_none(), "the serving core answered a script itself");
    lsapi_out.map(Recycled::into_inner)
}

/// A rewrite variable that no access rule reads leaves the script-target cache in use, and
/// still reaches PHP.
#[tokio::test]
async fn a_rewrite_variable_keeps_the_script_target_cache() {
    let root = temp_root("rewrite-env-target-cache");
    std::fs::write(root.join("tool.php"), b"<?php\n").unwrap();
    std::fs::write(
        root.join(".htaccess"),
        "RewriteEngine On\nRewriteRule .* - [E=X:1]\n",
    )
    .unwrap();
    let (state, _peer) = php_state(root);
    let (status, env) = echoed(run(&state, get(CANON_HOST, "/tool.php", None)).await).await;
    assert_eq!(status, http::StatusCode::OK);
    assert_eq!(env["X"], "1");
    // Neither request shape reads the route memo, so the target cache has to answer.
    for (name, values) in [
        ("cookie", ["a=1", "b=2"].as_slice()),
        ("if-none-match", ["\"v\""].as_slice()),
    ] {
        let mut scripts = Vec::new();
        for round in 0..2 {
            let mut req = get(CANON_HOST, "/tool.php", None);
            for value in values {
                let value = http::HeaderValue::from_static(value);
                req.headers_mut().append(name, value);
            }
            let prep = prepared_script(&state, req)
                .await
                .unwrap_or_else(|| panic!("{name} round {round}: not prepared"));
            assert_eq!(prep.ctx.get_env("X"), Some("1"), "{name} round {round}");
            scripts.push(prep.script);
        }
        assert!(
            Arc::ptr_eq(&scripts[0], &scripts[1]),
            "{name}: resolved twice"
        );
    }
}

/// `Deny from env=` sees the rewrite's variables, also when an allowed request has filled the
/// script-target cache.
#[tokio::test]
async fn a_rewrite_variable_read_by_an_access_rule_is_judged_on_every_request() {
    let root = temp_root("rewrite-env-deny");
    std::fs::write(root.join("tool.php"), b"<?php\n").unwrap();
    std::fs::write(root.join("file.txt"), b"text").unwrap();
    std::fs::write(
        root.join(".htaccess"),
        "RewriteEngine On\n\
         RewriteCond %{QUERY_STRING} deny\n\
         RewriteRule .* - [E=X:1]\n\
         Order Allow,Deny\nAllow from all\nDeny from env=X\n",
    )
    .unwrap();
    let (state, _peer) = php_state(root);
    let loopback = IpAddr::V4(Ipv4Addr::LOCALHOST);
    for round in 0..3 {
        let denied = || get(CANON_HOST, "/tool.php?deny", None);
        assert_eq!(run(&state, denied()).await.status(), 403, "round {round}");
        assert!(
            prepared_script(&state, denied()).await.is_none(),
            "round {round}: a denied script was prepared"
        );
        let allowed = get(CANON_HOST, "/tool.php", None);
        assert_eq!(run(&state, allowed).await.status(), 200, "round {round}");
        assert!(
            prepared_script(&state, get(CANON_HOST, "/tool.php", None))
                .await
                .is_some(),
            "round {round}"
        );
        let file = || get(CANON_HOST, "/file.txt?deny", None);
        assert_eq!(run(&state, file()).await.status(), 403, "round {round}");
        assert!(
            fast_serve_from(&state, loopback, &file()).await.is_none(),
            "round {round}: a denied file was served on-core"
        );
    }
}

/// A target reached through a symlink has its own rules, and they may read a rewrite variable
/// that no rule of the request's chain reads.
#[tokio::test]
async fn a_rewrite_variable_is_judged_by_the_rules_of_a_symlinked_target() {
    let root = temp_root("rewrite-env-symlink");
    std::fs::create_dir(root.join("restricted")).unwrap();
    std::fs::create_dir(root.join("gate")).unwrap();
    std::fs::write(root.join("run.php"), b"<?php\n").unwrap();
    std::fs::write(root.join("restricted/tool.php"), b"<?php\n").unwrap();
    std::fs::write(root.join("restricted/item"), b"data").unwrap();
    std::fs::write(
        root.join("restricted/.htaccess"),
        "Order Allow,Deny\nAllow from all\nDeny from env=X\n",
    )
    .unwrap();
    std::fs::write(
        root.join(".htaccess"),
        "RewriteEngine On\n\
         RewriteRule ^gate/item$ /run.php [L,E=X:1]\n\
         RewriteRule ^gate/open$ /run.php [L]\n\
         RewriteCond %{QUERY_STRING} deny\n\
         RewriteRule .* - [E=X:1]\n",
    )
    .unwrap();
    let link = |target: &str, name: &str| {
        std::os::unix::fs::symlink(root.join(target), root.join(name)).unwrap();
    };
    link("restricted/tool.php", "tool.php");
    link("restricted", "alias");
    link("restricted/item", "gate/item");
    let (state, _peer) = php_state(root.clone());
    let post = |path: &str| with_headers("POST", path, b"a=b");
    for round in 0..3 {
        for path in ["/tool.php", "/alias/tool.php"] {
            let denied = format!("{path}?deny");
            assert_eq!(
                run(&state, get(CANON_HOST, &denied, None)).await.status(),
                403,
                "round {round} {path}"
            );
            assert!(
                prepared_script(&state, get(CANON_HOST, &denied, None))
                    .await
                    .is_none(),
                "round {round}: {denied} was prepared"
            );
            let allowed = run(&state, get(CANON_HOST, path, None)).await;
            assert_eq!(allowed.status(), 200, "round {round} {path}");
            assert!(
                prepared_script(&state, get(CANON_HOST, path, None))
                    .await
                    .is_some(),
                "round {round}: {path} was not prepared"
            );
        }
        // A rewritten source path with a variable stays with dispatch.
        assert!(
            prepared_script(&state, post("/gate/open")).await.is_some(),
            "round {round}"
        );
        assert!(
            prepared_script(&state, post("/gate/item")).await.is_none(),
            "round {round}"
        );
    }
}

/// Many connections ask for the same few URLs while the configuration is replaced again and
/// again. Every answer, given by the serving core or by `dispatch`, is the one of the
/// configuration its request began with: what one of them remembers (routes, script targets,
/// files, access answers) never reaches the other.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn answers_follow_the_configuration_while_it_is_replaced() {
    const ASKING: usize = 6;
    const RELOADS: u64 = 40;
    let roots = ["one", "two"].map(|name| {
        let root = temp_root(&format!("swap-{name}"));
        std::fs::write(root.join("page.txt"), format!("page {name}")).unwrap();
        std::fs::write(root.join(format!("{name}.txt")), format!("moved {name}")).unwrap();
        for script in ["tool.php".to_string(), format!("{name}.php")] {
            std::fs::write(root.join(script), b"<?php\n").unwrap();
        }
        std::fs::write(
            root.join(".htaccess"),
            format!(
                "RewriteEngine On\nRewriteRule ^moved$ /{name}.txt [L]\n\
                 RewriteRule ^run$ /{name}.php [L]\n"
            ),
        )
        .unwrap();
        std::fs::create_dir(root.join("sealed")).unwrap();
        std::fs::write(root.join("sealed/file.txt"), b"sealed").unwrap();
        root
    });
    std::fs::write(roots[0].join("sealed/.htaccess"), "Require all denied\n").unwrap();

    let (first, _peer) = php_state(roots[0].clone());
    // A first dispatched PHP request brings up the on-core pool target.
    let (status, _) = echoed(run(&first, get(CANON_HOST, "/tool.php", None)).await).await;
    assert_eq!(status, http::StatusCode::OK);
    let configs = roots.clone().map(|root| {
        let mut config = (*first.server).clone();
        let vhost = config.vhosts.get_mut(VHOST).unwrap();
        Arc::make_mut(vhost.config.as_mut().unwrap()).doc_root = root;
        Arc::new(config)
    });
    let live = Arc::new(arc_swap::ArcSwap::from(first));
    let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let asking: Vec<_> = (0..ASKING)
        .map(|_| {
            let (live, done, roots) = (live.clone(), done.clone(), roots.clone());
            let runtime = tokio::runtime::Handle::current();
            // A thread each, as serving cores have: the memos are kept per thread.
            std::thread::spawn(move || {
                runtime.block_on(async {
                    // Files and scripts of the first configuration, then of the second.
                    let mut on_core = [0usize; 4];
                    while !done.load(std::sync::atomic::Ordering::Relaxed) {
                        for target in [
                            "/page.txt",
                            "/moved",
                            "/sealed/file.txt",
                            "/tool.php",
                            "/run",
                        ] {
                            let state = live.load_full();
                            let vhost = state.server.vhosts[VHOST].config.as_ref().unwrap();
                            let which = usize::from(vhost.doc_root == roots[1]);
                            let name = ["one", "two"][which];
                            let (here, got) = ask(&state, target).await;
                            let is_script = ["/tool.php", "/run"].contains(&target);
                            on_core[2 * which + usize::from(is_script)] += usize::from(here);
                            let script =
                                |file: String| (200, roots[which].join(file).display().to_string());
                            let want = match target {
                                "/page.txt" => (200, format!("page {name}")),
                                "/moved" => (200, format!("moved {name}")),
                                "/tool.php" => script("tool.php".into()),
                                "/run" => script(format!("{name}.php")),
                                _ if which == 0 => (403, String::new()),
                                _ => (200, "sealed".into()),
                            };
                            assert_eq!(
                                got, want,
                                "{target}, configuration {name}, on core: {here}"
                            );
                        }
                    }
                    on_core
                })
            })
        })
        .collect();
    for generation in 1..=RELOADS {
        let config = configs[usize::from(generation % 2 == 1)].clone();
        live.store(ServerState::reload(&live.load_full(), config).unwrap());
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    done.store(true, std::sync::atomic::Ordering::Relaxed);
    let served = tokio::task::spawn_blocking(move || {
        let each = asking.into_iter().map(|thread| thread.join().unwrap());
        each.fold([0; 4], |sum, n| std::array::from_fn(|i| sum[i] + n[i]))
    })
    .await
    .unwrap();
    assert!(served.iter().all(|n| *n > 0), "served on core: {served:?}");
    for root in roots {
        std::fs::remove_dir_all(root).unwrap();
    }

    /// Ask as a serving core does, which leaves to `dispatch` what it cannot answer. Says
    /// whether the core answered, and the status with the body or the script that runs.
    async fn ask(state: &Arc<ServerState>, target: &str) -> (bool, (u16, String)) {
        let request = get(CANON_HOST, target, None);
        let mut prepared = None;
        let answer = crate::pipeline::fast_serve_inner(
            state,
            LISTENER,
            "127.0.0.1".parse().unwrap(),
            "127.0.0.1:80".parse().unwrap(),
            12345,
            false,
            false,
            false,
            hj_core::Proto::Http1,
            None,
            &request,
            false,
            false,
            Some(&mut prepared),
            None,
            crate::pipeline::fast_serve::PageFiles::Forward,
        )
        .await;
        if let Some(prepared) = prepared {
            return (true, (200, prepared.script.script.display().to_string()));
        }
        let here = answer.is_some();
        let response = match answer {
            Some(response) => response,
            None => run(state, request).await,
        };
        let status = response.status().as_u16();
        let said = if status != 200 {
            String::new()
        } else if target == "/tool.php" || target == "/run" {
            echoed(response).await.1["SCRIPT_FILENAME"].clone()
        } else {
            String::from_utf8(body_bytes(response.into_body()).to_vec()).unwrap()
        };
        (here, (status, said))
    }
}

/// With `allowSymbolLink` off, `/script.php/info` must not fall through to the static
/// handler and answer 404 when opening the script for the symlink check fails (Bug 52):
/// temporary errors (`EMFILE`, `ENFILE`, `ENOMEM`) answer 503, permanent unreadable errors
/// (`EIO`, `ESTALE`) answer 500, neither is cached, and symlinks / absent scripts keep
/// their 403 / 404 answers.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn script_path_info_with_symlinks_off_is_5xx_not_404_when_open_fails() {
    use std::sync::atomic::{AtomicI32, Ordering};
    static ERRNO: AtomicI32 = AtomicI32::new(0);

    let root = temp_root("nosym-pathinfo-open-error");
    std::fs::write(root.join("script.php"), b"<?php echo 'ok';\n").unwrap();
    std::os::unix::fs::symlink(root.join("script.php"), root.join("link.php")).unwrap();

    let dir = temp_root("lsapi-nosym-err");
    let socket = dir.join("php.sock");
    let listener = tokio::net::UnixListener::bind(&socket).unwrap();
    let _peer = Peer {
        dir,
        task: tokio::spawn(echo_peer(listener)),
    };
    let mut template = hj_lsapi::SupervisorConfig::from_php_config(
        &hj_core::config::PhpConfig::default(),
        &socket,
        "",
        "",
    );
    template.children = 2;
    template.retry_timeout = Duration::from_millis(200);
    let registry =
        hj_lsapi::LsapiRegistry::new_external(template, Duration::from_secs(5), None, 1 << 20);

    let mut state = build_state_opts(
        root.clone(),
        TestStateOpts {
            htaccess: true,
            lsapi: Some(registry),
            ..Default::default()
        },
        |server| {
            let vhost = server.vhosts.get_mut(VHOST).unwrap();
            vhost.allow_symbol_link = Some(false);
            Arc::make_mut(vhost.config.as_mut().unwrap()).allow_symbol_link = false;
        },
    );
    std::fs::write(
        root.join(".htaccess"),
        "RewriteEngine On\nRewriteRule ^go$ /script.php/info [L]\n",
    )
    .unwrap();
    let mut stats = crate::statcache::StatCache::new(Duration::from_secs(60));
    stats.no_symlink_check = Some(|_, cand| match ERRNO.load(Ordering::Relaxed) {
        errno if errno != 0 && cand.ends_with("script.php") => {
            Some(Err(std::io::Error::from_raw_os_error(errno)))
        }
        _ => None,
    });
    Arc::get_mut(&mut state).unwrap().stat_cache = Arc::new(stats);

    for path in ["/script.php/info", "/go"] {
        for (errno, expected) in [
            (libc::EMFILE, 503),
            (libc::ENFILE, 503),
            (libc::ENOMEM, 503),
            (libc::EIO, 500),
            (libc::ESTALE, 500),
        ] {
            ERRNO.store(errno, Ordering::Relaxed);
            assert!(
                fast_serve_get(&state, path).await.is_none(),
                "{path} errno {errno}: fast_serve must bridge instead of serving 404"
            );
            let resp = run(&state, get(CANON_HOST, path, None)).await;
            assert_eq!(
                resp.status().as_u16(),
                expected,
                "{path} errno {errno}: dispatch must return {expected}, not 404"
            );
        }
    }

    // Recovery: none of the open errors were cached; healthy traffic succeeds, while
    // genuine symlinks and absent scripts keep their 403 and 404 answers.
    ERRNO.store(0, Ordering::Relaxed);
    for path in ["/script.php/info", "/go"] {
        let ok = run(&state, get(CANON_HOST, path, None)).await;
        assert_eq!(ok.status(), 200, "{path}");
        let (_, params) = echoed(ok).await;
        assert_eq!(params["SCRIPT_NAME"], "/script.php", "{path}");
        assert_eq!(
            params["SCRIPT_FILENAME"],
            root.join("script.php")
                .canonicalize()
                .unwrap()
                .to_string_lossy(),
            "{path}"
        );
    }

    let sym = run(&state, get(CANON_HOST, "/link.php/info", None)).await;
    assert_eq!(sym.status(), 403);
    let absent = run(&state, get(CANON_HOST, "/missing.php/info", None)).await;
    assert_eq!(absent.status(), 404);

    // Same contract when script execution is disabled on the vhost (without .htaccess so
    // `fast_serve_get` also exercises the fast-path `disabled_path_resolves_to_script` arm).
    let mut disabled = build_state_opts(
        root.clone(),
        TestStateOpts {
            htaccess: false,
            ..Default::default()
        },
        |server| {
            let vhost = server.vhosts.get_mut(VHOST).unwrap();
            vhost.enable_script = false;
            vhost.allow_symbol_link = Some(false);
            Arc::make_mut(vhost.config.as_mut().unwrap()).allow_symbol_link = false;
        },
    );
    let mut dstats = crate::statcache::StatCache::new(Duration::from_secs(60));
    dstats.no_symlink_check = Some(|_, cand| match ERRNO.load(Ordering::Relaxed) {
        errno if errno != 0 && cand.ends_with("script.php") => {
            Some(Err(std::io::Error::from_raw_os_error(errno)))
        }
        _ => None,
    });
    Arc::get_mut(&mut disabled).unwrap().stat_cache = Arc::new(dstats);
    for (errno, expected) in [(libc::EMFILE, 503), (libc::EIO, 500)] {
        ERRNO.store(errno, Ordering::Relaxed);
        assert!(
            fast_serve_get(&disabled, "/script.php/info")
                .await
                .is_none(),
            "disabled vhost errno {errno}: fast_serve must bridge instead of serving 404"
        );
        let resp = run(&disabled, get(CANON_HOST, "/script.php/info", None)).await;
        assert_eq!(
            resp.status().as_u16(),
            expected,
            "disabled vhost errno {errno}"
        );
    }

    // Fast-path without .htaccess (both plain and setenv): `fast_serve_get` must return
    // None (bridge) when `no_symlink_under_root` hits EMFILE/EIO rather than returning 404.
    let mut fast_plain = build_state_opts(
        root.clone(),
        TestStateOpts {
            htaccess: false,
            ..Default::default()
        },
        |server| {
            let vhost = server.vhosts.get_mut(VHOST).unwrap();
            vhost.allow_symbol_link = Some(false);
            Arc::make_mut(vhost.config.as_mut().unwrap()).allow_symbol_link = false;
        },
    );
    let mut fstats = crate::statcache::StatCache::new(Duration::from_secs(60));
    fstats.no_symlink_check = Some(|_, cand| match ERRNO.load(Ordering::Relaxed) {
        errno if errno != 0 && cand.ends_with("script.php") => {
            Some(Err(std::io::Error::from_raw_os_error(errno)))
        }
        _ => None,
    });
    Arc::get_mut(&mut fast_plain).unwrap().stat_cache = Arc::new(fstats);
    for errno in [libc::EMFILE, libc::EIO] {
        ERRNO.store(errno, Ordering::Relaxed);
        assert!(
            fast_serve_get(&fast_plain, "/script.php/info")
                .await
                .is_none(),
            "fast_plain errno {errno}: fast_serve must bridge instead of returning 404"
        );
    }
    ERRNO.store(0, Ordering::Relaxed);

    remove_root(root);
}

/// Real descriptor exhaustion (`EMFILE`) with `allowSymbolLink` off: `split_script_path`
/// propagates the temporary open error (mapping to 503), never caches it, and recovers
/// immediately once descriptors are available again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn script_path_info_without_free_descriptors_fails_closed() {
    if crate::uring::tests::ran_in_child(
        "pipeline::e2e::php_env_tests::script_path_info_without_free_descriptors_fails_closed",
    ) {
        return;
    }
    let root = temp_root("nosym-pathinfo-no-fds");
    std::fs::write(root.join("script.php"), b"<?php echo 'ok';\n").unwrap();
    std::fs::write(root.join("plain.txt"), b"ok").unwrap();

    let dir = temp_root("lsapi-nosym-nofds");
    let socket = dir.join("php.sock");
    let listener = tokio::net::UnixListener::bind(&socket).unwrap();
    let _peer = Peer {
        dir,
        task: tokio::spawn(echo_peer(listener)),
    };
    let mut template = hj_lsapi::SupervisorConfig::from_php_config(
        &hj_core::config::PhpConfig::default(),
        &socket,
        "",
        "",
    );
    template.children = 2;
    template.retry_timeout = Duration::from_millis(200);
    let registry =
        hj_lsapi::LsapiRegistry::new_external(template, Duration::from_secs(5), None, 1 << 20);

    let state = build_state_opts(
        root.clone(),
        TestStateOpts {
            htaccess: false,
            lsapi: Some(registry),
            ..Default::default()
        },
        |server| {
            let vhost = server.vhosts.get_mut(VHOST).unwrap();
            vhost.allow_symbol_link = Some(false);
            Arc::make_mut(vhost.config.as_mut().unwrap()).allow_symbol_link = false;
        },
    );
    // Warm the cached docroot fd with an unrelated static file so `open_beneath` on
    // `script.php` itself hits EMFILE (not just `open_root`).
    assert_eq!(
        run(&state, get(CANON_HOST, "/plain.txt", None))
            .await
            .status(),
        200
    );

    let mut ctx = crate::pipeline::tests::bare_ctx_for_headers();
    ctx.vhost_name = VHOST.into();
    ctx.vhost = state.server.vhosts[VHOST].config.as_ref().unwrap().clone();

    let held = crate::uring::tests::leave_descriptors(0);
    let split_err = crate::pipeline::suffix_routing::split_script_path(
        &state,
        &ctx,
        "/script.php/info",
        &[],
        &[],
    )
    .expect_err("EMFILE must propagate as Err instead of Ok(None)");
    assert!(hj_core::is_temporary(&split_err), "{split_err:?}");
    assert_eq!(
        hj_core::HandlerError::from_open(split_err).status(),
        http::StatusCode::SERVICE_UNAVAILABLE
    );
    let resp = run(&state, get(CANON_HOST, "/script.php/info", None)).await;
    drop(held);
    assert_eq!(resp.status(), 503);

    // Next request succeeds once descriptors are free again.
    let ok = run(&state, get(CANON_HOST, "/script.php/info", None)).await;
    assert_eq!(ok.status(), 200);
    remove_root(root);
}
