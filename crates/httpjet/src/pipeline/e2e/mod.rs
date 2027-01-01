//! Full-pipeline (`handle()`) black-box tests.
//!
//! Every other test in the tree exercises ONE layer (a rewrite rule, a cache
//! helper, a static-handler call) and the existing `pipeline::tests` module
//! deliberately uses `bare_ctx_for_headers()` to AVOID building a real
//! `ServerState`. So the assembly itself — `handle()` wiring vhost resolution →
//! `dispatch()` → the static handler → the `finalize`/transform pipeline →
//! foreign-host de-caching — was untested end to end. These tests build a
//! minimal real `ServerState` over a temp docroot and drive `handle()` exactly
//! as the connection layer does. (httpjet is a binary-only crate, so this lives
//! in `src` rather than `tests/` — there is no lib target to link against.)

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use hj_core::config::{
    Context, ContextKind, Listener, MimeMap, ScriptHandler, ServerConfig, Tuning, VHostConfig,
    VHostDecl, VhostMap,
};
use hj_core::{Body, Proto, Request, Response};
use http::header;

use crate::pipeline::{fast_serve, handle};
use crate::state::ServerState;

// The tests name pipeline items as `super::item`; this keeps those paths valid one level down.
use super::*;

mod access;
mod cache;
mod memo;
mod php;
mod proxy;
mod rewrite;
mod static_files;
mod sub_filter;

#[path = "../security_regressions.rs"]
mod security_regressions;

#[path = "../scoped_auth_tests.rs"]
mod scoped_auth_tests;

#[path = "../private_miss_egress_tests.rs"]
mod private_miss_egress_tests;

#[path = "../php_env_tests.rs"]
mod php_env_tests;

#[path = "../header_mutation_tests.rs"]
mod header_mutation_tests;

#[path = "../native_route_tests.rs"]
mod native_route_tests;

const LISTENER: &str = "http";
const VHOST: &str = "testvh";
const CANON_HOST: &str = "canon.test";

/// Test temp roots live in `$TMPDIR`, often a RAM-backed tmpfs, and many tests
/// (every `build_state` server root) never remove theirs. Once per test process,
/// delete this suite's leftovers older than an hour: any concurrent run's are newer.
pub(super) fn sweep_stale_test_dirs() {
    static SWEEP: std::sync::Once = std::sync::Once::new();
    const LEFT_BEHIND: [&str; 10] = [
        "hj-e2e-",
        "hj-rwdiff-",
        "hj-chunk-",
        "hj-lsapi-",
        "hj-static-test-",
        "hj-tls-",
        "httpjet-state-",
        "httpjet-uring-ws-test-",
        "httpjet_lscache_test_",
        "httpjet_sharedpaths_test_",
    ];
    SWEEP.call_once(|| {
        let Ok(entries) = std::fs::read_dir(std::env::temp_dir()) else {
            return;
        };
        let cutoff = std::time::Duration::from_secs(3600);
        for entry in entries.flatten() {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if !LEFT_BEHIND.iter().any(|prefix| name.starts_with(prefix)) {
                continue;
            }
            let stale = entry
                .metadata()
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| t.elapsed().ok())
                .is_some_and(|age| age > cutoff);
            if stale {
                let path = entry.path();
                let _ = std::fs::remove_dir_all(&path).or_else(|_| std::fs::remove_file(&path));
            }
        }
    });
}

fn temp_root(tag: &str) -> PathBuf {
    sweep_stale_test_dirs();
    let mut p = std::env::temp_dir();
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    p.push(format!("hj-e2e-{}-{}-{}", tag, std::process::id(), nanos));
    std::fs::create_dir_all(&p).unwrap();
    p
}

/// Remove the folder of a server, log files and all. Every state opens its log files on
/// threads of their own, at any time after it was built. One that does so during the removal
/// makes it fail with a folder that is not empty.
pub(crate) fn remove_root(root: impl AsRef<Path>) {
    let root = root.as_ref();
    while let Err(error) = std::fs::remove_dir_all(root) {
        match error.kind() {
            std::io::ErrorKind::NotFound => return,
            std::io::ErrorKind::DirectoryNotEmpty => std::thread::yield_now(),
            _ => panic!("remove {}: {error}", root.display()),
        }
    }
}

fn mime() -> MimeMap {
    let mut by_suffix = BTreeMap::new();
    by_suffix.insert("html".to_string(), "text/html".to_string());
    by_suffix.insert("txt".to_string(), "text/plain".to_string());
    MimeMap {
        by_suffix,
        default_type: None,
    }
}

/// A minimal real `ServerState`: one plaintext listener `http` mapping the exact
/// host `canon.test` (plus a `*` catch-all, so any OTHER host resolves to the
/// same vhost but counts as foreign) to a single vhost rooted at `doc_root`.
pub(crate) fn build_state(doc_root: PathBuf) -> Arc<ServerState> {
    build_state_with(doc_root, Vec::new(), Vec::new())
}

#[cfg(feature = "otel")]
pub(crate) fn build_state_websocket(doc_root: PathBuf, address: String) -> Arc<ServerState> {
    build_state_inner(
        doc_root,
        Vec::new(),
        Vec::new(),
        false,
        None,
        None,
        |config| {
            let vhost = config
                .vhosts
                .get_mut(VHOST)
                .unwrap()
                .config
                .as_mut()
                .unwrap();
            Arc::make_mut(vhost)
                .websockets
                .push(hj_core::config::WebSocketMap {
                    uri: "/socket".into(),
                    address,
                    upstream_ca_file: None,
                });
        },
    )
}

/// Synthetic handshake fixture; called only by the isolated telemetry process.
#[cfg(feature = "otel")]
pub(crate) async fn traced_websocket_handshakes(state: &ServerState) -> Vec<Option<String>> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut observed = Vec::new();
    for named in [true, false] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let upstream = tokio::spawn(async move {
            tokio::time::timeout(std::time::Duration::from_secs(3), async move {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    assert!(head.len() < 8192);
                    head.push(stream.read_u8().await.unwrap());
                }
                stream
                    .write_all(
                        b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .await
                    .unwrap();
                let head = String::from_utf8(head).unwrap();
                assert!(!head.to_ascii_lowercase().contains("baggage:"));
                assert!(!head.to_ascii_lowercase().contains("tracestate:"));
                head.lines().find_map(|line| {
                    let (key, value) = line.split_once(':')?;
                    key.eq_ignore_ascii_case("traceparent")
                        .then(|| value.trim().to_owned())
                })
            })
            .await
            .unwrap()
        });
        let mut target = hj_proxy::ProxyTarget::parse_url(&format!("ws://{addr}/socket")).unwrap();
        target.name = named.then(|| "synthetic-websocket".to_owned());
        let (upgrade, _) = crate::uring::bridge::UringUpgradeRequest::channel();
        let mut req = http::Request::builder()
            .extension(upgrade)
            .uri("/socket")
            .header("host", "canon.test")
            .header("connection", "Upgrade")
            .header("upgrade", "websocket")
            .header("sec-websocket-version", "13")
            .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
            .header("baggage", "secret=value")
            .header("tracestate", "secret=value")
            .body(hj_core::empty_incoming())
            .unwrap();
        let parent = crate::otel::inbound_parent(req.headers_mut(), addr.ip(), true);
        let ctx = super::tests::bare_ctx_for_headers();
        let response = crate::otel::request_with_parent(
            parent,
            super::proxy_glue::proxy_websocket(state, &ctx, req, target),
        )
        .await;
        assert_eq!(response.status(), http::StatusCode::FORBIDDEN);
        drop(response);
        observed.push(upstream.await.unwrap());
    }
    observed
}

fn build_state_with(
    doc_root: PathBuf,
    contexts: Vec<Context>,
    access_deny_dir: Vec<String>,
) -> Arc<ServerState> {
    build_state_full(doc_root, contexts, access_deny_dir, None, None)
}

/// [`build_state_with`] with an origin page-cache attached (the `--page-cache`
/// mode); the vhost gets a cache-enabled policy so store-side eligibility holds.
pub(crate) fn build_state_full(
    doc_root: PathBuf,
    contexts: Vec<Context>,
    access_deny_dir: Vec<String>,
    page_cache: Option<Arc<hj_pagecache::PageStore>>,
    purge: Option<crate::purge::PurgeEndpoint>,
) -> Arc<ServerState> {
    let htaccess = page_cache.is_some();
    build_state_inner(
        doc_root,
        contexts,
        access_deny_dir,
        htaccess,
        page_cache,
        purge,
        |_| {},
    )
}

/// A `.htaccess`-loading vhost WITHOUT a page cache: the fast_memo tests need
/// the per-dir chain but not the Branch-1 lookup in front of the static serve.
fn build_state_htaccess(doc_root: PathBuf) -> Arc<ServerState> {
    build_state_inner(doc_root, Vec::new(), Vec::new(), true, None, None, |_| {})
}

#[derive(Default)]
pub(super) struct TestStateOpts {
    pub contexts: Vec<Context>,
    pub access_deny_dir: Vec<String>,
    pub htaccess: bool,
    pub page_cache: Option<Arc<hj_pagecache::PageStore>>,
    pub purge: Option<crate::purge::PurgeEndpoint>,
    pub rewrite_tuning: crate::state::RewriteTuning,
    pub lsapi: Option<Arc<hj_lsapi::LsapiRegistry>>,
}

fn build_state_inner(
    doc_root: PathBuf,
    contexts: Vec<Context>,
    access_deny_dir: Vec<String>,
    htaccess: bool,
    page_cache: Option<Arc<hj_pagecache::PageStore>>,
    purge: Option<crate::purge::PurgeEndpoint>,
    config_tweak: impl FnOnce(&mut ServerConfig),
) -> Arc<ServerState> {
    build_state_opts(
        doc_root,
        TestStateOpts {
            contexts,
            access_deny_dir,
            htaccess,
            page_cache,
            purge,
            ..Default::default()
        },
        config_tweak,
    )
}

pub(super) fn build_state_opts(
    doc_root: PathBuf,
    opts: TestStateOpts,
    config_tweak: impl FnOnce(&mut ServerConfig),
) -> Arc<ServerState> {
    let TestStateOpts {
        contexts,
        access_deny_dir,
        htaccess,
        page_cache,
        purge,
        rewrite_tuning,
        lsapi,
    } = opts;
    // AccessLogger writes under server_root/logs; give it a real writable dir.
    let server_root = temp_root("srv");
    std::fs::create_dir_all(server_root.join("logs")).unwrap();

    let mut vhost_cfg = VHostConfig {
        doc_root: doc_root.clone(),
        index_files: vec!["index.html".into()],
        allow_symbol_link: true,
        contexts,
        script_handlers: vec![ScriptHandler {
            suffix: "php".into(),
            kind: ContextKind::Lsapi,
            handler: "php".into(),
            path_prefix: String::new(),
        }],
        ..VHostConfig::default()
    };
    if page_cache.is_some() {
        vhost_cfg.cache_policy = Some(hj_core::config::VhostCachePolicy {
            enable_cache: true,
            enable_public: true,
            enable_private: false,
        });
    }
    if htaccess {
        // The cache-parity + memo tests write per-dir `.htaccess` files (CacheDisable /
        // Require / SetEnvIf); the vhost must load them like a prod standards vhost does.
        vhost_cfg.allow_override = 1;
    }
    let decl = VHostDecl {
        name: VHOST.into(),
        vh_root: doc_root.clone(),
        config_file: PathBuf::new(),
        allow_symbol_link: Some(true),
        restrained: false,
        enable_script: true,
        config: Some(Arc::new(vhost_cfg)),
    };
    let mut vhosts = BTreeMap::new();
    vhosts.insert(VHOST.to_string(), decl);

    let listener = Listener {
        name: LISTENER.into(),
        address: "127.0.0.1:0".into(),
        secure: false,
        proxy_protocol: false,
        proxy_protocol_peers: vec![],
        uds_path: None,
        vhost_map: vec![VhostMap {
            vhost: VHOST.into(),
            domains: vec![CANON_HOST.into(), "*".into()],
        }],
        tls: None,
    };

    let mut security = hj_core::config::Security::default();
    security.access_deny_dir = access_deny_dir;
    let mut server = ServerConfig {
        server_root,
        server_name: "e2e".into(),
        user: "nobody".into(),
        group: "nobody".into(),
        index_files: vec!["index.html".into()],
        tuning: Tuning::default(),
        quic_enable: false,
        use_ip_in_proxy_header: 0,
        expires: Default::default(),
        cache: Default::default(),
        security,
        suexec: Default::default(),
        ext_processors: vec![],
        php_config: None,
        listeners: vec![listener],
        vhosts,
        vhost_order: vec![VHOST.into()],
        mime: mime(),
        health_path: None,
        access_log_json: None,
    };

    config_tweak(&mut server);
    ServerState::new(
        Arc::new(server),
        lsapi,
        None, // alt_svc
        page_cache,
        Arc::new(hj_compress::PageDictRegistry::empty()), // page_cache_dicts
        1,                                                // admit base
        crate::state::XfCapsuleConfig::disabled(),
        purge,
        false, // cf_send_zstd
        None,  // php_slow
        false, // request_id_header
        rewrite_tuning,
    )
    .unwrap()
}

fn get(host: &str, path: &str, inm: Option<&str>) -> Request {
    let mut b = http::Request::builder()
        .method("GET")
        .uri(path)
        .header(header::HOST, host);
    if let Some(v) = inm {
        b = b.header(header::IF_NONE_MATCH, v);
    }
    b.body(hj_core::empty_incoming()).unwrap()
}

/// Pull the served bytes out of a response `Body` — the cache-small-static
/// transform turns a small static file into `Full`; otherwise read the file.
fn body_bytes(body: Body) -> bytes::Bytes {
    match body {
        Body::Full(b) => b,
        Body::File(f) => f
            .cached
            .unwrap_or_else(|| bytes::Bytes::from(std::fs::read(&f.path).unwrap())),
        Body::Empty => bytes::Bytes::new(),
        Body::Stream(_) => panic!("unexpected streamed body for a small static file"),
    }
}

fn run(
    state: &Arc<ServerState>,
    req: Request,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Response> + Send>> {
    Box::pin(handle(
        state.clone(),
        LISTENER,
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        SocketAddr::from(([127, 0, 0, 1], 80)),
        40000,
        false, // is_tls
        false, // peer_unix
        false, // client_auth_requested
        None,  // tls
        Proto::Http1,
        None, // sni
        req,
    ))
}

fn assert_builtin_404_without(resp: Response, forbidden: &[u8]) {
    assert_eq!(resp.status(), http::StatusCode::NOT_FOUND);
    let body = body_bytes(resp.into_body());
    assert!(
        !body
            .as_ref()
            .windows(forbidden.len())
            .any(|window| window == forbidden),
        "ErrorDocument target bytes must not be exposed"
    );
    assert!(
        String::from_utf8_lossy(&body).contains("<title>404 Not Found</title>"),
        "failed ErrorDocument substitution must preserve the built-in 404 body"
    );
}

/// Write a server root whose `http` listener maps `good.test` to a vhost serving
/// `page.txt` and `stub.test` to a vhost whose file is `stub_xml`.
pub(crate) fn write_stub_vhost_root(tag: &str, stub_xml: &str) -> PathBuf {
    let root = temp_root(tag);
    let doc_root = root.join("good-html");
    std::fs::create_dir_all(root.join("conf/vhosts")).unwrap();
    std::fs::create_dir_all(root.join("logs")).unwrap();
    std::fs::create_dir_all(&doc_root).unwrap();
    std::fs::write(doc_root.join("page.txt"), b"good vhost body").unwrap();
    let decl = |name: &str| {
        format!(
            "<virtualHost><name>{name}</name><vhRoot>{}/</vhRoot>\
             <configFile>$SERVER_ROOT/conf/vhosts/{name}.xml</configFile></virtualHost>",
            root.display()
        )
    };
    std::fs::write(
        root.join("conf/httpd_config.xml"),
        format!(
            "<httpServerConfig><serverName>e2e</serverName><listenerList><listener>\
             <name>{LISTENER}</name><address>127.0.0.1:0</address><secure>0</secure>\
             <vhostMapList><vhostMap><vhost>good</vhost><domain>good.test</domain></vhostMap>\
             <vhostMap><vhost>stub</vhost><domain>stub.test</domain></vhostMap></vhostMapList>\
             </listener></listenerList><virtualHostList>{}{}</virtualHostList></httpServerConfig>",
            decl("good"),
            decl("stub")
        ),
    )
    .unwrap();
    std::fs::write(
        root.join("conf/vhosts/good.xml"),
        format!(
            "<virtualHostConfig><docRoot>{}</docRoot></virtualHostConfig>",
            doc_root.display()
        ),
    )
    .unwrap();
    std::fs::write(root.join("conf/vhosts/stub.xml"), stub_xml).unwrap();
    root
}

/// Registers `address` as a proxy ext-processor so a rewrite `[P]` to it passes the SSRF screen.
pub(crate) fn register_upstream(server: &mut ServerConfig, address: SocketAddr) {
    server.ext_processors.push(hj_core::config::ExtProcessor {
        name: "test-upstream".into(),
        kind: hj_core::config::ExtKind::Proxy,
        address: hj_core::config::ExtAddress::Tcp(address),
        extra_addresses: Vec::new(),
        load_balance: Default::default(),
        client_cert_file: None,
        client_key_file: None,
        max_conns: 4,
        init_timeout: std::time::Duration::from_secs(1),
        retry_timeout: std::time::Duration::ZERO,
        pc_keep_alive_timeout: std::time::Duration::from_secs(1),
        resp_buffer: false,
        env: Vec::new(),
        auto_start: 0,
        path: None,
        backlog: 0,
        instances: 0,
        run_on_startup: 0,
    });
}

struct BlockingExtension;

#[async_trait::async_trait]
impl hj_extension::PreHandler for BlockingExtension {
    async fn handle(
        &self,
        ctx: &hj_core::ReqCtx,
        request: hj_extension::RequestView<'_>,
    ) -> Result<hj_extension::PreHandlerDecision, hj_core::HandlerError> {
        assert_eq!(ctx.client_ip, IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert_eq!(request.uri().path(), "/blocked.txt");
        assert_eq!(request.method(), http::Method::GET);
        Ok(hj_extension::PreHandlerDecision::Respond(
            hj_core::text_response(http::StatusCode::IM_A_TEAPOT, "extension blocked"),
        ))
    }
}

struct ExtensionHeader;

fn static_ctx(
    uri: &str,
    location: Option<PathBuf>,
    add_default_charset: Option<bool>,
    charset: Option<&str>,
) -> Context {
    Context {
        kind: ContextKind::Static,
        uri: uri.into(),
        location,
        handler: None,
        enabled: true,
        allow_browse: true,
        extra_headers: Vec::new(),
        inherit_extra_headers: true,
        add_default_charset,
        charset: charset.map(str::to_owned),
        cache_policy: None,
        bandwidth_limit: 0,
        max_body_override: None,
        timeout_override: None,
        sub_filter: None,
    }
}

// ─── fast_serve parity: request-side `.htaccess` state gates on-core hits ───
// Regression for the empty-chain Branch-1 lookup: a stored entry kept being
// served on-core to cookieless guests after an operator added `CacheDisable`
// or a directory deny, because only dispatch() saw the chain. Both must bridge.

async fn fast_serve_get(state: &Arc<ServerState>, path: &str) -> Option<Response> {
    let req = get(CANON_HOST, path, None);
    fast_serve(
        state,
        LISTENER,
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        SocketAddr::from(([127, 0, 0, 1], 80)),
        40000,
        false,
        false,
        false,
        Proto::Http1,
        None,
        &req,
    )
    .await
}

async fn fast_serve_cookied(state: &Arc<ServerState>, path: &str) -> Option<Response> {
    let mut req = get(CANON_HOST, path, None);
    req.headers_mut().insert(
        header::COOKIE,
        http::HeaderValue::from_static("xf_style_id=50"),
    );
    fast_serve(
        state,
        LISTENER,
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        SocketAddr::from(([127, 0, 0, 1], 80)),
        40000,
        false,
        false,
        false,
        Proto::Http1,
        None,
        &req,
    )
    .await
}

// These replay tests need a stable identity snapshot. Omitting Accept-Encoding
// schedules a background variant fill that can invalidate its lease mid-request.
fn identity_page_request(path: &str, tag: Option<&str>) -> Request {
    let mut req = get(CANON_HOST, path, tag);
    req.headers_mut().insert(
        header::ACCEPT_ENCODING,
        http::HeaderValue::from_static("identity"),
    );
    req
}

async fn serve_file_page_as(
    state: &Arc<ServerState>,
    path: &str,
    proto: Proto,
) -> Option<Response> {
    serve_page_with_validator(state, path, proto, None).await
}

async fn serve_page_with_validator(
    state: &Arc<ServerState>,
    path: &str,
    proto: Proto,
    tag: Option<&str>,
) -> Option<Response> {
    let conn = crate::uring::bridge::BridgeCtx::plain(
        SocketAddr::from(([127, 0, 0, 1], 40000)),
        SocketAddr::from(([127, 0, 0, 1], 80)),
        proto,
    );
    serve_on_core(state, &conn, identity_page_request(path, tag)).await
}

/// The entry of the serving cores, for a request that needs no PHP.
async fn serve_on_core(
    state: &Arc<ServerState>,
    conn: &crate::uring::bridge::BridgeCtx,
    mut req: Request,
) -> Option<Response> {
    let (mut resume, mut prefix) = (None, None);
    super::fast_serve_uring_local(
        state,
        LISTENER,
        conn,
        &mut req,
        false,
        0usize.into(),
        &mut resume,
        &mut prefix,
    )
    .await
}

// ─── #358: the on-core cache hit must run the rewrite engine FIRST, like
// dispatch() (and LSWS's URI_MAP cache hook). A `RewriteCond`-gated `[F]` or
// `[E=Cache-Control:no-cache]` — inputs outside the cache key — must never be
// skipped for a warm cookieless URL.
fn get_with_ua(path: &str, ua: &str) -> Request {
    http::Request::builder()
        .method("GET")
        .uri(path)
        .header(header::HOST, CANON_HOST)
        .header(header::USER_AGENT, ua)
        .body(hj_core::empty_incoming())
        .unwrap()
}

async fn fast_serve_req(state: &Arc<ServerState>, req: &Request) -> Option<Response> {
    fast_serve(
        state,
        LISTENER,
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        SocketAddr::from(([127, 0, 0, 1], 80)),
        40000,
        false,
        false,
        false,
        Proto::Http1,
        None,
        req,
    )
    .await
}

/// The identity a plaintext `CANON_HOST` request carries. The fixture vhost is named
/// `VHOST`, so `CANON_HOST` is an exact alias and its identity carries the alias (#938).
fn seeded_identity(path: &str) -> String {
    super::cache_identity_for(
        false,
        VHOST,
        crate::lscache::cache_alias_host(VHOST, CANON_HOST, false),
        path,
    )
}

async fn seed_public_entry(
    state: &Arc<ServerState>,
    store: &Arc<hj_pagecache::PageStore>,
    path: &str,
    body: &'static [u8],
) {
    seed_public_entry_for_headers(state, store, path, body, &http::HeaderMap::new(), None).await;
}

async fn seed_public_entry_for_headers(
    state: &Arc<ServerState>,
    store: &Arc<hj_pagecache::PageStore>,
    path: &str,
    body: &'static [u8],
    headers: &http::HeaderMap,
    etag: Option<&str>,
) {
    let method = http::Method::GET;
    let identity = seeded_identity(path);
    let chain: Vec<std::sync::Arc<hj_rewrite::Htaccess>> = Vec::new();
    let resolved = state.router.resolve(LISTENER, Some(CANON_HOST)).unwrap();
    let loopback = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let rctx = hj_core::ReqCtx {
        server: state.server.clone(),
        vhost_name: resolved.name.clone(),
        vhost: resolved.config,
        peer_ip: loopback,
        client_ip: loopback,
        is_tls: false,
        protocol: Proto::Http1,
        trusted_proxy: false,
        forwarding_trusted: false,
        env: Vec::new(),
        local_addr: SocketAddr::from(([127, 0, 0, 1], 80)),
        peer_port: 40000,
        peer_unix: false,
        tls: None,
        redirect_guard: None,
        request_time: std::time::SystemTime::UNIX_EPOCH,
        request_id: Default::default(),
    };
    let ran = state.rewrite_cache.load_chain_with_dirs(
        &rctx.vhost.doc_root,
        path,
        rctx.vhost.access_file_name_or_default(),
    );
    let header_vary = super::rewrite_glue::page_cache_header_vary(state, &rctx, &ran, headers);
    let ua_class = super::rewrite_glue::page_cache_ua_class(state, &rctx, &ran, headers);
    let cc = crate::lscache::CacheCtx {
        enabled: true,
        method: &method,
        host: CANON_HOST,
        cookie: None,
        identity: &identity,
        req_path: path,
        req_query: "",
        chain: &chain,
        render_epoch: store.purge_epoch(),
        has_range: false,
        host_foreign: false,
        origin: None,
        ua_class: ua_class.as_deref(),
        header_vary: header_vary.as_deref(),
        env_vary: false,
        vary_value: None,
    };
    let key =
        crate::lscache::build_cache_key(&rctx, &cc, store, &crate::lscache::PrivateRoute::Public);
    state
        .page_cache_admission
        .record(crate::lscache::hash_key(&key));
    let mut response = http::Response::builder()
        .status(200)
        .header(header::CONTENT_TYPE, "text/html")
        .header(header::CACHE_CONTROL, "public,max-age=600");
    if let Some(tag) = etag {
        response = response.header(header::ETAG, tag);
    }
    let resp = response
        .body(Body::Full(bytes::Bytes::from_static(body)))
        .unwrap();
    crate::lscache::cache_store(state, &rctx, &cc, resp).await;
}

fn is_cache_hit(resp: Option<&Response>) -> bool {
    resp.and_then(|r| r.headers().get("x-litespeed-cache"))
        .map(|v| v.to_str().unwrap())
        == Some("hit")
}

/// Poll the unified access log (written asynchronously by its writer task)
/// until a line containing `needle` appears; returns that line.
pub(crate) async fn unified_access_line(state: &Arc<ServerState>, needle: &str) -> String {
    let path =
        crate::state::redirect_log_path(&state.server.server_root.join("logs/httpjet_access.log"));
    for _ in 0..200 {
        if let Ok(text) = std::fs::read_to_string(&path)
            && let Some(line) = text.lines().find(|l| l.contains(needle))
        {
            return line.to_string();
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    panic!(
        "no access-log line containing {needle:?} in {}",
        path.display()
    );
}

pub(crate) fn forwarded_deny_state(tag: &str) -> (PathBuf, Arc<ServerState>) {
    let doc_root = temp_root(tag);
    std::fs::write(doc_root.join("page.html"), b"<html>ok</html>").unwrap();
    std::fs::write(doc_root.join("other.html"), b"<html>other</html>").unwrap();
    let state = build_state_inner(
        doc_root.clone(),
        Vec::new(),
        Vec::new(),
        false,
        None,
        None,
        |cfg| {
            cfg.use_ip_in_proxy_header = 2;
            cfg.security.access_control = vec![
                hj_core::config::AccessRule {
                    spec: "ALL".into(),
                    trusted: false,
                    allow: true,
                },
                hj_core::config::AccessRule {
                    spec: "127.0.0.0/8".into(),
                    trusted: true,
                    allow: true,
                },
                hj_core::config::AccessRule {
                    spec: "203.0.113.0/24".into(),
                    trusted: false,
                    allow: false,
                },
            ];
        },
    );
    (doc_root, state)
}

async fn fast_serve_tls(state: &Arc<ServerState>, req: &Request) -> Option<Response> {
    fast_serve(
        state,
        LISTENER,
        IpAddr::V4(Ipv4Addr::LOCALHOST),
        SocketAddr::from(([127, 0, 0, 1], 443)),
        40000,
        true,
        false,
        false,
        Proto::Http1,
        None,
        req,
    )
    .await
}

fn get_with(host: &str, path: &str, headers: &[(&str, &str)]) -> Request {
    let mut b = http::Request::builder()
        .method("GET")
        .uri(path)
        .header(header::HOST, host);
    for (name, value) in headers {
        b = b.header(*name, *value);
    }
    b.body(hj_core::empty_incoming()).unwrap()
}

// ─── (Tier 2) SubFilterTransform stream handling: filter-within-cap, raw past it ───

/// A tiny replayable stream body for transform tests.
struct VecBody {
    frames: std::collections::VecDeque<bytes::Bytes>,
}

impl http_body::Body for VecBody {
    type Data = bytes::Bytes;
    type Error = hj_core::BoxError;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        match self.frames.pop_front() {
            Some(b) => std::task::Poll::Ready(Some(Ok(http_body::Frame::data(b)))),
            None => std::task::Poll::Ready(None),
        }
    }
}

fn ctx_for_transform() -> hj_core::ReqCtx {
    let server = ServerConfig {
        server_root: Default::default(),
        server_name: String::new(),
        user: String::new(),
        group: String::new(),
        index_files: vec![],
        tuning: Default::default(),
        quic_enable: false,
        use_ip_in_proxy_header: 0,
        expires: Default::default(),
        cache: Default::default(),
        security: Default::default(),
        suexec: Default::default(),
        ext_processors: vec![],
        php_config: None,
        listeners: vec![],
        vhosts: Default::default(),
        vhost_order: vec![],
        mime: Default::default(),
        health_path: None,
        access_log_json: None,
    };
    hj_core::ReqCtx {
        server: Arc::new(server),
        vhost_name: String::new(),
        vhost: Arc::new(hj_core::config::VHostConfig::default()),
        peer_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        client_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        is_tls: false,
        peer_unix: false,
        protocol: Proto::Http1,
        trusted_proxy: false,
        forwarding_trusted: false,
        env: Vec::new(),
        local_addr: SocketAddr::from(([127, 0, 0, 1], 80)),
        peer_port: 40000,
        request_time: std::time::SystemTime::UNIX_EPOCH,
        request_id: Default::default(),
        redirect_guard: None,
        tls: None,
    }
}

/// A deterministic body that can replay data, trailers, and errors in order.
struct ScriptedBody {
    frames: std::collections::VecDeque<Result<http_body::Frame<bytes::Bytes>, hj_core::BoxError>>,
}

impl http_body::Body for ScriptedBody {
    type Data = bytes::Bytes;
    type Error = hj_core::BoxError;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<http_body::Frame<Self::Data>, Self::Error>>> {
        std::task::Poll::Ready(self.frames.pop_front())
    }
}

fn get_with_body(path: &str, body: &'static [u8]) -> Request {
    use http_body_util::BodyExt;
    let body = http_body_util::Full::new(bytes::Bytes::from_static(body))
        .map_err(|never: std::convert::Infallible| -> hj_core::BoxError { match never {} })
        .boxed();
    http::Request::builder()
        .method("GET")
        .uri(path)
        .header(header::HOST, CANON_HOST)
        .body(body)
        .unwrap()
}

async fn response_text(resp: Response) -> String {
    use http_body_util::BodyExt;
    let bytes = match resp.into_body() {
        Body::Stream(s) => s.collect().await.unwrap().to_bytes(),
        other => body_bytes(other),
    };
    String::from_utf8_lossy(&bytes).into_owned()
}

fn plain_context(kind: ContextKind, uri: &str) -> Context {
    Context {
        kind,
        uri: uri.into(),
        location: None,
        handler: None,
        enabled: true,
        allow_browse: true,
        extra_headers: Vec::new(),
        inherit_extra_headers: true,
        add_default_charset: None,
        charset: None,
        cache_policy: None,
        bandwidth_limit: 0,
        max_body_override: None,
        timeout_override: None,
        sub_filter: None,
    }
}

/// A handshake as the transport passes it on: with a connection to hand over.
fn websocket_get(path: &str) -> Request {
    let (upgrade, _) = crate::uring::bridge::UringUpgradeRequest::channel();
    http::Request::builder()
        .method("GET")
        .uri(path)
        .header(header::HOST, CANON_HOST)
        .header(header::CONNECTION, "Upgrade")
        .header(header::UPGRADE, "websocket")
        .header("sec-websocket-version", "13")
        .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
        .extension(upgrade)
        .body(hj_core::empty_incoming())
        .unwrap()
}

async fn fast_serve_from(
    state: &Arc<ServerState>,
    peer: IpAddr,
    req: &Request,
) -> Option<Response> {
    fast_serve(
        state,
        LISTENER,
        peer,
        SocketAddr::from(([127, 0, 0, 1], 80)),
        40000,
        false,
        false,
        false,
        Proto::Http1,
        None,
        req,
    )
    .await
}

const CONTROL_HEADERS: [&str; 6] = [
    "x-litespeed-purge",
    "x-litespeed-cache-control",
    "x-litespeed-tag",
    "x-litespeed-vary",
    "x-wf-capsule",
    "x-wf-capsule-tags",
];

fn assert_no_control_headers(resp: &Response, what: &str) {
    for name in CONTROL_HEADERS {
        assert!(
            !resp.headers().contains_key(name),
            "{what}: internal cache header leaked: {name}"
        );
    }
}

fn head_with(path: &str, headers: &[(&str, &str)]) -> Request {
    let mut req = get_with(CANON_HOST, path, headers);
    *req.method_mut() = http::Method::HEAD;
    req
}

fn encoding_headers(resp: &Response) -> [Option<String>; 5] {
    [
        header::CONTENT_ENCODING,
        header::ETAG,
        header::VARY,
        header::ACCEPT_RANGES,
        header::CONTENT_LENGTH,
    ]
    .map(|name| {
        resp.headers()
            .get(name)
            .map(|v| v.to_str().unwrap().to_string())
    })
}

/// The served entity with any dynamic gzip undone.
fn identity_bytes(resp: Response) -> Vec<u8> {
    let gzip = resp
        .headers()
        .get(header::CONTENT_ENCODING)
        .is_some_and(|v| v == "gzip");
    let bytes = body_bytes(resp.into_body());
    if !gzip {
        return bytes.to_vec();
    }
    let mut out = Vec::new();
    std::io::Read::read_to_end(&mut flate2::read::GzDecoder::new(&bytes[..]), &mut out).unwrap();
    out
}

fn head_req(path: &str, headers: &[(&str, &str)]) -> Request {
    let mut req = get_with(CANON_HOST, path, headers);
    *req.method_mut() = http::Method::HEAD;
    req
}

async fn hop_body(body: Body) -> Vec<u8> {
    use http_body_util::BodyExt;
    match body {
        Body::Stream(stream) => stream
            .collect()
            .await
            .map(|c| c.to_bytes().to_vec())
            .unwrap_or_default(),
        other => body_bytes(other).to_vec(),
    }
}

// ─── #857: chains whose response depends on unkeyed request inputs ───

async fn run_from(state: &Arc<ServerState>, peer: Ipv4Addr, req: Request) -> Response {
    handle(
        state.clone(),
        LISTENER,
        IpAddr::V4(peer),
        SocketAddr::from(([127, 0, 0, 1], 80)),
        40000,
        false,
        false,
        false,
        None,
        Proto::Http1,
        None,
        req,
    )
    .await
}

/// Upstream that answers every request with `status_line` and the received request
/// head (request line + headers) as the body.
async fn spawn_head_echo_upstream(status_line: &'static str) -> SocketAddr {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut buf = [0_u8; 1024];
                while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                    let n = stream.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    head.extend_from_slice(&buf[..n]);
                }
                let body = String::from_utf8_lossy(&head).to_ascii_lowercase();
                let reply = format!(
                    "{status_line}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(reply.as_bytes()).await;
            });
        }
    });
    address
}

fn request_line(echo: &str) -> &str {
    echo.lines().next().unwrap_or("")
}

// ─── r14: .htaccess Header/ErrorDocument/env/MIME parity (#907-#911) ───

fn header_str<'a>(resp: &'a Response, name: &str) -> Option<&'a str> {
    resp.headers().get(name).and_then(|v| v.to_str().ok())
}

fn htaccess_expires_fixture() -> (PathBuf, Arc<ServerState>) {
    let root = temp_root("htaccess-expires");
    std::fs::create_dir_all(root.join("admin/tokens")).unwrap();
    std::fs::create_dir_all(root.join("builds")).unwrap();
    for (path, body) in [
        ("robots.txt", b"robots".as_slice()),
        ("logo.png", b"png"),
        ("pinned.txt", b"pinned"),
        ("default.webmanifest", b"manifest"),
        ("admin/tokens/app.txt", b"private"),
        ("builds/bg.webp", b"background"),
    ] {
        std::fs::write(root.join(path), body).unwrap();
    }
    std::fs::write(
        root.join(".htaccess"),
        r#"
<IfModule mod_expires.c>
ExpiresActive On
ExpiresByType image/png "access 1 year"
ExpiresByType text/plain "access 2 days"
ExpiresDefault "access 2 days"
</IfModule>
<LocationMatch "^/builds/">
ExpiresActive Off
</LocationMatch>
<Files "pinned.txt">
Header set Cache-Control "public, max-age=7"
</Files>
"#,
    )
    .unwrap();
    std::fs::write(root.join("admin/tokens/.htaccess"), "ExpiresActive Off\n").unwrap();
    let state = build_state_inner(
        root.clone(),
        Vec::new(),
        Vec::new(),
        true,
        None,
        None,
        |config| {
            config.expires = hj_core::config::ExpiresConfig {
                enabled: true,
                enable_declared: true,
                by_type: vec![("text/plain".into(), "A60".into())],
            };
            config
                .mime
                .by_suffix
                .insert("png".into(), "image/png".into());
            config
                .mime
                .by_suffix
                .insert("webp".into(), "image/webp".into());
            config
                .mime
                .by_suffix
                .insert("webmanifest".into(), "application/manifest+json".into());
        },
    );

    (root, state)
}
