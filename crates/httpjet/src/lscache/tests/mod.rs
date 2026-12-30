use super::*;

mod admission;
mod capsule;
mod keys;
mod purge;
mod variants;

/// Enough repeated page boilerplate to train a usable dictionary on.
const DICT_CORPUS: &[u8] =
    b"<html><head><title>example forum</title></head><body><div class=\"p-nav\">thread</div></body></html>";

fn unlimited_fill_budget() -> Arc<BodyBufferBudget> {
    Arc::new(BodyBufferBudget::new(0))
}

fn hdrs(pairs: &[(&'static str, &str)]) -> HeaderMap {
    let mut h = HeaderMap::new();
    for (k, v) in pairs {
        h.append(
            HeaderName::from_static(k),
            HeaderValue::from_str(v).unwrap(),
        );
    }
    h
}

/// Mirror the exact key construction `cache_lookup`/`cache_store` now use (canonical
/// vhost name as host + FNV vhost_id), so we can assert the keying property without a
/// full ServerState/ReqCtx.
fn key_for(vhost_name: &str, path: &str) -> hj_pagecache::PageCacheKey {
    public_with_vary(
        vhost_id_hash(vhost_name),
        true,
        vhost_name.to_ascii_lowercase(),
        path,
        String::new(),
        String::new(),
    )
}

fn render_keys(keys: &[hj_pagecache::PageCacheKey]) -> String {
    keys.iter()
        .map(|k| {
            assert_eq!(hash_key(k), hj_pagecache::key_hash_ref(&k.as_ref()));
            // The golden bytes address files across process restarts.
            format!("{:016x}:{k:?}", hj_pagecache::diskstore::key_hash(k))
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn cache_test_ctx() -> (Arc<ServerState>, ReqCtx, Arc<hj_pagecache::PageStore>) {
    cache_test_ctx_with_capsule(crate::state::XfCapsuleConfig::disabled())
}

fn stored_etag_hashes() -> usize {
    STORED_ETAG_HASHES.with(|n| n.get())
}

fn opted_in_page(body: &'static [u8]) -> Response {
    http::Response::builder()
        .status(200)
        .header(CONTENT_TYPE, "text/html")
        .header(HDR_CACHE_CONTROL, "public,max-age=600")
        .body(Body::Full(Bytes::from_static(body)))
        .unwrap()
}

/// A backend body the test feeds frame by frame.
struct FedBody(tokio::sync::mpsc::UnboundedReceiver<Result<Bytes, hj_core::BoxError>>);

impl http_body::Body for FedBody {
    type Data = Bytes;
    type Error = hj_core::BoxError;

    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<http_body::Frame<Bytes>, Self::Error>>> {
        self.0
            .poll_recv(cx)
            .map(|item| item.map(|r| r.map(http_body::Frame::data)))
    }
}

type Feed = tokio::sync::mpsc::UnboundedSender<Result<Bytes, hj_core::BoxError>>;

fn fed_page(content_length: Option<usize>) -> (Feed, Response) {
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    let mut b = http::Response::builder()
        .status(200)
        .header(CONTENT_TYPE, "text/html")
        .header(HDR_CACHE_CONTROL, "public,max-age=600");
    if let Some(n) = content_length {
        b = b.header(CONTENT_LENGTH, n);
    }
    (tx, b.body(Body::Stream(FedBody(rx).boxed())).unwrap())
}

fn stream_fill_ctx() -> (Arc<ServerState>, ReqCtx, Arc<hj_pagecache::PageStore>) {
    cache_test_ctx_with(crate::state::XfCapsuleConfig::disabled(), |cfg| {
        cfg.stream_fill_vhosts = vec!["forum.example".into()];
        cfg.max_obj_bytes = 64;
    })
}

fn page_cc<'a>(method: &'a Method, path: &'a str, identity: &'a str, epoch: u64) -> CacheCtx<'a> {
    CacheCtx {
        enabled: true,
        method,
        host: "forum.example",
        cookie: None,
        identity,
        req_path: path,
        req_query: "",
        chain: &[],
        render_epoch: epoch,
        has_range: false,
        vary_value: None,
        host_foreign: false,
        origin: None,
        ua_class: None,
        header_vary: None,
        env_vary: false,
    }
}

async fn next_data(body: &mut hj_core::StreamBody) -> Option<Bytes> {
    loop {
        match body.frame().await? {
            Ok(frame) => {
                if let Ok(data) = frame.into_data() {
                    return Some(data);
                }
            }
            Err(_) => return None,
        }
    }
}

fn cache_test_ctx_with_capsule(
    xf_capsule: crate::state::XfCapsuleConfig,
) -> (Arc<ServerState>, ReqCtx, Arc<hj_pagecache::PageStore>) {
    cache_test_ctx_with(xf_capsule, |_| {})
}

fn cache_test_ctx_with(
    xf_capsule: crate::state::XfCapsuleConfig,
    tweak: impl FnOnce(&mut hj_pagecache::StoreConfig),
) -> (Arc<ServerState>, ReqCtx, Arc<hj_pagecache::PageStore>) {
    cache_test_ctx_with_rewrite(xf_capsule, tweak, crate::state::RewriteTuning::default())
}

fn cache_test_ctx_with_rewrite(
    xf_capsule: crate::state::XfCapsuleConfig,
    tweak: impl FnOnce(&mut hj_pagecache::StoreConfig),
    rewrite_tuning: crate::state::RewriteTuning,
) -> (Arc<ServerState>, ReqCtx, Arc<hj_pagecache::PageStore>) {
    let mut cfg = hj_pagecache::StoreConfig::default();
    cfg.standard_cc_vhosts.push("forum.example".into());
    cfg.private_user_cookie = "xf_user".into();
    cfg.private_session_cookie = "xf_session".into();
    tweak(&mut cfg);
    let store = Arc::new(hj_pagecache::PageStore::new(cfg));
    let mut server = hj_core::config::ServerConfig::default();
    let root = std::env::temp_dir().join(format!(
        "httpjet_lscache_test_{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    server.server_root = root;
    let server = Arc::new(server);
    let vhost = Arc::new(hj_core::config::VHostConfig {
        cache_policy: Some(hj_core::config::VhostCachePolicy {
            enable_cache: true,
            enable_public: true,
            enable_private: false,
        }),
        ..Default::default()
    });
    let state = ServerState::new(
        server.clone(),
        None,
        None,
        Some(store.clone()),
        Arc::new(hj_compress::PageDictRegistry::empty()),
        1,
        {
            // (#239) The capsule allowlist is CLOSED by default now; tests here
            // exercise capsule MECHANICS against vhost forum.example, so an
            // explicitly-empty list is scoped to that vhost.
            let mut xf = xf_capsule;
            if xf.vhosts.is_empty() {
                xf.vhosts.insert("forum.example".into());
            }
            xf
        },
        None,
        false,
        None,
        false,
        rewrite_tuning,
    )
    .unwrap();
    let loopback = std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
    let ctx = ReqCtx {
        server,
        vhost_name: "forum.example".into(),
        vhost,
        peer_ip: loopback,
        client_ip: loopback,
        is_tls: true,
        protocol: hj_core::Proto::Http2,
        trusted_proxy: false,
        forwarding_trusted: false,
        env: Vec::new(),
        local_addr: "127.0.0.1:443".parse().unwrap(),
        peer_port: 12345,
        peer_unix: false,
        request_time: std::time::SystemTime::UNIX_EPOCH,
        request_id: Default::default(),
        tls: None,
        redirect_guard: None,
    };
    (state, ctx, store)
}

fn retained_entry(identity: &str, scope: PageScope, swr: Duration) -> CachedResponse {
    CachedResponse {
        status: 200,
        identity: identity.to_string(),
        headers: vec![(CONTENT_TYPE, HeaderValue::from_static("text/html"))],
        prebuilt_headers: None,
        body: PageBody::InMem(Bytes::from_static(b"stale-body")),
        variants: Vec::new(),
        variants_filled: false,
        dict_gen: 0,
        tags: Vec::new(),
        vary_cookie_name: String::new(),
        vary_value: String::new(),
        scope,
        stored_at: Instant::now() - Duration::from_secs(5),
        ttl: Duration::from_secs(1),
        swr,
        sie: Duration::from_secs(60),
    }
}

// ---- per-URL (response-declared) cookie vary ----------------------------------------

fn uv_cc<'a>(
    store: &hj_pagecache::PageStore,
    path: &'a str,
    identity: &'a str,
    cookie: Option<&'a str>,
) -> CacheCtx<'a> {
    CacheCtx {
        cookie,
        ..page_cc(&Method::GET, path, identity, store.purge_epoch())
    }
}

/// As the pipeline records it when merging the rewrite env.
fn uv_env_flag(ctx: &ReqCtx) -> bool {
    ctx.env.iter().any(|(k, v)| is_cache_vary_env(k, v))
}

fn uv_identity(path: &str) -> String {
    format!("https\nforum.example\n{path}")
}

/// Look `path` up with `cookie`; the served body on a hit.
async fn uv_get(
    state: &Arc<ServerState>,
    ctx: &ReqCtx,
    path: &str,
    cookie: Option<&str>,
) -> Option<Bytes> {
    let store = state.page_cache.clone().unwrap();
    let identity = uv_identity(path);
    let cc = CacheCtx {
        env_vary: uv_env_flag(ctx),
        ..uv_cc(&store, path, &identity, cookie)
    };
    match cache_lookup(state, ctx, &cc, None, false, None) {
        CacheOutcome::Hit(resp) => {
            assert_eq!(resp.headers()[HDR_CACHE_STATUS], "hit");
            assert!(!resp.headers().contains_key(HDR_VARY));
            Some(crate::uring::bridge::buffer_body(resp.into_body()).await.0)
        }
        _ => None,
    }
}

/// A miss for `path` + `cookie` rendered as `body`, declaring `vary` / `tag`.
async fn uv_fill(
    state: &Arc<ServerState>,
    ctx: &ReqCtx,
    path: &str,
    cookie: Option<&str>,
    vary: Option<&str>,
    tag: Option<&str>,
    body: &str,
) {
    let store = state.page_cache.clone().unwrap();
    let identity = uv_identity(path);
    let cc = CacheCtx {
        env_vary: uv_env_flag(ctx),
        ..uv_cc(&store, path, &identity, cookie)
    };
    let _ = cache_lookup(state, ctx, &cc, None, false, None);
    let mut resp = http::Response::builder()
        .status(200)
        .header(CONTENT_TYPE, "text/html")
        .header(HDR_CACHE_CONTROL, "public,max-age=600");
    if let Some(v) = vary {
        resp = resp.header(HDR_VARY, v);
    }
    if let Some(t) = tag {
        resp = resp.header(HDR_TAG, t);
    }
    let resp = resp
        .body(Body::Full(Bytes::from(body.to_string())))
        .unwrap();
    let out = cache_store(state, ctx, &cc, resp).await;
    assert!(
        !out.headers().contains_key(HDR_VARY),
        "control header leaked"
    );
}

const TZ: Option<&str> = Some("cookie=tz_date");
